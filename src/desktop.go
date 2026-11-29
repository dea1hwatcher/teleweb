package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

// selfDialPorts tracks ports opened by the daemon towards Telegram so WinDivert
// avoids capturing self-dials. Ports are kept for grace period to absorb late SYN retransmits.
var (
	selfDialMu    sync.RWMutex
	selfDialPorts = map[uint16]time.Time{}
)

const selfDialGrace = 4 * time.Minute

func selfDialRegister(port uint16) {
	selfDialMu.Lock()
	selfDialPorts[port] = time.Now().Add(selfDialGrace)
	selfDialMu.Unlock()
}

// selfDialExpire extends the retention of port for a grace period after close,
// ensuring delayed SYN retransmits from the kernel are not mistaken for client traffic.
func selfDialExpire(port uint16) {
	selfDialRegister(port)
}

func selfDialDelete(port uint16) {
	selfDialMu.Lock()
	delete(selfDialPorts, port)
	selfDialMu.Unlock()
}

func isSelfDialPort(port uint16) bool {
	selfDialMu.RLock()
	exp, ok := selfDialPorts[port]
	selfDialMu.RUnlock()
	return ok && time.Now().Before(exp)
}

func selfDialJanitor(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			selfDialMu.Lock()
			for p, exp := range selfDialPorts {
				if now.After(exp) {
					delete(selfDialPorts, p)
				}
			}
			selfDialMu.Unlock()
		}
	}
}

type selfPortConn struct {
	net.Conn
	port uint16
}

func (s *selfPortConn) Close() error {
	selfDialExpire(s.port)
	return s.Conn.Close()
}

// isTelegramTarget reports whether addr names a Telegram endpoint that the
// platform redirector will intercept; such dials must reserve their local port
// first so the redirector never captures the daemon's own connection.
func isTelegramTarget(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return isTelegramAggregate(ip)
}

func isLocalAddrInUse(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "address already in use") ||
		strings.Contains(s, "only one usage of each socket address") ||
		strings.Contains(s, "10048")
}

// trackedDial reserves and registers the local port before the SYN leaves, so
// the Windows redirector never mistakes our own outbound connection for
// client traffic even in the first packet. The timeout budgets the WHOLE
// call: an unreachable destination fails immediately without retrying or
// cascading into WinDivert loopback.
func trackedDial(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
	overall, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if conn, used, err := dialViaOutboundProxy(overall, network, addr, timeout); used {
		return conn, err
	}

	// External destinations (Cloudflare, Workers, DoH) are never intercepted by
	// WinDivert because its filter only captures telegramSubnets. Dialing them
	// through standard ephemeral ports skips the Listen/Close/selfDial overhead.
	if !isTelegramTarget(addr) {
		d := net.Dialer{
			Resolver:  systemDNSResolver(),
			KeepAlive: 30 * time.Second,
			Control: func(network, address string, c syscall.RawConn) error {
				return setDialSockOpts(c)
			},
		}
		return d.DialContext(overall, network, addr)
	}

	listenNet := "tcp4"
	listenHost := "127.0.0.1:0"
	if host, _, err := net.SplitHostPort(addr); err == nil {
		if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
			listenNet = "tcp6"
			listenHost = "[::1]:0"
		}
	} else if strings.HasPrefix(network, "tcp6") {
		listenNet = "tcp6"
		listenHost = "[::1]:0"
	}

	for attempt := 0; attempt < 3; attempt++ {
		l, err := net.Listen(listenNet, listenHost)
		if err != nil {
			return nil, err
		}
		port := uint16(l.Addr().(*net.TCPAddr).Port)
		_ = l.Close()

		selfDialRegister(port)
		d := net.Dialer{
			Resolver:  systemDNSResolver(),
			LocalAddr: &net.TCPAddr{Port: int(port)},
			Control: func(network, address string, c syscall.RawConn) error {
				return setDialSockOpts(c)
			},
		}
		c, err := d.DialContext(overall, network, addr)
		if err == nil {
			return &selfPortConn{Conn: c, port: port}, nil
		}
		if !isLocalAddrInUse(err) {
			selfDialExpire(port)
			// Remote endpoint is unreachable/refused/reset; do not retry.
			return nil, err
		}
		// Another process claimed port between l.Close() and DialContext: never
		// exempt a third party's socket from WinDivert interception.
		selfDialDelete(port)
		if overall.Err() != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("trackedDial: local port conflict across attempts for %s", addr)
}

// runDesktop is the long-lived foreground supervisor used by systemd on Linux
// and by the Windows service (svc-run). The daemon child owns the platform
// redirector on Windows; on Linux this process installs iptables rules.
func runDesktop() error {
	ensureDir()
	if err := writeEnabled(true); err != nil {
		return err
	}
	if err := startRuntime(6*time.Second, 1); err != nil {
		return fmt.Errorf("start desktop runtime: %w", err)
	}
	logf("desktop runtime active (platform=%s, dir=%s)", runtime.GOOS, getBaseDir())
	updateModuleDescription(currentStatusDesc())
	return nil
}

// cmdRun blocks until a termination signal, then tears everything down.
// It installs its own signal handler instead of startSignalLogger: that
// helper exits on the first signal, which would race this graceful teardown
// and leave the REDIRECT rules pointing at a dead port.
func cmdRun() {
	ensureDir()
	// Register before startup so a signal arriving mid-boot is queued and
	// still triggers the teardown below.
	ch := make(chan os.Signal, 1)
	notifySignals(ch)
	fmt.Println("TeleWEB desktop runtime starting; Ctrl+C to stop")
	if err := runDesktop(); err != nil {
		logf("run: %v", err)
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	downTicks := 0
	for {
		select {
		case sig := <-ch:
			logf("run: signal %v received, stopping", sig)
			stopWatchdog()
			stopServer()
			fmt.Println("TeleWEB stopped")
			return
		case <-tick.C:
			if pidAlive() || serverListening() {
				downTicks = 0
				continue
			}
			if !readEnabled() {
				logf("run: external stop detected (enabled=0), shutting down")
				stopWatchdog()
				stopServer()
				fmt.Println("TeleWEB stopped")
				return
			}
			downTicks++
			if downTicks >= 3 {
				logf("run: child server unreachable while enabled=1, exiting with error")
				stopWatchdog()
				stopServer()
				os.Exit(1)
			}
		}
	}
}
