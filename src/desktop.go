package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// selfDialEntry binds an ephemeral source port opened by the daemon to a
// specific Telegram destination IP:port (or wildcard when zero for legacy callers)
// with a short grace TTL to absorb SYN retransmits without exempting reused
// ephemeral ports dialed by Telegram clients.
type selfDialEntry struct {
	dst netip.AddrPort
	exp time.Time
}

var (
	selfDialMu     sync.RWMutex
	selfDialPorts  = map[uint16][]selfDialEntry{}
	selfDialActive atomic.Int32
)

const selfDialGrace = 15 * time.Second

func normalizeSelfDialDst(dst netip.AddrPort) netip.AddrPort {
	if !dst.IsValid() {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
}

func selfDialRegisterTarget(port uint16, dst netip.AddrPort, ttl time.Duration) {
	norm := normalizeSelfDialDst(dst)
	exp := time.Now().Add(ttl)
	selfDialMu.Lock()
	entries := selfDialPorts[port]
	updated := false
	for i := range entries {
		if entries[i].dst == norm {
			entries[i].exp = exp
			updated = true
			break
		}
	}
	if !updated {
		entries = append(entries, selfDialEntry{dst: norm, exp: exp})
	}
	selfDialPorts[port] = entries
	selfDialActive.Store(int32(len(selfDialPorts)))
	selfDialMu.Unlock()
}

func selfDialRegister(port uint16) {
	selfDialRegisterTarget(port, netip.AddrPort{}, selfDialGrace)
}

// selfDialExpire extends the retention of port for a short grace period after close.
func selfDialExpire(port uint16) {
	selfDialRegister(port)
}

func selfDialExpireTarget(port uint16, dst netip.AddrPort) {
	selfDialRegisterTarget(port, dst, selfDialGrace)
}

func selfDialDelete(port uint16) {
	selfDialMu.Lock()
	delete(selfDialPorts, port)
	selfDialActive.Store(int32(len(selfDialPorts)))
	selfDialMu.Unlock()
}

func selfDialDeleteTarget(port uint16, dst netip.AddrPort) {
	norm := normalizeSelfDialDst(dst)
	selfDialMu.Lock()
	entries := selfDialPorts[port]
	kept := entries[:0]
	for _, e := range entries {
		if e.dst != norm {
			kept = append(kept, e)
		}
	}
	if len(kept) == 0 {
		delete(selfDialPorts, port)
	} else {
		selfDialPorts[port] = kept
	}
	selfDialActive.Store(int32(len(selfDialPorts)))
	selfDialMu.Unlock()
}

func isSelfDialPortTarget(port uint16, dst netip.AddrPort) bool {
	if selfDialActive.Load() == 0 {
		return false
	}
	norm := normalizeSelfDialDst(dst)
	now := time.Now()
	selfDialMu.RLock()
	entries := selfDialPorts[port]
	selfDialMu.RUnlock()
	for _, e := range entries {
		if !now.Before(e.exp) {
			continue
		}
		if !e.dst.IsValid() || e.dst == norm {
			return true
		}
	}
	return false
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
			for p, entries := range selfDialPorts {
				kept := entries[:0]
				for _, e := range entries {
					if !now.After(e.exp) {
						kept = append(kept, e)
					}
				}
				if len(kept) == 0 {
					delete(selfDialPorts, p)
				} else {
					selfDialPorts[p] = kept
				}
			}
			selfDialActive.Store(int32(len(selfDialPorts)))
			selfDialMu.Unlock()
		}
	}
}

type selfPortConn struct {
	net.Conn
	port uint16
	dst  netip.AddrPort
}

func (s *selfPortConn) Close() error {
	selfDialExpireTarget(s.port, s.dst)
	return s.Conn.Close()
}

func (s *selfPortConn) SetNoDelay(noDelay bool) error {
	if tc, ok := s.Conn.(interface{ SetNoDelay(bool) error }); ok {
		return tc.SetNoDelay(noDelay)
	}
	return nil
}

func (s *selfPortConn) SetReadBuffer(bytes int) error {
	if tc, ok := s.Conn.(interface{ SetReadBuffer(int) error }); ok {
		return tc.SetReadBuffer(bytes)
	}
	return nil
}

func (s *selfPortConn) SetWriteBuffer(bytes int) error {
	if tc, ok := s.Conn.(interface{ SetWriteBuffer(int) error }); ok {
		return tc.SetWriteBuffer(bytes)
	}
	return nil
}

func (s *selfPortConn) SetKeepAlive(keepalive bool) error {
	if tc, ok := s.Conn.(interface{ SetKeepAlive(bool) error }); ok {
		return tc.SetKeepAlive(keepalive)
	}
	return nil
}

func (s *selfPortConn) SetKeepAlivePeriod(d time.Duration) error {
	if tc, ok := s.Conn.(interface{ SetKeepAlivePeriod(time.Duration) error }); ok {
		return tc.SetKeepAlivePeriod(d)
	}
	return nil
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
		c, err := d.DialContext(overall, network, addr)
		if err == nil {
			clearDialLinger(c)
		}
		return c, err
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

	dstAP, parseErr := netip.ParseAddrPort(addr)
	if parseErr != nil {
		if h, pStr, splitErr := net.SplitHostPort(addr); splitErr == nil {
			if ip, ipErr := netip.ParseAddr(strings.Trim(h, "[]")); ipErr == nil {
				if pNum, pErr := net.LookupPort("tcp", pStr); pErr == nil {
					dstAP = netip.AddrPortFrom(ip.Unmap(), uint16(pNum))
				}
			}
		}
	}

	for attempt := 0; attempt < 3; attempt++ {
		l, err := net.Listen(listenNet, listenHost)
		if err != nil {
			return nil, err
		}
		port := uint16(l.Addr().(*net.TCPAddr).Port)
		_ = l.Close()

		selfDialRegisterTarget(port, dstAP, 2*time.Minute)
		d := net.Dialer{
			Resolver:  systemDNSResolver(),
			LocalAddr: &net.TCPAddr{Port: int(port)},
			Control: func(network, address string, c syscall.RawConn) error {
				return setDialSockOpts(c)
			},
		}
		c, err := d.DialContext(overall, network, addr)
		if err == nil {
			clearDialLinger(c)
			return &selfPortConn{Conn: c, port: port, dst: dstAP}, nil
		}
		if !isLocalAddrInUse(err) {
			selfDialExpireTarget(port, dstAP)
			// Remote endpoint is unreachable/refused/reset; do not retry.
			return nil, err
		}
		// Another process claimed port between l.Close() and DialContext: never
		// exempt a third party's socket from WinDivert interception.
		selfDialDeleteTarget(port, dstAP)
		if overall.Err() != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("trackedDial: local port conflict across attempts for %s", addr)
}

func isConnRefusedError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "connection refused") || strings.Contains(s, "actively refused")
}

// hedgedDialWith overlaps up to maxAttempts dial invocations separated by
// stagger so a silent ISP SYN drop on one ephemeral port recovers quickly
// without burning the entire connect budget on a single stuck socket.
func hedgedDialWith(ctx context.Context, dialFn func(context.Context) (net.Conn, error), stagger time.Duration, maxAttempts int) (net.Conn, error) {
	if maxAttempts <= 1 || stagger <= 0 || ctx.Err() != nil {
		return dialFn(ctx)
	}
	hedgeCtx, cancelAll := context.WithCancel(ctx)

	type hedgeRes struct {
		conn net.Conn
		err  error
	}
	resCh := make(chan hedgeRes, maxAttempts)
	started := 0
	active := 0
	var lastErr error

	spawnAttempt := func() {
		started++
		active++
		go func() {
			c, err := dialFn(hedgeCtx)
			resCh <- hedgeRes{conn: c, err: err}
		}()
	}

	drainActive := func() {
		cancelAll()
		if active <= 0 {
			return
		}
		rem := active
		go func() {
			for i := 0; i < rem; i++ {
				if r := <-resCh; r.conn != nil {
					_ = r.conn.Close()
				}
			}
		}()
	}

	spawnAttempt()
	timer := time.NewTimer(stagger)
	defer timer.Stop()

	for active > 0 {
		var timerCh <-chan time.Time
		if started < maxAttempts {
			timerCh = timer.C
		}
		select {
		case res := <-resCh:
			active--
			if res.err == nil && res.conn != nil {
				drainActive()
				return res.conn, nil
			}
			if res.conn != nil {
				_ = res.conn.Close()
			}
			if res.err != nil {
				lastErr = res.err
				if ctx.Err() != nil || isConnRefusedError(res.err) {
					started = maxAttempts
					continue
				}
			}
			if started < maxAttempts && ctx.Err() == nil {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				spawnAttempt()
				timer.Reset(stagger)
			}
		case <-timerCh:
			if started < maxAttempts && ctx.Err() == nil {
				spawnAttempt()
				timer.Reset(stagger)
			}
		case <-ctx.Done():
			drainActive()
			if lastErr != nil && ctx.Err() == nil {
				return nil, lastErr
			}
			return nil, ctx.Err()
		}
	}
	cancelAll()
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, ctx.Err()
}

// hedgedTrackedDial overlaps TCP connects directly to addr via trackedDial.
// When an outbound HTTP/SOCKS proxy is active it falls back to a single
// trackedDial call so proxy sessions are never duplicated.
func hedgedTrackedDial(ctx context.Context, network, addr string, timeout, stagger time.Duration, maxAttempts int) (net.Conn, error) {
	proxyRaw, noProxy := readOutboundProxyConfig()
	if (proxyRaw != "" && !shouldBypassOutboundProxy(addr, noProxy)) || maxAttempts <= 1 || stagger <= 0 {
		return trackedDial(ctx, network, addr, timeout)
	}
	attemptBudget := timeout
	if attemptBudget <= 0 {
		attemptBudget = 1200 * time.Millisecond
	}
	overallCtx, cancel := context.WithTimeout(ctx, attemptBudget)
	defer cancel()
	return hedgedDialWith(overallCtx, func(c context.Context) (net.Conn, error) {
		return trackedDial(c, network, addr, attemptBudget)
	}, stagger, maxAttempts)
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
			stopAllRuntime()
			fmt.Println("TeleWEB stopped")
			return
		case <-tick.C:
			if pidAlive() || serverListening() {
				downTicks = 0
				continue
			}
			if !readEnabled() {
				logf("run: external stop detected (enabled=0), shutting down")
				stopAllRuntime()
				fmt.Println("TeleWEB stopped")
				return
			}
			downTicks++
			if downTicks >= 3 {
				logf("run: child server unreachable while enabled=1, exiting with error")
				stopAllRuntime()
				os.Exit(1)
			}
		}
	}
}
