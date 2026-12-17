package main

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"
)

// A connected UDP socket selects the system route without sending packets.
// This works in the standalone daemon without an Android Activity or JNI.
// A usable local route is a change signal, not proof of Internet access.
func defaultRouteSource() netip.Addr {
	for _, ip := range []string{"192.0.2.1", "2001:db8::1"} {
		c, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP(ip), Port: 443})
		if err != nil {
			continue
		}
		addr := c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
		_ = c.Close()
		if addr.IsGlobalUnicast() {
			return addr
		}
	}
	return netip.Addr{}
}

type routeChangeDetector struct {
	active, candidate netip.Addr
	since             time.Time
}

func (d *routeChangeDetector) observe(addr netip.Addr, now time.Time) bool {
	if !addr.IsValid() {
		d.active = netip.Addr{}
		d.candidate = netip.Addr{}
		return false
	}
	if addr == d.active {
		d.candidate = netip.Addr{}
		return false
	}
	if addr != d.candidate {
		d.candidate = addr
		d.since = now
		return false
	}
	if now.Sub(d.since) < time.Second {
		return false
	}
	d.active = addr
	d.candidate = netip.Addr{}
	return true
}

var setupNetwork struct {
	sync.Mutex
	ctx    context.Context
	cancel context.CancelFunc
}

// Only pending work joins the network context. Established relays retain
// their own lifetime and never replay data on a different connection.
func networkSetupContext(parent context.Context) (context.Context, context.CancelFunc, uint64) {
	setupNetwork.Lock()
	if setupNetwork.ctx == nil {
		setupNetwork.ctx, setupNetwork.cancel = context.WithCancel(context.Background())
	}
	generation, epoch := setupNetwork.ctx, currentNetworkEpoch()
	setupNetwork.Unlock()
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(generation, cancel)
	return ctx, func() { stop(); cancel() }, epoch
}

// Only one handshake per front (host includes the DC) and generation.
// Waiters need independent WebSockets, and must not consume global slots.
type frontReservation struct {
	host  string
	epoch uint64
}

var frontReservations sync.Map

func reserveFront(ctx context.Context, host string, epoch uint64) (func(), error) {
	key := frontReservation{host, epoch}
	done := make(chan struct{})
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if currentNetworkEpoch() != epoch {
			return nil, errNetworkEpochChanged
		}
		prev, busy := frontReservations.LoadOrStore(key, done)
		if !busy {
			release := func() { frontReservations.Delete(key); close(done) }
			routeHealthMu.Lock()
			state := routeHealth[host]
			now := time.Now()
			cooling := now.Before(state.until)
			if cooling && !isBackgroundDial(ctx) && !now.Before(state.providerUntil) && !state.retryAt.IsZero() && !now.Before(state.retryAt) {
				state.retryAt = time.Time{}
				routeHealth[host] = state
				cooling = false
			}
			routeHealthMu.Unlock()
			if cooling {
				release()
				return nil, errFrontCooling
			}
			return release, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-prev.(chan struct{}):
			if routeCoolingDown(host) {
				return nil, errFrontCooling
			}
		}
	}
}

// Called only after the remaining routes have failed. The reservation
// rechecks deadlines atomically after the bounded wait.
func waitForFrontRecovery(ctx context.Context, host string) bool {
	if ctx.Err() != nil || isBackgroundDial(ctx) {
		return false
	}
	routeHealthMu.RLock()
	state := routeHealth[host]
	routeHealthMu.RUnlock()
	until := state.until
	if !state.retryAt.IsZero() && !time.Now().Before(state.providerUntil) {
		until = state.retryAt
	}
	wait := time.Until(until)
	if wait <= 0 {
		return true
	}
	if wait > clampFrontRetryWait(ctx, wait) {
		return false
	}
	return sleepWithContext(ctx, wait)
}
