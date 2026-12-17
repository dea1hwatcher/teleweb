package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Leases span setup and the entire transfer, including pooled and H2 paths.
// A queued connection owns no dial permit. Active streams are never preempted.
type mediaLease struct {
	dc          int
	since       time.Time
	lastPayload atomic.Int64
}

type mediaScheduler struct {
	mu      sync.Mutex
	active  map[*mediaLease]bool
	waiting []*mediaLease
	changed chan struct{}
}

var mediaQueue mediaScheduler

const maxMediaWaiters = 64

func (q *mediaScheduler) notify() {
	if q.changed != nil {
		close(q.changed)
	}
	q.changed = make(chan struct{})
}

// FIFO per DC. An unserved DC gets priority until the oldest request ages.
func (q *mediaScheduler) next(now time.Time) *mediaLease {
	if len(q.waiting) == 0 || len(q.active) >= 5 {
		return nil
	}
	var served [6]bool
	flowing := 0
	var oldest time.Duration
	for l := range q.active {
		served[l.dc] = true
		oldest = max(oldest, now.Sub(l.since))
		if t := l.lastPayload.Load(); t != 0 && now.UnixNano()-t < int64(3*time.Second) {
			flowing++
		}
	}
	first := q.waiting[0]
	if now.Sub(first.since) < 3*time.Second && served[first.dc] {
		for _, l := range q.waiting {
			if !served[l.dc] {
				first = l
				break
			}
		}
	}
	switch len(q.active) {
	case 3:
		if oldest < 1500*time.Millisecond {
			return nil
		}
	case 4:
		if flowing >= 4 || (oldest < 3*time.Second && (served[first.dc] || now.Sub(first.since) < 750*time.Millisecond)) {
			return nil
		}
	}
	return first
}

func (q *mediaScheduler) acquire(ctx context.Context, dc int) (*mediaLease, error) {
	if dc < 1 || dc > 5 {
		return nil, errors.New("invalid media DC")
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.waiting) >= maxMediaWaiters {
		return nil, errors.New("media queue full")
	}
	if q.active == nil {
		q.active = make(map[*mediaLease]bool)
		q.notify()
	}
	l := &mediaLease{dc: dc, since: time.Now()}
	q.waiting = append(q.waiting, l)
	mediaTotals.waiting.Add(1)
	defer func() {
		mediaTotals.waiting.Add(-1)
		for i, w := range q.waiting {
			if w == l {
				copy(q.waiting[i:], q.waiting[i+1:])
				q.waiting[len(q.waiting)-1] = nil
				q.waiting = q.waiting[:len(q.waiting)-1]
				break
			}
		}
		q.notify()
	}()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if now := time.Now(); q.next(now) == l {
			l.since = now
			q.active[l] = true
			return l, nil
		}
		changed := q.changed
		q.mu.Unlock()
		timer := time.NewTimer(250 * time.Millisecond)
		select {
		case <-ctx.Done():
		case <-changed:
		case <-timer.C:
		}
		timer.Stop()
		q.mu.Lock()
	}
}

func (q *mediaScheduler) release(l *mediaLease) {
	q.mu.Lock()
	delete(q.active, l)
	q.notify()
	q.mu.Unlock()
}

type mediaSession struct {
	lease   *mediaLease
	started bool
}

func (m *mediaSession) start() {
	if m == nil {
		return
	}
	m.started = true
	mediaTotals.connecting.Add(-1)
	mediaTotals.active.Add(1)
}

func (m *mediaSession) finish() {
	if m.started {
		mediaTotals.active.Add(-1)
	} else {
		mediaTotals.connecting.Add(-1)
	}
	if m.lease != nil {
		mediaQueue.release(m.lease)
	}
}

func (m *mediaSession) delivered(now time.Time, n int) {
	mediaTotals.record(now.Unix(), int64(n))
	if m != nil && m.lease != nil {
		m.lease.lastPayload.Store(now.UnixNano())
	}
}

type directTrialState struct {
	mu        sync.Mutex
	epoch     uint64
	current   *directTrial
	until     time.Time
	alternate bool
}

var directTrials [6]directTrialState

type directTrial struct {
	state        *directTrialState
	alternate    bool
	remoteClosed atomic.Bool
	sent         atomic.Bool
}

func (s *directTrialState) begin(epoch uint64, now time.Time) *directTrial {
	s.mu.Lock()
	defer s.mu.Unlock()
	if epoch != currentNetworkEpoch() {
		return nil
	}
	if s.epoch != epoch {
		s.epoch = epoch
		s.current = nil
		s.until = time.Time{}
		s.alternate = false
	}
	if s.current != nil || now.Before(s.until) {
		return nil
	}
	t := &directTrial{state: s, alternate: s.alternate}
	s.current = t
	return t
}

func (t *directTrial) finish(failed bool) {
	s := t.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current != t {
		return
	}
	s.current = nil
	if failed {
		s.until = time.Now().Add(90 * time.Second)
		s.alternate = !s.alternate
	}
}

// Skip a busy/cooling trial before building the race. begin rechecks
// under the same lock when the stagger timer actually starts this dial.
func (s *directTrialState) available(epoch uint64, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.epoch != epoch || (s.current == nil && !now.Before(s.until))
}

func allowDirectTrial(ctx context.Context, dc int, media, test bool) bool {
	return media && !test && dc >= 1 && dc <= 5 && !isBackgroundDial(ctx) &&
		mediaDirectDNSEnabled() && dcOverridesCached()[dc] == "" && !globalMediaCircuitBreaker.IsBlocked(dc) &&
		directTrials[dc].available(currentNetworkEpoch(), time.Now())
}

func trialEndpoint(ips []netip.Addr, host string, static []directWSEndpoint) string {
	for _, ip := range ips {
		ip = ip.Unmap()
		if !isTelegramEndpoint(ip) || isCDN203IP(ip) {
			continue
		}
		addr := ip.String()
		if directDialBlockedRecently(addr) {
			continue
		}
		duplicate := false
		for _, ep := range static {
			if ep.host == host && ep.ip == addr {
				duplicate = true
				break
			}
		}
		if !duplicate {
			return addr
		}
	}
	return ""
}

// Try a DNS-discovered Telegram endpoint in the existing race. No user
// payload is sent until the race has picked exactly one winning socket.
func dialMediaTrial(ctx context.Context, resolver *net.Resolver, dc int, epoch uint64, static []directWSEndpoint) (*wsConn, error) {
	if remainingDialBudget(ctx) < 7800*time.Millisecond {
		return nil, errors.New("short media trial budget")
	}
	t := directTrials[dc].begin(epoch, time.Now())
	if t == nil {
		return nil, errors.New("media trial busy or paused")
	}
	attempt, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
	defer cancel()
	hosts := wsDirectHostNamesForDC(dc, true)
	host := hosts[0]
	if t.alternate {
		host = hosts[1]
	}
	ips, err := resolver.LookupNetIP(attempt, "ip4", host)
	if err == nil {
		ip := trialEndpoint(ips, host, static)
		if ip == "" {
			t.finish(ctx.Err() == nil)
			return nil, errors.New("no additional Telegram media endpoint")
		}
		var raw net.Conn
		raw, err = trackedDial(attempt, "tcp4", net.JoinHostPort(ip, "443"), 1350*time.Millisecond)
		if err == nil {
			var ws *wsConn
			ws, err = finishTelegramWSPath(attempt, raw, host, "/apiws")
			if err == nil {
				ws.trial = t
				return ws, nil
			}
		}
	}
	t.finish(shouldPenalizeRoute(ctx, err) && currentNetworkEpoch() == epoch)
	return nil, err
}
