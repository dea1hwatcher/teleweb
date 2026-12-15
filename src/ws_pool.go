package main

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type poolSlot struct {
	dc      int
	isMedia bool
	isTest  bool
}

type poolEntry struct {
	ws        *wsConn
	createdAt time.Time
	domain    string
	rankGen   uint64
}

const (
	// Idle WS lifetime: Telegram drops at ~120s, CF fronts close ~90-110s.
	// Retire at 70s (worker at 45s) for safe margin. Pings omitted to avoid unread PONG in liveness probe.
	wsPoolMaxAge        = 70 * time.Second
	wsPoolCheckInterval = 15 * time.Second
)

type slotBackoff struct {
	consecutive atomic.Int32
	until       atomic.Int64 // unix nano
}

type WsPool struct {
	queues       sync.Map // poolSlot -> chan *poolEntry
	refilling    sync.Map // poolSlot -> *atomic.Int32
	backoffs     sync.Map // poolSlot -> *slotBackoff
	slotActivity sync.Map // poolSlot -> *atomic.Int64 (UnixNano)
	ctx          context.Context
	cancel       context.CancelFunc
	size         atomic.Int32
	hits         atomic.Int64
	misses       atomic.Int64
	lastActivity atomic.Int64
	refillWg     sync.WaitGroup
	dialFunc     func(ctx context.Context, dc int, isMedia, isTest bool) (*wsConn, error)
}

func (p *WsPool) touchSlotActivity(slot poolSlot, nowUnix int64) {
	p.lastActivity.Store(nowUnix)
	if v, ok := p.slotActivity.Load(slot); ok {
		v.(*atomic.Int64).Store(nowUnix)
		return
	}
	a := &atomic.Int64{}
	a.Store(nowUnix)
	actual, _ := p.slotActivity.LoadOrStore(slot, a)
	actual.(*atomic.Int64).Store(nowUnix)
}

func (p *WsPool) isSlotIdle(slot poolSlot, now time.Time, idleTimeout time.Duration) bool {
	if now.Sub(time.Unix(0, p.lastActivity.Load())) > idleTimeout {
		return true
	}
	if v, ok := p.slotActivity.Load(slot); ok {
		return now.Sub(time.Unix(0, v.(*atomic.Int64).Load())) > idleTimeout
	}
	return false
}

var (
	globalWsPool     *WsPool
	globalWsPoolOnce sync.Once
)

func initGlobalWsPool(ctx context.Context) {
	globalWsPoolOnce.Do(func() {
		sz := readPoolSize()
		globalWsPool = newWsPool(ctx, sz)
		globalWsPool.StartRotation()
	})
}

func newWsPool(parentCtx context.Context, size int) *WsPool {
	ctx, cancel := context.WithCancel(parentCtx)
	p := &WsPool{
		ctx:    ctx,
		cancel: cancel,
	}
	p.lastActivity.Store(time.Now().UnixNano())
	p.size.Store(int32(size))
	return p
}

func (p *WsPool) getQueue(slot poolSlot) (chan *poolEntry, *atomic.Int32) {
	qVal, ok := p.queues.Load(slot)
	if !ok {
		qVal, _ = p.queues.LoadOrStore(slot, make(chan *poolEntry, 8))
	}
	rfVal, ok2 := p.refilling.Load(slot)
	if !ok2 {
		rfVal, _ = p.refilling.LoadOrStore(slot, &atomic.Int32{})
	}
	return qVal.(chan *poolEntry), rfVal.(*atomic.Int32)
}

func (p *WsPool) getSlotBackoff(slot poolSlot) *slotBackoff {
	if val, ok := p.backoffs.Load(slot); ok {
		return val.(*slotBackoff)
	}
	sb := &slotBackoff{}
	actual, _ := p.backoffs.LoadOrStore(slot, sb)
	return actual.(*slotBackoff)
}

func (p *WsPool) ResetBackoff(dc int, isMedia bool, isTest bool) {
	if p == nil {
		return
	}
	slot := poolSlot{dc: dc, isMedia: isMedia, isTest: isTest}
	sb := p.getSlotBackoff(slot)
	sb.consecutive.Store(0)
	sb.until.Store(0)
}

// ResetAllBackoffs clears consecutive refill delays across every slot when
// routing configuration or custom worker settings change.
func (p *WsPool) ResetAllBackoffs() {
	bumpNetworkEpoch()
	if p == nil {
		return
	}
	p.backoffs.Range(func(_, val any) bool {
		if sb, ok := val.(*slotBackoff); ok && sb != nil {
			sb.consecutive.Store(0)
			sb.until.Store(0)
		}
		return true
	})
	bumpAllDomainRankGens()
}

func isPoolConnAlive(c net.Conn) bool {
	if c == nil {
		return false
	}
	// An already-expired deadline probes socket EOF/reset non-blockingly without
	// stalling 1-15ms per WsPool.Get hit on Windows timer ticks.
	_ = c.SetReadDeadline(time.Now())
	var one [1]byte
	n, err := c.Read(one[:])
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			return true
		}
		return false // EOF, reset, or broken pipe
	}
	// Unexpected unread data before MTProto handshake means socket is out of sync.
	return n == 0
}

func (entry *poolEntry) isStaleOrBlocked(isMedia bool, now time.Time) bool {
	if entry == nil || entry.ws == nil {
		return true
	}
	maxAge := wsPoolMaxAge
	if entry.ws.isWorker {
		maxAge = 45 * time.Second
	}
	if now.Sub(entry.createdAt) > maxAge {
		return true
	}
	if entry.ws.host != "" && routeCoolingDown(entry.ws.host) {
		return true
	}
	if !entry.ws.isWorker && entry.domain != "" {
		if domainIsDegradedForScope(entry.domain, isMedia) || (entry.rankGen != domainRankGenPtr(isMedia).Load() && hasHealthyTierAExcludingForScope(entry.domain, isMedia)) {
			return true
		}
	}
	return false
}

// pruneSlotQueue rotates existing entries in-place without draining q empty
// all at once, discarding expired, cooling, or rank-stale sockets.
func pruneSlotQueue(q chan *poolEntry, isMedia bool, now time.Time) {
	n := len(q)
	for i := 0; i < n; i++ {
		var entry *poolEntry
		select {
		case entry = <-q:
		default:
			return
		}
		if entry == nil || entry.ws == nil {
			continue
		}
		if entry.isStaleOrBlocked(isMedia, now) {
			_ = entry.ws.Close()
			continue
		}
		select {
		case q <- entry:
		default:
			_ = entry.ws.Close()
		}
	}
}

func (p *WsPool) Get(dc int, isMedia bool, isTest bool) *wsConn {
	if p == nil || p.size.Load() <= 0 {
		return nil
	}
	slot := poolSlot{dc: dc, isMedia: isMedia, isTest: isTest}
	p.touchSlotActivity(slot, time.Now().UnixNano())
	q, _ := p.getQueue(slot)
	now := time.Now()
	dropped := false

	for {
		select {
		case entry := <-q:
			if entry == nil || entry.ws == nil {
				dropped = true
				continue
			}
			if entry.isStaleOrBlocked(isMedia, now) || (entry.ws.r != nil && entry.ws.r.Buffered() > 0) || !isPoolConnAlive(entry.ws.conn) {
				_ = entry.ws.Close()
				dropped = true
				continue
			}
			p.hits.Add(1)
			p.Refill(dc, isMedia, isTest)
			return entry.ws
		default:
			if dropped {
				p.Refill(dc, isMedia, isTest)
			}
			p.misses.Add(1)
			return nil
		}
	}
}

func (p *WsPool) Refill(dc int, isMedia bool, isTest bool) {
	if p == nil {
		return
	}
	sz := int(p.size.Load())
	if sz <= 0 || p.ctx.Err() != nil {
		return
	}
	slot := poolSlot{dc: dc, isMedia: isMedia, isTest: isTest}
	sb := p.getSlotBackoff(slot)
	now := time.Now()
	if now.UnixNano() < sb.until.Load() {
		return // in consecutive failure backoff window
	}
	if wait := nextExhaustedRouteWait(dc, isMedia, isTest, true); wait > 0 {
		sb.until.Store(now.Add(wait).UnixNano())
		return
	}
	q, rf := p.getQueue(slot)
	if !rf.CompareAndSwap(0, 1) {
		return // another refiller is already running for this slot
	}

	p.refillWg.Add(1)
	go func() {
		defer p.refillWg.Done()
		stopFollowup := false
		defer func() {
			rf.Store(0)
			// Replenish slots consumed by concurrent Get() calls during or just
			// after the loop before WaitGroup settles, without spinning on errors.
			if !stopFollowup && len(q) < int(p.size.Load()) && p.ctx.Err() == nil &&
				time.Now().UnixNano() >= sb.until.Load() &&
				nextExhaustedRouteWait(dc, isMedia, isTest, true) == 0 {
				p.Refill(dc, isMedia, isTest)
			}
		}()

		for {
			curSz := int(p.size.Load())
			if curSz <= 0 || p.ctx.Err() != nil {
				return
			}
			now := time.Now()
			// Prune expired or cooling entries before measuring deficit so stale
			// sockets do not block refilling a slot up to curSz.
			pruneSlotQueue(q, isMedia, now)
			if len(q) >= curSz {
				return
			}
			if now.UnixNano() < sb.until.Load() {
				stopFollowup = true
				return
			}
			if wait := nextExhaustedRouteWait(dc, isMedia, isTest, true); wait > 0 {
				sb.until.Store(now.Add(wait).UnixNano())
				stopFollowup = true
				return
			}

			epoch := currentNetworkEpoch()
			dialCtx, dialCancel := context.WithTimeout(p.ctx, 8*time.Second)
			// Background refills must not feed the shared route-health table:
			// they dial speculatively, and a parked front from a refill would
			// also disappear from the client path.
			dialFn := p.dialFunc
			if dialFn == nil {
				dialFn = dialTelegramWS
			}
			ws, err := dialFn(withBackgroundDial(dialCtx), dc, isMedia, isTest)
			dialCancel()

			if currentNetworkEpoch() != epoch {
				if ws != nil {
					_ = ws.Close()
				}
				stopFollowup = true
				return
			}
			if err != nil || ws == nil {
				// Consecutive failure backoff: scale delay to prevent network/CPU thrashing,
				// and defer to the earliest CF/worker cooldown expiry if all routes are paused.
				fails := sb.consecutive.Add(1)
				delay := 15 * time.Second
				if fails == 2 {
					delay = 30 * time.Second
				} else if fails >= 3 {
					delay = 60 * time.Second
				}
				if routeWait := nextExhaustedRouteWait(dc, isMedia, isTest, false); routeWait > delay {
					delay = routeWait
				}
				sb.until.Store(time.Now().Add(delay).UnixNano())
				stopFollowup = true
				return
			}

			// Successful dial: reset consecutive failure count and backoff
			sb.consecutive.Store(0)
			sb.until.Store(0)

			if currentNetworkEpoch() != epoch || int(p.size.Load()) <= 0 || p.ctx.Err() != nil {
				_ = ws.Close()
				stopFollowup = true
				return
			}
			entry := &poolEntry{
				ws:        ws,
				createdAt: time.Now(),
				domain:    extractBaseDomain(ws.host),
				rankGen:   domainRankGenPtr(isMedia).Load(),
			}
			select {
			case q <- entry:
				if currentNetworkEpoch() != epoch || int(p.size.Load()) <= 0 || p.ctx.Err() != nil {
					p.drainAll()
					stopFollowup = true
					return
				}
			case <-p.ctx.Done():
				_ = ws.Close()
				stopFollowup = true
				return
			default:
				_ = ws.Close()
				stopFollowup = true
				return
			}
		}
	}()
}

func (p *WsPool) Warmup(activeDCs []int) {
	if p == nil || p.size.Load() <= 0 {
		return
	}
	nowUnix := time.Now().UnixNano()
	p.lastActivity.Store(nowUnix)
	for _, dc := range activeDCs {
		if dc >= 1 && dc <= 5 {
			p.touchSlotActivity(poolSlot{dc: dc, isMedia: false, isTest: false}, nowUnix)
			p.touchSlotActivity(poolSlot{dc: dc, isMedia: true, isTest: false}, nowUnix)
			p.Refill(dc, false, false)
			p.Refill(dc, true, false)
		}
	}
}

func (p *WsPool) StartRotation() {
	if p == nil {
		return
	}
	p.refillWg.Add(1)
	go func() {
		defer p.refillWg.Done()
		ticker := time.NewTicker(wsPoolCheckInterval)
		defer ticker.Stop()

		for {
			select {
			case <-p.ctx.Done():
				return
			case <-ticker.C:
				if p.ctx.Err() != nil {
					return
				}
				p.rotate()
			}
		}
	}()
}

func (p *WsPool) rotate() {
	if p == globalWsPool {
		if cur := readPoolSize(); int32(cur) != p.size.Load() {
			p.size.Store(int32(cur))
			if cur <= 0 {
				p.drainAll()
				return
			}
		}
	}
	now := time.Now()

	p.queues.Range(func(key, value any) bool {
		slot := key.(poolSlot)
		q := value.(chan *poolEntry)

		sz := int(p.size.Load())
		if sz <= 0 {
			// Pool disabled: release every queued socket instead of leaking
			// file descriptors for connections nobody will ever hand out.
			for {
				select {
				case entry := <-q:
					if entry != nil && entry.ws != nil {
						_ = entry.ws.Close()
					}
				default:
					return true
				}
			}
		}

		// Rotate entries in-place instead of draining q completely first, so
		// concurrent Get() calls do not observe a spurious empty queue.
		pruneSlotQueue(q, slot.isMedia, now)

		// When the pool has been completely idle (> 10 minutes without any client
		// activity), do not speculatively dial fresh connections in the background.
		// Stale connections are pruned above, but the device is allowed to stay in
		// deep sleep until the next client connection wakes it up.
		const poolIdleTimeout = 10 * time.Minute
		isIdle := p.isSlotIdle(slot, now, poolIdleTimeout)
		if !isIdle && len(q) < sz {
			p.Refill(slot.dc, slot.isMedia, slot.isTest)
		}
		return true
	})
}

// drainAll closes every queued connection immediately without changing the
// pool size and returns how many idle sockets were closed.
func (p *WsPool) drainAll() int {
	if p == nil {
		return 0
	}
	closed := 0
	p.queues.Range(func(_, value any) bool {
		q := value.(chan *poolEntry)
		for {
			select {
			case entry := <-q:
				if entry != nil && entry.ws != nil {
					_ = entry.ws.Close()
					closed++
				}
			default:
				return true
			}
		}
	})
	return closed
}

// DiscardIdle closes idle pre-warmed connections (e.g. upon EMFILE/ENFILE accept
// pressure) while keeping active client tunnels and configured pool size intact.
func (p *WsPool) DiscardIdle() int {
	return p.drainAll()
}

// Close stops the pool, cancels background workers, and closes all connections.
func (p *WsPool) Close() {
	if p == nil {
		return
	}
	p.cancel()
	p.drainAll()
	p.refillWg.Wait()
}

func (p *WsPool) IdleCount() int {
	if p == nil {
		return 0
	}
	total := 0
	p.queues.Range(func(_, value any) bool {
		q := value.(chan *poolEntry)
		total += len(q)
		return true
	})
	return total
}

func (p *WsPool) Stats() (hits, misses int64, idle int) {
	if p == nil {
		return 0, 0, 0
	}
	return p.hits.Load(), p.misses.Load(), p.IdleCount()
}

func readPoolSize() int {
	return poolSizeCached()
}

func readPoolSizeUncached() int {
	b, err := os.ReadFile(path("pool_size"))
	if err != nil {
		if isAndroidRuntime() {
			return 2 // default 2 pre-warmed connections per DC
		}
		// Desktop: no radio to pre-warm for, and the per-slot pool multiplies
		// the client's own connections (slots x size). Keep sessions 1:1 with
		// what the client opens; enable via the pool_size file if wanted.
		return 0
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || v < 0 {
		if isAndroidRuntime() {
			return 2
		}
		return 0
	}
	if v > 4 {
		return 4 // limit max 4 to protect mobile RAM and radio
	}
	return v
}

func writePoolSize(sz int) error {
	if sz < 0 {
		sz = 0
	}
	if sz > 4 {
		sz = 4
	}
	ensureDir()
	if globalWsPool != nil {
		globalWsPool.size.Store(int32(sz))
		if sz == 0 {
			globalWsPool.drainAll()
		}
	}
	err := writeFileAtomic(path("pool_size"), []byte(strconv.Itoa(sz)), 0600)
	if err == nil {
		invalidateCfgFileCache("pool_size")
	}
	return err
}
