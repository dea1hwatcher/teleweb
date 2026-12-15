package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestWsPool_Lifecycle(t *testing.T) {
	origBase := getBaseDir()
	setBaseDir(t.TempDir())
	defer func() { closeTestLogAndRestoreDir(origBase) }()

	if err := writePoolSize(3); err != nil {
		t.Fatalf("failed to write pool size: %v", err)
	}
	if sz := readPoolSize(); sz != 3 {
		t.Fatalf("expected pool size 3, got %d", sz)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pool := newWsPool(ctx, 3)
	defer pool.Close()

	// 1. Initial Get on empty pool should miss
	ws := pool.Get(2, false, false)
	if ws != nil {
		t.Fatalf("expected nil from empty pool, got %v", ws)
	}
	hits, misses, idle := pool.Stats()
	if hits != 0 || misses != 1 || idle != 0 {
		t.Fatalf("expected 0 hits, 1 miss, 0 idle; got hits=%d misses=%d idle=%d", hits, misses, idle)
	}

	// 2. Put a live mock connection into slot
	c1, c2 := net.Pipe()
	defer c2.Close()
	mockWS := &wsConn{conn: c1, host: "mock-host.invalid"}

	slot := poolSlot{dc: 2, isMedia: false, isTest: false}
	q, _ := pool.getQueue(slot)
	q <- &poolEntry{ws: mockWS, createdAt: time.Now()}

	if pool.IdleCount() != 1 {
		t.Fatalf("expected 1 idle connection, got %d", pool.IdleCount())
	}

	// 3. Get should hit
	retrieved := pool.Get(2, false, false)
	if retrieved == nil {
		t.Fatalf("expected valid connection from pool, got nil")
	}
	if retrieved.host != "mock-host.invalid" {
		t.Fatalf("expected mock-host.invalid, got %s", retrieved.host)
	}
	_ = retrieved.Close()

	hits, misses, _ = pool.Stats()
	if hits != 1 || misses != 1 {
		t.Fatalf("expected 1 hit, 1 miss; got hits=%d misses=%d", hits, misses)
	}

	// 4. Stale connection should be discarded
	c3, c4 := net.Pipe()
	defer c4.Close()
	staleWS := &wsConn{conn: c3, host: "stale-host.invalid"}
	q <- &poolEntry{ws: staleWS, createdAt: time.Now().Add(-200 * time.Second)}

	staleRetrieved := pool.Get(2, false, false)
	if staleRetrieved != nil {
		t.Fatalf("expected stale entry to be dropped, got %v", staleRetrieved)
	}
}

func TestWsPool_BufferedDataCheck(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pool := newWsPool(ctx, 2)
	defer pool.Close()

	c1, c2 := net.Pipe()
	defer c2.Close()

	// Create a wsConn whose bufio.Reader contains unread unexpected bytes
	r := bufio.NewReader(bytes.NewReader([]byte("unexpected-garbage")))
	_, _ = r.Peek(1) // buffer the bytes so r.Buffered() > 0
	mockWS := &wsConn{conn: c1, host: "mock.invalid", r: r}

	slot := poolSlot{dc: 2, isMedia: false, isTest: false}
	q, _ := pool.getQueue(slot)
	q <- &poolEntry{ws: mockWS, createdAt: time.Now()}

	// Get should detect r.Buffered() > 0, close and drop it
	got := pool.Get(2, false, false)
	if got != nil {
		t.Fatalf("expected pool to drop socket with buffered unread data, got %v", got)
	}
}

func TestWsPool_DeepSleepIdleNoRefill(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	p := newWsPool(ctx, 2)
	// Simulate 15 minutes of inactivity (deep sleep)
	p.lastActivity.Store(time.Now().Add(-15 * time.Minute).UnixNano())

	// Call rotate
	p.rotate()

	// Check that no refill was dispatched for slots
	p.refilling.Range(func(key, val any) bool {
		rf := val.(*atomic.Int32)
		if rf.Load() != 0 {
			t.Fatalf("expected refilling flag 0 for slot %v, got %d", key, rf.Load())
		}
		return true
	})
}

func TestWsPool_WorkerMaxAge45s(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	p := newWsPool(ctx, 1)
	defer p.Close()
	slot := poolSlot{dc: 2, isMedia: false, isTest: false}
	q, _ := p.getQueue(slot)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	workerWS := &wsConn{
		conn:     c1,
		r:        bufio.NewReader(c1),
		host:     "worker.invalid",
		isWorker: true,
	}

	// Insert entry created 50 seconds ago (> 45s, but < 90s)
	q <- &poolEntry{
		ws:        workerWS,
		createdAt: time.Now().Add(-50 * time.Second),
	}

	// Worker entry should be expired and discarded
	got := p.Get(2, false, false)
	if got != nil {
		t.Fatalf("expected expired worker entry to be discarded, got %v", got)
	}
}

func TestWsPool_RefillFailureBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pool := newWsPool(ctx, 2)
	defer pool.Close()

	slot := poolSlot{dc: 2, isMedia: false, isTest: false}
	sb := pool.getSlotBackoff(slot)

	if sb.consecutive.Load() != 0 || sb.until.Load() != 0 {
		t.Fatalf("expected initial backoff 0, got consecutive=%d until=%d", sb.consecutive.Load(), sb.until.Load())
	}

	// Simulate first failure
	sb.consecutive.Add(1)
	sb.until.Store(time.Now().Add(15 * time.Second).UnixNano())

	if time.Now().UnixNano() >= sb.until.Load() {
		t.Fatal("expected slot to be in backoff")
	}

	// Refill during backoff should immediately return without starting refill
	pool.Refill(2, false, false)
	_, rf := pool.getQueue(slot)
	if rf.Load() != 0 {
		t.Fatal("expected refilling flag to remain 0 during backoff")
	}

	// Reset backoff (simulating success)
	sb.consecutive.Store(0)
	sb.until.Store(0)
	if sb.until.Load() != 0 {
		t.Fatal("expected backoff to be cleared")
	}
}

func TestWsPool_ResetBackoffMethod(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pool := newWsPool(ctx, 2)
	defer pool.Close()

	slot := poolSlot{dc: 2, isMedia: false, isTest: false}
	sb := pool.getSlotBackoff(slot)

	sb.consecutive.Store(3)
	sb.until.Store(time.Now().Add(60 * time.Second).UnixNano())

	pool.ResetBackoff(2, false, false)

	if sb.consecutive.Load() != 0 || sb.until.Load() != 0 {
		t.Fatalf("expected ResetBackoff to clear counters, got consecutive=%d until=%d",
			sb.consecutive.Load(), sb.until.Load())
	}
}

func TestWsPoolRefillSyncsWithExhaustedRoutes(t *testing.T) {
	origBase := getBaseDir()
	setBaseDir(t.TempDir())
	t.Cleanup(func() { closeTestLogAndRestoreDir(origBase) })

	testDomain := "pool-sync-route.invalid"
	if err := os.WriteFile(path("cf-domains"), []byte(testDomain+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	workerHost := "worker-pool-sync.invalid"
	if err := writeCustomCFWorker(workerHost); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		clearWorkerCooldown(workerHost)
	})

	routeHealthMu.Lock()
	origHealth := routeHealth
	routeHealth = map[string]routeHealthState{}
	routeHealthMu.Unlock()
	t.Cleanup(func() {
		routeHealthMu.Lock()
		routeHealth = origHealth
		routeHealthMu.Unlock()
	})

	var cachedKeyVal any
	var hadCached bool
	key := routeKey(2, false)
	if v, ok := cfHostCache.Load(key); ok {
		cachedKeyVal = v
		hadCached = true
		cfHostCache.Delete(key)
	}
	t.Cleanup(func() {
		if hadCached {
			cfHostCache.Store(key, cachedKeyVal)
		} else {
			cfHostCache.Delete(key)
		}
	})

	// Mark direct DC2 ingresses as recently failed.
	for _, cip := range candidateIngressesForDC(2) {
		directDialMarkFail(cip)
		c := cip
		t.Cleanup(func() { directDialMarkReachable(c) })
	}
	if pref := preferredIngressForDC(2); pref != "" {
		directDialMarkFail(pref)
		t.Cleanup(func() { directDialMarkReachable(pref) })
	}

	parkFront(frontHost(2, testDomain), 4*time.Minute, "test park", nil)
	markWorkerCooldownDC(workerHost, 0, 3*time.Minute)

	wait := nextExhaustedRouteWait(2, false, false, true)
	if wait < 2*time.Minute+30*time.Second || wait > 3*time.Minute+30*time.Second {
		t.Fatalf("nextExhaustedRouteWait = %v, want ~3m (min of 3m worker & 4m front)", wait)
	}

	p := newWsPool(context.Background(), 1)
	defer p.Close()
	p.Refill(2, false, false)

	sb := p.getSlotBackoff(poolSlot{dc: 2, isMedia: false, isTest: false})
	until := time.Unix(0, sb.until.Load())
	if rem := time.Until(until); rem < 2*time.Minute+30*time.Second {
		t.Fatalf("expected Refill to defer slot backoff to worker/front cooldown, got remaining %v", rem)
	}

	p.ResetAllBackoffs()
	if sb.until.Load() != 0 {
		t.Fatal("expected ResetAllBackoffs to clear slot backoff deadline")
	}
}

func TestOutboundProxyChangeDrainsWsPool(t *testing.T) {
	outboundSigMu.Lock()
	origInit := outboundSigInit
	origSig := lastOutboundSig
	outboundSigInit = true
	lastOutboundSig = "direct\x00"
	outboundSigMu.Unlock()
	defer func() {
		outboundSigMu.Lock()
		outboundSigInit = origInit
		lastOutboundSig = origSig
		outboundSigMu.Unlock()
	}()

	origPool := globalWsPool
	p := newWsPool(context.Background(), 2)
	globalWsPool = p
	defer func() {
		p.Close()
		globalWsPool = origPool
	}()

	c1, c2 := net.Pipe()
	defer c2.Close()
	slot := poolSlot{dc: 2}
	q, _ := p.getQueue(slot)
	q <- &poolEntry{ws: &wsConn{conn: c1}, createdAt: time.Now()}
	b := p.getSlotBackoff(slot)
	b.consecutive.Store(3)
	b.until.Store(time.Now().Add(time.Minute).UnixNano())

	noteOutboundProxyConfig("socks5://127.0.0.1:1080", "")

	if len(q) != 0 {
		t.Fatalf("expected outbound proxy change to drain queued pool entries, got %d", len(q))
	}
	if b.consecutive.Load() != 0 || b.until.Load() != 0 {
		t.Fatalf("expected outbound proxy change to reset slot backoff, got consecutive=%d until=%d", b.consecutive.Load(), b.until.Load())
	}
}

func TestWsPool_DiscardIdle_AndEMFILE(t *testing.T) {
	c1a, c1b := net.Pipe()
	defer c1b.Close()
	c2a, c2b := net.Pipe()
	defer c2b.Close()

	p := newWsPool(context.Background(), 2)
	defer p.Close()

	q1, _ := p.getQueue(poolSlot{dc: 1, isMedia: false, isTest: false})
	q2, _ := p.getQueue(poolSlot{dc: 2, isMedia: true, isTest: false})
	q1 <- &poolEntry{ws: &wsConn{conn: c1a}, createdAt: time.Now()}
	q2 <- &poolEntry{ws: &wsConn{conn: c2a}, createdAt: time.Now()}

	if got := p.IdleCount(); got != 2 {
		t.Fatalf("IdleCount before DiscardIdle = %d, want 2", got)
	}
	if discarded := p.DiscardIdle(); discarded != 2 {
		t.Fatalf("DiscardIdle = %d, want 2", discarded)
	}
	if got := p.IdleCount(); got != 0 {
		t.Fatalf("IdleCount after DiscardIdle = %d, want 0", got)
	}
	if sz := p.size.Load(); sz != 2 {
		t.Fatalf("DiscardIdle changed pool size to %d, want 2", sz)
	}
	// Underlying sockets must be closed synchronously so peers observe EOF.
	_ = c1b.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if _, err := c1b.Read(one[:]); err == nil {
		t.Fatal("expected peer c1b to observe closed socket after DiscardIdle")
	}

	// Isolate globalWsPool and lastAcceptWarnNs to verify EMFILE recovery hook.
	oldPool := globalWsPool
	oldWarn := lastAcceptWarnNs.Load()
	defer func() {
		globalWsPool = oldPool
		lastAcceptWarnNs.Store(oldWarn)
	}()

	p3 := newWsPool(context.Background(), 1)
	defer p3.Close()
	c3a, c3b := net.Pipe()
	defer c3b.Close()
	q3, _ := p3.getQueue(poolSlot{dc: 4, isMedia: false, isTest: false})
	q3 <- &poolEntry{ws: &wsConn{conn: c3a}, createdAt: time.Now()}
	globalWsPool = p3
	lastAcceptWarnNs.Store(0)

	if stop := handleAcceptError(syscall.EMFILE, "tcp4"); stop {
		t.Fatal("handleAcceptError(EMFILE) must not stop accept loop")
	}
	if got := p3.IdleCount(); got != 0 {
		t.Fatalf("globalWsPool IdleCount after EMFILE = %d, want 0", got)
	}
}

func TestWsPool_DiscardsCoolingOrStaleRankEntry(t *testing.T) {
	domainHealthMu.Lock()
	oldDH := domainHealth
	domainHealth = map[string]domainHealthEntry{}
	domainHealthMu.Unlock()
	oldChatGen := domainChatRankGen.Load()
	oldMediaGen := domainMediaRankGen.Load()
	defer func() {
		domainHealthMu.Lock()
		domainHealth = oldDH
		domainHealthMu.Unlock()
		domainChatRankGen.Store(oldChatGen)
		domainMediaRankGen.Store(oldMediaGen)
	}()

	routeHealthMu.Lock()
	oldRH := routeHealth
	routeHealth = map[string]routeHealthState{}
	routeHealthMu.Unlock()
	defer func() {
		routeHealthMu.Lock()
		routeHealth = oldRH
		routeHealthMu.Unlock()
	}()

	p := newWsPool(context.Background(), 2)
	defer p.Close()

	// 1. Socket whose host entered route cooldown must be discarded in Get.
	c1a, c1b := net.Pipe()
	defer c1b.Close()
	q, _ := p.getQueue(poolSlot{dc: 2, isMedia: false, isTest: false})
	q <- &poolEntry{
		ws:        &wsConn{conn: c1a, host: "kws2.cooling.example"},
		createdAt: time.Now(),
		domain:    "cooling.example",
		rankGen:   domainChatRankGen.Load(),
	}
	noteServerBusy("kws2.cooling.example", errors.New("HTTP 503"))
	if got := p.Get(2, false, false); got != nil {
		_ = got.Close()
		t.Fatal("WsPool.Get must discard socket whose host is in routeHealth cooldown")
	}

	// 2. Socket built under older rankGen when another healthy Tier A exists must be discarded.
	c2a, c2b := net.Pipe()
	defer c2b.Close()
	staleGen := domainChatRankGen.Load()
	q <- &poolEntry{
		ws:        &wsConn{conn: c2a, host: "kws2.stale.example"},
		createdAt: time.Now(),
		domain:    "stale.example",
		rankGen:   staleGen,
	}
	noteDomainSuccess("kws2.better.example", 40*time.Millisecond)
	if got := p.Get(2, false, false); got != nil {
		_ = got.Close()
		t.Fatal("WsPool.Get must discard socket from outdated rankGen when healthier Tier A exists")
	}

	// 3. Healthy pre-warmed socket with RU PoP telemetry must NOT be evicted.
	domainLastPoP.Store("ru-pool.example", "DME")
	defer domainLastPoP.Delete("ru-pool.example")
	c3a, c3b := net.Pipe()
	defer c3b.Close()
	q <- &poolEntry{
		ws:        &wsConn{conn: c3a, host: "kws2.ru-pool.example"},
		createdAt: time.Now(),
		domain:    "ru-pool.example",
		rankGen:   domainChatRankGen.Load(),
	}
	if got := p.Get(2, false, false); got == nil {
		t.Fatal("WsPool.Get must keep healthy socket even when domainLastPoP is RU")
	} else {
		_ = got.Close()
	}
}

func TestWsPoolRotate_PreservesHealthyAfterCooling(t *testing.T) {
	routeHealthMu.Lock()
	oldRH := routeHealth
	routeHealth = map[string]routeHealthState{}
	routeHealthMu.Unlock()
	t.Cleanup(func() {
		routeHealthMu.Lock()
		routeHealth = oldRH
		routeHealthMu.Unlock()
	})

	p := newWsPool(context.Background(), 2)
	defer p.Close()
	p.lastActivity.Store(time.Now().Add(-15 * time.Minute).UnixNano())

	cBadA, cBadB := net.Pipe()
	defer cBadB.Close()
	cGoodA, cGoodB := net.Pipe()
	defer cGoodB.Close()

	q, _ := p.getQueue(poolSlot{dc: 2, isMedia: false, isTest: false})
	q <- &poolEntry{
		ws:        &wsConn{conn: cBadA, host: "kws2.cool-rotate.example"},
		createdAt: time.Now(),
		domain:    "cool-rotate.example",
		rankGen:   domainChatRankGen.Load(),
	}
	q <- &poolEntry{
		ws:        &wsConn{conn: cGoodA, host: "kws2.good-rotate.example"},
		createdAt: time.Now(),
		domain:    "good-rotate.example",
		rankGen:   domainChatRankGen.Load(),
	}

	noteServerBusy("kws2.cool-rotate.example", errors.New("HTTP 503"))
	p.rotate()

	if len(q) != 1 {
		t.Fatalf("rotate should prune cooling socket while keeping healthy socket in queue: len=%d", len(q))
	}
	got := p.Get(2, false, false)
	if got == nil || got.host != "kws2.good-rotate.example" {
		t.Fatalf("expected healthy socket kws2.good-rotate.example after rotate, got %#v", got)
	}
	_ = got.Close()
}

func TestWsPoolRefill_DiscardsStaleEpochOnWake(t *testing.T) {
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	invalidateCfgFileCache("doh_enabled")
	invalidateCfgFileCache("cf-priority")
	invalidateCfgFileCache("custom-cf-domain")
	invalidateCfgFileCache("custom-cf-worker")
	resetDoHOutage()

	domainHealthMu.Lock()
	oldDH := domainHealth
	domainHealth = map[string]domainHealthEntry{}
	domainHealthMu.Unlock()
	routeHealthMu.Lock()
	oldRH := routeHealth
	routeHealth = map[string]routeHealthState{}
	routeHealthMu.Unlock()

	origPool := globalWsPool
	p := newWsPool(context.Background(), 1)
	globalWsPool = p
	defer func() {
		p.Close()
		globalWsPool = origPool
		directDialFails.clear()
		resetDoHOutage()
		domainHealthMu.Lock()
		domainHealth = oldDH
		domainHealthMu.Unlock()
		routeHealthMu.Lock()
		routeHealth = oldRH
		routeHealthMu.Unlock()
		invalidateCfgFileCache("doh_enabled")
		invalidateCfgFileCache("cf-priority")
		invalidateCfgFileCache("custom-cf-domain")
		invalidateCfgFileCache("custom-cf-worker")
		closeTestLogAndRestoreDir(origDir)
	}()

	if err := writeFlag("doh_enabled", true); err != nil {
		t.Fatal(err)
	}
	if err := writeCFPriority(true); err != nil {
		t.Fatal(err)
	}
	if err := writeCustomCFDomain("midwake.invalid"); err != nil {
		t.Fatal(err)
	}
	// Block direct DC2 fallbacks so dialTelegramWS relies strictly on the CF front.
	if pref := preferredIngressForDC(2); pref != "" {
		directDialMarkFail(pref)
	}
	for _, cip := range candidateIngressesForDC(2) {
		directDialMarkFail(cip)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	reqArrived := make(chan struct{})
	releaseResp := make(chan struct{})
	var notifyOnce sync.Once
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
				notifyOnce.Do(func() { close(reqArrived) })
				<-releaseResp
				_, _ = conn.Write([]byte("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			}(c)
		}
	}()

	dohEndpointsMu.Lock()
	origEndpoints := append([]string(nil), dohEndpoints...)
	dohEndpoints = []string{"http://" + ln.Addr().String() + "/dns-query"}
	dohEndpointsMu.Unlock()
	defer func() {
		dohEndpointsMu.Lock()
		dohEndpoints = origEndpoints
		dohEndpointsMu.Unlock()
	}()

	p.Refill(2, false, false)
	select {
	case <-reqArrived:
	case <-time.After(3 * time.Second):
		close(releaseResp)
		t.Fatal("timed out waiting for Refill to enter DoH dial")
	}

	// Simulate suspend/wake reset mid-dial, then let the pre-wake dial fail.
	resetTransientStateOnWake("test-refill-mid-wake")
	close(releaseResp)
	p.refillWg.Wait()

	sb := p.getSlotBackoff(poolSlot{dc: 2, isMedia: false, isTest: false})
	if sb.consecutive.Load() != 0 || sb.until.Load() != 0 {
		t.Fatalf("stale pre-wake Refill failure poisoned slot backoff: consecutive=%d until=%d", sb.consecutive.Load(), sb.until.Load())
	}
	if p.IdleCount() != 0 {
		t.Fatalf("expected 0 idle pool sockets, got %d", p.IdleCount())
	}
	if domainIsDegradedForScope("midwake.invalid", false) {
		t.Fatal("stale pre-wake dial failure degraded midwake.invalid in new epoch")
	}
	if isDoHInCooldown() {
		t.Fatal("stale pre-wake DoH failure triggered outage cooldown in new epoch")
	}
}

func TestWsPoolRefill_ReplenishesSlotConsumedMidDial(t *testing.T) {
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	defer closeTestLogAndRestoreDir(origDir)

	domainHealthMu.Lock()
	oldDH := domainHealth
	domainHealth = map[string]domainHealthEntry{}
	domainHealthMu.Unlock()
	routeHealthMu.Lock()
	oldRH := routeHealth
	routeHealth = map[string]routeHealthState{}
	routeHealthMu.Unlock()
	defer func() {
		directDialFails.clear()
		domainHealthMu.Lock()
		domainHealth = oldDH
		domainHealthMu.Unlock()
		routeHealthMu.Lock()
		routeHealth = oldRH
		routeHealthMu.Unlock()
	}()

	var dialSeq atomic.Int32
	firstDialStarted := make(chan struct{})
	releaseFirstDial := make(chan struct{})
	var peerConns []net.Conn
	var peersMu sync.Mutex
	defer func() {
		peersMu.Lock()
		for _, c := range peerConns {
			_ = c.Close()
		}
		peersMu.Unlock()
	}()

	p := newWsPool(context.Background(), 2)
	p.dialFunc = func(ctx context.Context, dc int, isMedia, isTest bool) (*wsConn, error) {
		n := dialSeq.Add(1)
		if n == 1 {
			close(firstDialStarted)
			<-releaseFirstDial
		}
		a, b := net.Pipe()
		peersMu.Lock()
		peerConns = append(peerConns, b)
		peersMu.Unlock()
		return &wsConn{conn: a, host: "kws2.pool-replenish.invalid"}, nil
	}
	defer p.Close()

	// Pre-seed 1 connection so initial Refill computes needed = 2 - 1 = 1.
	seedA, seedB := net.Pipe()
	defer seedB.Close()
	q, _ := p.getQueue(poolSlot{dc: 2, isMedia: false, isTest: false})
	q <- &poolEntry{
		ws:        &wsConn{conn: seedA, host: "kws2.pool-replenish.invalid"},
		createdAt: time.Now(),
		domain:    "pool-replenish.invalid",
		rankGen:   domainChatRankGen.Load(),
	}

	p.Refill(2, false, false)
	<-firstDialStarted

	// Concurrent Get() consumes the seeded socket while dial #1 is still in flight;
	// its Refill() sees rf=1 and returns early.
	got := p.Get(2, false, false)
	if got == nil {
		close(releaseFirstDial)
		t.Fatal("expected Get() to pop the seeded socket")
	}
	_ = got.Close()

	close(releaseFirstDial)
	p.refillWg.Wait()

	if idle := p.IdleCount(); idle != 2 {
		t.Fatalf("expected Refill to replenish consumed slot up to pool size 2, got IdleCount=%d (dials=%d)", idle, dialSeq.Load())
	}
}

func TestWsPoolRefill_RechecksCooldownBeforeNextBatchSlot(t *testing.T) {
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	invalidateCfgFileCache("cf-domains")
	invalidateCfgFileCache("custom-cf-worker")
	defer func() {
		directDialFails.clear()
		invalidateCfgFileCache("cf-domains")
		invalidateCfgFileCache("custom-cf-worker")
		closeTestLogAndRestoreDir(origDir)
	}()

	domainHealthMu.Lock()
	oldDH := domainHealth
	domainHealth = map[string]domainHealthEntry{}
	domainHealthMu.Unlock()
	routeHealthMu.Lock()
	oldRH := routeHealth
	routeHealth = map[string]routeHealthState{}
	routeHealthMu.Unlock()
	key := routeKey(2, false)
	oldCached, hadCached := cfHostCache.Load(key)
	cfHostCache.Delete(key)
	defer func() {
		if hadCached {
			cfHostCache.Store(key, oldCached)
		} else {
			cfHostCache.Delete(key)
		}
		directDialFails.clear()
		domainHealthMu.Lock()
		domainHealth = oldDH
		domainHealthMu.Unlock()
		routeHealthMu.Lock()
		routeHealth = oldRH
		routeHealthMu.Unlock()
	}()

	const testDom = "cooldown-recheck.invalid"
	const testWorker = "cooldown-worker.invalid"
	if err := os.WriteFile(path("cf-domains"), []byte(testDom+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	invalidateCfgFileCache("cf-domains")
	prevWorker := readCustomCFWorker()
	if err := writeCustomCFWorker(testWorker); err != nil {
		t.Fatal(err)
	}
	clearWorkerCooldown(testWorker, 2)
	markWorkerCooldownDC(testWorker, 2, 2*time.Minute)
	cfHostCache.Delete(routeKey(2, false))
	t.Cleanup(func() {
		clearWorkerCooldown(testWorker, 2)
		_ = writeCustomCFWorker(prevWorker)
		cfHostCache.Delete(routeKey(2, false))
	})
	if pref := preferredIngressForDC(2); pref != "" {
		directDialMarkFail(pref)
	}
	for _, cip := range candidateIngressesForDC(2) {
		directDialMarkFail(cip)
	}

	var dialCount atomic.Int32
	var peerConns []net.Conn
	var peersMu sync.Mutex
	defer func() {
		peersMu.Lock()
		for _, c := range peerConns {
			_ = c.Close()
		}
		peersMu.Unlock()
	}()

	p := newWsPool(context.Background(), 2)
	p.dialFunc = func(ctx context.Context, dc int, isMedia, isTest bool) (*wsConn, error) {
		n := dialCount.Add(1)
		if n == 1 {
			// Simulate all routes entering cooldown during the first dial of a batch.
			parkFront(frontHost(dc, testDom), 2*time.Minute, "mid-batch cooldown", nil)
		}
		a, b := net.Pipe()
		peersMu.Lock()
		peerConns = append(peerConns, b)
		peersMu.Unlock()
		return &wsConn{conn: a, host: frontHost(dc, testDom)}, nil
	}
	defer p.Close()

	p.Refill(2, false, false)
	p.refillWg.Wait()

	if got := dialCount.Load(); got != 1 {
		t.Fatalf("expected Refill to recheck cooldown before slot #2 and stop at 1 dial, got %d dials", got)
	}
	sb := p.getSlotBackoff(poolSlot{dc: 2, isMedia: false, isTest: false})
	if sb.until.Load() == 0 {
		t.Fatal("expected mid-batch cooldown detection to set slot backoff deadline")
	}
}

func TestWsPool_PerSlotIdleSkipsUnusedSlotDespiteGlobalActivity(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	p := newWsPool(ctx, 2)
	activeSlot := poolSlot{dc: 2, isMedia: false, isTest: false}
	unusedSlot := poolSlot{dc: 4, isMedia: true, isTest: false}
	_, _ = p.getQueue(activeSlot)
	_, _ = p.getQueue(unusedSlot)

	now := time.Now()
	p.touchSlotActivity(unusedSlot, now.Add(-15*time.Minute).UnixNano())
	p.touchSlotActivity(activeSlot, now.UnixNano())

	var refilledActive, refilledUnused atomic.Bool
	p.dialFunc = func(c context.Context, dc int, isMedia, isTest bool) (*wsConn, error) {
		if dc == 2 && !isMedia {
			refilledActive.Store(true)
		}
		if dc == 4 && isMedia {
			refilledUnused.Store(true)
		}
		return nil, errors.New("test stub")
	}
	defer p.Close()

	p.rotate()
	p.refillWg.Wait()

	if !refilledActive.Load() {
		t.Fatal("expected active DC2 slot to refill")
	}
	if refilledUnused.Load() {
		t.Fatal("unused idle DC4 media slot must not refill when per-slot activity exceeded idle timeout")
	}
}

func TestWsPool_GetDiscardsExpiredTriggersRefillAndRefillPrunesExpired(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	p := newWsPool(ctx, 2)
	defer p.Close()

	var dials atomic.Int32
	var peersMu sync.Mutex
	var peers []net.Conn
	defer func() {
		peersMu.Lock()
		for _, c := range peers {
			_ = c.Close()
		}
		peersMu.Unlock()
	}()

	p.dialFunc = func(c context.Context, dc int, isMedia, isTest bool) (*wsConn, error) {
		dials.Add(1)
		a, b := net.Pipe()
		peersMu.Lock()
		peers = append(peers, b)
		peersMu.Unlock()
		return &wsConn{conn: a, host: "kws2.refill-prune.invalid"}, nil
	}

	slot := poolSlot{dc: 2, isMedia: false, isTest: false}
	q, _ := p.getQueue(slot)

	// 1. Refill must prune already-expired entries before checking len(q) >= size.
	for i := 0; i < 2; i++ {
		a, b := net.Pipe()
		defer b.Close()
		q <- &poolEntry{
			ws:        &wsConn{conn: a, host: "kws2.old.invalid"},
			createdAt: time.Now().Add(-200 * time.Second),
		}
	}
	p.Refill(2, false, false)
	p.refillWg.Wait()

	if got := dials.Load(); got != 2 {
		t.Fatalf("Refill should dial 2 fresh sockets after pruning 2 expired entries, got %d dials", got)
	}
	if idle := p.IdleCount(); idle != 2 {
		t.Fatalf("IdleCount = %d, want 2", idle)
	}

	// 2. Drain fresh sockets, insert expired ones again, and verify Get triggers Refill.
	for i := 0; i < 2; i++ {
		if entry := <-q; entry != nil && entry.ws != nil {
			_ = entry.ws.Close()
		}
	}
	for i := 0; i < 2; i++ {
		a, b := net.Pipe()
		defer b.Close()
		q <- &poolEntry{
			ws:        &wsConn{conn: a, host: "kws2.expired-on-get.invalid"},
			createdAt: time.Now().Add(-200 * time.Second),
		}
	}

	dialsBeforeGet := dials.Load()
	if got := p.Get(2, false, false); got != nil {
		_ = got.Close()
		t.Fatal("expected Get to discard expired entries and return nil")
	}
	p.refillWg.Wait()

	if dials.Load()-dialsBeforeGet != 2 {
		t.Fatalf("Get discarding all expired entries must trigger Refill for 2 slots, got %d dials", dials.Load()-dialsBeforeGet)
	}
	if idle := p.IdleCount(); idle != 2 {
		t.Fatalf("IdleCount after Get-triggered refill = %d, want 2", idle)
	}
}
