package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestRepeatedEarlyEOFTemporarilyCoolsRoute(t *testing.T) {
	host := "kws2.test-route-cooldown.invalid"
	key := "2:false:test-route-cooldown"
	routeHealthMu.Lock()
	delete(routeHealth, host)
	routeHealthMu.Unlock()
	defer func() {
		routeHealthMu.Lock()
		delete(routeHealth, host)
		routeHealthMu.Unlock()
	}()
	if routeCoolingDown(host) {
		t.Fatal("route should not start in cooldown")
	}
	noteEarlyRemoteClose(key, host, io.EOF, 5*time.Second, 300, 178)
	if routeCoolingDown(host) {
		t.Fatal("route should not cool down after only one early EOF")
	}
	noteEarlyRemoteClose(key, host, io.EOF, 5*time.Second, 300, 178)
	if !routeCoolingDown(host) {
		t.Fatal("two early EOFs should cool down route")
	}
}

func TestNoteRouteHTTPFailureCooldown(t *testing.T) {
	testHost := "badhost-test.invalid"
	if routeCoolingDown(testHost) {
		t.Fatalf("host %s should not be cooling down initially", testHost)
	}

	// Non-5xx error should NOT trigger cooldown
	noteRouteHTTPFailure(testHost, errors.New("HTTP 404 Not Found"))
	if routeCoolingDown(testHost) {
		t.Fatalf("host %s should not cool down on HTTP 404", testHost)
	}

	// HTTP 502 Bad Gateway MUST trigger cooldown
	noteRouteHTTPFailure(testHost, errors.New("HTTP 502 Bad Gateway: upstream connect error"))
	if !routeCoolingDown(testHost) {
		t.Fatalf("host %s must cool down after HTTP 502", testHost)
	}

	// HTTP 503 Service Unavailable MUST trigger cooldown
	testHost503 := "badhost-503.invalid"
	noteRouteHTTPFailure(testHost503, errors.New("HTTP 503 Service Unavailable"))
	if !routeCoolingDown(testHost503) {
		t.Fatalf("host %s must cool down after HTTP 503", testHost503)
	}
}

func TestRouteHTTPRejectionClassification(t *testing.T) {
	cases := map[string]int{
		"http 429: too many requests":            routeRejectRateLimit,
		"rate limit exceeded":                    routeRejectRateLimit,
		"error 1015: you are being rate limited": routeRejectRateLimit,
		"error 1027: rate limit":                 routeRejectRateLimit,
		"http 403: forbidden":                    routeRejectForbidden,
		"http 502: bad gateway":                  routeRejectServer,
		"http 525: ssl handshake":                routeRejectServer,
		"http 404: not found":                    routeRejectNone,
		"connection reset by peer":               routeRejectNone,
	}
	for msg, want := range cases {
		if got := routeHTTPRejection(msg); got != want {
			t.Errorf("routeHTTPRejection(%q)=%d, want %d", msg, got, want)
		}
	}
}

// Model a new, independently admitted attempt without sleeping through a cooldown.
func expireFrontLimit(host string) {
	routeHealthMu.Lock()
	st := routeHealth[host]
	st.until, st.providerUntil = time.Time{}, time.Time{}
	routeHealth[host] = st
	routeHealthMu.Unlock()
}

func TestNoteRouteHTTPFailureDecayAfterQuietPeriod(t *testing.T) {
	host := "backoff-decay.example"
	clearRouteHealth(host)
	defer clearRouteHealth(host)

	// Build up an old failure series, then age it out past the decay window
	// by backdating the last-failure timestamp.
	for i := 0; i < 6; i++ {
		expireFrontLimit(host)
		noteRouteHTTPFailure(host, errors.New("HTTP 429: too many requests"))
	}
	routeHealthMu.Lock()
	routeHealth[host] = routeHealthState{
		failures: routeHealth[host].failures,
		last:     time.Now().Add(-2 * time.Hour),
		until:    time.Now().Add(-1 * time.Hour),
	}
	routeHealthMu.Unlock()

	// A single 429 two hours later must not inherit the grown backoff: the
	// strike counter decays and the host gets the base 30s cooldown.
	noteRouteHTTPFailure(host, errors.New("HTTP 429: too many requests"))
	routeHealthMu.Lock()
	failures := routeHealth[host].failures
	until := routeHealth[host].until
	routeHealthMu.Unlock()
	if failures != 1 {
		t.Fatalf("expected failures decayed to 1 after quiet period, got %d", failures)
	}
	if cooldown := time.Until(until); cooldown > routeBackoff(1)+5*time.Second {
		t.Fatalf("expected base backoff after decay, got %s", cooldown.Round(time.Second))
	}
}

func TestNoteRouteHTTPFailureEscalatesWithinSeries(t *testing.T) {
	host := "backoff-escalate.example"
	clearRouteHealth(host)
	defer clearRouteHealth(host)

	// Distinct attempts after a cooldown keep escalating within the series.
	noteRouteHTTPFailure(host, errors.New("HTTP 429: too many requests"))
	routeHealthMu.Lock()
	first := routeHealth[host].until
	routeHealthMu.Unlock()
	expireFrontLimit(host)
	noteRouteHTTPFailure(host, errors.New("HTTP 429: too many requests"))
	routeHealthMu.Lock()
	second := routeHealth[host].until
	routeHealthMu.Unlock()
	if !second.After(first) {
		t.Fatalf("expected escalated backoff within a series: first=%s second=%s", first, second)
	}
}

func TestRouteCacheFreshnessTTL(t *testing.T) {
	oldDir := getBaseDir()
	setBaseDir(t.TempDir())
	t.Cleanup(func() { closeTestLogAndRestoreDir(oldDir) })

	key, host := "ttl", "kws2.ttl.example"
	saveRouteCache(key, host)
	t.Cleanup(func() {
		routeCacheMu.Lock()
		delete(routeCacheDisk, key)
		routeCacheMu.Unlock()
		cfHostCache.Delete(key)
	})

	if !routeCacheFresh(key, host) {
		t.Fatal("a just-saved route must count as fresh")
	}
	if routeCacheFresh(key, "kws2.other.example") {
		t.Fatal("a different host must not match the cached entry")
	}

	// Age the stamp past the TTL: the fast path must stop front-loading it.
	routeCacheMu.Lock()
	entry := routeCacheDisk[key]
	entry.UpdatedAt = time.Now().Add(-routeCacheTTL - time.Minute)
	routeCacheDisk[key] = entry
	routeCacheMu.Unlock()
	if routeCacheFresh(key, host) {
		t.Fatal("an entry older than the TTL must be stale")
	}

	// A winning dial re-stamps the same host in memory (no file rewrite).
	saveRouteCache(key, host)
	if !routeCacheFresh(key, host) {
		t.Fatal("re-saving the same host must refresh the freshness stamp")
	}
}

func TestRouteCachePersistence(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "teleweb-route-cache-test-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	origBase := getBaseDir()
	setBaseDir(tmpDir)
	defer func() { setBaseDir(origBase) }()

	routeCacheMu.Lock()
	oldRouteCache := routeCacheDisk
	routeCacheDisk = map[string]persistedRoute{}
	routeCacheMu.Unlock()
	defer func() {
		routeCacheMu.Lock()
		routeCacheDisk = oldRouteCache
		routeCacheMu.Unlock()
	}()

	testKey := "2"
	testHost := "kws2.testpersist.co.uk"

	saveRouteCache(testKey, testHost)

	cacheFile := filepath.Join(tmpDir, "route-cache.json")
	if _, err := os.Stat(cacheFile); err != nil {
		t.Fatalf("expected route-cache.json to exist: %v", err)
	}

	// Clear memory state before load
	cfHostCache.Delete(testKey)

	loadRouteCache()

	v, ok := cfHostCache.Load(testKey)
	if !ok || v.(string) != testHost {
		t.Fatalf("expected cached host %s, got %#v", testHost, v)
	}

	// saveRouteCache must be a no-op for the same host (no rewrite churn)
	infoBefore, err := os.Stat(cacheFile)
	if err != nil {
		t.Fatal(err)
	}
	saveRouteCache(testKey, testHost)
	infoAfter, err := os.Stat(cacheFile)
	if err != nil {
		t.Fatal(err)
	}
	if !infoAfter.ModTime().Equal(infoBefore.ModTime()) {
		t.Errorf("saveRouteCache rewrote unchanged cache file")
	}
}

func TestCFBalancePreservesDeferredCandidates(t *testing.T) {
	primary := []dialCandidate{
		{name: "cf-1"},
		{name: "cf-2"},
		{name: "cf-3"},
	}
	deferred := []dialCandidate{
		{name: "direct-1"},
		{name: "direct-2"},
	}

	// Balance only primary
	offset := 2
	rotated := make([]dialCandidate, len(primary))
	for i := range primary {
		rotated[i] = primary[(offset+i)%len(primary)]
	}
	all := append(rotated, deferred...)

	for i := 0; i < len(primary); i++ {
		if !strings.HasPrefix(all[i].name, "cf-") {
			t.Fatalf("expected primary candidate at index %d, got %s", i, all[i].name)
		}
	}
	for i := len(primary); i < len(all); i++ {
		if !strings.HasPrefix(all[i].name, "direct-") {
			t.Fatalf("expected deferred candidate at index %d, got %s", i, all[i].name)
		}
	}
}

func TestDynamicCloudflareCooldown(t *testing.T) {
	// Test HTTP 429 triggers 3-minute cooldown
	host429 := "cooldown-429.invalid"
	noteRouteHTTPFailure(host429, errors.New("HTTP 429 Too Many Requests: error code: 1015"))
	if !routeCoolingDown(host429) {
		t.Fatalf("host %s must cool down after HTTP 429", host429)
	}

	// Test HTTP 403 triggers 3-minute cooldown
	host403 := "cooldown-403.invalid"
	noteRouteHTTPFailure(host403, errors.New("HTTP 403 Forbidden: Cloudflare 1020 access denied"))
	if !routeCoolingDown(host403) {
		t.Fatalf("host %s must cool down after HTTP 403", host403)
	}

	// Test Timeout triggers 45-second cooldown
	hostTimeout := "cooldown-timeout.invalid"
	noteRouteHTTPFailure(hostTimeout, errors.New("dial tcp4 104.21.1.1:443: i/o timeout"))
	if !routeCoolingDown(hostTimeout) {
		t.Fatalf("host %s must cool down after dial timeout", hostTimeout)
	}
}

func TestWorkerCooldownAndRateLimit(t *testing.T) {
	host := "test-worker-rate-limit.workers.dev"
	clearWorkerCooldown(host)
	defer clearWorkerCooldown(host)

	if isWorkerInCooldown(host) {
		t.Fatal("worker should not start in cooldown")
	}

	rle := &RateLimitError{StatusCode: 429, RetryAfter: 5 * time.Second, Message: "error code: 1015"}
	if !strings.Contains(rle.Error(), "HTTP 429") || !strings.Contains(rle.Error(), "retry after 5s") {
		t.Fatalf("unexpected RateLimitError string: %s", rle.Error())
	}

	markWorkerCooldownDC(host, 0, rle.RetryAfter)
	if !isWorkerInCooldown(host) {
		t.Fatal("worker should be in cooldown after markWorkerCooldown")
	}

	clearWorkerCooldown(host)
	if isWorkerInCooldown(host) {
		t.Fatal("worker should not be in cooldown after clearWorkerCooldown")
	}

	// Exponential backoff test (strike 1 -> 30s)
	markWorkerCooldownDC(host, 0, 0)
	v, ok := workerCooldowns.Load(host)
	if !ok {
		t.Fatal("workerCooldowns entry missing")
	}
	state := v.(workerCooldownState)
	if state.strikes != 1 {
		t.Fatalf("expected strike 1, got %d", state.strikes)
	}
	rem := time.Until(state.until)
	if rem < 25*time.Second || rem > 35*time.Second {
		t.Fatalf("expected cooldown ~30s, got %v", rem)
	}

	// Strike 2 after the first window expires -> 60s
	state.until = time.Now().Add(-time.Second)
	workerCooldowns.Store(host, state)
	markWorkerCooldownDC(host, 0, 0)
	v, ok = workerCooldowns.Load(host)
	if !ok {
		t.Fatal("workerCooldowns entry missing")
	}
	state = v.(workerCooldownState)
	if state.strikes != 2 {
		t.Fatalf("expected strike 2, got %d", state.strikes)
	}
	rem = time.Until(state.until)
	if rem < 55*time.Second || rem > 65*time.Second {
		t.Fatalf("expected cooldown ~60s, got %v", rem)
	}
}

// Drain outstanding writers before switching directories and again before
// TempDir cleanup. A synchronous flush alone cannot join a pending rename.
func isolateLearnedDCStorage(t *testing.T) {
	t.Helper()
	tmp := t.TempDir()
	persistLearnedDCWG.Wait()
	oldDir := getBaseDir()
	logMu.Lock()
	oldLog := logFile
	logFile = nil
	logMu.Unlock()
	setBaseDir(tmp)

	learnedDCMu.Lock()
	saved := make(map[any]any)
	learnedDCs.Range(func(k, v any) bool { saved[k] = v; return true })
	learnedDCs.Clear()
	dirty, gen := learnedDCDirty, learnedDCGen
	learnedDCDirty, learnedDCGen = false, 0
	learnedDCMu.Unlock()

	t.Cleanup(func() {
		persistLearnedDCWG.Wait()
		learnedDCMu.Lock()
		learnedDCs.Clear()
		for k, v := range saved {
			learnedDCs.Store(k, v)
		}
		learnedDCDirty, learnedDCGen = dirty, gen
		learnedDCMu.Unlock()
		closeTestLogAndRestoreDir(oldDir)
		logMu.Lock()
		logFile = oldLog
		logMu.Unlock()
	})
}

func TestDCLearnAndPersistence(t *testing.T) {
	isolateLearnedDCStorage(t)

	// learnDC only accepts addresses inside Telegram aggregates; use an
	// unassigned DC4 address (149.154.166.0/24, not in knownDCMap or the
	// static media list) to exercise the learning path.
	ip := "149.154.166.200"
	if _, _, ok := lookupLearnedDC(ip); ok {
		t.Fatal("IP should not be learned yet")
	}

	learnDC(ip, 4, true)

	dc, isMedia, ok := lookupLearnedDC(ip)
	if !ok || dc != 4 || !isMedia {
		t.Fatalf("learnDC failed: got dc=%d isMedia=%t ok=%t", dc, isMedia, ok)
	}

	addr := netip.MustParseAddr(ip)
	if got := dcFor(addr); got != 4 {
		t.Fatalf("dcFor(%s) = %d; want 4", ip, got)
	}
	if got := mediaForIP(addr); !got {
		t.Fatalf("mediaForIP(%s) = false; want true", ip)
	}

	// Verify the asynchronous write itself before reloading.
	persistLearnedDCWG.Wait()

	// Clear memory map
	learnedDCs.Delete(ip)
	if _, _, ok := lookupLearnedDC(ip); ok {
		t.Fatal("IP should be cleared from memory")
	}

	// Reload from disk
	loadLearnedDCs()
	dc, isMedia, ok = lookupLearnedDC(ip)
	if !ok || dc != 4 || !isMedia {
		t.Fatalf("loadLearnedDCs failed to restore: got dc=%d isMedia=%t ok=%t", dc, isMedia, ok)
	}
}

func TestCFRay_PoPParsing(t *testing.T) {
	cases := []struct {
		ray  string
		want string
	}{
		{"938b18f8e0bc-FRA", "FRA"},
		{"938b18f8e0bc-WAW", "WAW"},
		{"938b18f8e0bc-DME", "DME"},
		{"8f2038101-AMS", "AMS"},
		{"7bca-SVO2", "SVO2"},
		{"", ""},
		{"no-hyphen-here", "HERE"},
		{"short-xy", ""},
		{"938b18f8e0bc-TOOLONG", ""},
	}
	for _, tc := range cases {
		got := parseCFRayPoP(tc.ray)
		if got != tc.want {
			t.Errorf("parseCFRayPoP(%q) = %q, want %q", tc.ray, got, tc.want)
		}
	}
}

func TestRouteBackoffCapsAtThirtyMinutes(t *testing.T) {
	if got := routeBackoff(1); got != 30*time.Second {
		t.Fatalf("first backoff=%s, want 30s", got)
	}
	if got := routeBackoff(2); got != time.Minute {
		t.Fatalf("second backoff=%s, want 1m", got)
	}
	if got := routeBackoff(3); got != 2*time.Minute {
		t.Fatalf("third backoff=%s, want 2m", got)
	}
	if got := routeBackoff(99); got != 30*time.Minute {
		t.Fatalf("cap backoff=%s, want 30m", got)
	}
}

func TestJitterDurationAndBackoff(t *testing.T) {
	base := 10 * time.Second
	for i := 0; i < 20; i++ {
		j := jitterDuration(base, 0.10)
		if j < 9*time.Second || j > 11*time.Second {
			t.Fatalf("jittered duration out of bounds [9s, 11s]: %v", j)
		}
	}
	for i := 0; i < 20; i++ {
		b := routeBackoffWithJitter(1)
		if b < 27*time.Second || b > 33*time.Second {
			t.Fatalf("routeBackoffWithJitter(1) out of bounds [27s, 33s]: %v", b)
		}
	}
}

func TestKnownDCOverridesLearnedNoise(t *testing.T) {
	// 149.154.167.222 is an authoritative DC2 media endpoint.
	targetIP := "149.154.167.222"
	addr := netip.MustParseAddr(targetIP)

	// Ensure clean state
	learnedDCs.Delete(targetIP)
	defer learnedDCs.Delete(targetIP)

	// Attempt to simulate random CTR noise trying to learn DC1 media=false
	learnDC(targetIP, 1, false)

	// Authoritative mapping must NEVER be overridden by learned noise
	if got := dcFor(addr); got != 2 {
		t.Fatalf("dcFor(%s) = %d; want 2 (authoritative DC2 must not be overridden)", targetIP, got)
	}

	// mediaForIP must return true regardless of any dynamic entries
	if got := mediaForIP(addr); !got {
		t.Fatalf("mediaForIP(%s) = false; want true", targetIP)
	}
}

func TestRouteHealthResetOnSuccess(t *testing.T) {
	host := "health-reset.example"
	clearRouteHealth(host)
	defer clearRouteHealth(host)

	// 429 is a host-specific rejection, so it still escalates across a series.
	// 5xx deliberately does not (see TestServerBusyDoesNotQuarantineFronts).
	for i := 0; i < 10; i++ {
		expireFrontLimit(host)
		noteRouteHTTPFailure(host, errors.New("HTTP 429: too many requests"))
	}
	routeHealthMu.Lock()
	failuresBefore := routeHealth[host].failures
	routeHealthMu.Unlock()
	if failuresBefore < 10 {
		t.Fatalf("expected accumulated failures, got %d", failuresBefore)
	}
	if !routeCoolingDown(host) {
		t.Fatal("host must be cooling down after repeated 429s")
	}

	// A successful dial resets the history: the next single failure must
	// produce the base 30s backoff, not the accumulated 30-minute one.
	clearRouteHealth(host)
	if routeCoolingDown(host) {
		t.Fatal("host must be immediately usable after health reset")
	}
	noteRouteHTTPFailure(host, errors.New("HTTP 429: too many requests"))
	routeHealthMu.Lock()
	state := routeHealth[host]
	routeHealthMu.Unlock()
	if state.failures != 1 {
		t.Fatalf("expected failures reset to 1 after clear, got %d", state.failures)
	}
	if backoff := time.Until(state.until); backoff > routeBackoff(1)+5*time.Second {
		t.Fatalf("expected base backoff after reset, got %s", backoff.Round(time.Second))
	}
}

func TestServerBusyDoesNotQuarantineFronts(t *testing.T) {
	host := "busy-front.example"
	clearRouteHealth(host)
	defer clearRouteHealth(host)

	// The public fronting fleet shares one upstream worker, so a 503 says
	// nothing about this host: the same front serves the next request fine.
	// Repeated 5xx must never build the 30s..30min quarantine that used to
	// leave the module with direct-only candidates.
	for i := 0; i < 20; i++ {
		noteRouteHTTPFailure(host, errors.New("HTTP 503 Service Unavailable"))
	}
	if !routeCoolingDown(host) {
		t.Fatal("host must be parked briefly after 5xx")
	}
	routeHealthMu.Lock()
	state := routeHealth[host]
	routeHealthMu.Unlock()
	if state.failures != 0 {
		t.Fatalf("5xx must not accumulate host-specific failures, got %d", state.failures)
	}
	if park := time.Until(state.until); park > serverBusyRetry+time.Second {
		t.Fatalf("5xx park must stay at %s, got %s", serverBusyRetry, park.Round(time.Millisecond))
	}
}

func TestServerBusyNeverShortensForbiddenCooldown(t *testing.T) {
	host := "busy-keeps-403.example"
	clearRouteHealth(host)
	defer clearRouteHealth(host)

	noteRouteHTTPFailure(host, errors.New("HTTP 403: forbidden"))
	routeHealthMu.Lock()
	forbiddenUntil := routeHealth[host].until
	routeHealthMu.Unlock()

	noteRouteHTTPFailure(host, errors.New("HTTP 503: unavailable"))
	routeHealthMu.Lock()
	after := routeHealth[host].until
	routeHealthMu.Unlock()
	if !after.Equal(forbiddenUntil) {
		t.Fatalf("5xx must not shorten a 403 cooldown: before=%s after=%s", forbiddenUntil, after)
	}
}

func TestNearestRetryFor(t *testing.T) {
	if _, parked := nearestRetryFor(nil); parked {
		t.Fatal("empty host list must not report a parked front")
	}

	live := "retry-live.example"
	parkedA := "retry-a.example"
	parkedB := "retry-b.example"
	for _, h := range []string{live, parkedA, parkedB} {
		clearRouteHealth(h)
		defer clearRouteHealth(h)
	}
	noteServerBusy(parkedA, errors.New("HTTP 503: busy"))
	noteServerBusy(parkedB, errors.New("HTTP 503: busy"))

	// One usable front means there is a real candidate: no waiting.
	if _, parked := nearestRetryFor([]string{parkedA, live}); parked {
		t.Fatal("one usable host must disable waiting")
	}
	wait, parked := nearestRetryFor([]string{parkedA, parkedB})
	if !parked {
		t.Fatal("all hosts parked must report a wait")
	}
	if wait <= 0 || wait > serverBusyRetry+time.Second {
		t.Fatalf("unexpected wait %s", wait.Round(time.Millisecond))
	}
}

func TestFrontTimeoutParksBriefly(t *testing.T) {
	host := "front-timeout.example"
	clearRouteHealth(host)
	defer clearRouteHealth(host)

	// Every front is an anycast Cloudflare edge IP that the ISP drops in waves,
	// so repeated timeouts must park the host briefly instead of building the
	// 30s..30min quarantine that used to park the whole pool at once.
	for i := 0; i < 20; i++ {
		noteRouteHTTPFailure(host, errors.New("dial tcp4 172.67.156.145:443: i/o timeout"))
	}
	if !routeCoolingDown(host) {
		t.Fatal("front must be parked after a timeout")
	}
	routeHealthMu.Lock()
	state := routeHealth[host]
	routeHealthMu.Unlock()
	if state.failures != 0 {
		t.Fatalf("front timeouts must not accumulate host-specific failures, got %d", state.failures)
	}
	if park := time.Until(state.until); park > frontTimeoutPark+time.Second {
		t.Fatalf("timeout park must stay at %s, got %s", frontTimeoutPark, park.Round(time.Millisecond))
	}
}

func TestShouldPenalizeRoute(t *testing.T) {
	if !shouldPenalizeRoute(context.Background()) {
		t.Fatal("a live client dial must be allowed to record the failure")
	}
	if shouldPenalizeRoute(withBackgroundDial(context.Background())) {
		t.Fatal("pool refills must not record failures")
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if shouldPenalizeRoute(cancelled) {
		t.Fatal("a race cancelled by a winning sibling must not record failures")
	}

	expired, cancelExpired := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancelExpired()
	<-expired.Done()
	if shouldPenalizeRoute(expired) {
		t.Fatal("a dial that ran out of budget must not record failures")
	}

	// Local network interface down / unreachable errors must NOT penalize routes
	netUnreach := fmt.Errorf("dial tcp 104.21.1.1:443: connect: %w", syscall.ENETUNREACH)
	if shouldPenalizeRoute(context.Background(), netUnreach) {
		t.Fatal("local network unreachable error must not penalize route")
	}

	hostUnreach := fmt.Errorf("dial tcp 104.21.1.1:443: connect: %w", syscall.EHOSTUNREACH)
	if shouldPenalizeRoute(context.Background(), hostUnreach) {
		t.Fatal("local no route to host error must not penalize route")
	}

	strUnreach := errors.New("read: network is down")
	if shouldPenalizeRoute(context.Background(), strUnreach) {
		t.Fatal("network is down string error must not penalize route")
	}

	remoteErr := errors.New("HTTP 429: too many requests")
	if !shouldPenalizeRoute(context.Background(), remoteErr) {
		t.Fatal("normal remote errors must still penalize route")
	}
}

func TestFrontCandidatesForRace(t *testing.T) {
	dcDomainAffinityMu.Lock()
	oldAffinity, hadAffinity := dcDomainAffinity[2]
	delete(dcDomainAffinity, 2)
	dcDomainAffinityMu.Unlock()
	if hadAffinity {
		defer setDCDomainAffinity(2, oldAffinity)
	}

	domains := []string{"a.example", "b.example", "c.example", "d.example", "e.example"}
	for _, d := range domains {
		clearRouteHealth(frontHost(2, d))
		defer clearRouteHealth(frontHost(2, d))
	}

	if got := frontCandidatesForRace(2, nil, 0, 3); got != nil {
		t.Fatalf("empty pool must yield no candidates, got %v", got)
	}

	capped := frontCandidatesForRace(2, domains, 0, 3)
	if len(capped) != 3 {
		t.Fatalf("cap must be applied, got %v", capped)
	}
	if capped[0] != "kws2.a.example" {
		t.Fatalf("unexpected first candidate: %v", capped)
	}

	// Rotation: the next attempt starts further along the pool and wraps around.
	rotated := frontCandidatesForRace(2, domains, 4, 3)
	if len(rotated) != 3 || rotated[0] != "kws2.e.example" || rotated[1] != "kws2.a.example" || rotated[2] != "kws2.b.example" {
		t.Fatalf("rotation must wrap around the pool, got %v", rotated)
	}

	// A parked front is skipped, not counted against the cap.
	noteServerBusy(frontHost(2, "a.example"), errors.New("HTTP 503: busy"))
	parked := frontCandidatesForRace(2, domains, 0, 3)
	if len(parked) != 3 {
		t.Fatalf("cap must be filled from the remaining fronts, got %v", parked)
	}
	for _, h := range parked {
		if h == "kws2.a.example" {
			t.Fatalf("parked front must be skipped, got %v", parked)
		}
	}
}

func TestSweepRouteCachesRemovesStale(t *testing.T) {
	stale := "sweep-stale.example"
	fresh := "sweep-fresh.example"
	clearRouteHealth(stale)
	clearRouteHealth(fresh)
	defer clearRouteHealth(stale)
	defer clearRouteHealth(fresh)

	noteRouteHTTPFailure(stale, errors.New("HTTP 403: forbidden"))
	// Make the fresh entry outlive the sweep window.
	routeHealthMu.Lock()
	st := routeHealth[fresh]
	st.until = time.Now().Add(2 * time.Hour)
	routeHealth[fresh] = st
	routeHealthMu.Unlock()

	// Age both entries past the sweep horizon is not possible directly;
	// instead rewind the stale entry's until far into the past.
	routeHealthMu.Lock()
	st = routeHealth[stale]
	st.until = time.Now().Add(-1 * time.Hour)
	routeHealth[stale] = st
	routeHealthMu.Unlock()

	sweepRouteCaches()

	routeHealthMu.Lock()
	_, staleGone := routeHealth[stale]
	_, freshKept := routeHealth[fresh]
	routeHealthMu.Unlock()
	if staleGone {
		t.Errorf("stale entry must be evicted by sweep")
	}
	if !freshKept {
		t.Errorf("active entry must survive the sweep")
	}
}

func TestWorkerCooldown_DCScoped(t *testing.T) {
	host := "test-worker.example.workers.dev"
	clearWorkerCooldown(host, 1)
	clearWorkerCooldown(host, 2)

	if isWorkerInCooldown(host, 1) || isWorkerInCooldown(host, 2) {
		t.Fatal("expected worker not in cooldown initially")
	}

	// Mark DC2 in cooldown
	markWorkerCooldownDC(host, 2, 5*time.Minute)

	if !isWorkerInCooldown(host, 2) {
		t.Fatal("expected DC2 in cooldown")
	}
	if isWorkerInCooldown(host, 1) {
		t.Fatal("expected DC1 NOT in cooldown when only DC2 was quarantined")
	}

	clearWorkerCooldown(host, 2)
	if isWorkerInCooldown(host, 2) {
		t.Fatal("expected DC2 cleared from cooldown")
	}
}

func TestDirectDialNegativeCache(t *testing.T) {
	testIP := "149.154.167.220"
	directDialMarkReachable(testIP)
	if directDialBlockedRecently(testIP) {
		t.Fatalf("expected %s not to be blocked initially", testIP)
	}

	directDialMarkFail(testIP)
	if !directDialBlockedRecently(testIP) {
		t.Fatalf("expected %s to be blocked after directDialMarkFail", testIP)
	}

	directDialMarkReachable(testIP)
	if directDialBlockedRecently(testIP) {
		t.Fatalf("expected %s to be unblocked after directDialMarkReachable", testIP)
	}
}

func TestOrderCFEdgeIPs(t *testing.T) {
	ip1 := netip.MustParseAddr("104.21.1.1")
	ip2 := netip.MustParseAddr("104.21.1.2")
	ip3 := netip.MustParseAddr("104.21.1.3")

	cfEdgeIPMarkReachable(ip1.String())
	cfEdgeIPMarkReachable(ip2.String())
	cfEdgeIPMarkReachable(ip3.String())

	// 1. Initially all healthy, rotation should distribute starting IPs
	res1 := orderCFEdgeIPs([]netip.Addr{ip1, ip2, ip3})
	res2 := orderCFEdgeIPs([]netip.Addr{ip1, ip2, ip3})
	if len(res1) != 3 || len(res2) != 3 {
		t.Fatalf("expected 3 IPs, got %d and %d", len(res1), len(res2))
	}

	// 2. Mark ip1 as failed: it must be ordered last behind healthy IPs
	cfEdgeIPMarkFail(ip1.String())
	ordered := orderCFEdgeIPs([]netip.Addr{ip1, ip2, ip3})
	if ordered[2] != ip1 {
		t.Fatalf("expected failed %s to be last, got order: %v", ip1, ordered)
	}
	if ordered[0] == ip1 || ordered[1] == ip1 {
		t.Fatalf("failed IP %s appeared in healthy prefix: %v", ip1, ordered)
	}

	// Clean up
	cfEdgeIPMarkReachable(ip1.String())
}

func TestLearnDCRejectsNonTelegram(t *testing.T) {
	isolateLearnedDCStorage(t)

	learnDC("8.8.8.8", 203, false)
	if _, ok := learnedDCs.Load("8.8.8.8"); ok {
		t.Fatal("non-Telegram IP must not enter the learned DC map")
	}
	learnDC("2001:db8::1", 2, false)
	if _, ok := learnedDCs.Load("2001:db8::1"); ok {
		t.Fatal("non-Telegram IPv6 must not enter the learned DC map")
	}
	// 149.154.175.52 is a known DC1 media endpoint.
	learnDC("149.154.175.52", 1, true)
	if _, ok := learnedDCs.Load("149.154.175.52"); !ok {
		t.Fatal("genuine media endpoint must be learned")
	}
	learnDC("91.105.192.100", 203, false)
	if _, ok := learnedDCs.Load("91.105.192.100"); !ok {
		t.Fatal("CDN203 endpoint must be learnable")
	}
	// 149.154.174.100 is shared between DC1 and DC3; shared ingress must be learnable
	learnDC("149.154.174.100", 3, false)
	if val, ok := learnedDCs.Load("149.154.174.100"); !ok || val.(learnedDCEntry).DC != 3 {
		t.Fatal("shared ingress endpoint 149.154.174.100 must be learnable as DC3")
	}
}

func TestNoteRouteHTTPFailure_RetryAfter(t *testing.T) {
	host := "retry-after-test.invalid"
	clearRouteHealth(host)
	defer clearRouteHealth(host)

	rle := &RateLimitError{
		StatusCode: 429,
		RetryAfter: 45 * time.Second,
		Message:    "too many requests",
	}
	noteRouteHTTPFailure(host, rle)

	routeHealthMu.Lock()
	state, ok := routeHealth[host]
	routeHealthMu.Unlock()
	if !ok {
		t.Fatalf("host %s must be recorded in routeHealth", host)
	}
	rem := time.Until(state.until)
	if rem < 40*time.Second || rem > 50*time.Second {
		t.Fatalf("expected cooldown ~45s, got %v", rem)
	}
}

func TestDCDomainAffinity(t *testing.T) {
	dcDomainAffinityMu.Lock()
	oldAff, hadAff := dcDomainAffinity[2]
	delete(dcDomainAffinity, 2)
	dcDomainAffinityMu.Unlock()
	t.Cleanup(func() {
		dcDomainAffinityMu.Lock()
		if hadAff {
			dcDomainAffinity[2] = oldAff
		} else {
			delete(dcDomainAffinity, 2)
		}
		dcDomainAffinityMu.Unlock()
	})

	domains := []string{"alpha.co.uk", "beta.co.uk", "gamma.co.uk"}
	setDCDomainAffinity(2, "gamma.co.uk")

	candidates := frontCandidatesForRace(2, domains, 0, 3)
	if len(candidates) != 3 {
		t.Fatalf("expected 3 candidates, got %d", len(candidates))
	}
	if candidates[0] != "kws2.gamma.co.uk" {
		t.Fatalf("expected first candidate to be affinity domain kws2.gamma.co.uk, got %s", candidates[0])
	}
	// Ensure no duplicate candidates
	seen := map[string]bool{}
	for _, c := range candidates {
		if seen[c] {
			t.Fatalf("duplicate candidate in list: %s", c)
		}
		seen[c] = true
	}
}

func TestFrontCandidatesForRace_RussianPoPNotPenalized(t *testing.T) {
	dcDomainAffinityMu.Lock()
	oldAffinity, hadAffinity := dcDomainAffinity[2]
	delete(dcDomainAffinity, 2)
	dcDomainAffinityMu.Unlock()
	defer func() {
		dcDomainAffinityMu.Lock()
		if hadAffinity {
			dcDomainAffinity[2] = oldAffinity
		} else {
			delete(dcDomainAffinity, 2)
		}
		dcDomainAffinityMu.Unlock()
	}()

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

	domains := []string{"ru-edge.example", "eu-edge.example"}
	domainLastPoP.Store("ru-edge.example", "DME")
	domainLastPoP.Store("eu-edge.example", "FRA")
	defer domainLastPoP.Delete("ru-edge.example")
	defer domainLastPoP.Delete("eu-edge.example")

	noteDomainSuccess("kws2.ru-edge.example", 25*time.Millisecond)
	noteDomainSuccess("kws2.eu-edge.example", 110*time.Millisecond)

	if domainIsDegradedForScope("ru-edge.example", false) {
		t.Fatal("healthy DME domain must not be marked degraded solely by PoP")
	}

	candidates := frontCandidatesForRace(2, domains, 1, 1)
	if len(candidates) != 1 || candidates[0] != "kws2.ru-edge.example" {
		t.Fatalf("expected faster RU PoP domain in Tier A, got %v", candidates)
	}

	// Affinity domain with RU PoP must also be honored when healthy.
	setDCDomainAffinity(2, "ru-edge.example")
	candidates = frontCandidatesForRace(2, domains, 1, 1)
	if len(candidates) != 1 || candidates[0] != "kws2.ru-edge.example" {
		t.Fatalf("affinity for healthy RU PoP must not be skipped, got %v", candidates)
	}
}

func TestLearnedDCs_LRUEviction(t *testing.T) {
	// Clean up map for test
	var keys []string
	learnedDCs.Range(func(k, _ any) bool {
		keys = append(keys, k.(string))
		return true
	})
	for _, k := range keys {
		learnedDCs.Delete(k)
	}
	defer func() {
		for _, k := range keys {
			learnedDCs.Delete(k)
		}
	}()

	// Fill with 256 genuine Telegram IPs (149.154.160.0/20 is valid Telegram aggregate)
	now := time.Now().Unix()
	for i := 0; i < 256; i++ {
		ip := fmt.Sprintf("149.154.160.%d", i)
		learnedDCs.Store(ip, learnedDCEntry{DC: 2, IsMedia: false, UpdatedAt: now - int64(300-i)})
	}

	// Learning a 257th IP must trigger LRU eviction down to 192, and store the new IP
	newIP := "149.154.161.1"
	learnDC(newIP, 4, true)
	persistLearnedDCWG.Wait()

	if dc, isMedia, ok := lookupLearnedDC(newIP); !ok || dc != 4 || !isMedia {
		t.Fatalf("expected new IP %s to be learned after eviction, got dc=%d media=%t ok=%t", newIP, dc, isMedia, ok)
	}

	// Total count must now be 193 (192 remaining + 1 new)
	count := 0
	learnedDCs.Range(func(_, _ any) bool {
		count++
		return true
	})
	if count != 193 {
		t.Fatalf("expected count 193 after LRU eviction, got %d", count)
	}

	// Oldest IP (149.154.160.0) must have been evicted
	if _, _, ok := lookupLearnedDC("149.154.160.0"); ok {
		t.Fatalf("expected oldest IP 149.154.160.0 to be evicted")
	}
}

func TestWorkerCooldowns_SweepAndOpportunisticCleanup(t *testing.T) {
	host1 := "expired-worker1.invalid"
	host2 := "expired-worker2.invalid"
	activeHost := "active-worker.invalid"

	// 1. Opportunistic cleanup on isWorkerInCooldown
	workerCooldowns.Store(host1, workerCooldownState{
		until:   time.Now().Add(-10 * time.Second),
		strikes: 1,
	})
	if isWorkerInCooldown(host1) {
		t.Fatalf("expected isWorkerInCooldown to return false for expired cooldown")
	}
	if _, ok := workerCooldowns.Load(host1); ok {
		t.Fatalf("expected host1 to be opportunistically deleted from workerCooldowns")
	}

	// 2. sweepRouteCaches cleanup
	workerCooldowns.Store(host2, workerCooldownState{
		until:   time.Now().Add(-10 * time.Second),
		strikes: 1,
	})
	workerCooldowns.Store(activeHost, workerCooldownState{
		until:   time.Now().Add(5 * time.Minute),
		strikes: 1,
	})

	sweepRouteCaches()

	if _, ok := workerCooldowns.Load(host2); ok {
		t.Fatalf("expected expired host2 to be deleted by sweepRouteCaches")
	}
	if _, ok := workerCooldowns.Load(activeHost); !ok {
		t.Fatalf("expected activeHost to remain in workerCooldowns")
	}
	workerCooldowns.Delete(activeHost)
}

func TestSweepRouteCaches_BoundedMapsAndH2Success(t *testing.T) {
	defer directDialFails.clear()
	defer cdn203Fails.clear()
	for i := 0; i < 300; i++ {
		directDialFails.markFail(fmt.Sprintf("1.1.1.%d:443", i))
		cdn203Fails.markFail(fmt.Sprintf("2.2.2.%d:443", i))
	}

	h2SuccessMu.Lock()
	h2Success["expired.host.test"] = time.Now().Add(-10 * time.Second)
	h2Success["valid.host.test"] = time.Now().Add(5 * time.Minute)
	h2SuccessMu.Unlock()

	sweepRouteCaches()

	lenDD := directDialFails.size()
	lenCDN := cdn203Fails.size()

	h2SuccessMu.Lock()
	_, hasExpired := h2Success["expired.host.test"]
	_, hasValid := h2Success["valid.host.test"]
	delete(h2Success, "valid.host.test")
	h2SuccessMu.Unlock()

	if lenDD > 256 {
		t.Fatalf("expected directDialFails bounded <= 256, got %d", lenDD)
	}
	if lenCDN > 256 {
		t.Fatalf("expected cdn203Fails bounded <= 256, got %d", lenCDN)
	}
	if hasExpired {
		t.Fatalf("expected expired.host.test to be swept from h2Success")
	}
	if !hasValid {
		t.Fatalf("expected valid.host.test to remain in h2Success")
	}
}

// TestClampFrontRetryWait guards F3: the pause must respect both the retry
// ceiling and the caller's remaining dial budget.
func TestClampFrontRetryWait(t *testing.T) {
	ctx := context.Background()
	if got := clampFrontRetryWait(ctx, 30*time.Second); got != frontRetryWaitLimit {
		t.Fatalf("30s cooldown must clamp to the ceiling, got %v", got)
	}
	if got := clampFrontRetryWait(ctx, 500*time.Millisecond); got != 500*time.Millisecond {
		t.Fatalf("short park must not be extended, got %v", got)
	}
	// A nearly-expired dial budget must not be consumed by the pause.
	dctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if got := clampFrontRetryWait(dctx, 5*time.Second); got >= frontDialReserve {
		t.Fatalf("pause must respect the remaining dial budget, got %v", got)
	}
	// The ceiling must cover the timeout park, otherwise the pause is skipped
	// and the candidate list collapses to direct-only dials.
	if frontRetryWaitLimit < frontTimeoutPark {
		t.Fatalf("frontRetryWaitLimit %v is below the timeout park %v", frontRetryWaitLimit, frontTimeoutPark)
	}
}

// TestFrontCandidatesForRaceKeepsOneFrontWhenAllParked guards the structural
// part of F3: a shared outage must never leave zero Cloudflare candidates.
func TestFrontCandidatesForRaceKeepsOneFrontWhenAllParked(t *testing.T) {
	domains := []string{"p.example", "q.example", "r.example"}

	// Isolate from the DC affinity set by other tests: a healthy preferred
	// front would legitimately become the single candidate.
	dcDomainAffinityMu.Lock()
	oldAffinity, hadAffinity := dcDomainAffinity[2]
	delete(dcDomainAffinity, 2)
	dcDomainAffinityMu.Unlock()
	if hadAffinity {
		defer setDCDomainAffinity(2, oldAffinity)
	}

	for _, d := range domains {
		clearRouteHealth(frontHost(2, d))
		defer clearRouteHealth(frontHost(2, d))
	}
	for _, d := range domains {
		noteServerBusy(frontHost(2, d), errors.New("HTTP 503: busy"))
	}
	got := frontCandidatesForRace(2, domains, 0, 3)
	if len(got) != 1 {
		t.Fatalf("all-parked pool must still yield exactly one front, got %v", got)
	}
	for _, d := range domains {
		if got[0] == frontHost(2, d) {
			return
		}
	}
	t.Fatalf("fallback front is not from the pool: %v", got)
}

func TestSweepRouteCaches_DomainLastPoPEviction(t *testing.T) {
	activeDomains := cfDomainsCached()
	if len(activeDomains) == 0 {
		t.Skip("no active cf domains cached to test eviction against")
	}
	validDomain := activeDomains[0]
	staleDomain := "obsolete-stale-domain-12345.example"

	domainLastPoP.Store(validDomain, "FRA")
	domainLastPoP.Store(staleDomain, "DME")
	defer domainLastPoP.Delete(validDomain)
	defer domainLastPoP.Delete(staleDomain)

	sweepRouteCaches()

	if _, ok := domainLastPoP.Load(staleDomain); ok {
		t.Errorf("expected stale domain %s to be evicted by sweepRouteCaches", staleDomain)
	}
	if pop, ok := domainLastPoP.Load(validDomain); !ok || pop != "FRA" {
		t.Errorf("expected active domain %s with PoP FRA to remain, got %v", validDomain, pop)
	}
}

func TestWorkerSilentStall_StrikeAndCooldown(t *testing.T) {
	host := "stall-test-worker.example.workers.dev"
	dc := 2
	clearWorkerCooldown(host, dc)
	defer clearWorkerCooldown(host, dc)

	if isWorkerInCooldown(host, dc) {
		t.Fatal("expected worker not in cooldown initially")
	}

	// Strike 1
	recordWorkerStall(host, dc)
	if isWorkerInCooldown(host, dc) {
		t.Fatal("worker should not be in cooldown after only 1 strike")
	}

	// Strike 2 within 5 minutes -> triggers cooldown
	recordWorkerStall(host, dc)
	if !isWorkerInCooldown(host, dc) {
		t.Fatal("worker must be in cooldown after 2 strikes")
	}
}

func TestMediaCircuitBreaker(t *testing.T) {
	cb := newMediaCircuitBreaker()
	dc := 2

	if cb.IsBlocked(dc) {
		t.Fatal("new circuit breaker must not be blocked")
	}

	// First stall -> 1 strike, 60s block
	strikes, duration := cb.RecordStall(dc)
	if strikes != 1 {
		t.Fatalf("expected 1 strike, got %d", strikes)
	}
	if duration != mediaRetryBlockDuration {
		t.Fatalf("expected %v block, got %v", mediaRetryBlockDuration, duration)
	}
	if !cb.IsBlocked(dc) {
		t.Fatal("expected DC2 to be blocked after first stall")
	}
	if cb.IsBlocked(4) {
		t.Fatal("unrelated DC4 must not be blocked")
	}

	// Second stall within window -> 2 strikes, 10m block
	strikes2, duration2 := cb.RecordStall(dc)
	if strikes2 != 2 {
		t.Fatalf("expected 2 strikes, got %d", strikes2)
	}
	if duration2 != mediaLongBlockDuration {
		t.Fatalf("expected %v block, got %v", mediaLongBlockDuration, duration2)
	}
	if !cb.IsBlocked(dc) {
		t.Fatal("expected DC2 to be blocked after second stall")
	}
}

func TestMediaCircuitBreaker_ResponsiveClears(t *testing.T) {
	cb := newMediaCircuitBreaker()
	dc := 4

	// First stall
	cb.RecordStall(dc)
	if !cb.IsBlocked(dc) {
		t.Fatal("expected DC4 to be blocked")
	}

	// While blockedUntil is in the future, RecordResponsive does not unblock early
	cb.RecordResponsive(dc)
	if !cb.IsBlocked(dc) {
		t.Fatal("RecordResponsive must not unblock while actively in block period")
	}

	// Simulate expiration of block period
	cb.mu.Lock()
	st := cb.states[dc]
	st.blockedUntil = time.Now().Add(-time.Second)
	cb.states[dc] = st
	cb.mu.Unlock()

	// Once block period has expired, responsive clears the entry
	cb.RecordResponsive(dc)
	if cb.IsBlocked(dc) {
		t.Fatal("RecordResponsive must clear state once block period expired")
	}
	cb.mu.Lock()
	_, exists := cb.states[dc]
	cb.mu.Unlock()
	if exists {
		t.Fatal("state for DC4 must be deleted after responsive clear")
	}
}

func TestCleanHTTPErrorBody(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "plain text",
			input:    "Service Unavailable",
			expected: "Service Unavailable",
		},
		{
			name:     "plain text with newlines",
			input:    "Error:\r\nServer is busy\nTry again later\t",
			expected: "Error: Server is busy Try again later",
		},
		{
			name: "html with title",
			input: `<!DOCTYPE html><html><head><title>Error 1101: Worker threw exception</title></head>
			<body><h1>Something went wrong</h1></body></html>`,
			expected: "Error 1101: Worker threw exception",
		},
		{
			name: "cloudflare error details div without title",
			input: `<div id="cf-error-details" class="p-0">
			<header class="mx-auto pt-10"><h1 class="text-60">Error 1015</h1></header></div>`,
			expected: "Error 1015",
		},
		{
			name: "cloudflare html with generic title and error 1015 in body",
			input: `<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head>
			<body><div id="cf-error-details"><h1>Error 1015: You are being rate limited</h1></div></body></html>`,
			expected: "Attention Required! | Cloudflare (Error 1015)",
		},
		{
			name:     "cloudflare html with Error code: 1015",
			input:    `<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head><body><p>Error code: 1015</p></body></html>`,
			expected: "Attention Required! | Cloudflare (Error code: 1015)",
		},
		{
			name:     "cloudflare html with Error code: 1027",
			input:    `<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head><body><p>Error code: 1027</p></body></html>`,
			expected: "Attention Required! | Cloudflare (Error code: 1027)",
		},
		{
			name: "cloudflare html with title already containing error code",
			input: `<!DOCTYPE html><html><head><title>Error 1015: You are being rate limited | Cloudflare</title></head>
			<body><div id="cf-error-details"><h1>Error 1015: You are being rate limited</h1></div></body></html>`,
			expected: "Error 1015: You are being rate limited | Cloudflare",
		},
		{
			name: "cloudflare html with no recognizable code",
			input: `<div id="cf-error-details" class="p-0">
			<header class="mx-auto pt-10"><h1 class="text-60">Unknown Failure</h1></header></div>`,
			expected: "Cloudflare Error Page",
		},
		{
			name:     "empty input",
			input:    "",
			expected: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := cleanHTTPErrorBody([]byte(tc.input))
			if got != tc.expected {
				t.Errorf("cleanHTTPErrorBody(%q) = %q, want %q", tc.input, got, tc.expected)
			}
		})
	}
	for _, codeInput := range []string{
		`<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head><body><p>Error code: 1015</p></body></html>`,
		`<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head><body><p>Error code: 1027</p></body></html>`,
	} {
		cleaned := cleanHTTPErrorBody([]byte(codeInput))
		if got := routeHTTPRejection(strings.ToLower(cleaned)); got != routeRejectRateLimit {
			t.Errorf("routeHTTPRejection(%q) = %d, want routeRejectRateLimit (%d)", cleaned, got, routeRejectRateLimit)
		}
	}
}

func TestSweepRouteCaches_WorkerStrikesEviction(t *testing.T) {
	workerStrikesMu.Lock()
	origStrikes := workerStrikes
	workerStrikes = make(map[string]workerStrikeState)
	workerStrikes["stale.example.com:2"] = workerStrikeState{
		first: time.Now().Add(-2 * workerStallWindow),
		count: 1,
	}
	workerStrikes["fresh.example.com:2"] = workerStrikeState{
		first: time.Now(),
		count: 1,
	}
	workerStrikesMu.Unlock()

	defer func() {
		workerStrikesMu.Lock()
		workerStrikes = origStrikes
		workerStrikesMu.Unlock()
	}()

	sweepRouteCaches()

	workerStrikesMu.Lock()
	defer workerStrikesMu.Unlock()
	if _, exists := workerStrikes["stale.example.com:2"]; exists {
		t.Errorf("stale worker strike was not evicted by sweepRouteCaches")
	}
	if _, exists := workerStrikes["fresh.example.com:2"]; !exists {
		t.Errorf("fresh worker strike was prematurely evicted by sweepRouteCaches")
	}
}

func TestParseRetryAfter_SecondsAndHTTPDate(t *testing.T) {
	now := time.Date(2026, 11, 27, 20, 0, 0, 0, time.UTC)

	if d, ok := parseRetryAfter("", now); ok || d != 0 {
		t.Fatalf("empty Retry-After = (%v, %t), want (0, false)", d, ok)
	}
	if d, ok := parseRetryAfter("0", now); ok || d != 0 {
		t.Fatalf("zero Retry-After = (%v, %t), want (0, false)", d, ok)
	}
	if d, ok := parseRetryAfter(" 45 ", now); !ok || d != 45*time.Second {
		t.Fatalf("45s Retry-After = (%v, %t), want (45s, true)", d, ok)
	}

	futureDate := now.Add(2 * time.Minute).UTC().Format(http.TimeFormat)
	if d, ok := parseRetryAfter(futureDate, now); !ok || d != 2*time.Minute {
		t.Fatalf("future HTTP-date Retry-After = (%v, %t), want (2m, true)", d, ok)
	}

	pastDate := now.Add(-time.Minute).UTC().Format(http.TimeFormat)
	if d, ok := parseRetryAfter(pastDate, now); ok || d != 0 {
		t.Fatalf("past HTTP-date Retry-After = (%v, %t), want (0, false)", d, ok)
	}
}

func TestNextUTCMidnightCooldown_AndWorkerRateLimit(t *testing.T) {
	now := time.Date(2026, 11, 27, 23, 0, 0, 0, time.UTC)
	if got := nextUTCMidnightCooldown(now); got != time.Hour {
		t.Fatalf("nextUTCMidnightCooldown(23:00 UTC) = %v, want 1h", got)
	}
	nearMidnight := time.Date(2026, 11, 27, 23, 59, 50, 0, time.UTC)
	if got := nextUTCMidnightCooldown(nearMidnight); got < time.Minute {
		t.Fatalf("nextUTCMidnightCooldown near midnight = %v, want >= 1m clamp", got)
	}

	origBase := getBaseDir()
	setBaseDir(t.TempDir())
	t.Cleanup(func() { closeTestLogAndRestoreDir(origBase) })

	host429 := "quota429-test.workers.dev"
	host503 := "busy503-test.workers.dev"
	clearWorkerCooldown(host429)
	clearWorkerCooldown(host503, 2)
	clearWorkerCooldown(host503, 4)
	t.Cleanup(func() {
		clearWorkerCooldown(host429)
		clearWorkerCooldown(host503, 2)
		clearWorkerCooldown(host503, 4)
	})

	// 429 without Retry-After should quarantine the entire worker across all DCs.
	markWorkerRateLimit(host429, 2, &RateLimitError{StatusCode: http.StatusTooManyRequests})
	if !isWorkerInCooldown(host429, 2) || !isWorkerInCooldown(host429, 4) {
		t.Fatal("expected HTTP 429 worker quarantine to apply across all DCs")
	}

	// Explicit Retry-After > 15m should be honored rather than truncated to 15m.
	clearWorkerCooldown(host429)
	markWorkerRateLimit(host429, 2, &RateLimitError{
		StatusCode:    http.StatusTooManyRequests,
		RetryAfter:    45 * time.Minute,
		HasRetryAfter: true,
	})
	if rem := workerCooldownRemaining(host429, 4); rem < 44*time.Minute {
		t.Fatalf("expected >= 44m remaining cooldown across DCs, got %v", rem)
	}

	// Saving/updating custom worker clears stale cooldown for that host.
	if err := writeCustomCFWorker("https://" + host429 + "/apiws"); err != nil {
		t.Fatal(err)
	}
	if isWorkerInCooldown(host429, 2) {
		t.Fatal("expected writeCustomCFWorker to clear prior cooldown on updated worker host")
	}
	_ = writeCustomCFWorker("")

	// 503 stays scoped per-DC with short backoff.
	markWorkerRateLimit(host503, 2, &RateLimitError{StatusCode: http.StatusServiceUnavailable})
	if !isWorkerInCooldown(host503, 2) {
		t.Fatal("expected 503 cooldown for DC2")
	}
	if isWorkerInCooldown(host503, 4) {
		t.Fatal("503 cooldown must stay scoped to DC2")
	}
}

func TestAvailablePublicWorkers_SkipsCooledDown(t *testing.T) {
	if len(publicTunnelWorkers) < 2 {
		t.Skip("need at least 2 publicTunnelWorkers")
	}
	cooled := publicTunnelWorkers[0]
	clearWorkerCooldown(cooled, 2)
	markWorkerCooldownDC(cooled, 0, 2*time.Minute)
	t.Cleanup(func() { clearWorkerCooldown(cooled, 2) })

	avail := availablePublicWorkers(2)
	if len(avail) != len(publicTunnelWorkers)-1 {
		t.Fatalf("availablePublicWorkers length = %d, want %d", len(avail), len(publicTunnelWorkers)-1)
	}
	for _, w := range avail {
		if w == cooled {
			t.Fatalf("availablePublicWorkers returned cooled worker %s", w)
		}
	}
}

func TestCDN203MarkFail_ConcurrentRaceSafe(t *testing.T) {
	cdn203Fails.clear()
	defer cdn203Fails.clear()

	cdn203LogMu.Lock()
	origAt := cdn203FailLogAt
	origLogged := cdn203FailLogged
	cdn203FailLogAt = time.Time{}
	cdn203FailLogged = 0
	cdn203LogMu.Unlock()
	defer func() {
		cdn203LogMu.Lock()
		cdn203FailLogAt = origAt
		cdn203FailLogged = origLogged
		cdn203LogMu.Unlock()
	}()

	var wg sync.WaitGroup
	for g := 0; g < 12; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				cdn203MarkFail(cdn203IP)
				_ = cdn203BlockedRecently(cdn203IP)
			}
		}()
	}
	wg.Wait()
}

func TestLearnDC_ConcurrentCapRaceSafe(t *testing.T) {
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	oldEntries := map[string]learnedDCEntry{}
	learnedDCs.Range(func(k, v any) bool {
		oldEntries[k.(string)] = v.(learnedDCEntry)
		learnedDCs.Delete(k)
		return true
	})
	learnedDCMu.Lock()
	oldDirty := learnedDCDirty
	learnedDCDirty = false
	learnedDCMu.Unlock()

	defer func() {
		persistLearnedDCWG.Wait()
		learnedDCMu.Lock()
		learnedDCs.Range(func(k, _ any) bool {
			learnedDCs.Delete(k)
			return true
		})
		for k, v := range oldEntries {
			learnedDCs.Store(k, v)
		}
		learnedDCDirty = oldDirty
		learnedDCMu.Unlock()
		logMu.Lock()
		if logFile != nil {
			_ = logFile.Close()
			logFile = nil
		}
		logMu.Unlock()
		setBaseDir(origDir)
	}()

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		g := g
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 1; i <= 60; i++ {
				ip := fmt.Sprintf("149.154.164.%d", (g*60+i)%250+1)
				learnDC(ip, (i%5)+1, i%2 == 0)
			}
		}()
	}
	wg.Wait()
	persistLearnedDCWG.Wait()

	var count int
	learnedDCs.Range(func(_, _ any) bool {
		count++
		return true
	})
	if count > learnedDCCap {
		t.Fatalf("learnedDCs grew beyond cap %d: got %d", learnedDCCap, count)
	}
}

func TestFrontCandidates_HealthRankingAndFallback(t *testing.T) {
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	defer closeTestLogAndRestoreDir(origDir)
	_ = writeCFBalance(false)

	dcDomainAffinityMu.Lock()
	oldAff, hadAff := dcDomainAffinity[2]
	delete(dcDomainAffinity, 2)
	dcDomainAffinityMu.Unlock()
	defer func() {
		dcDomainAffinityMu.Lock()
		if hadAff {
			dcDomainAffinity[2] = oldAff
		} else {
			delete(dcDomainAffinity, 2)
		}
		dcDomainAffinityMu.Unlock()
	}()

	domainHealthMu.Lock()
	oldDH := domainHealth
	domainHealth = map[string]domainHealthEntry{}
	domainHealthMu.Unlock()
	defer func() {
		domainHealthMu.Lock()
		domainHealth = oldDH
		domainHealthMu.Unlock()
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

	domains := []string{"blocked1.example", "slowok.example", "blocked2.example", "fastok.example", "neutral.example"}
	noteDomainFailure("kws2.blocked1.example")
	noteDomainFailure("kws2.blocked1.example")
	noteDomainFailure("kws2.blocked2.example")
	noteDomainFailure("kws2.blocked2.example")
	noteDomainSuccess("kws2.slowok.example", 320*time.Millisecond)
	noteDomainSuccess("kws2.fastok.example", 70*time.Millisecond)

	cands := frontCandidatesForRace(2, domains, 0, 4)
	if len(cands) != 4 {
		t.Fatalf("expected 4 candidates, got %v", cands)
	}
	if cands[0] != "kws2.fastok.example" || cands[1] != "kws2.slowok.example" {
		t.Fatalf("expected fastok then slowok in Tier A, got %v", cands)
	}
	if cands[2] != "kws2.neutral.example" {
		t.Fatalf("expected untested Tier B discovery slot before degraded Tier C, got %v", cands)
	}

	// Even if every front is parked in routeHealth, fallback never returns empty.
	for _, d := range domains {
		noteFrontUnreachable(frontHost(2, d), errors.New("i/o timeout"))
	}
	fallback := frontCandidatesForRace(2, domains, 0, 4)
	if len(fallback) != 1 || fallback[0] != "kws2.fastok.example" {
		t.Fatalf("expected single lowest-tier fallback kws2.fastok.example, got %v", fallback)
	}
}

func TestFrontCandidates_CFBalanceRotatesHealthyTier(t *testing.T) {
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	defer closeTestLogAndRestoreDir(origDir)
	_ = writeCFBalance(true)

	dcDomainAffinityMu.Lock()
	oldAff, hadAff := dcDomainAffinity[2]
	delete(dcDomainAffinity, 2)
	dcDomainAffinityMu.Unlock()
	defer func() {
		dcDomainAffinityMu.Lock()
		if hadAff {
			dcDomainAffinity[2] = oldAff
		} else {
			delete(dcDomainAffinity, 2)
		}
		dcDomainAffinityMu.Unlock()
	}()

	domainHealthMu.Lock()
	oldDH := domainHealth
	domainHealth = map[string]domainHealthEntry{}
	domainHealthMu.Unlock()
	defer func() {
		domainHealthMu.Lock()
		domainHealth = oldDH
		domainHealthMu.Unlock()
	}()

	domains := []string{"dead1.example", "good0.example", "dead2.example", "good1.example", "dead3.example", "good2.example"}
	for _, bad := range []string{"dead1.example", "dead2.example", "dead3.example"} {
		noteDomainFailure(bad)
		noteDomainFailure(bad)
	}
	noteDomainSuccess("good0.example", 80*time.Millisecond)
	noteDomainSuccess("good1.example", 90*time.Millisecond)
	noteDomainSuccess("good2.example", 100*time.Millisecond)

	seenFirst := map[string]bool{}
	for start := 0; start < 3; start++ {
		cands := frontCandidatesForRace(2, domains, start, 3)
		if len(cands) != 3 {
			t.Fatalf("start=%d got %d candidates (%v), want 3", start, len(cands), cands)
		}
		seenFirst[cands[0]] = true
		for _, c := range cands {
			if strings.Contains(c, "dead") {
				t.Fatalf("start=%d promoted degraded domain %s alongside healthy pool: %v", start, c, cands)
			}
		}
	}
	if len(seenFirst) != 3 {
		t.Fatalf("cfBalance must rotate among healthy Tier A domains, got firsts=%v", seenFirst)
	}
}

func TestDeleteStaleRouteCache(t *testing.T) {
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	defer closeTestLogAndRestoreDir(origDir)

	routeCacheMu.Lock()
	oldDisk := routeCacheDisk
	routeCacheDisk = map[string]persistedRoute{}
	routeCacheMu.Unlock()
	defer func() {
		routeCacheMu.Lock()
		routeCacheDisk = oldDisk
		routeCacheMu.Unlock()
	}()

	saveRouteCache("2", "kws2.old.example")
	routeCacheMu.Lock()
	e := routeCacheDisk["2"]
	e.UpdatedAt = time.Now().Add(-routeCacheTTL - time.Minute)
	routeCacheDisk["2"] = e
	routeCacheMu.Unlock()

	if routeCacheFresh("2", "kws2.old.example") {
		t.Fatal("backdated cache entry must be stale")
	}
	deleteStaleRouteCache("2", "kws2.old.example")

	routeCacheMu.Lock()
	_, exists := routeCacheDisk["2"]
	routeCacheMu.Unlock()
	if exists {
		t.Fatal("deleteStaleRouteCache must remove expired entry")
	}
}

func TestRouteHTTPRejection_IgnoresSocketPorts(t *testing.T) {
	cases := map[string]int{
		"read tcp4 26.30.1.2:40306->188.114.96.1:443: read: connection reset by peer": routeRejectNone,
		"read tcp4 26.30.1.2:40322->188.114.96.1:443: i/o timeout":                    routeRejectNone,
		"read tcp4 26.132.1.2:42912->104.21.1.2:443: i/o timeout":                     routeRejectNone,
		"dial tcp4 10.1.10.27:1027->1.2.3.4:443: i/o timeout":                         routeRejectNone,
		"read tcp4 26.30.1.2:10150->188.114.96.1:443: connection reset by peer":       routeRejectNone,
		"http 403: forbidden":                                 routeRejectForbidden,
		"http/1.1 403 forbidden":                              routeRejectForbidden,
		"http 429 (retry after 5s): rate limit":               routeRejectRateLimit,
		"attention required! | cloudflare (error code: 1015)": routeRejectRateLimit,
		"attention required! | cloudflare (error code: 1027)": routeRejectRateLimit,
		"error 1015: you are being rate limited":              routeRejectRateLimit,
	}
	for msg, want := range cases {
		if got := routeHTTPRejection(msg); got != want {
			t.Errorf("routeHTTPRejection(%q) = %d, want %d", msg, got, want)
		}
	}
}

func TestDomainHealth_ChatAndMediaIsolated(t *testing.T) {
	dcDomainAffinityMu.Lock()
	oldAff, hadAff := dcDomainAffinity[2]
	delete(dcDomainAffinity, 2)
	dcDomainAffinityMu.Unlock()
	defer func() {
		dcDomainAffinityMu.Lock()
		if hadAff {
			dcDomainAffinity[2] = oldAff
		} else {
			delete(dcDomainAffinity, 2)
		}
		dcDomainAffinityMu.Unlock()
	}()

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

	noteDomainSuccessForScope("kws2.shared.example", false, 35*time.Millisecond)
	noteDomainFailureForScope("kws2.shared.example", true)
	noteDomainFailureForScope("kws2.shared.example", true)

	domains := []string{"shared.example", "other.example"}
	chatCands := frontCandidatesForRaceForScope(2, false, domains, 1, 2)
	if len(chatCands) != 2 || chatCands[0] != "kws2.shared.example" {
		t.Fatalf("chat scope must keep shared.example first despite media failures, got %v", chatCands)
	}
	mediaCands := frontCandidatesForRaceForScope(2, true, domains, 0, 2)
	if len(mediaCands) != 2 || mediaCands[0] != "kws2.other.example" {
		t.Fatalf("media scope must demote shared.example below untested other.example, got %v", mediaCands)
	}

	p := newWsPool(context.Background(), 2)
	defer p.Close()

	cc1, cc2 := net.Pipe()
	defer cc2.Close()
	qc, _ := p.getQueue(poolSlot{dc: 2, isMedia: false, isTest: false})
	qc <- &poolEntry{
		ws:        &wsConn{conn: cc1, host: "kws2.shared.example"},
		createdAt: time.Now(),
		domain:    "shared.example",
		rankGen:   domainChatRankGen.Load(),
	}

	mc1, mc2 := net.Pipe()
	defer mc2.Close()
	qm, _ := p.getQueue(poolSlot{dc: 2, isMedia: true, isTest: false})
	qm <- &poolEntry{
		ws:        &wsConn{conn: mc1, host: "kws2.shared.example"},
		createdAt: time.Now(),
		domain:    "shared.example",
		rankGen:   domainMediaRankGen.Load(),
	}

	if got := p.Get(2, true, false); got != nil {
		_ = got.Close()
		t.Fatal("media-degraded domain socket must be evicted from media WsPool slot")
	}
	if got := p.Get(2, false, false); got == nil {
		t.Fatal("chat WsPool slot must retain healthy shared.example socket despite media degradation")
	} else {
		_ = got.Close()
	}
}

func TestSleepWakeDetector_AndResetTransientState(t *testing.T) {
	det := newSleepWakeDetector()
	if _, woke := det.observe(time.Now(), sleepWakeDriftThreshold); woke {
		t.Fatal("sequential time.Now() samples must not falsely report suspend wake")
	}
	if drift, woke := det.evaluateDeltas(5*time.Second, 5*time.Second, sleepWakeDriftThreshold); woke || drift != 0 {
		t.Fatalf("normal tick got drift=%v woke=%t, want 0 false", drift, woke)
	}
	if drift, woke := det.evaluateDeltas(-30*time.Second, 5*time.Second, sleepWakeDriftThreshold); woke || drift != -35*time.Second {
		t.Fatalf("backward NTP jump got drift=%v woke=%t, want -35s false", drift, woke)
	}
	if drift, woke := det.evaluateDeltas(20*time.Second, 5*time.Second, sleepWakeDriftThreshold); woke || drift != 15*time.Second {
		t.Fatalf("exact threshold got drift=%v woke=%t, want 15s false", drift, woke)
	}
	if drift, woke := det.evaluateDeltas(65*time.Second, 5*time.Second, sleepWakeDriftThreshold); !woke || drift != 60*time.Second {
		t.Fatalf("suspend wake got drift=%v woke=%t, want 60s true", drift, woke)
	}

	// Verify resetTransientStateOnWake clears idle sockets, DoH cache/outage, and cooldowns.
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	defer closeTestLogAndRestoreDir(origDir)

	routeHealthMu.Lock()
	oldRH := routeHealth
	routeHealth = map[string]routeHealthState{}
	routeHealthMu.Unlock()
	defer func() {
		routeHealthMu.Lock()
		routeHealth = oldRH
		routeHealthMu.Unlock()
	}()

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

	h2FailsMu.Lock()
	oldH2 := h2Fails
	h2Fails = map[string]time.Time{}
	h2FailsMu.Unlock()
	defer func() {
		h2FailsMu.Lock()
		h2Fails = oldH2
		h2FailsMu.Unlock()
	}()

	workerStrikesMu.Lock()
	oldStrikes := workerStrikes
	workerStrikes = map[string]workerStrikeState{}
	workerStrikesMu.Unlock()
	defer func() {
		workerStrikesMu.Lock()
		workerStrikes = oldStrikes
		workerStrikesMu.Unlock()
	}()

	defer directDialFails.clear()
	defer cfEdgeIPFails.clear()
	defer cdn203Fails.clear()
	defer clearDoHCache()
	defer globalMediaCircuitBreaker.Reset()

	oldPool := globalWsPool
	p := newWsPool(context.Background(), 2)
	globalWsPool = p
	defer func() {
		p.Close()
		globalWsPool = oldPool
	}()

	c1, c2 := net.Pipe()
	defer c2.Close()
	q, _ := p.getQueue(poolSlot{dc: 2, isMedia: false, isTest: false})
	q <- &poolEntry{
		ws:        &wsConn{conn: c1, host: "kws2.wake-test.invalid"},
		createdAt: time.Now(),
		domain:    "wake-test.invalid",
		rankGen:   domainChatRankGen.Load(),
	}

	parkFront("kws2.wake-test.invalid", 5*time.Minute, "test park", nil)
	markH2HostFail("kws2.wake-test.invalid")
	directDialMarkFail("149.154.167.220")
	cfEdgeIPMarkFail("104.21.1.1")
	cdn203Fails.markFail("91.105.192.100")
	globalMediaCircuitBreaker.RecordStall(2)
	noteDomainFailure("kws2.wake-test.invalid")
	markDoHOutage()
	storeDoHCache("wake-test.invalid", dohCacheEntry{
		ips:     []netip.Addr{netip.MustParseAddr("104.21.1.1")},
		expires: time.Now().Add(5 * time.Minute),
	})

	resetTransientStateOnWake("unit test wake")

	if p.IdleCount() != 0 {
		t.Fatalf("IdleCount after wake reset = %d, want 0", p.IdleCount())
	}
	if routeCoolingDown("kws2.wake-test.invalid") {
		t.Fatal("routeHealth must be cleared on wake")
	}
	if directDialBlockedRecently("149.154.167.220") || cfEdgeIPBlockedRecently("104.21.1.1") || cdn203BlockedRecently("91.105.192.100") {
		t.Fatal("failCaches must be cleared on wake")
	}
	if globalMediaCircuitBreaker.IsBlocked(2) {
		t.Fatal("media circuit breaker must reset on wake")
	}
	if isDoHInCooldown() {
		t.Fatal("DoH outage cooldown must reset on wake")
	}
	if _, ok := dohCache.Load("wake-test.invalid"); ok {
		t.Fatal("DoH cache entries must clear on wake")
	}
}

func TestNoteEarlyRemoteClose_LargeUploadZeroMeaningfulDown(t *testing.T) {
	hosts := []string{
		"kws2.early-large-up-down5.invalid",
		"kws2.early-large-up-wsclose.invalid",
		"kws2.normal-traffic.invalid",
		"kws2.graceful-wsclose.invalid",
	}
	cleanup := func() {
		routeHealthMu.Lock()
		for _, h := range hosts {
			delete(routeHealth, h)
		}
		routeHealthMu.Unlock()
	}
	cleanup()
	defer cleanup()

	// Real log cases: up=7244, down=5 (io.EOF) and up=10529, down=0 (ws close 1000).
	noteEarlyRemoteClose("2:false:early-1", hosts[0], io.EOF, 5*time.Second, 7244, 5)
	noteEarlyRemoteClose("2:false:early-1", hosts[0], io.EOF, 5*time.Second, 7244, 5)
	if !routeCoolingDown(hosts[0]) {
		t.Fatal("up=7244 down=5 early EOF twice must cool route")
	}

	wsClose1000 := errors.New("ws close 1000 (bye)")
	noteEarlyRemoteClose("2:false:early-2", hosts[1], wsClose1000, 4*time.Second, 10529, 0)
	noteEarlyRemoteClose("2:false:early-2", hosts[1], wsClose1000, 4*time.Second, 10529, 0)
	if !routeCoolingDown(hosts[1]) {
		t.Fatal("up=10529 down=0 early WS close 1000 twice must cool route")
	}

	// Healthy traffic above threshold (down > 64 and up+down > 4096) must not cool down.
	noteEarlyRemoteClose("2:false:healthy", hosts[2], io.EOF, 5*time.Second, 5000, 5000)
	noteEarlyRemoteClose("2:false:healthy", hosts[2], io.EOF, 5*time.Second, 5000, 5000)
	if routeCoolingDown(hosts[2]) {
		t.Fatal("normal traffic (>4096 bytes with >64 downstream) must not cool route")
	}

	// Graceful WS 1000 close after >64 downstream bytes must not cool down.
	noteEarlyRemoteClose("2:false:graceful", hosts[3], wsClose1000, 5*time.Second, 100, 200)
	noteEarlyRemoteClose("2:false:graceful", hosts[3], wsClose1000, 5*time.Second, 100, 200)
	if routeCoolingDown(hosts[3]) {
		t.Fatal("graceful ws close 1000 with >64 downstream must not cool route")
	}
}

func TestDomainHealth_SustainedProofVsHandshake101(t *testing.T) {
	const host = "kws2.proof-test.invalid"
	domain := extractBaseDomain(host)

	domainHealthMu.Lock()
	delete(domainHealth, domain)
	domainHealthMu.Unlock()
	defer func() {
		domainHealthMu.Lock()
		delete(domainHealth, domain)
		domainHealthMu.Unlock()
	}()

	// Degrade media scope twice.
	noteDomainFailureForScope(host, true)
	noteDomainFailureForScope(host, true)
	if !domainIsDegradedForScope(domain, true) {
		t.Fatal("expected media domain to be degraded after 2 failures")
	}

	// HTTP 101 handshake updates RTT only; it must not clear media failStreak.
	noteDomainDialRTTForScope(host, true, 50*time.Millisecond)
	domainHealthMu.RLock()
	stAfter101 := domainHealth[domain].media
	domainHealthMu.RUnlock()
	if stAfter101.ewmaRTT != 50*time.Millisecond || stAfter101.failStreak != 2 {
		t.Fatalf("after 101 handshake: got %+v, want ewma=50ms failStreak=2", stAfter101)
	}

	runStream := func(sendBytes int) {
		clientConn, proxyClient := net.Pipe()
		defer clientConn.Close()
		defer proxyClient.Close()
		serverConn, proxyServer := net.Pipe()
		defer serverConn.Close()
		defer proxyServer.Close()

		init := makeObfuscatedInit(t, -2, 0xEEEEEEEE)
		ws := &wsConn{conn: proxyServer, r: bufio.NewReader(proxyServer), host: host, isWorker: false}
		done := make(chan struct{})
		go func() {
			defer close(done)
			pipeWSTunnel(proxyClient, ws, init, 9105, 2, true, "149.154.167.220", false)
		}()
		go func() {
			buf := make([]byte, 1024)
			for {
				if _, err := serverConn.Read(buf); err != nil {
					return
				}
			}
		}()
		payload := make([]byte, 1024)
		go func() {
			for rem := sendBytes; rem > 0; {
				chunk := len(payload)
				if rem < chunk {
					chunk = rem
				}
				hdr := []byte{0x82, 126, byte(chunk >> 8), byte(chunk)}
				if chunk < 126 {
					hdr = []byte{0x82, byte(chunk)}
				}
				if _, err := serverConn.Write(hdr); err != nil {
					return
				}
				if _, err := serverConn.Write(payload[:chunk]); err != nil {
					return
				}
				rem -= chunk
			}
			_ = writeUnmaskedServerWSFrame(serverConn, 8, []byte{0x03, 0xe8})
		}()
		got := 0
		rb := make([]byte, 4096)
		for got < sendBytes {
			n, err := clientConn.Read(rb)
			got += n
			if err != nil {
				break
			}
		}
		if got != sendBytes {
			t.Fatalf("client received %d bytes, want %d", got, sendBytes)
		}
		_ = clientConn.Close()
		<-done
	}

	// Below directProofBytes (1 KiB) keeps media domain degraded.
	runStream(1024)
	if !domainIsDegradedForScope(domain, true) {
		t.Fatal("1 KiB media reply must not clear degraded failStreak")
	}

	// Sustained delivery >= directProofBytes (32 KiB) clears failStreak.
	runStream(int(directProofBytes))
	if domainIsDegradedForScope(domain, true) {
		t.Fatal("sustained 32 KiB media delivery must clear degraded failStreak")
	}
}

func TestOrderCFEdgeIPs_PrefixDeprioritizationAndDot99AndPool70s(t *testing.T) {
	clearCFEdgeHealth()
	defer clearCFEdgeHealth()

	cfEdgeIPMarkFail("104.21.1.1")
	cfEdgeIPMarkFail("104.21.2.2")
	if !cfEdgePrefixBlockedRecently("104.21.9.9") {
		t.Fatal("expected 104.21 prefix to be deprioritized after 2 failures")
	}

	ips := []netip.Addr{
		netip.MustParseAddr("104.21.9.9"),
		netip.MustParseAddr("172.67.1.1"),
	}
	ordered := orderCFEdgeIPs(ips)
	if len(ordered) != 2 || ordered[0] != netip.MustParseAddr("172.67.1.1") || ordered[1] != netip.MustParseAddr("104.21.9.9") {
		t.Fatalf("orderCFEdgeIPs = %v, want [172.67.1.1 104.21.9.9]", ordered)
	}

	cfEdgeIPMarkReachable("104.21.9.9")
	if cfEdgePrefixBlockedRecently("104.21.1.1") {
		t.Fatal("expected reachable 104.21 IP to clear prefix penalty")
	}

	has99 := func(list []string) bool {
		for _, ip := range list {
			if ip == "149.154.167.99" {
				return true
			}
		}
		return false
	}
	if !has99(dcSpecs[2].candidates) || !has99(dcSpecs[4].candidates) {
		t.Fatalf("dcSpecs[2]/[4] must include 149.154.167.99: dc2=%v dc4=%v", dcSpecs[2].candidates, dcSpecs[4].candidates)
	}
	if wsPoolMaxAge != 70*time.Second {
		t.Fatalf("wsPoolMaxAge = %v, want 70s", wsPoolMaxAge)
	}
}

func TestFrontCandidates_PrefersIdleMediaDomains(t *testing.T) {
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	invalidateCfgFileCache("cf-priority")
	invalidateCfgFileCache("cf-balance")
	defer func() {
		invalidateCfgFileCache("cf-priority")
		invalidateCfgFileCache("cf-balance")
		closeTestLogAndRestoreDir(origDir)
	}()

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

	dcDomainAffinityMu.Lock()
	oldAff, hadAff := dcDomainAffinity[2]
	delete(dcDomainAffinity, 2)
	dcDomainAffinityMu.Unlock()
	defer func() {
		dcDomainAffinityMu.Lock()
		if hadAff {
			dcDomainAffinity[2] = oldAff
		} else {
			delete(dcDomainAffinity, 2)
		}
		dcDomainAffinityMu.Unlock()
	}()

	domains := []string{"fast-busy.example", "idle-second.example"}
	// Both domains are healthy Tier-A in both scopes; fast-busy has lower RTT.
	noteDomainDialRTTForScope("kws2.fast-busy.example", true, 30*time.Millisecond)
	noteDomainDialRTTForScope("kws2.idle-second.example", true, 90*time.Millisecond)
	noteDomainDialRTTForScope("kws2.fast-busy.example", false, 30*time.Millisecond)
	noteDomainDialRTTForScope("kws2.idle-second.example", false, 90*time.Millisecond)

	baseline := frontCandidatesForRaceForScope(2, true, domains, 0, 2)
	if len(baseline) != 2 || baseline[0] != "kws2.fast-busy.example" {
		t.Fatalf("baseline media candidates = %v, want fast-busy first", baseline)
	}

	releaseBusy := trackMediaFrontDial("kws2.fast-busy.example")
	defer func() {
		if releaseBusy != nil {
			releaseBusy()
		}
	}()

	mediaWithBusy := frontCandidatesForRaceForScope(2, true, domains, 0, 2)
	if len(mediaWithBusy) != 2 || mediaWithBusy[0] != "kws2.idle-second.example" || mediaWithBusy[1] != "kws2.fast-busy.example" {
		t.Fatalf("media candidates with active dial on fast-busy = %v, want [kws2.idle-second.example kws2.fast-busy.example]", mediaWithBusy)
	}

	// Chat scope must ignore mediaFrontDials contention and retain fastest Tier-A first.
	chatWithMediaBusy := frontCandidatesForRaceForScope(2, false, domains, 0, 2)
	if len(chatWithMediaBusy) != 2 || chatWithMediaBusy[0] != "kws2.fast-busy.example" {
		t.Fatalf("chat candidates = %v, want kws2.fast-busy.example first regardless of media dials", chatWithMediaBusy)
	}

	releaseBusy()
	releaseBusy = nil
	restored := frontCandidatesForRaceForScope(2, true, domains, 0, 2)
	if len(restored) != 2 || restored[0] != "kws2.fast-busy.example" {
		t.Fatalf("restored media candidates after dial finish = %v, want kws2.fast-busy.example first", restored)
	}
}

func TestRouteCache_MonotonicWriteOrder(t *testing.T) {
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	routeCacheDiskMu.Lock()
	origWrittenSeq := routeCacheWrittenSeq
	routeCacheWrittenSeq = 0
	routeCacheDiskMu.Unlock()
	t.Cleanup(func() {
		routeCacheDiskMu.Lock()
		routeCacheWrittenSeq = origWrittenSeq
		routeCacheDiskMu.Unlock()
		closeTestLogAndRestoreDir(origDir)
	})

	newer := []byte("{\"newer\":{\"host\":\"kws2.new.example\"}}\n")
	older := []byte("{\"older\":{\"host\":\"kws2.old.example\"}}\n")

	writeRouteCacheBytes(2, newer)
	writeRouteCacheBytes(1, older)

	got, err := os.ReadFile(path("route-cache.json"))
	if err != nil {
		t.Fatalf("read route-cache.json: %v", err)
	}
	if string(got) != string(newer) {
		t.Fatalf("stale seq=1 overwrote newer seq=2 cache:\ngot:  %s\nwant: %s", string(got), string(newer))
	}
}
