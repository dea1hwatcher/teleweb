package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	randv2 "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type mediaStallState struct {
	strikes      int
	lastStallAt  time.Time
	blockedUntil time.Time
}

type mediaCircuitBreaker struct {
	mu     sync.Mutex
	states map[int]mediaStallState
}

const (
	mediaStallTimeout       = 15 * time.Second
	mediaMinPendingUp       = int64(1024)
	mediaMinMeaningfulDown  = int64(4096)
	mediaRetryBlockDuration = 60 * time.Second
	mediaStrikeWindow       = 5 * time.Minute
	mediaLongBlockDuration  = 10 * time.Minute
)

var globalMediaCircuitBreaker = newMediaCircuitBreaker()

func newMediaCircuitBreaker() *mediaCircuitBreaker {
	return &mediaCircuitBreaker{
		states: make(map[int]mediaStallState),
	}
}

func (m *mediaCircuitBreaker) IsBlocked(dc int) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.states[dc]
	if !ok {
		return false
	}
	now := time.Now()
	if now.Before(state.blockedUntil) {
		return true
	}
	if now.Sub(state.lastStallAt) > mediaStrikeWindow {
		delete(m.states, dc)
	}
	return false
}

func (m *mediaCircuitBreaker) RecordStall(dc int) (int, time.Duration) {
	if m == nil {
		return 1, mediaRetryBlockDuration
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	prev, ok := m.states[dc]
	var strikes int
	if ok && now.Sub(prev.lastStallAt) <= mediaStrikeWindow {
		strikes = prev.strikes + 1
	} else {
		strikes = 1
	}
	var blockedFor time.Duration
	if strikes >= 2 {
		blockedFor = mediaLongBlockDuration
	} else {
		blockedFor = mediaRetryBlockDuration
	}
	m.states[dc] = mediaStallState{
		strikes:      strikes,
		lastStallAt:  now,
		blockedUntil: now.Add(blockedFor),
	}
	return strikes, blockedFor
}

func (m *mediaCircuitBreaker) RecordResponsive(dc int) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if state, ok := m.states[dc]; ok {
		if time.Now().After(state.blockedUntil) {
			delete(m.states, dc)
		}
	}
}

func (m *mediaCircuitBreaker) Reset() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.states = make(map[int]mediaStallState)
}

type persistedRoute struct {
	Host      string    `json:"host,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// routeCacheTTL bounds how long a last-known-good route keeps the fast path.
// Once it expires the next dial re-evaluates every route instead of fronting
// the same frontend forever; a winning dial re-stamps the entry. Six hours
// mirrors the measured route decision used by the sibling TG Open build.
const routeCacheTTL = 6 * time.Hour

// loadRouteCache restores the last known-good routes across daemon restarts.
// It stores only route metadata, never client streams or authentication data.
func loadRouteCache() {
	b, err := os.ReadFile(path("route-cache.json"))
	if err != nil {
		return
	}
	var saved map[string]persistedRoute
	if err := json.Unmarshal(b, &saved); err != nil {
		logf("route-cache: saved pool corrupted; rebuilding: %v", err)
		return
	}
	n := 0
	routeCacheMu.Lock()
	for key, entry := range saved {
		if entry.Host != "" {
			cfHostCache.Store(key, entry.Host)
			n++
		}
		routeCacheDisk[key] = entry
	}
	routeCacheMu.Unlock()
	if n > 0 {
		logf("route-cache: restored previously successful WSS routes for %d DC/media profiles", n)
	}
}

// persistRouteCacheLocked writes routeCacheDisk atomically to disk.
var (
	routeCacheDiskMu     sync.Mutex
	routeCacheSeq        uint64
	routeCacheWrittenSeq uint64
)

// Callers must hold routeCacheMu.
func marshalRouteCacheLocked() (uint64, []byte) {
	routeCacheSeq++
	seq := routeCacheSeq
	b, err := json.MarshalIndent(routeCacheDisk, "", "  ")
	if err != nil {
		return 0, nil
	}
	return seq, b
}

func writeRouteCacheBytes(seq uint64, b []byte) {
	if len(b) == 0 {
		return
	}
	routeCacheDiskMu.Lock()
	defer routeCacheDiskMu.Unlock()
	if seq < routeCacheWrittenSeq {
		return
	}
	if err := os.MkdirAll(getBaseDir(), 0700); err != nil {
		return
	}
	if err := writeFileAtomic(path("route-cache.json"), b, 0600); err == nil {
		routeCacheWrittenSeq = seq
	}
}

func saveRouteCache(key, host string) {
	if host == "" {
		return
	}
	routeCacheMu.Lock()
	entry := routeCacheDisk[key]
	if entry.Host == host {
		// Keep the in-memory freshness stamp current without rewriting the
		// file on every dial; the persisted timestamp only matters across
		// daemon restarts.
		entry.UpdatedAt = time.Now()
		routeCacheDisk[key] = entry
		routeCacheMu.Unlock()
		return
	}
	entry.Host = host
	entry.UpdatedAt = time.Now()
	routeCacheDisk[key] = entry
	seq, b := marshalRouteCacheLocked()
	routeCacheMu.Unlock()
	writeRouteCacheBytes(seq, b)
}

func deleteStaleRouteCache(key, host string) {
	if key == "" {
		return
	}
	routeCacheMu.Lock()
	entry, ok := routeCacheDisk[key]
	if !ok || (host != "" && entry.Host != host) {
		routeCacheMu.Unlock()
		return
	}
	delete(routeCacheDisk, key)
	seq, b := marshalRouteCacheLocked()
	routeCacheMu.Unlock()
	writeRouteCacheBytes(seq, b)
}

// routeCacheFresh reports whether key's last-known-good route is recent enough
// to keep front-loading. A stale entry is skipped once so the full race
// re-evaluates the route instead of pinning an old frontend forever.
func routeCacheFresh(key, host string) bool {
	routeCacheMu.Lock()
	entry := routeCacheDisk[key]
	routeCacheMu.Unlock()
	return entry.Host == host && time.Since(entry.UpdatedAt) < routeCacheTTL
}

type routeHealthState struct {
	// Server restrictions survive a network handover, unlike local failures.
	providerUntil time.Time
	// retryAt permits one early retry of a network timeout, never a provider refusal.
	retryAt  time.Time
	count    int
	failures int
	last     time.Time
	until    time.Time
	// busyAt is the last time the 5xx busy notice was logged for this host. It
	// only throttles logging; it never feeds the escalation counters.
	busyAt time.Time
}

func routeBackoff(failures int) time.Duration {
	if failures < 1 {
		failures = 1
	}
	d := 30 * time.Second
	for i := 1; i < failures && d < 30*time.Minute; i++ {
		d *= 2
	}
	if d > 30*time.Minute {
		d = 30 * time.Minute
	}
	return d
}

// jitterDuration applies pseudo-randomized jitter between [1-fraction, 1+fraction]
// to a duration, preventing thundering herds and synchronized retries.
func jitterDuration(d time.Duration, fraction float64) time.Duration {
	if d <= 0 || fraction <= 0 {
		return d
	}
	norm := randv2.Float64()*2.0 - 1.0
	jittered := float64(d) * (1.0 + norm*fraction)
	if jittered < float64(100*time.Millisecond) {
		return 100 * time.Millisecond
	}
	return time.Duration(jittered)
}

// routeBackoffWithJitter returns routeBackoff with +/- 10% jitter.
func routeBackoffWithJitter(failures int) time.Duration {
	return jitterDuration(routeBackoff(failures), 0.10)
}

type RateLimitError struct {
	StatusCode    int
	RetryAfter    time.Duration
	HasRetryAfter bool
	Message       string
}

func (e *RateLimitError) Error() string {
	if e.RetryAfter > 0 {
		return fmt.Sprintf("HTTP %d (retry after %v): %s", e.StatusCode, e.RetryAfter, e.Message)
	}
	return fmt.Sprintf("HTTP %d: %s", e.StatusCode, e.Message)
}

// parseRetryAfter parses an HTTP Retry-After header as either integer delay
// seconds or an HTTP-date relative to now.
func parseRetryAfter(raw string, now time.Time) (time.Duration, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}
	if sec, err := strconv.Atoi(raw); err == nil {
		if sec > 0 {
			return time.Duration(min(sec, 86400)) * time.Second, true
		}
		return 0, false
	}
	if until, err := http.ParseTime(raw); err == nil {
		if until.After(now) {
			return until.Sub(now), true
		}
		return 0, false
	}
	return 0, false
}

// nextUTCMidnightCooldown computes how long remains until 00:00 UTC, when
// Cloudflare Workers free-plan daily request quotas reset.
func nextUTCMidnightCooldown(now time.Time) time.Duration {
	utc := now.UTC()
	next := utc.Truncate(24 * time.Hour).Add(24 * time.Hour)
	d := next.Sub(utc)
	if d < time.Minute {
		d = time.Minute
	}
	if d > 24*time.Hour {
		d = 24 * time.Hour
	}
	return d
}

type workerCooldownState struct {
	until   time.Time
	strikes int
}

var workerCooldowns sync.Map // host or host:dcN -> workerCooldownState

func workerCooldownKey(host string, dc int) string {
	if dc <= 0 {
		return host
	}
	return fmt.Sprintf("%s:dc%d", host, dc)
}

func isWorkerInCooldown(host string, optDC ...int) bool {
	dc := 0
	if len(optDC) > 0 {
		dc = optDC[0]
	}
	now := time.Now()
	if dc > 0 {
		k := workerCooldownKey(host, dc)
		if v, ok := workerCooldowns.Load(k); ok {
			cd := v.(workerCooldownState)
			if now.Before(cd.until) {
				return true
			}
			workerCooldowns.CompareAndDelete(k, v)
		}
	}
	if v, ok := workerCooldowns.Load(host); ok {
		cd := v.(workerCooldownState)
		if now.Before(cd.until) {
			return true
		}
		workerCooldowns.CompareAndDelete(host, v)
	}
	return false
}

func workerCooldownRemaining(host string, optDC ...int) time.Duration {
	dc := 0
	if len(optDC) > 0 {
		dc = optDC[0]
	}
	now := time.Now()
	var maxRem time.Duration
	if dc > 0 {
		k := workerCooldownKey(host, dc)
		if v, ok := workerCooldowns.Load(k); ok {
			cd := v.(workerCooldownState)
			if now.Before(cd.until) {
				maxRem = cd.until.Sub(now)
			} else {
				workerCooldowns.CompareAndDelete(k, v)
			}
		}
	}
	if v, ok := workerCooldowns.Load(host); ok {
		cd := v.(workerCooldownState)
		if now.Before(cd.until) {
			if rem := cd.until.Sub(now); rem > maxRem {
				maxRem = rem
			}
		} else {
			workerCooldowns.CompareAndDelete(host, v)
		}
	}
	return maxRem
}

var workerLimitMu sync.Mutex

func markWorkerCooldownDC(host string, dc int, retryAfter time.Duration) {
	workerLimitMu.Lock()
	defer workerLimitMu.Unlock()
	key := host
	if dc > 0 {
		key = workerCooldownKey(host, dc)
	}
	var strikes int
	if v, ok := workerCooldowns.Load(key); ok {
		prev := v.(workerCooldownState)
		if time.Now().Before(prev.until) {
			if until := time.Now().Add(min(retryAfter, 24*time.Hour)); until.After(prev.until) {
				prev.until = until
				workerCooldowns.Store(key, prev)
			}
			return
		}
		strikes = prev.strikes + 1
	} else {
		strikes = 1
	}
	if retryAfter <= 0 {
		shift := strikes - 1
		if shift > 5 {
			shift = 5
		}
		delay := 30 * time.Second * (1 << shift)
		if delay > 15*time.Minute {
			delay = 15 * time.Minute
		}
		retryAfter = delay
	} else if retryAfter > 24*time.Hour {
		retryAfter = 24 * time.Hour
	}
	workerCooldowns.Store(key, workerCooldownState{
		until:   time.Now().Add(retryAfter),
		strikes: strikes,
	})
	if dc > 0 {
		logf("worker %s (DC%d): rate limited (HTTP 429/503); quarantined for %v", host, dc, retryAfter.Round(time.Second))
	} else {
		logf("worker %s: rate limited (HTTP 429/503); quarantined for %v", host, retryAfter.Round(time.Second))
	}
}

func markWorkerRateLimit(host string, dc int, err error) {
	var rle *RateLimitError
	if errors.As(err, &rle) && rle.StatusCode == http.StatusForbidden {
		markWorkerCooldownDC(host, 0, max(5*time.Minute, rle.RetryAfter))
		return
	}
	if rle != nil && rle.StatusCode == http.StatusTooManyRequests {
		wait := rle.RetryAfter
		if !rle.HasRetryAfter || wait <= 0 {
			wait = nextUTCMidnightCooldown(time.Now())
		}
		// Workers 429 limits are scoped per Worker deployment/account across all DCs.
		markWorkerCooldownDC(host, 0, wait)
		return
	}
	var retryAfter time.Duration
	if rle != nil {
		retryAfter = rle.RetryAfter
	}
	markWorkerCooldownDC(host, dc, retryAfter)
}

func clearWorkerCooldown(host string, optDC ...int) {
	dc := 0
	if len(optDC) > 0 {
		dc = optDC[0]
	}
	key := host
	if dc > 0 {
		key = workerCooldownKey(host, dc)
		workerCooldowns.Delete(key)
	}
	workerCooldowns.Delete(host)
	workerStrikesMu.Lock()
	delete(workerStrikes, key)
	delete(workerStrikes, host)
	workerStrikesMu.Unlock()
}

const (
	workerStallStrikes  = 2
	workerStallWindow   = 5 * time.Minute
	workerStallCooldown = 10 * time.Minute
)

type workerStrikeState struct {
	first time.Time
	count int
}

var (
	workerStrikesMu sync.Mutex
	workerStrikes   = map[string]workerStrikeState{}
)

func recordWorkerStall(host string, dc int) {
	if host == "" {
		return
	}
	key := workerCooldownKey(host, dc)
	now := time.Now()
	workerStrikesMu.Lock()
	st := workerStrikes[key]
	if st.count == 0 || now.Sub(st.first) > workerStallWindow {
		st = workerStrikeState{first: now}
	}
	st.count++
	cool := st.count >= workerStallStrikes
	if cool {
		delete(workerStrikes, key)
	} else {
		workerStrikes[key] = st
	}
	workerStrikesMu.Unlock()

	if cool {
		markWorkerCooldownDC(host, dc, workerStallCooldown)
		if dc > 0 {
			logf("worker %s (DC%d): repeated silent stalls (%d strikes); quarantined for %v", host, dc, workerStallStrikes, workerStallCooldown)
		} else {
			logf("worker %s: repeated silent stalls (%d strikes); quarantined for %v", host, workerStallStrikes, workerStallCooldown)
		}
	} else {
		if dc > 0 {
			logf("worker %s (DC%d): silent stall mid-session (strike %d/%d within %v before quarantine)",
				host, dc, st.count, workerStallStrikes, workerStallWindow)
		} else {
			logf("worker %s: silent stall mid-session (strike %d/%d within %v before quarantine)",
				host, st.count, workerStallStrikes, workerStallWindow)
		}
	}
}

type learnedDCEntry struct {
	DC        int   `json:"dc"`
	IsMedia   bool  `json:"is_media"`
	UpdatedAt int64 `json:"updated_at,omitempty"`
}

var (
	learnedDCs      sync.Map // ipStr -> learnedDCEntry
	learnedDCMu     sync.Mutex
	learnedDCDirty  bool
	learnedDCGen    uint64
	learnedDCDiskMu sync.Mutex
)

func loadLearnedDCs() {
	b, err := os.ReadFile(path("dc-learned.json"))
	if err != nil {
		return
	}
	var saved map[string]learnedDCEntry
	if err := json.Unmarshal(b, &saved); err != nil {
		return
	}
	count := 0
	cleaned := false
	now := time.Now().Unix()
	for ip, entry := range saved {
		if entry.DC >= 1 && (entry.DC <= 5 || entry.DC == 203) {
			// Re-validate on load: a dc-learned.json written by a build
			// without the learnDC aggregate guard may hold non-Telegram
			// addresses, and the file itself has no entry cap.
			if addr, err := netip.ParseAddr(ip); err != nil || !isTelegramAggregate(addr) {
				cleaned = true
				continue
			}
			if dcInitContradictsKnownIP(ip, entry.DC) {
				cleaned = true
				continue
			}
			if entry.UpdatedAt == 0 {
				entry.UpdatedAt = now
			}
			learnedDCs.Store(ip, entry)
			count++
		}
	}
	// learnDC caps its writes at learnedDCCap; a hand-edited or legacy file
	// must not exceed that on load. Keep the freshest entries.
	if count > learnedDCCap {
		type ipEntry struct {
			ip    string
			entry learnedDCEntry
		}
		all := make([]ipEntry, 0, count)
		learnedDCs.Range(func(key, value any) bool {
			all = append(all, ipEntry{key.(string), value.(learnedDCEntry)})
			return true
		})
		sort.Slice(all, func(i, j int) bool { return all[i].entry.UpdatedAt > all[j].entry.UpdatedAt })
		for _, e := range all[learnedDCCap:] {
			learnedDCs.Delete(e.ip)
			cleaned = true
		}
		count = learnedDCCap
	}
	if count > 0 {
		logf("dc-learn: restored %d learned IP->DC endpoints from storage", count)
	}
	if cleaned {
		learnedDCMu.Lock()
		learnedDCDirty = true
		learnedDCGen++
		learnedDCMu.Unlock()
		queuePersistLearnedDCs()
	}
}

var (
	persistLearnedDCWG     sync.WaitGroup
	learnedDCPersistQueued atomic.Bool
)

func queuePersistLearnedDCs() {
	if !learnedDCPersistQueued.CompareAndSwap(false, true) {
		return
	}
	persistLearnedDCWG.Add(1)
	go func() {
		defer persistLearnedDCWG.Done()
		for {
			learnedDCPersistQueued.Store(false)
			persistLearnedDCs()
			if !learnedDCPersistQueued.Load() {
				return
			}
		}
	}()
}

func persistLearnedDCs() {
	ensureDir()
	learnedDCMu.Lock()
	if !learnedDCDirty {
		learnedDCMu.Unlock()
		return
	}
	gen := learnedDCGen
	m := make(map[string]learnedDCEntry)
	learnedDCs.Range(func(key, value any) bool {
		m[key.(string)] = value.(learnedDCEntry)
		return true
	})
	learnedDCMu.Unlock()

	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return
	}
	dst := path("dc-learned.json")
	learnedDCDiskMu.Lock()
	err = writeFileAtomic(dst, b, 0600)
	learnedDCDiskMu.Unlock()
	if err != nil {
		// A failed atomic replace (AV lock, ENOSPC) must not silently drop the
		// learned map: the dirty flag stays set, so the next learnDC
		// retries the persist.
		logf("dc-learn: persist failed: %v", err)
		return
	}
	learnedDCMu.Lock()
	if learnedDCGen == gen {
		learnedDCDirty = false
	}
	learnedDCMu.Unlock()
}

// learnedDCCap bounds the learned IP->DC map (see learnDC); when it overflows,
// the oldest entries are evicted down to learnedDCLive.
const (
	learnedDCCap  = 256
	learnedDCLive = 192
)

func learnDC(ip string, dc int, isMedia bool) {
	if dc < 1 || (dc > 5 && dc != 203) || ip == "" {
		return
	}
	// Only genuine Telegram endpoints may enter the learned map: IPs parsed
	// out of forged inits would silently occupy the 256-entry cap and evict
	// real media endpoints once it fills up.
	if addr, err := netip.ParseAddr(ip); err != nil || !isTelegramAggregate(addr) {
		return
	}
	if dcInitContradictsKnownIP(ip, dc) {
		return
	}
	// Lock-free fast path for already-learned endpoints on hot serveConn.
	if val, ok := learnedDCs.Load(ip); ok {
		entry := val.(learnedDCEntry)
		if entry.DC == dc && entry.IsMedia == isMedia {
			return
		}
	}
	learnedDCMu.Lock()
	var existed bool
	if val, ok := learnedDCs.Load(ip); ok {
		existed = true
		entry := val.(learnedDCEntry)
		if entry.DC == dc && entry.IsMedia == isMedia {
			learnedDCMu.Unlock()
			return
		}
	}
	if !existed {
		var count int
		learnedDCs.Range(func(_, _ any) bool {
			count++
			return true
		})
		if count >= learnedDCCap {
			type dcItem struct {
				key       string
				updatedAt int64
			}
			items := make([]dcItem, 0, count)
			learnedDCs.Range(func(k, v any) bool {
				if e, ok := v.(learnedDCEntry); ok {
					items = append(items, dcItem{key: k.(string), updatedAt: e.UpdatedAt})
				}
				return true
			})
			sort.Slice(items, func(i, j int) bool {
				return items[i].updatedAt < items[j].updatedAt
			})
			toDelete := len(items) - learnedDCLive
			if toDelete > 0 {
				for i := 0; i < toDelete; i++ {
					learnedDCs.Delete(items[i].key)
				}
			}
		}
	}
	learnedDCs.Store(ip, learnedDCEntry{DC: dc, IsMedia: isMedia, UpdatedAt: time.Now().Unix()})
	learnedDCDirty = true
	learnedDCGen++
	learnedDCMu.Unlock()
	queuePersistLearnedDCs()
	logf("dc-learn: learned endpoint %s -> DC%d media=%t", ip, dc, isMedia)
}

func lookupLearnedDC(ip string) (int, bool, bool) {
	if val, ok := learnedDCs.Load(ip); ok {
		entry := val.(learnedDCEntry)
		return entry.DC, entry.IsMedia, true
	}
	return 0, false, false
}

// failCache is a negative cache of destinations whose direct dial recently
// failed. When an endpoint is known-unreachable (an ISP blocking the CDN
// range, or DPI filtering direct Telegram IPs), client connections are failed
// fast instead of piling up dozens of parallel dial timeouts from churning
// clients. cdn203Fails and directDialFails previously carried two verbatim
// copies of this machinery; they are instances of the same thing.
type failCache struct {
	mu      sync.RWMutex
	m       map[string]time.Time
	backoff time.Duration
}

func newFailCache(backoff time.Duration) *failCache {
	return &failCache{m: map[string]time.Time{}, backoff: backoff}
}

func (fc *failCache) blockedRecently(key string) bool {
	fc.mu.RLock()
	defer fc.mu.RUnlock()
	t, ok := fc.m[key]
	return ok && time.Now().Before(t)
}

func (fc *failCache) markFail(key string) {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	fc.m[key] = time.Now().Add(fc.backoff)
	capFailMapLocked(fc.m)
}

func (fc *failCache) markReachable(key string) {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	delete(fc.m, key)
}

// expireOlderThan drops entries whose negative-cache window has passed; the
// hourly sweep uses it so stale keys do not linger until overwritten.
func (fc *failCache) expireOlderThan(now time.Time) {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	for key, until := range fc.m {
		if until.Before(now) {
			delete(fc.m, key)
		}
	}
}

func (fc *failCache) clear() {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	clear(fc.m)
}

// cdn203Fails covers CDN endpoints whose direct dial recently failed.
var (
	cdn203Fails      = newFailCache(30 * time.Second)
	cdn203LogMu      sync.Mutex
	cdn203FailLogAt  time.Time
	cdn203FailLogged int
)

func cdn203BlockedRecently(dst string) bool { return cdn203Fails.blockedRecently(dst) }

func cdn203MarkFail(dst string) {
	cdn203Fails.markFail(dst)
	now := time.Now()
	cdn203LogMu.Lock()
	if now.Sub(cdn203FailLogAt) >= 10*time.Second {
		logged := cdn203FailLogged + 1
		cdn203FailLogAt = now
		cdn203FailLogged = 0
		cdn203LogMu.Unlock()
		until := time.Now().Add(cdn203Fails.backoff)
		logf("CDN203 %s unreachable on the direct path (%d failed dials in 10s); failing client connections fast for %s", dst, logged, until.Format("15:04:05"))
		return
	}
	cdn203FailLogged++
	cdn203LogMu.Unlock()
}

func cdn203MarkReachable(dst string) { cdn203Fails.markReachable(dst) }

// directDialFails covers direct Telegram IP endpoints whose dial recently failed.
var directDialFails = newFailCache(60 * time.Second)

func directDialBlockedRecently(ipStr string) bool { return directDialFails.blockedRecently(ipStr) }

func directDialMarkFail(ipStr string) { directDialFails.markFail(ipStr) }

func directDialMarkReachable(ipStr string) { directDialFails.markReachable(ipStr) }

// cfEdgeIPFails covers Cloudflare edge Anycast IPs whose dial recently failed.
const cfPrefixFailThreshold = 2

var (
	cfEdgeIPFails       = newFailCache(90 * time.Second)
	cfEdgePrefixFails   = newFailCache(2 * time.Minute)
	cfPrefixHitsMu      sync.Mutex
	cfPrefixFailStrikes = map[string]int{}
	cfIPRotation        atomic.Uint64
)

func ipPrefix16Key(ipStr string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return ""
	}
	b := addr.As4()
	return fmt.Sprintf("%d.%d", b[0], b[1])
}

func cfEdgeIPBlockedRecently(ipStr string) bool { return cfEdgeIPFails.blockedRecently(ipStr) }

func cfEdgePrefixBlockedRecently(ipStr string) bool {
	if p := ipPrefix16Key(ipStr); p != "" {
		return cfEdgePrefixFails.blockedRecently(p)
	}
	return false
}

func cfEdgeIPMarkFail(ipStr string) {
	cfEdgeIPFails.markFail(ipStr)
	if p := ipPrefix16Key(ipStr); p != "" {
		cfPrefixHitsMu.Lock()
		if len(cfPrefixFailStrikes) >= routeHealthCap {
			clear(cfPrefixFailStrikes)
		}
		cfPrefixFailStrikes[p]++
		tripped := cfPrefixFailStrikes[p] >= cfPrefixFailThreshold
		cfPrefixHitsMu.Unlock()
		if tripped {
			cfEdgePrefixFails.markFail(p)
		}
	}
}

func cfEdgeIPMarkReachable(ipStr string) {
	cfEdgeIPFails.markReachable(ipStr)
	if p := ipPrefix16Key(ipStr); p != "" {
		cfPrefixHitsMu.Lock()
		delete(cfPrefixFailStrikes, p)
		cfPrefixHitsMu.Unlock()
		cfEdgePrefixFails.markReachable(p)
	}
}

func clearCFEdgeHealth() {
	cfEdgeIPFails.clear()
	cfEdgePrefixFails.clear()
	cfPrefixHitsMu.Lock()
	clear(cfPrefixFailStrikes)
	cfPrefixHitsMu.Unlock()
}

// orderCFEdgeIPs partitions IPs into healthy (/32 + /16), prefix-degraded (/16),
// and cooling-down (/32), rotating healthy IPs to spread load without ever
// dropping any address.
func orderCFEdgeIPs(ips []netip.Addr) []netip.Addr {
	ips = filterIPv4Addrs(ips)
	if len(ips) <= 1 {
		return ips
	}
	var healthy, prefixDegraded, cooling []netip.Addr
	for _, ip := range ips {
		ipStr := ip.String()
		if cfEdgeIPBlockedRecently(ipStr) {
			cooling = append(cooling, ip)
		} else if cfEdgePrefixBlockedRecently(ipStr) {
			prefixDegraded = append(prefixDegraded, ip)
		} else {
			healthy = append(healthy, ip)
		}
	}
	rotate := func(list []netip.Addr) []netip.Addr {
		if len(list) <= 1 {
			return list
		}
		start := int(cfIPRotation.Add(1) % uint64(len(list)))
		out := make([]netip.Addr, len(list))
		for i := range list {
			out[i] = list[(start+i)%len(list)]
		}
		return out
	}
	healthy = rotate(healthy)
	prefixDegraded = rotate(prefixDegraded)
	out := make([]netip.Addr, 0, len(ips))
	out = append(out, healthy...)
	out = append(out, prefixDegraded...)
	out = append(out, cooling...)
	return out
}

// directProofBytes is the minimum amount of payload that must be transferred
// downstream before a direct TCP route is considered verified. Censorship DPI
// (TSPU) typically cuts direct connections inside a 12-36 KB "cut window"
// (~16 KB) after completing the initial handshake.
const directProofBytes = 32 * 1024

func evictCFHostCacheEntry(key, host string) {
	if key == "" || host == "" {
		return
	}
	if cached, ok := cfHostCache.Load(key); ok && cached == host {
		cfHostCache.Delete(key)
	}
}

func routeKey(dc int, isMedia bool) string {
	if isMedia {
		return fmt.Sprintf("%d:m", dc)
	}
	return fmt.Sprintf("%d", dc)
}

func routeCoolingDown(host string) bool {
	if host == "" {
		return false
	}
	routeHealthMu.RLock()
	defer routeHealthMu.RUnlock()
	state, ok := routeHealth[host]
	return ok && time.Now().Before(state.until)
}

// backgroundDialCtxKey marks dials that are not driven by a client connection
// (currently WsPool refills). Their failures say nothing about what a client
// would experience, and letting them write to the shared route-health table let
// the background refill loop quarantine every front on its own.
type backgroundDialCtxKey struct{}

func withBackgroundDial(ctx context.Context) context.Context {
	return context.WithValue(ctx, backgroundDialCtxKey{}, true)
}

func isBackgroundDial(ctx context.Context) bool {
	v, _ := ctx.Value(backgroundDialCtxKey{}).(bool)
	return v
}

const (
	// serverBusyRetry is how long a front is parked after answering 5xx. The
	// public fronting fleet shares one upstream worker: when it is overloaded
	// every domain answers 503 at once, and the very same host serves the next
	// request fine. The 2026-10-28 log shows exactly that on
	// kws2.pyatdesyatodin.co.uk: 503 -> success -> 503 within three seconds.
	// A per-host 30s..30min quarantine therefore said nothing about the host,
	// but it did remove every cf candidate and left direct-only dials, which
	// are blocked on censored networks.
	serverBusyRetry = 1500 * time.Millisecond
	// frontTimeoutPark is how long a front is parked after a dial/read timeout.
	// Every front is an anycast Cloudflare edge IP, and the ISP drops those in
	// waves: in the 11:58 log forty different hosts timed out within eight
	// seconds while neighbouring IPs kept answering. That is a shared outage,
	// not a per-host verdict, so the park stays short and never escalates --
	// with the old 30s..2m cooldown a single wave parked the whole pool and the
	// module fell back to direct-only dials for minutes.
	frontTimeoutPark = 5 * time.Second
	// serverBusyLogInterval throttles the park notice: with short parks an
	// unthrottled line would fire for every host every other second.
	serverBusyLogInterval = 30 * time.Second
	// frontRetryWaitLimit bounds the pause when every front for a DC is parked.
	// It must be at least frontTimeoutPark: with a 2s ceiling a 5s timeout park
	// produced wait > cap, the pause was skipped entirely, and the candidate
	// list collapsed to direct-only dials, which are blocked on censored
	// networks. frontCandidatesForRace additionally keeps one dialable front
	// for the case where even this ceiling does not free the pool.
	frontRetryWaitLimit = frontTimeoutPark
	// frontDialReserve keeps this much of the caller's dial budget for the
	// actual dial after a parked-front pause.
	frontDialReserve = 2 * time.Second
	// routeHealthCap bounds every host-keyed health/negative-cache map, on the
	// write path (capRouteHealthLocked / capFailMapLocked) as well as in the
	// hourly sweep.
	routeHealthCap = 256
	// maxFrontsPerRace caps how many fronts a single dial attempt races. Every
	// front costs up to ~2s (DoH + DNS + dial), so an uncapped pool of twenty
	// could not finish inside the client's 12s budget: attempts ended in
	// "context deadline exceeded" instead of a verdict. A rotating slice keeps
	// each attempt bounded while successive attempts still cover the pool.
	maxFrontsPerRace = 6
)

// parkFront records a short retry window for a front without touching the
// escalation counters. Those counters belong to failures that really are
// host-specific (429/403), and a park must never shorten a longer cooldown
// already recorded for the host.
func parkFront(host string, park time.Duration, reason string, err error) {
	parkFrontUntil(host, park, reason, err, false)
}

func parkFrontUntil(host string, park time.Duration, reason string, err error, timeout bool) {
	now := time.Now()
	parkJittered := jitterDuration(park, 0.10)
	routeHealthMu.Lock()
	state := routeHealth[host]
	if until := now.Add(parkJittered); until.After(state.until) {
		state.until = until
		state.retryAt = time.Time{}
		if timeout && !now.Before(state.providerUntil) {
			state.retryAt = now.Add(park * 4 / 5)
		}
	}
	logNow := state.busyAt.IsZero() || now.Sub(state.busyAt) >= serverBusyLogInterval
	if logNow {
		state.busyAt = now
	}
	routeHealth[host] = state
	capRouteHealthLocked()
	routeHealthMu.Unlock()
	if logNow {
		logf("WSS route %s parked for %s (%s): %v", host, parkJittered.Round(time.Millisecond), reason, err)
	}
}

// noteServerBusy handles a 5xx from the shared upstream behind every front.
func noteServerBusy(host string, err error) {
	parkFront(host, serverBusyRetry, "shared front busy", err)
}

// noteFrontUnreachable handles a dial or read timeout towards a front.
func noteFrontUnreachable(host string, err error) {
	parkFrontUntil(host, frontTimeoutPark, "front unreachable", err, true)
}

func isLocalNetworkDownError(err error) bool {
	if err == nil {
		return false
	}
	var sysErr syscall.Errno
	if errors.As(err, &sysErr) {
		switch sysErr {
		case syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.ENETDOWN:
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "network is unreachable") ||
		strings.Contains(msg, "no route to host") ||
		strings.Contains(msg, "network is down")
}

// shouldPenalizeRoute reports whether a dial failure may be written to the
// shared route-health table. It must not be when the failure is our own
// bookkeeping: a race that ran out of budget or was cancelled by a winning
// sibling says nothing about the route, and the pool dials speculatively.
// Local physical network interface outages (e.g. WiFi drops) must not penalize routes.
func shouldPenalizeRoute(ctx context.Context, err ...error) bool {
	if ctx.Err() != nil || isBackgroundDial(ctx) {
		return false
	}
	if len(err) > 0 && err[0] != nil && isLocalNetworkDownError(err[0]) {
		return false
	}
	return true
}

// nearestRetryFor reports the shortest remaining park time across hosts. It
// returns false as soon as one host is usable, because then the caller has a
// real candidate and must not wait at all.
func nearestRetryFor(hosts []string) (time.Duration, bool) {
	if len(hosts) == 0 {
		return 0, false
	}
	now := time.Now()
	routeHealthMu.RLock()
	defer routeHealthMu.RUnlock()
	nearest := time.Duration(0)
	for _, host := range hosts {
		state, ok := routeHealth[host]
		if !ok || !now.Before(state.until) {
			return 0, false
		}
		if wait := state.until.Sub(now); nearest == 0 || wait < nearest {
			nearest = wait
		}
	}
	return nearest, nearest > 0
}

// frontsForDC expands the Cloudflare domain pool into the per-DC front hosts.
func frontsForDC(dc int) []string {
	domains := cfDomainsCached()
	hosts := make([]string, 0, len(domains))
	for _, d := range domains {
		hosts = append(hosts, frontHost(dc, d))
	}
	return hosts
}

func getDCDomainAffinity(dc int) string {
	dcDomainAffinityMu.RLock()
	defer dcDomainAffinityMu.RUnlock()
	return dcDomainAffinity[dc]
}

func setDCDomainAffinity(dc int, domain string) {
	if dc <= 0 || domain == "" {
		return
	}
	dcDomainAffinityMu.Lock()
	defer dcDomainAffinityMu.Unlock()
	dcDomainAffinity[dc] = domain
}

type scopedDomainHealth struct {
	failStreak int
	lastFail   time.Time
	lastWin    time.Time
	ewmaRTT    time.Duration
}

func (s *scopedDomainHealth) latestTimestamp() time.Time {
	ts := s.lastWin
	if s.lastFail.After(ts) {
		ts = s.lastFail
	}
	return ts
}

type domainHealthEntry struct {
	chat  scopedDomainHealth
	media scopedDomainHealth
}

func (e *domainHealthEntry) scope(isMedia bool) *scopedDomainHealth {
	if isMedia {
		return &e.media
	}
	return &e.chat
}

func (e domainHealthEntry) latestTimestamp() time.Time {
	ts := e.chat.latestTimestamp()
	if mts := e.media.latestTimestamp(); mts.After(ts) {
		ts = mts
	}
	return ts
}

func domainRankGenPtr(isMedia bool) *atomic.Uint64 {
	if isMedia {
		return &domainMediaRankGen
	}
	return &domainChatRankGen
}

func bumpAllDomainRankGens() {
	domainChatRankGen.Add(1)
	domainMediaRankGen.Add(1)
}

const (
	domainHealthDecay      = 10 * time.Minute
	domainDegradeThreshold = 2
)

var domainLastPoP sync.Map // map[string]string: domain -> CF PoP telemetry code

// stripKWSSubdomain extracts "<rest>" when host starts with "kws<digits>[-<digits>].<rest>".
func stripKWSSubdomain(h string) (string, bool) {
	if !strings.HasPrefix(h, "kws") {
		return "", false
	}
	dot := strings.IndexByte(h, '.')
	if dot <= 3 || dot+1 >= len(h) {
		return "", false
	}
	sub := h[3:dot]
	if dash := strings.IndexByte(sub, '-'); dash >= 0 {
		if !isASCIIDigits(sub[:dash]) || !isASCIIDigits(sub[dash+1:]) {
			return "", false
		}
	} else if !isASCIIDigits(sub) {
		return "", false
	}
	return h[dot+1:], true
}

func extractBaseDomain(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return ""
	}
	if base, ok := stripKWSSubdomain(host); ok {
		return base
	}
	return host
}

func noteDomainPoP(host, pop string) {
	if pop == "" || host == "" {
		return
	}
	if base := extractBaseDomain(host); base != "" {
		domainLastPoP.Store(base, pop)
	}
}

func capDomainHealthLocked() {
	for len(domainHealth) > routeHealthCap {
		var oldestKey string
		var oldest time.Time
		for dom, st := range domainHealth {
			ts := st.latestTimestamp()
			if oldestKey == "" || ts.Before(oldest) {
				oldestKey, oldest = dom, ts
			}
		}
		if oldestKey == "" {
			return
		}
		delete(domainHealth, oldestKey)
	}
}

func isCFFrontHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h != "" && strings.HasPrefix(h, "kws") &&
		!strings.HasSuffix(h, ".web.telegram.org") &&
		!strings.HasSuffix(h, ".workers.dev")
}

// noteDomainDialRTTForScope records handshake RTT after HTTP 101 without
// clearing an active failStreak: bruised or throttled fronts must prove
// sustained MTProto delivery before clearing failStreak via noteDomainSuccessForScope.
func noteDomainDialRTTForScope(host string, isMedia bool, rtt time.Duration) {
	domain := extractBaseDomain(host)
	if domain == "" {
		return
	}
	now := time.Now()
	domainHealthMu.Lock()
	entry := domainHealth[domain]
	st := entry.scope(isMedia)
	if st.failStreak > 0 && !st.lastFail.IsZero() && now.Sub(st.lastFail) > domainHealthDecay {
		st.failStreak = 0
	}
	wasUnknown := st.lastWin.IsZero() && st.failStreak == 0
	if st.failStreak == 0 {
		st.lastWin = now
	}
	if rtt > 0 {
		if st.ewmaRTT <= 0 {
			st.ewmaRTT = rtt
		} else {
			st.ewmaRTT = (st.ewmaRTT*3 + rtt) / 4
		}
	}
	domainHealth[domain] = entry
	capDomainHealthLocked()
	domainHealthMu.Unlock()
	if wasUnknown {
		domainRankGenPtr(isMedia).Add(1)
	}
}

func noteDomainSuccessForScope(host string, isMedia bool, rtt time.Duration) {
	domain := extractBaseDomain(host)
	if domain == "" {
		return
	}
	now := time.Now()
	domainHealthMu.Lock()
	entry := domainHealth[domain]
	st := entry.scope(isMedia)
	wasDegraded := st.failStreak >= domainDegradeThreshold
	wasUnknown := st.lastWin.IsZero()
	st.failStreak = 0
	st.lastWin = now
	if rtt > 0 {
		if st.ewmaRTT <= 0 {
			st.ewmaRTT = rtt
		} else {
			st.ewmaRTT = (st.ewmaRTT*3 + rtt) / 4
		}
	}
	domainHealth[domain] = entry
	capDomainHealthLocked()
	domainHealthMu.Unlock()
	if wasDegraded || wasUnknown {
		domainRankGenPtr(isMedia).Add(1)
	}
}

func noteDomainSuccess(host string, rtt time.Duration) {
	noteDomainSuccessForScope(host, false, rtt)
}

func noteDomainFailureForScope(host string, isMedia bool) {
	domain := extractBaseDomain(host)
	if domain == "" {
		return
	}
	now := time.Now()
	domainHealthMu.Lock()
	entry := domainHealth[domain]
	st := entry.scope(isMedia)
	if !st.lastFail.IsZero() && now.Sub(st.lastFail) > domainHealthDecay {
		st.failStreak = 0
	}
	prev := st.failStreak
	st.failStreak++
	st.lastFail = now
	domainHealth[domain] = entry
	capDomainHealthLocked()
	domainHealthMu.Unlock()
	if prev < domainDegradeThreshold && st.failStreak >= domainDegradeThreshold {
		domainRankGenPtr(isMedia).Add(1)
	}
}

func noteDomainFailure(host string) {
	noteDomainFailureForScope(host, false)
}

func computeDomainRank(entry domainHealthEntry, ok bool, isMedia bool, now time.Time) (tier int, ewmaRTT time.Duration) {
	failStreak := 0
	var lastWin time.Time
	if ok {
		st := entry.scope(isMedia)
		failStreak = st.failStreak
		if failStreak > 0 && !st.lastFail.IsZero() && now.Sub(st.lastFail) > domainHealthDecay {
			failStreak = 0
		}
		lastWin = st.lastWin
		ewmaRTT = st.ewmaRTT
	}
	if failStreak >= domainDegradeThreshold {
		return 2, ewmaRTT
	}
	if failStreak == 0 && ok && !lastWin.IsZero() {
		return 0, ewmaRTT
	}
	return 1, ewmaRTT
}

func domainHealthRankForScope(domain string, isMedia bool, now time.Time) (tier int, ewmaRTT time.Duration) {
	domain = extractBaseDomain(domain)
	domainHealthMu.RLock()
	entry, ok := domainHealth[domain]
	domainHealthMu.RUnlock()
	return computeDomainRank(entry, ok, isMedia, now)
}

func domainIsDegradedForScope(domain string, isMedia bool) bool {
	tier, _ := domainHealthRankForScope(domain, isMedia, time.Now())
	return tier >= 2
}

func hasHealthyTierAExcludingForScope(domain string, isMedia bool) bool {
	domain = extractBaseDomain(domain)
	now := time.Now()
	domainHealthMu.RLock()
	defer domainHealthMu.RUnlock()
	for d, entry := range domainHealth {
		if d == domain {
			continue
		}
		st := entry.scope(isMedia)
		if st.failStreak > 0 || st.lastWin.IsZero() {
			continue
		}
		if now.Sub(st.lastWin) <= 30*time.Minute {
			return true
		}
	}
	return false
}

func clearDomainHealth() {
	domainHealthMu.Lock()
	clear(domainHealth)
	domainHealthMu.Unlock()
	bumpAllDomainRankGens()
}

// clampFrontRetryWait bounds a parked-front pause by both the retry ceiling and
// the caller's remaining dial budget, always leaving room for the actual dial.
func clampFrontRetryWait(ctx context.Context, wait time.Duration) time.Duration {
	if wait > frontRetryWaitLimit {
		wait = frontRetryWaitLimit
	}
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline) - frontDialReserve; remaining < wait {
			wait = remaining
		}
	}
	if wait < 0 {
		return 0
	}
	return wait
}

// frontCandidatesForRace returns up to max usable fronts for the DC (chat scope),
// prioritizing verified healthy domains while preserving rotation and non-empty fallback.
func frontCandidatesForRace(dc int, domains []string, start, max int) []string {
	return frontCandidatesForRaceForScope(dc, false, domains, start, max)
}

var (
	mediaFrontDialsMu sync.Mutex
	mediaFrontDials   = make(map[string]int)
)

// trackMediaFrontDial increments the concurrent in-flight handshake count for
// host's base domain during a media dial attempt and returns a release closure.
func trackMediaFrontDial(host string) func() {
	base := extractBaseDomain(host)
	if base == "" {
		return func() {}
	}
	mediaFrontDialsMu.Lock()
	mediaFrontDials[base]++
	mediaFrontDialsMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			mediaFrontDialsMu.Lock()
			if n := mediaFrontDials[base]; n <= 1 {
				delete(mediaFrontDials, base)
			} else {
				mediaFrontDials[base] = n - 1
			}
			mediaFrontDialsMu.Unlock()
		})
	}
}

func snapshotMediaFrontDials(domains []string) []int {
	mediaFrontDialsMu.Lock()
	defer mediaFrontDialsMu.Unlock()
	if len(mediaFrontDials) == 0 {
		return nil
	}
	counts := make([]int, len(domains))
	for i, d := range domains {
		counts[i] = mediaFrontDials[extractBaseDomain(d)]
	}
	return counts
}

type tierFrontItem struct {
	host   string
	active int
}

func appendTierHosts(dst []string, items []tierFrontItem, limit int) []string {
	for _, it := range items {
		if len(dst) >= limit {
			break
		}
		dst = append(dst, it.host)
	}
	return dst
}

// frontCandidatesForRaceForScope returns up to max usable fronts for the DC and traffic
// scope (chat vs media), prioritizing verified healthy domains (Tier A sorted/rotated
// by RTT) while preserving rotation across untested fronts and non-empty fallback.
func frontCandidatesForRaceForScope(dc int, isMedia bool, domains []string, start, max int) []string {
	if len(domains) == 0 || max <= 0 {
		return nil
	}
	if start < 0 {
		start = 0
	}
	now := time.Now()
	n := len(domains)
	hosts := make([]string, 0, max)
	seenIdx := make([]bool, n)

	candHosts := make([]string, n)
	cooling := make([]bool, n)
	until := make([]time.Time, n)
	protected := make([]bool, n)
	fallback := -1
	var earliest time.Time
	var restricted bool
	tiers := make([]int, n)
	rtts := make([]time.Duration, n)

	for i, d := range domains {
		candHosts[i] = frontHost(dc, d)
	}

	var activeCounts []int
	if isMedia {
		activeCounts = snapshotMediaFrontDials(domains)
	}

	// Batch both state snapshots under a single RLock each instead of 2*N locking roundtrips.
	routeHealthMu.RLock()
	for i, h := range candHosts {
		if st, ok := routeHealth[h]; ok && now.Before(st.until) {
			cooling[i] = true
			blocked := now.Before(st.providerUntil)
			until[i], protected[i] = st.until, blocked
			if fallback < 0 || (restricted && !blocked) || (restricted == blocked && st.until.Before(earliest)) {
				fallback, earliest, restricted = i, st.until, blocked
			}
		}
	}
	routeHealthMu.RUnlock()

	domainHealthMu.RLock()
	for i, d := range domains {
		base := extractBaseDomain(d)
		entry, ok := domainHealth[base]
		tiers[i], rtts[i] = computeDomainRank(entry, ok, isMedia, now)
	}
	domainHealthMu.RUnlock()

	balance := cfBalanceCached()
	// If a preferred affinity domain exists in the active domain pool for this DC
	// and cf_balance is disabled, try it first when healthy in this scope.
	if !balance {
		if pref := getDCDomainAffinity(dc); pref != "" {
			for i, d := range domains {
				if d == pref {
					if tiers[i] <= 1 && !cooling[i] {
						hosts = append(hosts, candHosts[i])
						seenIdx[i] = true
					}
					break
				}
			}
		}
	}

	type tierAItem struct {
		host   string
		rtt    time.Duration
		rotIdx int
		active int
	}
	var tierA []tierAItem
	var tierB []tierFrontItem
	var tierC []tierFrontItem

	for i := 0; i < n; i++ {
		idx := (start + i) % n
		if seenIdx[idx] {
			continue
		}
		seenIdx[idx] = true
		if cooling[idx] {
			continue
		}
		active := 0
		if activeCounts != nil {
			active = activeCounts[idx]
		}
		host := candHosts[idx]
		switch tiers[idx] {
		case 0:
			rtt := rtts[idx]
			if isMedia {
				rtt = mediaRankRTT(dc, host, rtt, now)
			}
			tierA = append(tierA, tierAItem{host: host, rtt: rtt, rotIdx: i, active: active})
		case 1:
			tierB = append(tierB, tierFrontItem{host: host, active: active})
		default:
			tierC = append(tierC, tierFrontItem{host: host, active: active})
		}
	}

	if len(tierA) > 1 {
		sort.Slice(tierA, func(i, j int) bool {
			if tierA[i].rtt != tierA[j].rtt {
				if tierA[i].rtt == 0 {
					return false
				}
				if tierA[j].rtt == 0 {
					return true
				}
				return tierA[i].rtt < tierA[j].rtt
			}
			return tierA[i].rotIdx < tierA[j].rotIdx
		})
		if balance {
			rot := start % len(tierA)
			tierA = append(tierA[rot:], tierA[:rot]...)
		}
		if isMedia && activeCounts != nil {
			sort.SliceStable(tierA, func(i, j int) bool {
				return tierA[i].active < tierA[j].active
			})
		}
	}
	if isMedia && activeCounts != nil {
		if len(tierB) > 1 {
			sort.SliceStable(tierB, func(i, j int) bool {
				return tierB[i].active < tierB[j].active
			})
		}
		if len(tierC) > 1 {
			sort.SliceStable(tierC, func(i, j int) bool {
				return tierC[i].active < tierC[j].active
			})
		}
	}

	rem := max - len(hosts)
	if len(tierA) > 0 && rem > 0 {
		limitA := rem
		// Reserve one slot for untested Tier-B discovery when enough slots exist
		// so newly unblocked domains can still be promoted.
		if len(tierB) > 0 && max >= 4 && limitA == rem && rem > 1 {
			limitA = rem - 1
		}
		takenA := 0
		for takenA < len(tierA) && len(hosts) < max && takenA < limitA {
			hosts = append(hosts, tierA[takenA].host)
			takenA++
		}
		hosts = appendTierHosts(hosts, tierB, max)
		for ; takenA < len(tierA) && len(hosts) < max; takenA++ {
			hosts = append(hosts, tierA[takenA].host)
		}
	} else {
		hosts = appendTierHosts(hosts, tierB, max)
	}

	hosts = appendTierHosts(hosts, tierC, max)

	// Retain a structural candidate even if all are restricted. Admission
	// enforces the provider deadline before any socket or DNS work.
	if len(hosts) == 0 && fallback >= 0 {
		// Equivalent short parks differ only by jitter. Retain the proven
		// quality/RTT order within that group.
		for i := range domains {
			if !cooling[i] || protected[i] != restricted || until[i].Sub(earliest) > time.Second {
				continue
			}
			if tiers[i] < tiers[fallback] || (tiers[i] == tiers[fallback] && rtts[i] > 0 && (rtts[fallback] == 0 || rtts[i] < rtts[fallback])) {
				fallback = i
			}
		}
		hosts = append(hosts, candHosts[fallback])
	}
	return hosts
}

var kwsPrefixes = [6]string{"", "kws1.", "kws2.", "kws3.", "kws4.", "kws5."}

// frontHost is the single source of the Cloudflare front naming scheme, shared
// by candidate building and by the parked-front check.
func frontHost(dc int, domain string) string {
	if dc >= 1 && dc <= 5 {
		return kwsPrefixes[dc] + domain
	}
	return fmt.Sprintf("kws%d.%s", dc, domain)
}

// allFrontsParked reports whether every Cloudflare front for this DC is inside
// a retry window and, if so, how long until the first one frees up.
func allFrontsParked(dc int, isMedia bool) (time.Duration, bool) {
	if host, ok := cfHostCache.Load(routeKey(dc, isMedia)); ok {
		if h, ok := host.(string); ok && h != "" && !routeCoolingDown(h) {
			return 0, false
		}
	}
	return nearestRetryFor(frontsForDC(dc))
}

func allDirectIPsBlockedForDC(dc int) bool {
	ips := directWSCheckIPsForDC(dc)
	if len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !directDialBlockedRecently(ip) {
			return false
		}
	}
	return true
}

func minWorkerCooldownForDC(dc int) (time.Duration, bool) {
	if worker := customCFWorkerCached(); worker != "" {
		host := workerHostOnly(worker)
		if host == "" {
			return 0, false
		}
		rem := workerCooldownRemaining(host, dc)
		return rem, rem > 0
	}
	var minWait time.Duration
	for _, w := range publicTunnelWorkers {
		if w == "" {
			continue
		}
		rem := workerCooldownRemaining(w, dc)
		if rem <= 0 {
			return 0, false
		}
		if minWait == 0 || rem < minWait {
			minWait = rem
		}
	}
	return minWait, minWait > 0
}

// nextExhaustedRouteWait reports the earliest cooldown expiry when every CF front
// and worker for this DC is cooling down. When checkDirect is true, it only
// returns a positive delay if static direct endpoints also recently failed.
func nextExhaustedRouteWait(dc int, isMedia, isTest, checkDirect bool) time.Duration {
	if isTest {
		return 0
	}
	if checkDirect && !allDirectIPsBlockedForDC(dc) {
		return 0
	}
	frontWait, frontsParked := allFrontsParked(dc, isMedia)
	if !frontsParked || frontWait <= 0 {
		return 0
	}
	workerWait, workersCooling := minWorkerCooldownForDC(dc)
	hasWorkerPool := customCFWorkerCached() != "" || len(publicTunnelWorkers) > 0
	if hasWorkerPool && !workersCooling {
		return 0
	}
	wait := frontWait
	if workersCooling && workerWait > 0 && workerWait < wait {
		wait = workerWait
	}
	const maxSyncWait = 10 * time.Minute
	if wait > maxSyncWait {
		wait = maxSyncWait
	}
	return wait
}

const sleepWakeDriftThreshold = 15 * time.Second

type sleepWakeDetector struct {
	prev time.Time
}

func newSleepWakeDetector() *sleepWakeDetector {
	return &sleepWakeDetector{prev: time.Now()}
}

// observe computes wall-clock advance minus monotonic advance between samples.
// On Linux/Android CLOCK_MONOTONIC pauses while suspended (Doze), whereas wall
// time keeps advancing; positive drift beyond threshold detects wakeup.
func (d *sleepWakeDetector) observe(now time.Time, threshold time.Duration) (drift time.Duration, woke bool) {
	monoDelta := now.Sub(d.prev)
	wallDelta := now.Round(0).Sub(d.prev.Round(0))
	d.prev = now
	return d.evaluateDeltas(wallDelta, monoDelta, threshold)
}

func (d *sleepWakeDetector) evaluateDeltas(wallDelta, monoDelta, threshold time.Duration) (time.Duration, bool) {
	drift := wallDelta - monoDelta
	return drift, drift > threshold
}

var networkEpoch atomic.Uint64

func currentNetworkEpoch() uint64 {
	return networkEpoch.Load()
}

func bumpNetworkEpoch() uint64 {
	setupNetwork.Lock()
	cancel := setupNetwork.cancel
	setupNetwork.ctx, setupNetwork.cancel = context.WithCancel(context.Background())
	epoch := networkEpoch.Add(1)
	setupNetwork.Unlock()
	if cancel != nil {
		cancel()
	}
	return epoch
}

func resetFrontNetworkFailures() {
	routeHealthMu.Lock()
	now := time.Now()
	for host, state := range routeHealth {
		if now.Before(state.providerUntil) {
			state.until = state.providerUntil
			state.retryAt = time.Time{}
			state.count = 0
			routeHealth[host] = state
		} else {
			delete(routeHealth, host)
		}
	}
	routeHealthMu.Unlock()
}

// resetTransientStateOnWake clears idle sockets and transient route/DNS/edge
// backoff caches after suspend/Doze wakeup without altering persistent config.
func resetTransientStateOnWake(reason string) {
	bumpNetworkEpoch()
	if reason != "" {
		logf("power: %s; resetting idle pools and transient cooldowns", reason)
	}
	resetDoHIdleConnections()
	resetH2IdleConnections()
	clearDoHCache()
	dnsCacheMu.Lock()
	dnsCacheServers = nil
	dnsCacheAt = time.Time{}
	dnsCacheMu.Unlock()

	resetFrontNetworkFailures()

	h2FailsMu.Lock()
	clear(h2Fails)
	h2FailsMu.Unlock()

	directDialFails.clear()
	clearCFEdgeHealth()
	apexSNIUnsupported.clear()
	cdn203Fails.clear()
	globalMediaCircuitBreaker.Reset()

	workerStrikesMu.Lock()
	clear(workerStrikes)
	workerStrikesMu.Unlock()

	clearDomainHealth()

	if globalWsPool != nil {
		globalWsPool.DiscardIdle()
		globalWsPool.resetBackoffs()
	}
}

// sweepRouteCaches bounds the host-keyed health maps. Keys accumulate as the
// hourly-updated Cloudflare domain list drifts, so stale entries must be
// evicted or the maps grow without bound for the lifetime of the daemon.
func sweepRouteCaches() {
	now := time.Now()
	routeHealthMu.Lock()
	for host, state := range routeHealth {
		if state.until.Before(now.Add(-10 * time.Minute)) {
			delete(routeHealth, host)
		}
	}
	capRouteHealthLocked()
	routeHealthMu.Unlock()

	domainHealthMu.Lock()
	for dom, st := range domainHealth {
		ts := st.latestTimestamp()
		if now.Sub(ts) > time.Hour {
			delete(domainHealth, dom)
		}
	}
	capDomainHealthLocked()
	domainHealthMu.Unlock()

	h2FailsMu.Lock()
	for host, until := range h2Fails {
		if until.Before(now) {
			delete(h2Fails, host)
		}
	}
	capFailMapLocked(h2Fails)
	h2FailsMu.Unlock()

	h2SuccessMu.Lock()
	for host, until := range h2Success {
		if until.Before(now) {
			delete(h2Success, host)
		}
	}
	h2SuccessMu.Unlock()

	directDialFails.expireOlderThan(now)
	cdn203Fails.expireOlderThan(now)
	cfEdgeIPFails.expireOlderThan(now)
	cfEdgePrefixFails.expireOlderThan(now)
	apexSNIUnsupported.expireOlderThan(now)

	workerCooldowns.Range(func(key, val any) bool {
		if cd, ok := val.(workerCooldownState); ok {
			if now.After(cd.until) {
				workerCooldowns.CompareAndDelete(key, val)
			}
		}
		return true
	})

	workerStrikesMu.Lock()
	for key, st := range workerStrikes {
		if now.Sub(st.first) > workerStallWindow {
			delete(workerStrikes, key)
		}
	}
	workerStrikesMu.Unlock()

	activeDomains := make(map[string]bool)
	for _, d := range cfDomainsCached() {
		activeDomains[d] = true
	}
	if w := customCFWorkerCached(); w != "" {
		parts := strings.SplitN(w, ".", 2)
		if len(parts) == 2 {
			activeDomains[parts[1]] = true
		}
	}
	if len(activeDomains) > 0 {
		domainLastPoP.Range(func(key, _ any) bool {
			if domain, ok := key.(string); ok && !activeDomains[domain] {
				domainLastPoP.Delete(key)
			}
			return true
		})
	}
}

// capRouteHealthLocked trims routeHealth to routeHealthCap, keeping the hosts
// with the longest remaining park. Callers must hold routeHealthMu. The hourly
// sweep is the primary bound; this keeps the map honest between sweeps, when a
// burst of unique hosts -- a user-edited custom worker domain among them --
// would otherwise grow it without limit until the next sweep.
func capRouteHealthLocked() {
	for len(routeHealth) > routeHealthCap {
		var oldestHost string
		var oldest time.Time
		for host, state := range routeHealth {
			if oldestHost == "" || state.until.Before(oldest) {
				oldestHost, oldest = host, state.until
			}
		}
		if oldestHost == "" {
			return
		}
		delete(routeHealth, oldestHost)
	}
}

// capFailMapLocked trims a time-keyed negative cache to routeHealthCap the
// same way; callers must hold the map's own mutex.
func capFailMapLocked(m map[string]time.Time) {
	for len(m) > routeHealthCap {
		var oldestKey string
		var oldest time.Time
		for k, until := range m {
			if oldestKey == "" || until.Before(oldest) {
				oldestKey, oldest = k, until
			}
		}
		if oldestKey == "" {
			return
		}
		delete(m, oldestKey)
	}
}

// Repeated early remote EOFs indicate a frontend that accepts the WebSocket
// upgrade but does not sustain MTProto traffic. Cool it down briefly so the
// next Telegram reconnect can select another WSS frontend. One EOF alone is
// not enough: normal client/auth flows can close short-lived connections.
func noteEarlyRemoteClose(key, host string, err error, age time.Duration, up, down int64) {
	if host == "" || age > 45*time.Second || (up+down > 4096 && down > 64) || err == nil {
		return
	}
	errLower := strings.ToLower(err.Error())
	isEOF := err == io.EOF || strings.Contains(errLower, "eof")
	isEarlyWSClose := strings.HasPrefix(errLower, "ws close") && (down <= 64 || !strings.HasPrefix(errLower, "ws close 1000"))
	if !isEOF && !isEarlyWSClose {
		return
	}
	now := time.Now()
	routeHealthMu.Lock()
	state := routeHealth[host]
	if now.Sub(state.last) > 2*time.Minute {
		state.count = 0
	}
	state.count++
	state.last = now
	series := state.count // log value: position within the current EOF series
	if state.count >= 2 {
		state.failures++
		if until := now.Add(routeBackoffWithJitter(state.failures)); until.After(state.until) {
			state.until = until
			state.retryAt = time.Time{}
		}
		state.count = 0
	}
	routeHealth[host] = state
	capRouteHealthLocked()
	cooling, until, failures := now.Before(state.until), state.until, state.failures
	routeHealthMu.Unlock()
	if cooling {
		cfHostCache.Delete(key)
		logf("WSS route %s temporarily excluded for %s after repeated early EOF (series=%d, age=%s up=%d down=%d): %v", host, time.Until(until).Round(time.Second), failures, age.Round(time.Second), up, down, err)
	} else {
		logf("WSS route %s: early remote EOF #%d (age=%s up=%d down=%d): %v", host, series, age.Round(time.Second), up, down, err)
	}
}

func isTimeout(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isTimeoutText(s string) bool {
	return strings.Contains(s, "i/o timeout") || strings.Contains(s, "deadline exceeded")
}

const (
	routeRejectNone = iota
	routeRejectRateLimit
	routeRejectForbidden
	routeRejectServer
)

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

// containsStatusCode reports whether msg contains code as a standalone status
// token rather than a substring of a TCP socket port like ":40306".
func containsStatusCode(msg, code string) bool {
	for idx := 0; idx < len(msg); {
		pos := strings.Index(msg[idx:], code)
		if pos == -1 {
			return false
		}
		abs := idx + pos
		beforeOK := abs == 0 || (!isASCIIDigit(msg[abs-1]) && msg[abs-1] != ':')
		if abs > 0 && msg[abs-1] == ':' && strings.HasSuffix(strings.TrimSpace(msg[:abs]), "code:") {
			beforeOK = true
		}
		end := abs + len(code)
		afterOK := end == len(msg) || (!isASCIIDigit(msg[end]) && msg[end] != '.')
		if beforeOK && afterOK {
			return true
		}
		idx = abs + len(code)
	}
	return false
}

// routeHTTPRejection classifies a lower-cased dial failure message. These are
// frontends rejecting the route itself (unlike timeouts or resets, which may be
// transient), so callers either cool the host down or move to the next IP.
func routeHTTPRejection(msg string) int {
	switch {
	case containsStatusCode(msg, "429") || strings.Contains(msg, "rate limit") || strings.Contains(msg, "too many requests") ||
		containsStatusCode(msg, "1015") || containsStatusCode(msg, "1027"):
		return routeRejectRateLimit
	case containsStatusCode(msg, "403") || strings.Contains(msg, "forbidden"):
		return routeRejectForbidden
	case strings.Contains(msg, "http 500") || strings.Contains(msg, "http 502") || strings.Contains(msg, "http 503") ||
		strings.Contains(msg, "http 504") || strings.Contains(msg, "http 521") || strings.Contains(msg, "http 522") ||
		strings.Contains(msg, "http 523") || strings.Contains(msg, "http 525"):
		return routeRejectServer
	}
	return routeRejectNone
}

func noteProviderResponse(host string, resp *http.Response) {
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
		wait, has := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
		noteRouteHTTPFailure(host, &RateLimitError{StatusCode: resp.StatusCode, RetryAfter: wait, HasRetryAfter: has})
	}
}

func noteRouteHTTPFailure(host string, err error) {
	if host == "" || err == nil {
		return
	}
	msg := strings.ToLower(err.Error())
	var cooldown time.Duration
	var reason string

	switch routeHTTPRejection(msg) {
	case routeRejectServer:
		// Use a short busy park unless the server supplies a retry deadline.
		var limit *RateLimitError
		if !errors.As(err, &limit) || limit.RetryAfter <= 0 {
			noteServerBusy(host, err)
			return
		}
		reason = "HTTP 503 (Retry-After)"
	case routeRejectRateLimit:
		reason = "HTTP 429 (Rate Limit)"
	case routeRejectForbidden:
		reason = "HTTP 403 (Forbidden)"
	default:
		var tlsErr *tlsHandshakeError
		if !isTimeout(err) && !isTimeoutText(msg) &&
			!(errors.As(err, &tlsErr) && (tlsErr.Kind == tlsFailReset || tlsErr.Kind == tlsFailTimeout)) {
			return
		}
		// Every front is an anycast Cloudflare edge IP and the ISP drops those
		// in waves, so a timeout or exhausted TLS reset is parked briefly without
		// exponential escalation (see frontTimeoutPark).
		noteFrontUnreachable(host, err)
		return
	}

	now := time.Now()
	routeHealthMu.Lock()
	state := routeHealth[host]
	// No new provider attempt may start during this window. Late responses
	// from overlapping attempts can only extend an explicit Retry-After.
	var rle *RateLimitError
	var retry time.Duration
	if errors.As(err, &rle) {
		retry = min(rle.RetryAfter, 24*time.Hour)
	}
	if now.Before(state.providerUntil) {
		if until := now.Add(retry); until.After(state.providerUntil) {
			state.providerUntil = until
			if until.After(state.until) {
				state.until = until
			}
			routeHealth[host] = state
		}
		routeHealthMu.Unlock()
		return
	}
	if !state.last.IsZero() && now.Sub(state.last) > 10*time.Minute {
		state.failures = 0
	}
	state.failures++
	cooldown = max(retry, min(routeBackoffWithJitter(state.failures), 5*time.Minute))
	wasCooling := now.Before(state.until)
	state.providerUntil = now.Add(cooldown)
	state.retryAt = time.Time{}
	if state.providerUntil.After(state.until) {
		state.until = state.providerUntil
	}
	state.last = now
	routeHealth[host] = state
	capRouteHealthLocked()
	routeHealthMu.Unlock()

	for dc := 1; dc <= 5; dc++ {
		for _, media := range []bool{false, true} {
			k := routeKey(dc, media)
			if v, ok := cfHostCache.Load(k); ok && v == host {
				cfHostCache.Delete(k)
			}
		}
	}

	if !wasCooling {
		logf("WSS route %s temporarily excluded for %s after %s: %v", host, cooldown.Round(time.Second), reason, err)
	}
}
