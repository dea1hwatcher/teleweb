package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
)

var (
	systemRootCAs       *x509.CertPool
	systemRootCAsOnce   sync.Once
	testRootCAsOverride atomic.Pointer[x509.CertPool]
)

var defaultAndroidCADirs = []string{
	"/system/etc/security/cacerts",
	"/apex/com.android.conscrypt/cacerts",
	"/apex/com.google.android.conscrypt/cacerts",
	"/data/misc/keychain/cacerts-added",
	"/data/misc/user/0/cacerts-added",
	"/data/misc/keychain/certs-added",
	"/etc/security/cacerts",
}

// buildRootCertPool starts from the OS system trust store when available and
// additively appends unique PEM certificates found in extraDirs without replacing it.
func buildRootCertPool(extraDirs []string) (*x509.CertPool, int) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	added := 0
	var seenPEM map[[32]byte]struct{}
	if len(extraDirs) > 0 {
		seenPEM = make(map[[32]byte]struct{}, 256)
	}
	for _, dir := range extraDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			if err != nil || len(data) == 0 {
				continue
			}
			sum := sha256.Sum256(data)
			if _, dup := seenPEM[sum]; dup {
				continue
			}
			seenPEM[sum] = struct{}{}
			if pool.AppendCertsFromPEM(data) {
				added++
			}
		}
	}
	return pool, added
}

// getSystemRootCAs loads Android trusted system and APEX root certificates.
// Go binaries compiled with GOOS=linux do not automatically search Android certificate paths.
func getSystemRootCAs() *x509.CertPool {
	if override := testRootCAsOverride.Load(); override != nil {
		return override
	}
	systemRootCAsOnce.Do(func() {
		var extraDirs []string
		if isAndroidRuntime() {
			extraDirs = defaultAndroidCADirs
		}
		pool, added := buildRootCertPool(extraDirs)
		if added > 0 {
			logf("tls: successfully loaded %d unique Android system CA certificates", added)
		}
		systemRootCAs = pool
	})
	return systemRootCAs
}

type singleflightCall[V any] struct {
	done chan struct{}
	val  V
	err  error
}

type singleflightGroup[V any] struct {
	mu    sync.Mutex
	calls map[string]*singleflightCall[V]
}

func (g *singleflightGroup[V]) Do(ctx context.Context, key string, fn func(context.Context) (V, error)) (V, error) {
	g.mu.Lock()
	if g.calls == nil {
		g.calls = make(map[string]*singleflightCall[V])
	}
	if c, ok := g.calls[key]; ok {
		g.mu.Unlock()
		select {
		case <-c.done:
			return c.val, c.err
		case <-ctx.Done():
			var zero V
			return zero, ctx.Err()
		}
	}
	c := &singleflightCall[V]{done: make(chan struct{})}
	g.calls[key] = c
	g.mu.Unlock()

	go func() {
		callCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if dl, ok := ctx.Deadline(); ok && time.Until(dl) > 3*time.Second {
			cancel()
			callCtx, cancel = context.WithDeadline(context.Background(), dl)
		}
		defer cancel()
		defer func() {
			if r := recover(); r != nil {
				c.err = fmt.Errorf("singleflight panic: %v", r)
			}
			close(c.done)
			g.mu.Lock()
			delete(g.calls, key)
			g.mu.Unlock()
		}()
		v, err := fn(callCtx)
		c.val = v
		c.err = err
	}()

	select {
	case <-c.done:
		return c.val, c.err
	case <-ctx.Done():
		var zero V
		return zero, ctx.Err()
	}
}

var (
	dnsCacheMu         sync.RWMutex
	dnsCacheServers    []string
	dnsCacheAt         time.Time
	androidDNSInflight singleflightGroup[[]string]
)

// androidDNSServers finds resolver addresses exposed by Android's netd.
// Caches discovered resolvers for 45 seconds and deduplicates concurrent getprop probes.
func androidDNSServers() []string {
	if !isAndroidRuntime() {
		dnsCacheMu.Lock()
		dnsCacheServers = []string{"77.88.8.8", "1.1.1.1", "8.8.8.8"}
		dnsCacheAt = time.Now()
		dnsCacheMu.Unlock()
		return []string{"77.88.8.8", "1.1.1.1", "8.8.8.8"}
	}
	dnsCacheMu.RLock()
	if time.Since(dnsCacheAt) < 45*time.Second && len(dnsCacheServers) > 0 {
		cached := append([]string(nil), dnsCacheServers...)
		dnsCacheMu.RUnlock()
		return cached
	}
	dnsCacheMu.RUnlock()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	epoch := currentNetworkEpoch()
	out, err := androidDNSInflight.Do(ctx, fmt.Sprintf("android-dns/%d", epoch), func(context.Context) ([]string, error) {
		return discoverAndroidDNSServers(), nil
	})
	if err != nil || len(out) == 0 {
		out = []string{"77.88.8.8", "1.1.1.1", "8.8.8.8"}
	}

	dnsCacheMu.Lock()
	if epoch == currentNetworkEpoch() {
		dnsCacheServers = out
		dnsCacheAt = time.Now()
	}
	dnsCacheMu.Unlock()
	return append([]string(nil), out...)
}

// discoverAndroidDNSServers probes Android's netd resolvers and the local
// resolv.conf, falling back to well-known public resolvers.
func discoverAndroidDNSServers() []string {
	if !isAndroidRuntime() {
		return []string{"77.88.8.8", "1.1.1.1", "8.8.8.8"}
	}
	var out []string
	seen := map[string]bool{}
	add := func(raw string) {
		a, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			return
		}
		a = a.Unmap()
		if !a.IsValid() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() {
			return
		}
		v := a.String()
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	propCtx, propCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer propCancel()
	// 1. Android property dumps (catches net.wlan0.dns1, net.rmnet_data0.dns1, net.dns1..4, etc.)
	cmdGetprop := exec.CommandContext(propCtx, "getprop")
	setCmdNoWindow(cmdGetprop)
	if b, err := cmdGetprop.Output(); err == nil && len(b) > 0 {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.Contains(strings.ToLower(line), "dns") {
				parts := strings.SplitN(line, "]: [", 2)
				if len(parts) == 2 {
					val := strings.Trim(parts[1], "]\r\n ")
					add(val)
				}
			}
		}
	} else {
		// 2. Legacy net.dns1..4 fallback if full getprop dump is unavailable
		for i := 1; i <= 4; i++ {
			c := exec.CommandContext(propCtx, "getprop", fmt.Sprintf("net.dns%d", i))
			setCmdNoWindow(c)
			b, err := c.Output()
			if err == nil {
				add(string(b))
			}
		}
	}
	// 3. /etc/resolv.conf
	if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && f[0] == "nameserver" {
				add(f[1])
			}
		}
	}
	// 4. Reliable fallback resolvers (Yandex DNS 77.88.8.8 never blocked in RU, Cloudflare, Google)
	for _, fallback := range []string{"77.88.8.8", "1.1.1.1", "8.8.8.8"} {
		add(fallback)
	}
	return out
}

var (
	androidResolverOnce sync.Once
	androidResolverInst *net.Resolver
)

func androidDNSResolver() *net.Resolver {
	androidResolverOnce.Do(func() {
		androidResolverInst = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var last error
			for _, server := range androidDNSServers() {
				d := net.Dialer{Timeout: 3 * time.Second}
				c, err := d.DialContext(ctx, network, net.JoinHostPort(server, "53"))
				if err == nil {
					return c, nil
				}
				last = err
			}
			if last == nil {
				last = errors.New("no available Android DNS servers found")
			}
			return nil, last
		}}
	})
	return androidResolverInst
}

func systemDNSResolver() *net.Resolver {
	if isAndroidRuntime() {
		return androidDNSResolver()
	}
	return net.DefaultResolver
}

type dialCandidate struct {
	name string
	dial func(ctx context.Context) (*wsConn, error)
}

func raceCandidates(ctx context.Context, candidates []dialCandidate, stagger time.Duration, maxParallel int) (*wsConn, string, error) {
	if len(candidates) == 0 {
		return nil, "", errors.New("no available candidates for connection")
	}
	if len(candidates) == 1 {
		ws, err := candidates[0].dial(ctx)
		return ws, candidates[0].name, err
	}

	epoch := currentNetworkEpoch()
	raceCtx, cancelAll := context.WithCancel(ctx)
	defer cancelAll()

	type raceRes struct {
		cand dialCandidate
		ws   *wsConn
		err  error
	}

	resCh := make(chan raceRes, len(candidates))
	drainRest := func(rem int) {
		if rem <= 0 {
			return
		}
		go func() {
			for i := 0; i < rem; i++ {
				r := <-resCh
				if r.ws != nil {
					_ = r.ws.Close()
				}
			}
		}()
	}

	nextIdx := 0
	active := 0
	var errorsSeen []string

	startNext := func() bool {
		if currentNetworkEpoch() != epoch || nextIdx >= len(candidates) || active >= maxParallel {
			return false
		}
		c := candidates[nextIdx]
		nextIdx++
		active++
		go func(cand dialCandidate) {
			ws, err := cand.dial(raceCtx)
			resCh <- raceRes{cand: cand, ws: ws, err: err}
		}(c)
		return true
	}

	startNext()

	timer := time.NewTimer(stagger)
	defer timer.Stop()

	for active > 0 || nextIdx < len(candidates) {
		select {
		case <-raceCtx.Done():
			drainRest(active)
			return nil, "", raceCtx.Err()

		case <-timer.C:
			if currentNetworkEpoch() != epoch {
				cancelAll()
				drainRest(active)
				return nil, "", errNetworkEpochChanged
			}
			if active < maxParallel && nextIdx < len(candidates) {
				startNext()
			}
			if nextIdx < len(candidates) {
				timer.Reset(stagger)
			}

		case res := <-resCh:
			active--
			if currentNetworkEpoch() != epoch {
				if res.ws != nil {
					_ = res.ws.Close()
				}
				cancelAll()
				drainRest(active)
				return nil, "", errNetworkEpochChanged
			}
			if res.err == nil && res.ws != nil {
				cancelAll()
				drainRest(active)
				return res.ws, res.cand.name, nil
			}
			errorsSeen = append(errorsSeen, fmt.Sprintf("%s: %v", res.cand.name, res.err))
			// Do not refill a freed slot here. The stagger ticker is the
			// only scheduler: refilling on every result turns a race into
			// a sequential scan when candidates fail in 100-200 ms (DNS,
			// refused, 403), and resetting the timer on each result used
			// to postpone the tick forever. The ticker refills free slots
			// on its next fire.
		}
	}

	return nil, "", fmt.Errorf("all %d candidates failed: %s", len(candidates), strings.Join(errorsSeen, " | "))
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func dialTelegramWS(ctx context.Context, dc int, isMedia bool, isTest bool) (*wsConn, error) {
	ctx, releaseSetup, epoch := networkSetupContext(ctx)
	defer releaseSetup()
	hosts := wsHostsForDC(dc, isMedia)
	if len(hosts) == 0 {
		return nil, fmt.Errorf("unknown DC: %d", dc)
	}
	// A DC without a test endpoint cannot be routed in test mode at all: the
	// test branch leaves the direct-IP list empty and skips every Cloudflare
	// candidate. DC4/DC5 define no testIP, so keep production routing for them
	// instead of a guaranteed-empty candidate list.
	if isTest && dcSpecs[dc].testIP == "" {
		isTest = false
	}
	key := routeKey(dc, isMedia)
	if isTest {
		key = fmt.Sprintf("dc%d_test_%s", dc, func() string {
			if isMedia {
				return "media"
			}
			return "main"
		}())
	}
	resolver := systemDNSResolver()

	cfPriority := cfPriorityCached()
	cfBalance := cfBalanceCached()
	worker := customCFWorkerCached()
	domains := cfDomainsCached()

	var recoveryHost string
	var candidates []dialCandidate
	var deferCandidates []dialCandidate
	seenFronts := make(map[string]bool)
	addFront := func(kind, h string) {
		if seenFronts[h] {
			return
		}
		seenFronts[h] = true
		candidates = append(candidates, dialCandidate{
			name: fmt.Sprintf("cf-%s (%s)", kind, h),
			dial: func(c context.Context) (*wsConn, error) { return dialCFHostForScope(c, resolver, h, isMedia) },
		})
	}

	// 1. Cloudflare Worker candidate
	if worker != "" && !isWorkerInCooldown(workerHostOnly(worker), dc) {
		workerHost := worker
		dst := workerDstForDC(dc)
		if isTest {
			if testIP := dcSpecs[dc].testIP; testIP != "" {
				dst = testIP
			}
		}
		candWorker := dialCandidate{
			name: fmt.Sprintf("cf-worker (%s)", workerHost),
			dial: func(c context.Context) (*wsConn, error) {
				return dialCFWorkerForScope(c, dc, dst, workerHost, isTest, isMedia)
			},
		}
		if cfPriority {
			// When CF front domains are available, do not start Worker ahead of
			// them at 0ms. Putting Worker ahead causes it to always win at ~190ms
			// and cancel stable fronts, risking mid-session stalls. Place Worker
			// in deferCandidates so fronts are raced first, with Worker dialed
			// seamlessly if fronts are slow or fail.
			if len(domains) > 0 {
				deferCandidates = append(deferCandidates, candWorker)
			} else {
				candidates = append(candidates, candWorker)
			}
		} else {
			deferCandidates = append(deferCandidates, candWorker)
		}
	}

	if !isTest {
		// 2. DC1 special preferred host: kws1.pclead.co.uk
		if dc == 1 && !cfBalance {
			const preferredDC1Host = "kws1.pclead.co.uk"
			if !routeCoolingDown(preferredDC1Host) {
				addFront("preferred", preferredDC1Host)
			}
		}

		// 3. Fast path: cached Cloudflare route, while its stamp is fresh.
		// Stale entries are cleared once so subsequent dials re-evaluate
		// without repeating stale warnings; when cfBalance is enabled, load
		// spreading inside frontCandidatesForRace takes precedence over a
		// single cached host.
		if cached, ok := cfHostCache.Load(key); ok {
			if host, ok := cached.(string); ok && host != "" {
				if !routeCacheFresh(key, host) {
					cfHostCache.Delete(key)
					deleteStaleRouteCache(key, host)
					logf("DC%d media=%t cached route %s is stale; cleared and re-evaluating all routes", dc, isMedia, host)
				} else if !cfBalance && !routeCoolingDown(host) {
					addFront("cached", host)
				}
			}
		}

		// 4. Pre-warmed route pool candidates: see cf-cached fast path above.
	}

	// 5. Direct IP routes (paired WSS frontends + DNS / Test DC IPs)
	var extraDNS []directWSEndpoint
	wsUpgradePath := "/apiws"
	if isTest {
		wsUpgradePath = "/apiws_test"
	} else {
		dnsHosts := wsDirectHostNamesForDC(dc, isMedia)
		hasOverride := false
		if overrides := dcOverridesCached(); len(overrides) > 0 && overrides[dc] != "" {
			hasOverride = true
		}
		// Supplement static WS frontends with live DNS only when no static
		// IP exists for this DC, avoiding a synchronous 50ms stall ahead of
		// every !cfPriority connection on censored networks.
		if !hasOverride && len(dcWSFronts[dc]) == 0 && len(dnsHosts) > 0 {
			resolved := make([][]netip.Addr, len(dnsHosts))
			var dnsWG sync.WaitGroup
			for i, h := range dnsHosts {
				dnsWG.Add(1)
				go func(i int, h string) {
					defer dnsWG.Done()
					if ips, err := resolver.LookupNetIP(ctx, "ip4", h); err == nil {
						resolved[i] = ips
					}
				}(i, h)
			}
			dnsWG.Wait()
			for i, ips := range resolved {
				h := dnsHosts[i]
				for _, ip := range filterIPv4Addrs(ips) {
					extraDNS = append(extraDNS, directWSEndpoint{ip: ip.String(), host: h})
				}
			}
		}
	}

	directEndpoints := directWSEndpointsForDC(dc, isMedia, isTest, extraDNS...)
	activeDirectCount := 0
	for _, ep := range directEndpoints {
		if !directDialBlockedRecently(ep.ip) {
			activeDirectCount++
		}
	}
	directAttempts, directStagger, directDialTimeout := 2, 450*time.Millisecond, 1350*time.Millisecond
	if activeDirectCount <= 1 {
		directAttempts, directStagger, directDialTimeout = 3, 400*time.Millisecond, 1500*time.Millisecond
	}

	earlyDirectAdded := 0
	if allowDirectTrial(ctx, dc, isMedia, isTest) {
		trial := dialCandidate{name: "direct-dns-media", dial: func(c context.Context) (*wsConn, error) {
			return dialMediaTrial(c, resolver, dc, epoch, directEndpoints)
		}}
		if cfPriority {
			deferCandidates = append(deferCandidates, trial)
		} else {
			candidates = append(candidates, trial)
			earlyDirectAdded++
		}
	}
	for _, ep := range directEndpoints {
		ipStr := ep.ip
		targetHost := ep.host
		if directDialBlockedRecently(ipStr) {
			continue
		}
		candDirect := dialCandidate{
			name: fmt.Sprintf("direct (%s@%s)", targetHost, ipStr),
			dial: func(c context.Context) (*wsConn, error) {
				if directDialBlockedRecently(ipStr) {
					return nil, fmt.Errorf("direct endpoint %s blocked recently", ipStr)
				}
				for escalations := 0; ; escalations++ {
					attemptCtx, cancel := context.WithTimeout(c, 2500*time.Millisecond)
					raw, err := hedgedTrackedDial(attemptCtx, "tcp4", net.JoinHostPort(ipStr, "443"), directDialTimeout, directStagger, directAttempts)
					if err != nil {
						cancel()
						if currentNetworkEpoch() == epoch && shouldPenalizeRoute(c, err) && !errors.Is(err, context.Canceled) {
							directDialMarkFail(ipStr)
						}
						return nil, err
					}
					if c.Err() != nil || epoch != currentNetworkEpoch() {
						cancel()
						_ = raw.Close()
						return nil, errNetworkEpochChanged
					}
					directDialMarkReachable(ipStr)
					setConnSockOpts(raw)
					ws, err := finishTelegramWSPath(attemptCtx, raw, targetHost, wsUpgradePath)
					cancel()
					if err == nil {
						return ws, nil
					}
					if escalations < maxTLSEvasionEscalations && handleTLSHandshakeFailure(c, targetHost, err) && remainingDialBudget(c) >= 800*time.Millisecond {
						continue
					}
					return nil, err
				}
			},
		}
		// Keep at most 2 direct slots ahead of cf-domain candidates when fronts exist
		// so censored SYN-drops still let Cloudflare start dialing at 500ms.
		if !cfPriority && !(isMedia && globalMediaCircuitBreaker.IsBlocked(dc)) && (isTest || len(domains) == 0 || earlyDirectAdded < 2) {
			candidates = append(candidates, candDirect)
			earlyDirectAdded++
		} else {
			deferCandidates = append(deferCandidates, candDirect)
		}
	}

	if !isTest {
		// 6. Cloudflare Fronting Domains, capped and rotating (see
		// maxFrontsPerRace): an uncapped list cannot be raced within the
		// client's dial budget, and every attempt would end in a ctx expiry
		// instead of a verdict.
		if len(domains) > 0 {
			start := int(atomic.AddUint64(&cfFrontSeq, 1) % uint64(len(domains)))
			for _, host := range frontCandidatesForRaceForScope(dc, isMedia, domains, start, maxFrontsPerRace) {
				if routeCoolingDown(host) {
					if recoveryHost == "" {
						recoveryHost = host
					}
					continue
				}
				addFront("domain", host)
			}
		}

		// 7. Public Cloudflare Worker fallback (Tier-3), tried before direct IPs
		// in deferCandidates when cfPriority is active so working Workers are not
		// starved behind blocked direct Telegram endpoints.
		if worker == "" {
			if pubWorkers := availablePublicWorkers(dc); len(pubWorkers) > 0 {
				dst := workerDstForDC(dc)
				var workerCands []dialCandidate
				for _, pubWorker := range pubWorkers {
					w := pubWorker
					candPubWorker := dialCandidate{
						name: fmt.Sprintf("cf-worker (%s)", w),
						dial: func(c context.Context) (*wsConn, error) {
							return dialCFWorkerForScope(c, dc, dst, w, false, isMedia)
						},
					}
					workerCands = append(workerCands, candPubWorker)
				}
				if cfPriority {
					deferCandidates = append(workerCands, deferCandidates...)
				} else {
					deferCandidates = append(deferCandidates, workerCands...)
				}
			}
		}
	}

	// Tier-A internal rotation inside frontCandidatesForRace already spreads
	// load across proven-healthy fronts when cfBalance is enabled; rotating all
	// candidates blindly would push degraded Tier-C fronts ahead of healthy ones.
	candidates = append(candidates, deferCandidates...)

	if len(candidates) == 0 && recoveryHost == "" {
		return nil, fmt.Errorf("no available routes for DC%d media=%t", dc, isMedia)
	}

	// Parallel Happy Eyeballs v2 connection racing with 250ms stagger
	ws, winningRoute, err := raceCandidates(ctx, candidates, 250*time.Millisecond, 3)
	if err != nil && recoveryHost != "" && currentNetworkEpoch() == epoch && waitForFrontRecovery(ctx, recoveryHost) {
		ws, err = dialCFHostForScope(ctx, resolver, recoveryHost, isMedia)
		winningRoute = fmt.Sprintf("cf-domain (%s)", recoveryHost)
	}
	if err != nil {
		return nil, err
	}
	if currentNetworkEpoch() != epoch {
		if ws != nil {
			_ = ws.Close()
		}
		return nil, errNetworkEpochChanged
	}

	logf("DC%d media=%t Happy Eyeballs winner: %s", dc, isMedia, winningRoute)
	if h := extractWinningCFHost(winningRoute); h != "" && !cfBalance && !strings.HasPrefix(winningRoute, "cf-worker") {
		cfHostCache.Store(key, h)
		saveRouteCache(key, h)
		if _, domain, ok := strings.Cut(h, "."); ok && domain != "" && (!isMedia || getDCDomainAffinity(dc) == "") {
			setDCDomainAffinity(dc, domain)
		}
	}

	return ws, nil
}

func extractWinningCFHost(winningRoute string) string {
	if !strings.HasPrefix(winningRoute, "cf-") {
		return ""
	}
	start := strings.IndexByte(winningRoute, '(')
	if start == -1 {
		return ""
	}
	end := strings.IndexByte(winningRoute[start:], ')')
	if end <= 1 {
		return ""
	}
	return winningRoute[start+1 : start+end]
}

const (
	maxConcurrentCFDials = 8
	maxBackgroundCFDials = 2
	maxMediaCFDials      = 4
)

var (
	cfDialSem      = make(chan struct{}, maxConcurrentCFDials)
	bgCFDialSem    = make(chan struct{}, maxBackgroundCFDials)
	mediaCFDialSem = make(chan struct{}, maxMediaCFDials)
)

func acquireCFDialSlot(ctx context.Context) (func(), error) {
	return acquireCFDialSlotForScope(ctx, false)
}

// acquireCFDialSlotForScope bounds total concurrent Cloudflare handshakes while
// isolating background pool refills (bgCFDialSem) and foreground media dials
// (mediaCFDialSem) so burst downloads cannot starve urgent chat connects.
func acquireCFDialSlotForScope(ctx context.Context, isMedia bool) (func(), error) {
	var subSem chan struct{}
	if isBackgroundDial(ctx) {
		subSem = bgCFDialSem
	} else if isMedia {
		subSem = mediaCFDialSem
	}
	if subSem != nil {
		select {
		case subSem <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	select {
	case cfDialSem <- struct{}{}:
		return func() {
			<-cfDialSem
			if subSem != nil {
				<-subSem
			}
		}, nil
	case <-ctx.Done():
		if subSem != nil {
			<-subSem
		}
		return nil, ctx.Err()
	}
}

// filterIPv4Addrs unmaps IPv4-mapped IPv6 addresses (for example ::ffff:127.0.0.2
// returned by net.Resolver.LookupNetIP from /etc/hosts) and returns only IPv4
// addresses.
func filterIPv4Addrs(ips []netip.Addr) []netip.Addr {
	if len(ips) == 0 {
		return nil
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.Is4() {
			out = append(out, ip)
		}
	}
	return out
}

var (
	cgnatPrefix4    = netip.MustParsePrefix("100.64.0.0/10")
	specialUseNets4 = []netip.Prefix{
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
	// Public Cloudflare Anycast IPs spread across distinct /16 prefixes, used
	// only when DNS resolution fails or returns spoofed non-public addresses.
	// Includes verified reserve anycast edges (8.6.112.6, 8.47.69.6) discovered
	// via Zephyron/ZDT-D audits alongside standard /16 Cloudflare blocks.
	cfAnycastFallbackAddrs = []netip.Addr{
		netip.MustParseAddr("104.16.132.229"),
		netip.MustParseAddr("172.67.153.159"),
		netip.MustParseAddr("162.159.192.1"),
		netip.MustParseAddr("188.114.97.1"),
		netip.MustParseAddr("8.6.112.6"),
		netip.MustParseAddr("8.47.69.6"),
	}
	lastDNSBogonWarnNs      atomic.Int64
	lastCFDNSFallbackWarnNs atomic.Int64
)

// isUsablePublicIPv4 rejects unspecified, loopback, RFC 1918 private,
// link-local, multicast, CGNAT (100.64.0.0/10), and reserved/documentation IPv4
// addresses so ISP DNS sinkholes and ad-blocking resolvers cannot poison routes.
func isUsablePublicIPv4(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.Is4() {
		return false
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || !ip.IsGlobalUnicast() {
		return false
	}
	if cgnatPrefix4.Contains(ip) {
		return false
	}
	for _, prefix := range specialUseNets4 {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func filterPublicIPv4Addrs(ips []netip.Addr) []netip.Addr {
	if len(ips) == 0 {
		return nil
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if isUsablePublicIPv4(ip) {
			out = append(out, ip)
		}
	}
	return out
}

func isLocalOrTestHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return true
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	if h == "localhost" || !strings.Contains(h, ".") {
		return true
	}
	for _, suffix := range []string{".localhost", ".test", ".invalid", ".local", ".internal", ".localdomain", ".arpa", ".home.arpa"} {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	return false
}

func isCloudflareAnycastFallbackEligible(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if isLocalOrTestHostname(h) {
		return false
	}
	if strings.HasSuffix(h, ".workers.dev") || strings.HasSuffix(h, ".pages.dev") {
		return true
	}
	if cw := workerHostOnly(customCFWorkerCached()); cw != "" && strings.EqualFold(cw, h) {
		return true
	}
	if cd := customCFDomainCached(); cd != "" && (strings.EqualFold(cd, h) || strings.HasSuffix(h, "."+cd)) {
		return true
	}
	for _, d := range cfDomainsCached() {
		d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if d != "" && (h == d || strings.HasSuffix(h, "."+d)) {
			return true
		}
	}
	return false
}

func resolveHostIPv4(ctx context.Context, resolver *net.Resolver, host string, dohTimeout, dnsTimeout time.Duration) ([]netip.Addr, error) {
	isTestOrLocal := isLocalOrTestHostname(host)
	filterAddrs := func(raw []netip.Addr) []netip.Addr {
		if isTestOrLocal {
			return filterIPv4Addrs(raw)
		}
		return filterPublicIPv4Addrs(raw)
	}
	if resolver == nil {
		resolver = systemDNSResolver()
	}
	runSystemDNS := func(sysCtx context.Context) ([]netip.Addr, error) {
		if dnsTimeout > 0 {
			var dnsCancel context.CancelFunc
			sysCtx, dnsCancel = context.WithTimeout(sysCtx, dnsTimeout)
			defer dnsCancel()
		}
		ips, err := resolver.LookupNetIP(sysCtx, "ip4", host)
		if err != nil {
			return nil, err
		}
		v4 := filterIPv4Addrs(ips)
		if len(v4) == 0 {
			return nil, nil
		}
		if !isTestOrLocal {
			pub := filterPublicIPv4Addrs(v4)
			if len(pub) == 0 {
				if shouldLogThrottled(&lastDNSBogonWarnNs, time.Now(), 30*time.Second) {
					logf("dns: ignoring non-public IPv4 answer %v for %s", v4, host)
				}
				return nil, fmt.Errorf("DNS returned only non-public IPv4 addresses for %s", host)
			}
			return pub, nil
		}
		return v4, nil
	}

	if doHEnabledCached() {
		type dnsLookupRes struct {
			ips []netip.Addr
			err error
		}
		dohCh := make(chan dnsLookupRes, 1)
		raceCtx, cancelRace := context.WithCancel(ctx)
		defer cancelRace()

		go func() {
			dohCtx, dohCancel := context.WithTimeout(raceCtx, dohTimeout)
			dohIPs, err := resolveDoHRace(dohCtx, host)
			dohCancel()
			if err == nil {
				if cleaned := filterAddrs(dohIPs); len(cleaned) > 0 {
					dohCh <- dnsLookupRes{ips: cleaned}
					return
				}
			}
			dohCh <- dnsLookupRes{err: err}
		}()

		const hedgeDelay = 180 * time.Millisecond
		hedgeTimer := time.NewTimer(hedgeDelay)
		defer hedgeTimer.Stop()

		select {
		case res := <-dohCh:
			if res.err == nil && len(res.ips) > 0 {
				return res.ips, nil
			}
			return runSystemDNS(ctx)
		case <-hedgeTimer.C:
			sysCh := make(chan dnsLookupRes, 1)
			go func() {
				ips, err := runSystemDNS(raceCtx)
				sysCh <- dnsLookupRes{ips: ips, err: err}
			}()
			dohDone, sysDone := false, false
			var lastSysErr error
			for !(dohDone && sysDone) {
				select {
				case res := <-dohCh:
					dohDone = true
					if res.err == nil && len(res.ips) > 0 {
						return res.ips, nil
					}
				case res := <-sysCh:
					sysDone = true
					lastSysErr = res.err
					if res.err == nil && len(res.ips) > 0 {
						return res.ips, nil
					}
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			if lastSysErr != nil {
				return nil, lastSysErr
			}
			return nil, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return runSystemDNS(ctx)
}

func resolveCloudflareIPv4(ctx context.Context, resolver *net.Resolver, host string, dohTimeout, dnsTimeout time.Duration) ([]netip.Addr, error) {
	ips, err := resolveHostIPv4(ctx, resolver, host, dohTimeout, dnsTimeout)
	if err == nil && len(ips) > 0 {
		return ips, nil
	}
	if ctx.Err() == nil && isCloudflareAnycastFallbackEligible(host) {
		if shouldLogThrottled(&lastCFDNSFallbackWarnNs, time.Now(), 30*time.Second) {
			logf("dns: using Cloudflare Anycast fallback IPs for %s (lookup err: %v)", host, err)
		}
		return append([]netip.Addr(nil), cfAnycastFallbackAddrs...), nil
	}
	return ips, err
}

const (
	maxTLSEvasionEscalations = 3
	maxApexSNIFallbacks      = 2
)

type edgeDialConfig struct {
	ips            []netip.Addr
	port           string
	orderIPs       bool
	hostKey        string
	attemptTimeout time.Duration
	dialTimeout    time.Duration
	trackEdgeIP    bool
	onAttemptDone  func(ipStr string, tcpPhase bool, err error)
	onFailure      func(err error, escalated bool) (terminal bool)
	connectWS      func(attemptCtx context.Context, raw net.Conn, helloID utls.ClientHelloID) (*wsConn, error)
}

func dialEdgeWSAttempts(ctx context.Context, cfg edgeDialConfig) (*wsConn, string, error) {
	port := cfg.port
	if port == "" {
		port = "443"
	}
	ips := filterIPv4Addrs(cfg.ips)
	if len(ips) == 0 {
		return nil, "", errors.New("DNS returned no IPv4 addresses")
	}
	if cfg.orderIPs {
		ips = orderCFEdgeIPs(ips)
	}

	var lastErr error
	var lastIP string
	escalations := 0
	apexFallbacks := 0
	escalatedDuringPass := false
	didEscalatedSweep := false
	limit := len(ips)
	for i := 0; i < limit; i++ {
		if ctx.Err() != nil {
			return nil, lastIP, ctx.Err()
		}
		ipStr := ips[i].String()
		if didEscalatedSweep && cfg.trackEdgeIP && cfEdgeIPBlockedRecently(ipStr) {
			continue
		}
		lastIP = ipStr
		attemptCtx, cancel := context.WithTimeout(ctx, cfg.attemptTimeout)
		dialTimeout := cfg.dialTimeout
		maxTCPAttempts, tcpStagger := 2, 450*time.Millisecond
		if len(ips) <= 1 {
			maxTCPAttempts, tcpStagger = 3, 400*time.Millisecond
			if dialTimeout < 1500*time.Millisecond && cfg.attemptTimeout > 2000*time.Millisecond {
				dialTimeout = cfg.attemptTimeout - 500*time.Millisecond
			}
		}
		raw, e := hedgedTrackedDial(attemptCtx, "tcp4", net.JoinHostPort(ipStr, port), dialTimeout, tcpStagger, maxTCPAttempts)
		if e != nil {
			cancel()
			if cfg.onAttemptDone != nil {
				cfg.onAttemptDone(ipStr, true, e)
			}
			if cfg.trackEdgeIP && shouldPenalizeRoute(ctx, e) && (isTimeout(e) || isTimeoutText(e.Error())) {
				cfEdgeIPMarkFail(ipStr)
				if cfg.onFailure != nil && cfg.onFailure(e, false) {
					return nil, ipStr, e
				}
			}
			if ctx.Err() != nil {
				return nil, ipStr, ctx.Err()
			}
			lastErr = e
			if !didEscalatedSweep && escalatedDuringPass && i == limit-1 && len(ips) > 1 && remainingDialBudget(ctx) >= 700*time.Millisecond {
				didEscalatedSweep = true
				escalatedDuringPass = false
				limit = len(ips) - 1
				i = -1
			}
			continue
		}
		setConnSockOpts(raw)
		helloID := utls.HelloChrome_Auto
		if i%2 == 1 || utlsFirefoxCached() {
			helloID = utls.HelloFirefox_Auto
		}
		ws, e := cfg.connectWS(attemptCtx, raw, helloID)
		cancel()
		if cfg.onAttemptDone != nil {
			cfg.onAttemptDone(ipStr, false, e)
		}
		if e == nil {
			if cfg.trackEdgeIP {
				cfEdgeIPMarkReachable(ipStr)
			}
			return ws, ipStr, nil
		}
		_ = raw.Close()
		if ctx.Err() != nil {
			return nil, ipStr, ctx.Err()
		}
		var apexFallbackErr *apexSNIFallbackError
		if errors.As(e, &apexFallbackErr) {
			if apexFallbacks < maxApexSNIFallbacks && remainingDialBudget(ctx) >= 700*time.Millisecond {
				apexFallbacks++
				lastErr = apexFallbackErr.Err
				i--
				continue
			}
			lastErr = apexFallbackErr.Err
			continue
		}
		var tlsErr *tlsHandshakeError
		isTLSFail := errors.As(e, &tlsErr) && (tlsErr.Kind == tlsFailReset || tlsErr.Kind == tlsFailTimeout)
		escalated := handleTLSHandshakeFailure(ctx, cfg.hostKey, e)
		if escalated {
			escalatedDuringPass = true
		}
		if cfg.trackEdgeIP && shouldPenalizeRoute(ctx, e) && !escalated && (isTLSFail || isTimeout(e) || isTimeoutText(e.Error())) {
			cfEdgeIPMarkFail(ipStr)
		}
		if escalated && i == limit-1 && escalations < maxTLSEvasionEscalations && remainingDialBudget(ctx) >= 700*time.Millisecond {
			escalations++
			lastErr = e
			i--
			continue
		}
		if !escalated && !didEscalatedSweep && escalatedDuringPass && i == limit-1 && len(ips) > 1 && remainingDialBudget(ctx) >= 700*time.Millisecond {
			didEscalatedSweep = true
			escalatedDuringPass = false
			limit = len(ips) - 1
			lastErr = e
			i = -1
			continue
		}
		if cfg.onFailure != nil && cfg.onFailure(e, escalated) {
			return nil, ipStr, e
		}
		lastErr = e
	}
	return nil, lastIP, lastErr
}

func dialCFHost(ctx context.Context, resolver *net.Resolver, host string) (*wsConn, error) {
	return dialCFHostForScope(ctx, resolver, host, false)
}

var errFrontCooling = errors.New("front temporarily unavailable")
var errNetworkEpochChanged = errors.New("network epoch changed during dial")

func dialCFHostForScope(ctx context.Context, resolver *net.Resolver, host string, isMedia bool) (*wsConn, error) {
	epoch := currentNetworkEpoch()
	unreserve, err := reserveFront(ctx, host, epoch)
	if err != nil {
		return nil, err
	}
	defer unreserve()
	if isMedia {
		defer trackMediaFrontDial(host)()
	}
	ips, err := resolveCloudflareIPv4(ctx, resolver, host, 1500*time.Millisecond, 1500*time.Millisecond)
	if err != nil {
		return nil, fmt.Errorf("DNS: %w", err)
	}
	release, err := acquireCFDialSlotForScope(ctx, isMedia)
	if err != nil {
		return nil, err
	}
	defer release()
	hostKey := tlsEvasionHostKey(host, true)
	dialStart := time.Now()
	ws, _, err := dialEdgeWSAttempts(ctx, edgeDialConfig{
		ips:            ips,
		orderIPs:       true,
		hostKey:        hostKey,
		attemptTimeout: 2000 * time.Millisecond,
		dialTimeout:    1200 * time.Millisecond,
		trackEdgeIP:    true,
		onFailure: func(e error, escalated bool) bool {
			if e == nil {
				return false
			}
			rej := routeHTTPRejection(strings.ToLower(e.Error()))
			if !escalated && rej != routeRejectNone && currentNetworkEpoch() == epoch && shouldPenalizeRoute(ctx, e) {
				noteRouteHTTPFailure(host, e)
			}
			// A rejected route will reject the next IP the same way: stop
			// trying this host instead of burning the dial budget on it.
			return rej != routeRejectNone
		},
		connectWS: func(attemptCtx context.Context, raw net.Conn, helloID utls.ClientHelloID) (*wsConn, error) {
			return finishTelegramWS(attemptCtx, raw, host, helloID)
		},
	})
	if err != nil {
		if currentNetworkEpoch() != epoch {
			return nil, errNetworkEpochChanged
		}
		if ctx.Err() == nil && !isLocalNetworkDownError(err) {
			rej := routeHTTPRejection(strings.ToLower(err.Error()))
			penalize := shouldPenalizeRoute(ctx, err)
			if rej == routeRejectNone && penalize {
				noteRouteHTTPFailure(host, err)
			}
			if rej != routeRejectServer && penalize {
				noteDomainFailureForScope(host, isMedia)
			}
		}
		return nil, err
	}
	if currentNetworkEpoch() != epoch {
		_ = ws.Close()
		return nil, errNetworkEpochChanged
	}
	// A concurrent H2 response may have installed a server restriction.
	routeHealthMu.Lock()
	if !time.Now().Before(routeHealth[host].providerUntil) {
		delete(routeHealth, host)
	}
	routeHealthMu.Unlock()
	touchTLSEvasionHost(tlsEvasionHostKey(host, true))
	noteDomainDialRTTForScope(host, isMedia, time.Since(dialStart))
	if ws.cfPoP != "" {
		noteDomainPoP(host, ws.cfPoP)
	}
	return ws, nil
}

func configuredFrontingSNI() string {
	return cachedFileRead("fronting-sni", func() any {
		b, err := os.ReadFile(path("fronting-sni"))
		if err == nil {
			s := strings.TrimSpace(string(b))
			if s != "" && !strings.EqualFold(s, "none") && !strings.EqualFold(s, "disable") {
				return s
			}
		}
		return ""
	}).(string)
}

// shouldSkipTLSVerify keeps certificate verification on for every route whose
// TLS name matches the dialed host (kws relays, CF-fronted domains, workers.dev
// endpoints all present valid certificates). Verification is disabled only for
// an explicit fronting-sni override, which presents a name no public CA can
// certify — the deliberate trade-off of that feature.
func shouldSkipTLSVerify(host, sni string) bool {
	return !strings.EqualFold(strings.TrimSpace(host), strings.TrimSpace(sni))
}

// apexSNIUnsupported remembers Cloudflare front zones whose edge certificate
// or SaaS router rejected zone-apex SNI (e.g. missing apex SAN or 421/403).
var apexSNIUnsupported = newFailCache(30 * time.Minute)

type apexSNIFallbackError struct {
	Err error
}

func (e *apexSNIFallbackError) Error() string { return e.Err.Error() }

func (e *apexSNIFallbackError) Unwrap() error { return e.Err }

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// frontApexSNI strips a leading "kws<digits>[-<digits>]." label from a
// Cloudflare front host (e.g. "kws2.pclead.co.uk" -> "pclead.co.uk") so the
// clear-text TLS ClientHello SNI does not advertise the kws* subdomain prefix,
// while the encrypted HTTP Upgrade Host header still carries the full host.
func frontApexSNI(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if !isCFFrontHost(h) {
		return ""
	}
	base, ok := stripKWSSubdomain(h)
	if !ok || !strings.Contains(base, ".") {
		return ""
	}
	return base
}

func isCertVerificationErr(err error) bool {
	if err == nil {
		return false
	}
	var hostErr x509.HostnameError
	var invalidErr x509.CertificateInvalidError
	var authErr x509.UnknownAuthorityError
	return errors.As(err, &hostErr) || errors.As(err, &invalidErr) || errors.As(err, &authErr)
}

func isApexSNIHTTPMismatch(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return containsStatusCode(msg, "421") || containsStatusCode(msg, "403")
}

// tlsHandshakeForHost returns the SNI to send on the wire and whether
// certificate verification has to be skipped for this dial.
//
// The fronting-SNI override belongs to Cloudflare-fronted routes only: it is
// what lets the daemon talk to a front while disguising the SNI. Direct dials
// to Telegram endpoints and worker sessions have no use for it -- and applying
// it there silently disabled certificate verification for a connection that
// needs no disguise at all. When zone_sni is enabled without an explicit
// fronting-sni override, CF fronts present the zone apex SNI (e.g. pclead.co.uk)
// with full CA + SAN hostname verification kept ON (skipVerify=false).
func tlsHandshakeForHost(host string, honorFrontingSNI bool) (sni string, skipVerify bool) {
	sni = host
	if honorFrontingSNI {
		if custom := configuredFrontingSNI(); custom != "" {
			sni = custom
			return sni, shouldSkipTLSVerify(host, sni)
		}
		if zoneSNICached() {
			if apex := frontApexSNI(host); apex != "" && !apexSNIUnsupported.blockedRecently(apex) {
				return apex, false
			}
		}
	}
	return sni, shouldSkipTLSVerify(host, sni)
}

// verifyFrontingPeerChain is attached when a fronting-SNI override forces
// InsecureSkipVerify. The presented name deliberately differs from the dialed
// host, so uTLS's own hostname check cannot succeed — but the certificate must
// still chain to a system-trusted CA. Without this callback any self-signed
// certificate from an on-path device would terminate the WSS session.
func verifyFrontingPeerChain(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	if len(rawCerts) == 0 {
		return errors.New("TLS: peer sent no certificate")
	}
	certs := make([]*x509.Certificate, 0, len(rawCerts))
	for _, raw := range rawCerts {
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			return fmt.Errorf("TLS: malformed peer certificate: %w", err)
		}
		certs = append(certs, c)
	}
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{
		Roots:         getSystemRootCAs(),
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return fmt.Errorf("TLS: peer certificate is not anchored in the system trust store: %w", err)
	}
	return nil
}

func filterUTLSHTTP1Extensions(exts []utls.TLSExtension) []utls.TLSExtension {
	found := false
	for _, extension := range exts {
		if alpn, ok := extension.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"http/1.1"}
			found = true
		}
		if sc, ok := extension.(*utls.SupportedCurvesExtension); ok {
			var filtered []utls.CurveID
			for _, c := range sc.Curves {
				// Strip Post-Quantum groups (e.g. X25519Kyber768Draft00, X25519MLKEM768) that trigger TSPU blocks
				if c == utls.X25519 || c == utls.CurveP256 || c == utls.CurveP384 || c == utls.CurveP521 {
					filtered = append(filtered, c)
				}
			}
			if len(filtered) > 0 {
				sc.Curves = filtered
			}
		}
		if ks, ok := extension.(*utls.KeyShareExtension); ok {
			var filtered []utls.KeyShare
			for _, k := range ks.KeyShares {
				if k.Group == utls.X25519 || k.Group == utls.CurveP256 {
					filtered = append(filtered, k)
				}
			}
			if len(filtered) > 0 {
				ks.KeyShares = filtered
			}
		}
	}
	if !found {
		exts = append(exts, &utls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}})
	}
	return exts
}

func prepareUTLSForHTTP1WithProfile(conn *utls.UConn, profile tlsEvasionProfile) error {
	if err := conn.BuildHandshakeState(); err != nil {
		return err
	}
	conn.Extensions = filterUTLSHTTP1Extensions(conn.Extensions)
	applyPreSNIPadding(conn, profile)
	return conn.BuildHandshakeState()
}

// newHTTP1UTLSConn pre-filters the preset's ClientHelloSpec before ApplyPreset so
// utls never generates discarded ML-KEM-768 keys or builds ClientHello thrice.
func newHTTP1UTLSConn(raw net.Conn, uConfig *utls.Config, helloID utls.ClientHelloID, profile tlsEvasionProfile) (*utls.UConn, error) {
	if helloID != utls.HelloCustom {
		if spec, err := utls.UTLSIdToSpec(helloID); err == nil {
			spec.Extensions = insertPreSNIPaddingExtensions(filterUTLSHTTP1Extensions(spec.Extensions), profile)
			uConn := utls.UClient(raw, uConfig, utls.HelloCustom)
			if err := uConn.ApplyPreset(&spec); err != nil {
				return nil, err
			}
			return uConn, nil
		}
	}
	uConn := utls.UClient(raw, uConfig, helloID)
	if err := prepareUTLSForHTTP1WithProfile(uConn, profile); err != nil {
		return nil, err
	}
	return uConn, nil
}

func finishTelegramWS(ctx context.Context, raw net.Conn, host string, helloIDs ...utls.ClientHelloID) (*wsConn, error) {
	return finishTLSAndUpgrade(ctx, raw, host, "/apiws", true, helloIDs...)
}

// finishTelegramWSPath performs the TLS handshake plus WebSocket upgrade for a
// direct dial to a Telegram endpoint by IP. Fronting-SNI overrides belong to
// Cloudflare-fronted hosts only: applying one here would silently disable
// certificate verification for a session that needs no disguise.
func finishTelegramWSPath(ctx context.Context, raw net.Conn, host string, path string, helloIDs ...utls.ClientHelloID) (*wsConn, error) {
	return finishTLSAndUpgrade(ctx, raw, host, path, false, helloIDs...)
}

// finishTLSAndUpgrade performs the uTLS handshake plus the WebSocket upgrade
// on an already-dialed raw connection. honorFrontingSNI switches the SNI to
// the configured fronting value, which real Telegram endpoints accept for
// CF-fronted domains; direct and worker endpoints must keep their real
// hostname (and their certificate verification).
func finishTLSAndUpgrade(ctx context.Context, raw net.Conn, host, path string, honorFrontingSNI bool, helloIDs ...utls.ClientHelloID) (*wsConn, error) {
	setConnSockOpts(raw)
	sni, skipVerify := tlsHandshakeForHost(host, honorFrontingSNI)
	usedApexSNI := honorFrontingSNI && !skipVerify && !strings.EqualFold(strings.TrimSpace(sni), strings.TrimSpace(host))
	profile := tlsProfileForHost(sni)
	uConfig := &utls.Config{
		ServerName:                  sni,
		MinVersion:                  utls.VersionTLS12,
		RootCAs:                     getSystemRootCAs(),
		InsecureSkipVerify:          skipVerify,
		NextProtos:                  []string{"http/1.1"},
		DynamicRecordSizingDisabled: true,
		CurvePreferences:            []utls.CurveID{utls.X25519, utls.CurveP256},
	}
	if skipVerify {
		// The SNI override presents a name that does not match the dialed
		// host, so uTLS's own hostname check is relaxed here -- but the peer
		// certificate is still held to the system trust store.
		uConfig.VerifyPeerCertificate = verifyFrontingPeerChain
	}
	helloID := utls.HelloChrome_Auto
	if len(helloIDs) > 0 {
		helloID = helloIDs[0]
	} else if utlsFirefoxCached() {
		helloID = utls.HelloFirefox_Auto
	}
	wrappedRaw := newTLSSplitConn(raw, profile)
	uConn, err := newHTTP1UTLSConn(wrappedRaw, uConfig, helloID, profile)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = uConn.SetDeadline(deadline)
	} else {
		_ = uConn.SetDeadline(time.Now().Add(8 * time.Second))
	}
	if err := uConn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		if usedApexSNI && isCertVerificationErr(err) {
			apexSNIUnsupported.markFail(sni)
			return nil, &apexSNIFallbackError{Err: err}
		}
		if kind := classifyTLSHandshakeErr(err); kind == tlsFailReset || kind == tlsFailTimeout {
			return nil, &tlsHandshakeError{Kind: kind, Host: sni, Err: err}
		}
		return nil, err
	}
	r := bufio.NewReaderSize(uConn, 32*1024)
	maxAttempts := 1
	if honorFrontingSNI {
		maxAttempts = 1 + maxFront503KeepAliveRetries
	}
	var ws *wsConn
	err = nil
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 && remainingDialBudget(ctx) < 300*time.Millisecond {
			break
		}
		var canReuse bool
		ws, canReuse, err = websocketUpgradePathWithReader(uConn, r, host, path, honorFrontingSNI && attempt+1 < maxAttempts)
		if err == nil {
			break
		}
		if !canReuse {
			break
		}
	}
	if err != nil {
		_ = uConn.Close()
		if usedApexSNI && isApexSNIHTTPMismatch(err) {
			apexSNIUnsupported.markFail(sni)
			return nil, &apexSNIFallbackError{Err: err}
		}
		return nil, err
	}
	_ = uConn.SetDeadline(time.Time{})
	return ws, nil
}

// cleanHTTPErrorBody parses an error response body from a failed HTTP/WebSocket upgrade,
// stripping raw HTML markup, extracting titles/codes, and single-lining output to protect
// log formatting from multi-line Cloudflare HTML dumps.
func cleanHTTPErrorBody(body []byte) string {
	msg := strings.TrimSpace(string(body))
	if msg == "" {
		return ""
	}
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "<html") || strings.Contains(lower, "<!doctype") || strings.Contains(lower, "<div") {
		extractCFErrorCode := func(marker string) string {
			idx := strings.Index(lower, marker)
			if idx == -1 {
				return ""
			}
			// Include the leading '1' from marker plus up to 3 trailing digits (e.g. 1015, 1027, 1101).
			end := idx + len(marker)
			for i := 0; i < 3 && end < len(msg) && msg[end] >= '0' && msg[end] <= '9'; i++ {
				end++
			}
			return sanitizeLogLine(msg[idx:end], 60)
		}
		code := extractCFErrorCode("error 1")
		if code == "" {
			code = extractCFErrorCode("error code: 1")
		}
		if start := strings.Index(lower, "<title>"); start != -1 {
			start += len("<title>")
			if end := strings.Index(lower[start:], "</title>"); end != -1 {
				title := strings.TrimSpace(msg[start : start+end])
				if title != "" {
					sanTitle := sanitizeLogLine(title, 120)
					if code != "" && !strings.Contains(strings.ToLower(sanTitle), strings.ToLower(code)) {
						return sanTitle + " (" + code + ")"
					}
					return sanTitle
				}
			}
		}
		if code != "" {
			return code
		}
		return "Cloudflare Error Page"
	}
	return sanitizeLogLine(msg, 120)
}

func sanitizeLogLine(s string, maxLen int) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' {
			b.WriteByte(' ')
		} else if (r >= 32 && r < 127) || r > 127 {
			b.WriteRune(r)
		}
	}
	res := strings.Join(strings.Fields(b.String()), " ")
	if maxLen > 0 && len(res) > maxLen {
		return res[:maxLen] + "..."
	}
	return res
}

const maxFront503KeepAliveRetries = 3

func websocketUpgradePathWithReader(conn net.Conn, r *bufio.Reader, host string, path string, allow503Reuse bool) (*wsConn, bool, error) {
	return websocketUpgradeWithOptions(conn, r, host, path, true, allow503Reuse)
}

func websocketUpgradeWithOptions(conn net.Conn, r *bufio.Reader, host, path string, includeBrowserHeaders, allow503Reuse bool) (*wsConn, bool, error) {
	if path == "" {
		path = "/apiws"
	}
	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		return nil, false, err
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)
	var req strings.Builder
	fmt.Fprintf(&req, "GET %s HTTP/1.1\r\nHost: %s\r\n", path, host)
	if includeBrowserHeaders {
		req.WriteString("Origin: https://web.telegram.org\r\n")
	}
	fmt.Fprintf(&req, "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n", key)
	if includeBrowserHeaders {
		req.WriteString("User-Agent: Mozilla/5.0 (Linux; Android 14; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Mobile Safari/537.36\r\n")
	}
	req.WriteString("\r\n")
	if _, err := io.WriteString(conn, req.String()); err != nil {
		return nil, false, err
	}
	resp, err := http.ReadResponse(r, &http.Request{Method: "GET"})
	if err != nil {
		return nil, false, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		const maxDrainBody = 4096
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxDrainBody+1))
		_ = resp.Body.Close()
		msg := cleanHTTPErrorBody(body)
		canReuse := allow503Reuse &&
			resp.StatusCode == http.StatusServiceUnavailable &&
			resp.Header.Get("Retry-After") == "" &&
			!resp.Close &&
			readErr == nil &&
			len(body) <= maxDrainBody &&
			(resp.ContentLength >= 0 || len(resp.TransferEncoding) > 0) &&
			!containsStatusCode(strings.ToLower(msg), "1015") &&
			!containsStatusCode(strings.ToLower(msg), "1027")
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable || (resp.StatusCode == http.StatusForbidden && resp.Header.Get("Retry-After") != "") {
			retryAfter, hasRA := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
			return nil, canReuse, &RateLimitError{
				StatusCode:    resp.StatusCode,
				RetryAfter:    retryAfter,
				HasRetryAfter: hasRA,
				Message:       msg,
			}
		}
		if msg != "" {
			return nil, false, fmt.Errorf("HTTP %s: %s", resp.Status, msg)
		}
		return nil, false, fmt.Errorf("HTTP %s", resp.Status)
	}
	want := base64.StdEncoding.EncodeToString(sha1Sum([]byte(key + wsGUID)))
	if !strings.EqualFold(strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")), want) {
		return nil, false, errors.New("invalid Sec-WebSocket-Accept")
	}
	if !headerToken(resp.Header.Get("Upgrade"), "websocket") || !headerToken(resp.Header.Get("Connection"), "upgrade") {
		return nil, false, errors.New("invalid Upgrade/Connection headers")
	}
	if p := resp.Header.Get("Sec-WebSocket-Protocol"); p != "" && p != "binary" {
		return nil, false, fmt.Errorf("server selected unknown subprotocol %q", p)
	}
	cfRay := strings.TrimSpace(resp.Header.Get("CF-Ray"))
	noteCFRay(cfRay, "")
	return &wsConn{conn: conn, r: r, host: host, cfRay: cfRay, cfPoP: parseCFRayPoP(cfRay)}, false, nil
}

func finishWorkerWS(ctx context.Context, raw net.Conn, host, path string, helloIDs ...utls.ClientHelloID) (*wsConn, error) {
	ws, err := finishTLSAndUpgrade(ctx, raw, host, path, false, helloIDs...)
	if err != nil {
		return nil, err
	}
	ws.isWorker = true
	return ws, nil
}

// dialCDN203PlainWS opens a last-resort plaintext WebSocket over port 80
// strictly to pinned CDN203 IPv4 addresses without leaking telegram.org in
// Origin/User-Agent headers. Refuses any non-CDN203 IP or non-80 port.
func dialCDN203PlainWS(ctx context.Context, addrStr string) (*wsConn, error) {
	h, p, err := net.SplitHostPort(addrStr)
	if err != nil {
		return nil, fmt.Errorf("CDN203 plain WS invalid address %q: %w", addrStr, err)
	}
	addr, err := netip.ParseAddr(strings.Trim(h, "[]"))
	if err != nil || !addr.IsValid() || !isCDN203IP(addr) {
		return nil, fmt.Errorf("CDN203 plain WS refused non-CDN203 address %q", addrStr)
	}
	if p != "80" {
		return nil, fmt.Errorf("CDN203 plain WS refused non-80 port %q", p)
	}
	return dialPlainWSRaw(ctx, addrStr, addr.Unmap().String())
}

func dialPlainWSRaw(ctx context.Context, dialAddr, hostHeader string) (*wsConn, error) {
	raw, err := hedgedTrackedDial(ctx, "tcp4", dialAddr, 1500*time.Millisecond, 400*time.Millisecond, 2)
	if err != nil {
		return nil, err
	}
	setConnSockOpts(raw)
	_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
	ws, _, err := websocketUpgradeWithOptions(raw, bufio.NewReader(raw), hostHeader, "/apiws", false, false)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return ws, nil
}

func workerDstForDC(dc int) string {
	if spec, ok := dcSpecs[dc]; ok && spec.workerDst != "" {
		return spec.workerDst
	}
	// Unknown DC: fall back to the DC2 relay from the single source of truth.
	return dcSpecs[2].workerDst
}

func buildWorkerTarget(rawWorker, defaultPath, dstIP string, dc int) (host, reqPath string) {
	normalized := normalizeWorkerAddress(rawWorker)
	host = normalized
	query := ""
	if idx := strings.IndexByte(normalized, '?'); idx != -1 {
		host = normalized[:idx]
		query = normalized[idx+1:]
	}
	customPath := ""
	if slash := strings.IndexByte(host, '/'); slash != -1 {
		customPath = host[slash:]
		host = host[:slash]
	}
	basePath := defaultPath
	if customPath != "" {
		basePath = customPath
	}
	reqPath = fmt.Sprintf("%s?dst=%s&dc=%d", basePath, dstIP, dc)
	if query != "" {
		reqPath += "&" + query
	}
	return host, reqPath
}

func dialCFWorker(ctx context.Context, dc int, dstIP, worker string, isTest bool) (*wsConn, error) {
	return dialCFWorkerForScope(ctx, dc, dstIP, worker, isTest, false)
}

func dialCFWorkerForScope(ctx context.Context, dc int, dstIP, worker string, isTest, isMedia bool) (*wsConn, error) {
	epoch := currentNetworkEpoch()
	worker = strings.TrimSpace(worker)
	if worker == "" {
		return nil, errors.New("worker is not configured")
	}
	basePath := "/apiws"
	if isTest {
		basePath = "/apiws_test"
	}
	host, path := buildWorkerTarget(worker, basePath, dstIP, dc)

	if isWorkerInCooldown(host, dc) {
		return nil, fmt.Errorf("worker %s (DC%d) is in rate limit cooldown", host, dc)
	}

	ips, err := resolveCloudflareIPv4(ctx, nil, host, 1500*time.Millisecond, 1500*time.Millisecond)
	if err != nil {
		return nil, fmt.Errorf("worker DNS %s: %w", host, err)
	}

	// Worker handshakes go to the same Cloudflare edge as the fronts, so they
	// share cfDialSem: without this, a custom worker plus fronts plus a
	// warm H2 pool could open far more concurrent Cloudflare handshakes than
	// the 429 budget the cap was introduced to protect.
	release, err := acquireCFDialSlotForScope(ctx, isMedia)
	if err != nil {
		return nil, err
	}
	defer release()

	ws, _, err := dialEdgeWSAttempts(ctx, edgeDialConfig{
		ips:            ips,
		orderIPs:       true,
		hostKey:        host,
		attemptTimeout: 3000 * time.Millisecond,
		dialTimeout:    1500 * time.Millisecond,
		trackEdgeIP:    false,
		onFailure: func(e error, _ bool) bool {
			var rle *RateLimitError
			if errors.As(e, &rle) {
				if currentNetworkEpoch() == epoch && shouldPenalizeRoute(ctx, e) {
					markWorkerRateLimit(host, dc, rle)
				}
				return true
			}
			if routeHTTPRejection(strings.ToLower(e.Error())) == routeRejectForbidden {
				if currentNetworkEpoch() == epoch && shouldPenalizeRoute(ctx, e) {
					markWorkerCooldownDC(host, 0, 5*time.Minute)
				}
				return true
			}
			return false
		},
		connectWS: func(attemptCtx context.Context, raw net.Conn, helloID utls.ClientHelloID) (*wsConn, error) {
			return finishWorkerWS(attemptCtx, raw, host, path, helloID)
		},
	})
	if err == nil {
		if currentNetworkEpoch() != epoch {
			_ = ws.Close()
			return nil, errNetworkEpochChanged
		}
		return ws, nil
	}
	if currentNetworkEpoch() != epoch {
		return nil, errNetworkEpochChanged
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	var rle *RateLimitError
	if errors.As(err, &rle) {
		return nil, err
	}
	return nil, fmt.Errorf("worker %s: %v", host, err)
}

func headerToken(value, token string) bool {
	for _, part := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

// runCFTestProbe tests TLS connectivity and WebSocket handshake to a Cloudflare front
// or Cloudflare Worker endpoint, measuring latency and verifying PoP/CF-Ray.
func runCFTestProbe(rawTarget string) (map[string]any, error) {
	return runEndpointProbe(rawTarget, false)
}

func runEndpointProbe(rawTarget string, deep bool) (map[string]any, error) {
	trimHTTPTarget := func(s string) string {
		s = strings.TrimSpace(s)
		s = strings.TrimPrefix(s, "https://")
		s = strings.TrimPrefix(s, "http://")
		return strings.TrimRight(s, "/")
	}

	target := trimHTTPTarget(rawTarget)
	if target == "" {
		if cw := readCustomCFWorker(); cw != "" {
			target = cw
		} else if cd := customCFDomainCached(); cd != "" {
			target = cd
		} else {
			dyn := getDynamicCFDomains()
			if len(dyn) > 0 {
				target = dyn[0]
			} else {
				target = "web.telegram.org"
			}
		}
		target = trimHTTPTarget(target)
	}

	hostPart := workerHostOnly(target)
	if hostPart == "" {
		hostPart = target
	}
	customWorker := readCustomCFWorker()
	isWorker := strings.Contains(hostPart, "workers.dev") ||
		strings.HasPrefix(strings.ToLower(hostPart), "worker.") ||
		strings.Contains(target, "/apiws") ||
		strings.Contains(target, "?dst=") ||
		(customWorker != "" && strings.EqualFold(workerHostOnly(target), workerHostOnly(customWorker)))

	var host, path string
	var honorFrontingSNI bool
	var ips []netip.Addr

	if isWorker {
		target = normalizeWorkerAddress(target)
		host, path = buildWorkerTarget(target, "/apiws", dcSpecs[2].workerDst, 2)
		honorFrontingSNI = false
	} else {
		host = hostPart
		if addr, err := netip.ParseAddr(host); err == nil {
			honorFrontingSNI = true
			ips = []netip.Addr{addr.Unmap()}
		} else {
			if !strings.HasPrefix(host, "kws") && host != "web.telegram.org" {
				host = "kws2." + host
			}
			honorFrontingSNI = (host != "web.telegram.org")
		}
		path = "/apiws"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()

	if len(ips) == 0 {
		ips, _ = resolveCloudflareIPv4(ctx, nil, host, 2*time.Second, 2*time.Second)
	}
	if len(ips) == 0 {
		return map[string]any{
			"ok":         false,
			"reachable":  false,
			"target":     target,
			"host":       host,
			"latency_ms": 0,
			"pop":        "",
			"cf_ray":     "",
			"error":      fmt.Sprintf("DNS lookup failed for %s", host),
		}, nil
	}

	release, err := acquireCFDialSlot(ctx)
	if err != nil {
		return map[string]any{
			"ok":         false,
			"reachable":  false,
			"target":     target,
			"host":       host,
			"ip":         ips[0].String(),
			"latency_ms": 0,
			"pop":        "",
			"cf_ray":     "",
			"error":      fmt.Sprintf("CF dial slot busy: %v", err),
		}, nil
	}
	defer release()

	hostKey := tlsEvasionHostKey(host, honorFrontingSNI)
	var lastAttemptTCP bool
	start := time.Now()
	ws, usedIP, err := dialEdgeWSAttempts(ctx, edgeDialConfig{
		ips:            ips,
		orderIPs:       true,
		hostKey:        hostKey,
		attemptTimeout: 3500 * time.Millisecond,
		dialTimeout:    2 * time.Second,
		trackEdgeIP:    false,
		onAttemptDone: func(_ string, tcpPhase bool, e error) {
			if e != nil {
				lastAttemptTCP = tcpPhase
			}
		},
		connectWS: func(dialCtx context.Context, raw net.Conn, helloID utls.ClientHelloID) (*wsConn, error) {
			return finishTLSAndUpgrade(dialCtx, raw, host, path, honorFrontingSNI, helloID)
		},
	})
	latencyMs := time.Since(start).Milliseconds()
	if err != nil {
		errMsg := fmt.Sprintf("TLS/WebSocket handshake failed: %v", err)
		if lastAttemptTCP {
			errMsg = fmt.Sprintf("TCP dial to %s:443 failed: %v", usedIP, err)
		}
		return map[string]any{
			"ok":         false,
			"reachable":  false,
			"target":     target,
			"host":       host,
			"ip":         usedIP,
			"latency_ms": latencyMs,
			"pop":        "",
			"cf_ray":     "",
			"error":      errMsg,
		}, nil
	}
	touchTLSEvasionHost(tlsEvasionHostKey(host, honorFrontingSNI))
	return endpointProbeResult(ws, deep, target, host, usedIP, latencyMs), nil
}

// A dedicated diagnostic socket is never handed to a relay or the pool.
// Keep the transport result separate from the Telegram protocol result.
func endpointProbeResult(ws *wsConn, deep bool, target, host, ip string, latencyMs int64) map[string]any {
	defer ws.Close()
	result := map[string]any{"ok": true, "reachable": true, "target": target, "host": host, "ip": ip,
		"latency_ms": latencyMs, "pop": ws.cfPoP, "cf_ray": ws.cfRay, "error": ""}
	if deep {
		start := time.Now()
		err := probeWSRouteMTProto(ws, 2, 2500*time.Millisecond)
		result["mtproto_ms"] = time.Since(start).Milliseconds()
		result["mtproto_ok"] = err == nil
		if err != nil {
			result["ok"] = false
			result["error"] = err.Error()
		}
	}
	return result
}
