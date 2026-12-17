package main

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func readEnabled() bool {
	b, e := os.ReadFile(path("enabled"))
	if e != nil {
		return true
	}
	return strings.TrimSpace(string(b)) == "1"
}

func writeEnabled(v bool) error {
	// Same file format as the readFlag/writeFlag pair; readEnabled keeps its
	// own default-true rule for a missing file, unlike readFlag.
	return writeFlag("enabled", v)
}

// cfgFileCache memoizes config-file parses for the hot per-connection path.
// Check mtime and size for each source on every lookup. In-process writes
// and dynamic domain refreshes also invalidate the corresponding generation.
var cfgFileCache = struct {
	mu      sync.Mutex
	entries map[string]cfgFileEntry
	gens    map[string]uint64
}{
	entries: map[string]cfgFileEntry{},
	gens:    map[string]uint64{},
}

type cfgFileEntry struct {
	sig   [2]uint64
	value any
}

func cfgFileSig(name string) uint64 {
	st, err := os.Stat(path(name))
	if err != nil {
		return 0 // absent file: stable signature so absence is cacheable too
	}
	return uint64(st.ModTime().UnixNano())*31 ^ uint64(st.Size())
}

func cachedFileRead(name string, load func() any) any {
	return cachedFileReadNamed(name, name, load)
}

func cachedFileReadNamed(cacheKey, fileName string, load func() any) any {
	signature := func() [2]uint64 {
		sig := [2]uint64{cfgFileSig(fileName)}
		if cacheKey == "cf-domains" {
			sig[1] = cfgFileSig("custom-cf-domain")
		}
		return sig
	}
	sig := signature()
	cfgFileCache.mu.Lock()
	genBefore := cfgFileCache.gens[cacheKey]
	if e, ok := cfgFileCache.entries[cacheKey]; ok && e.sig == sig {
		v := e.value
		cfgFileCache.mu.Unlock()
		return v
	}
	cfgFileCache.mu.Unlock()

	v := load()

	// A concurrent external rename does not increment our local generation.
	// Never publish a pre-rename value with the post-rename signature.
	if signature() != sig {
		return v
	}
	cfgFileCache.mu.Lock()
	if cfgFileCache.gens[cacheKey] == genBefore {
		cfgFileCache.entries[cacheKey] = cfgFileEntry{sig: sig, value: v}
	}
	cfgFileCache.mu.Unlock()
	return v
}

func enabledCached() bool {
	return cachedFileRead("enabled", func() any { return readEnabled() }).(bool)
}

func dcOverridesCached() map[int]string {
	return cachedFileRead("dc-override", func() any { return readDCOverrides() }).(map[int]string)
}

func dcOverridesRawCached() string {
	return cachedFileReadNamed("dc-override-raw", "dc-override", func() any { return readDCOverridesRaw() }).(string)
}

func poolSizeCached() int {
	return cachedFileRead("pool_size", func() any { return readPoolSizeUncached() }).(int)
}

func cfPriorityCached() bool {
	return cachedFileRead("cf-priority", func() any { return readCFPriority() }).(bool)
}

func cfBalanceCached() bool {
	return cachedFileRead("cf-balance", func() any { return readCFBalance() }).(bool)
}

func customCFWorkerCached() string {
	return cachedFileRead("custom-cf-worker", func() any { return readCustomCFWorker() }).(string)
}

func forceTestDCCached() bool {
	return cachedFileRead("force_test_dc", func() any { return readForceTestDC() }).(bool)
}

func mediaQueueEnabled() bool {
	return cachedFileRead("media_queue", func() any { return readFlag("media_queue", false) }).(bool)
}
func mediaDirectDNSEnabled() bool {
	return cachedFileRead("media_direct_dns", func() any { return readFlag("media_direct_dns", false) }).(bool)
}

func h2MediaEnabledCached() bool {
	return cachedFileRead("h2_media_enabled", func() any { return readH2MediaEnabled() }).(bool)
}

func doHEnabledCached() bool {
	return cachedFileRead("doh_enabled", func() any { return readDoHEnabled() }).(bool)
}

func dc203DirectTCPCached() bool {
	return cachedFileRead("dc203_direct_tcp", func() any { return readDC203DirectTCP() }).(bool)
}

func zoneSNICached() bool {
	return cachedFileRead("zone_sni", func() any { return readZoneSNI() }).(bool)
}

func readZoneSNI() bool { return readFlag("zone_sni", true) }

func writeZoneSNI(v bool) error {
	err := writeFlag("zone_sni", v)
	if err == nil && globalWsPool != nil {
		globalWsPool.DiscardIdle()
	}
	return err
}

func cfDomainsCached() []string {
	return cachedFileRead("cf-domains", func() any { return cfDomains() }).([]string)
}

func customCFDomainCached() string {
	return cachedFileRead("custom-cf-domain", func() any { return readCustomCFDomain() }).(string)
}

func utlsFirefoxCached() bool {
	return cachedFileRead("utls_firefox", func() any { return readFlag("utls_firefox", false) }).(bool)
}

func readFlag(name string, defaultValue bool) bool {
	b, err := os.ReadFile(path(name))
	if err != nil {
		return defaultValue
	}
	value := strings.TrimSpace(string(b))
	// Default-on flags require an explicit "0" to disable them.
	if defaultValue {
		return value != "0"
	}
	return value == "1"
}

var atomicWriteLocks [32]sync.Mutex

func atomicWriteMutexFor(dst string) *sync.Mutex {
	clean := filepath.Clean(dst)
	var h uint32 = 2166136261
	for i := 0; i < len(clean); i++ {
		h ^= uint32(clean[i])
		h *= 16777619
	}
	return &atomicWriteLocks[h%uint32(len(atomicWriteLocks))]
}

// writeFileAtomic writes data to dst atomically via a unique temporary file in
// the same directory, synced to disk and chmodded before renaming over dst.
func writeFileAtomic(dst string, data []byte, perm os.FileMode) error {
	return writeFileAtomicMode(dst, data, perm, true)
}

// writeFileAtomicNoSync atomically replaces dst via temp file + rename without
// calling fsync, suited for high-frequency ephemeral telemetry or rebuildable caches.
func writeFileAtomicNoSync(dst string, data []byte, perm os.FileMode) error {
	return writeFileAtomicMode(dst, data, perm, false)
}

func writeFileAtomicMode(dst string, data []byte, perm os.FileMode, syncDisk bool) error {
	mu := atomicWriteMutexFor(dst)
	mu.Lock()
	defer mu.Unlock()

	dir := filepath.Dir(dst)
	f, err := os.CreateTemp(dir, "."+filepath.Base(dst)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if len(data) > 0 {
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return err
		}
	}
	if syncDisk {
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return err
		}
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		err = os.Rename(tmp, dst)
		if err == nil {
			break
		}
		if attempt >= 3 {
			return err
		}
		if info, serr := os.Stat(dst); serr == nil && info.IsDir() {
			return err
		}
		time.Sleep(time.Duration(attempt+1) * 5 * time.Millisecond)
	}
	cleanup = false
	return nil
}

func invalidateCfgFileCache(name string) {
	cfgFileCache.mu.Lock()
	cfgFileCache.gens[name]++
	delete(cfgFileCache.entries, name)
	cfgFileCache.mu.Unlock()
}

func writeFlag(name string, v bool) error {
	ensureDir()
	value := "0\n"
	if v {
		value = "1\n"
	}
	err := writeFileAtomic(path(name), []byte(value), 0600)
	if err == nil {
		invalidateCfgFileCache(name)
	}
	return err
}

func readCFPriority() bool { return readFlag("cf-priority", false) }

func writeCFPriority(v bool) error {
	err := writeFlag("cf-priority", v)
	if err == nil {
		bumpAllDomainRankGens()
	}
	return err
}

func readCFBalance() bool { return readFlag("cf-balance", false) }

func writeCFBalance(v bool) error {
	err := writeFlag("cf-balance", v)
	if err == nil {
		bumpAllDomainRankGens()
	}
	return err
}

func readCustomCFDomain() string {
	b, err := os.ReadFile(path("custom-cf-domain"))
	if err != nil {
		return ""
	}
	d := strings.ToLower(strings.TrimSpace(string(b)))
	if isValidFrontingDomain(d) {
		return d
	}
	return ""
}

func writeCustomCFDomain(d string) error {
	ensureDir()
	d = strings.ToLower(strings.TrimSpace(d))
	if d == "" {
		_ = os.Remove(path("custom-cf-domain"))
		invalidateCfgFileCache("custom-cf-domain")
		invalidateCfgFileCache("cf-domains")
		bumpAllDomainRankGens()
		bumpNetworkEpoch()
		return nil
	}
	if !isValidFrontingDomain(d) {
		return fmt.Errorf("invalid domain: %s", d)
	}
	err := writeFileAtomic(path("custom-cf-domain"), []byte(d+"\n"), 0600)
	if err == nil {
		invalidateCfgFileCache("custom-cf-domain")
		invalidateCfgFileCache("cf-domains")
		bumpAllDomainRankGens()
		bumpNetworkEpoch()
	}
	return err
}

func validateWorkerAddress(raw string) (string, error) {
	w := normalizeWorkerAddress(raw)
	if w == "" {
		return "", nil
	}
	for _, r := range w {
		if r <= ' ' || r == 0x7f || r == '#' || r == '@' {
			return "", fmt.Errorf("invalid worker address %q: contains forbidden characters", raw)
		}
	}
	host := workerHostOnly(w)
	if host == "" {
		return "", fmt.Errorf("invalid worker address %q: empty host", raw)
	}
	if strings.Contains(host, ":") {
		return "", fmt.Errorf("invalid worker host %q: explicit port or ':' not allowed", host)
	}
	if host != "localhost" && !domainPattern.MatchString(host) {
		if ip, err := netip.ParseAddr(host); err != nil || !ip.Is4() {
			return "", fmt.Errorf("invalid worker host %q", host)
		}
	}
	return w, nil
}

func writeCustomCFWorker(w string) error {
	ensureDir()
	prevWorker := readCustomCFWorker()
	prevHost := workerHostOnly(prevWorker)
	normalized, err := validateWorkerAddress(w)
	if err != nil {
		return err
	}
	newHost := workerHostOnly(normalized)
	if normalized == "" {
		_ = os.Remove(path("custom-cf-worker"))
		invalidateCfgFileCache("custom-cf-worker")
	} else {
		if err := writeFileAtomic(path("custom-cf-worker"), []byte(normalized+"\n"), 0600); err != nil {
			return err
		}
		invalidateCfgFileCache("custom-cf-worker")
	}
	if prevHost != "" {
		clearWorkerCooldown(prevHost)
	}
	if newHost != "" && newHost != prevHost {
		clearWorkerCooldown(newHost)
	}
	if globalWsPool != nil {
		if normalized != prevWorker {
			globalWsPool.DiscardIdle()
		}
		globalWsPool.ResetAllBackoffs()
	} else {
		bumpNetworkEpoch()
	}
	return nil
}

func normalizeWorkerAddress(w string) string {
	w = strings.TrimSpace(w)
	w = strings.TrimPrefix(w, "https://")
	w = strings.TrimPrefix(w, "wss://")
	w = strings.TrimPrefix(w, "http://")
	w = strings.TrimPrefix(w, "ws://")
	return strings.TrimRight(w, "/")
}

func readCustomCFWorker() string {
	b, err := os.ReadFile(path("custom-cf-worker"))
	if err != nil {
		return ""
	}
	return normalizeWorkerAddress(string(b))
}

func workerHostOnly(w string) string {
	w = normalizeWorkerAddress(w)
	if idx := strings.IndexByte(w, '?'); idx != -1 {
		w = w[:idx]
	}
	if slash := strings.IndexByte(w, '/'); slash != -1 {
		w = w[:slash]
	}
	return w
}

func readForceTestDC() bool { return readFlag("force_test_dc", false) }

func writeForceTestDC(v bool) error { return writeFlag("force_test_dc", v) }

func readDCOverridesRaw() string {
	b, err := os.ReadFile(path("dc-override"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func splitDCOverridePairs(raw string) []string {
	return strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t' || r == ';'
	})
}

func readDCOverrides() map[int]string {
	raw := readDCOverridesRaw()
	if raw == "" {
		return nil
	}
	out := make(map[int]string)
	for _, pair := range splitDCOverridePairs(raw) {
		parts := strings.SplitN(pair, ":", 2)
		if len(parts) != 2 {
			continue
		}
		dc, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil || dc < 1 || dc > 5 {
			continue
		}
		ipStr := strings.TrimSpace(parts[1])
		addr, err := netip.ParseAddr(ipStr)
		if err == nil && addr.IsValid() && addr.Is4() {
			out[dc] = addr.String()
		}
	}
	return out
}

func validateDCOverrides(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	pairs := splitDCOverridePairs(raw)
	var cleaned []string
	for _, pair := range pairs {
		parts := strings.SplitN(pair, ":", 2)
		if len(parts) != 2 {
			return "", fmt.Errorf("invalid DC:IP pair format (%s)", pair)
		}
		dc, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil || dc < 1 || dc > 5 {
			return "", fmt.Errorf("invalid DC number (1-5): %s", parts[0])
		}
		ipStr := strings.TrimSpace(parts[1])
		addr, err := netip.ParseAddr(ipStr)
		if err != nil || !addr.IsValid() || !addr.Is4() {
			return "", fmt.Errorf("invalid IPv4 address for DC%d: %s", dc, ipStr)
		}
		cleaned = append(cleaned, fmt.Sprintf("%d:%s", dc, addr.String()))
	}
	return strings.Join(cleaned, ", "), nil
}

func writeDCOverrides(raw string) error {
	ensureDir()
	prevRaw := readDCOverridesRaw()
	formatted, err := validateDCOverrides(raw)
	if err != nil {
		return err
	}
	if formatted == "" {
		_ = os.Remove(path("dc-override"))
		invalidateCfgFileCache("dc-override")
		invalidateCfgFileCache("dc-override-raw")
	} else {
		if err := writeFileAtomic(path("dc-override"), []byte(formatted+"\n"), 0600); err != nil {
			return err
		}
		invalidateCfgFileCache("dc-override")
		invalidateCfgFileCache("dc-override-raw")
	}
	if prevRaw != formatted {
		if globalWsPool != nil {
			globalWsPool.DiscardIdle()
			globalWsPool.ResetAllBackoffs()
		} else {
			bumpNetworkEpoch()
		}
	}
	return nil
}

func readDC203DirectTCP() bool { return readFlag("dc203_direct_tcp", true) }

func writeDC203DirectTCP(v bool) error { return writeFlag("dc203_direct_tcp", v) }

var builtInCFDomains = []string{
	"pclead.co.uk", "offshor.co.uk", "cakeisalie.co.uk", "noskomnadzor.co.uk",
	"lovetrue.co.uk", "sorokdva.co.uk", "pyatdesyatdva.co.uk", "kartoshka.co.uk",
	"sorokodin.co.uk", "pyatdesyatodin.co.uk", "notelega.co.uk", "ebally.co.uk",
	"nebally.co.uk", "havegreatday.co.uk", "pomogite.co.uk", "fixtelega.co.uk",
	"sadnews.co.uk", "onedaychamp.co.uk", "stopblocking.co.uk", "nothingthere.co.uk",
}

// publicTunnelWorkers provides a Tier-3 fallback pool of public Cloudflare Workers
// when neither a personal worker is configured nor Cloudflare fronts respond.
var publicTunnelWorkers = []string{
	"edge.amberwick.workers.dev",
	"fuckyourkn.copperbrook.workers.dev",
	"nodeone.brackencombe.workers.dev",
}

var publicWorkerSeq atomic.Uint64

// availablePublicWorkers returns public workers in rotated order while skipping
// workers currently quarantined by HTTP 429/503 or stall cooldowns.
func availablePublicWorkers(dc int) []string {
	n := len(publicTunnelWorkers)
	if n == 0 {
		return nil
	}
	start := int((publicWorkerSeq.Add(1) - 1) % uint64(n))
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		w := publicTunnelWorkers[(start+i)%n]
		if host := workerHostOnly(w); host != "" && !isWorkerInCooldown(host, dc) {
			out = append(out, w)
		}
	}
	return out
}

var domainPattern = regexp.MustCompile(`^(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

func isValidFrontingDomain(d string) bool {
	return d != "" && domainPattern.MatchString(d) && d != "web.telegram.org" && !strings.HasSuffix(d, ".web.telegram.org")
}

func parseDomainListText(text string, transform func(string) string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if transform != nil {
			line = transform(line)
		}
		d := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(line, ".")))
		if !isValidFrontingDomain(d) || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out
}

func cfDomains() []string {
	var list []string
	if b, err := os.ReadFile(path("cf-domains")); err == nil {
		list = parseDomainListText(string(b), nil)
	}
	if len(list) == 0 {
		if dyn := getDynamicCFDomains(); len(dyn) > 0 {
			list = dyn
		} else {
			list = append([]string(nil), builtInCFDomains...)
		}
	}

	if custom := customCFDomainCached(); custom != "" {
		out := make([]string, 0, len(list)+1)
		out = append(out, custom)
		for _, d := range list {
			if d != custom {
				out = append(out, d)
			}
		}
		return out
	}
	return list
}

// testDCRouting reports whether a connection should be routed through the
// test-DC endpoints. force_test_dc is a global WebUI toggle, but Telegram
// defines test endpoints only for DC1-DC3: applying the toggle to DC4/DC5
// (or to an unparsed/203 tag) removed every Cloudflare candidate and left zero
// routes. An explicit test tag from the init header (dc >= 10000) is honoured
// only when the target DC actually has an endpoint, for the same reason.
func testDCRouting(dc int, forceTest, explicitTest bool) bool {
	if !forceTest && !explicitTest {
		return false
	}
	return dcSpecs[dc].testIP != ""
}
