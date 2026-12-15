package main

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCFDomainListValidation(t *testing.T) {
	oldDir := getBaseDir()
	tmp := t.TempDir()
	setBaseDir(tmp)
	defer func() { setBaseDir(oldDir) }()
	if err := os.WriteFile(filepath.Join(tmp, "cf-domains"), []byte("# comment\nexample.org\ninvalid domain\nexample.org\nweb.telegram.org\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got := cfDomains()
	if len(got) != 1 || got[0] != "example.org" {
		t.Fatalf("cfDomains()=%v, want [example.org]", got)
	}
}

func TestDecodeCFProxyDomain(t *testing.T) {
	cases := map[string]string{
		"virkgj.com":     "pclead.co.uk",
		"vmmzovy.com":    "offshor.co.uk",
		"mkuosckvso.com": "cakeisalie.co.uk",
		"custom.org":     "custom.org",
	}
	for in, want := range cases {
		if got := decodeCFProxyDomain(in); got != want {
			t.Errorf("decodeCFProxyDomain(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestDC203Normalization(t *testing.T) {
	makeInit := func(dcIndex int16) []byte { return makeObfuscatedInit(t, dcIndex, 0xEEEEEEEE) }
	dc, isMedia, ok := parseMTProtoDC(makeInit(203))
	if !ok || dc != 203 || isMedia {
		t.Fatalf("DC 203 detection failed: dc=%d isMedia=%t ok=%t", dc, isMedia, ok)
	}
	dc, isMedia, ok = parseMTProtoDC(makeInit(-203))
	if !ok || dc != 203 || !isMedia {
		t.Fatalf("DC -203 media detection failed: dc=%d isMedia=%t ok=%t", dc, isMedia, ok)
	}
}

func TestFrontingSNIConfig(t *testing.T) {
	oldDir := getBaseDir()
	tmp := t.TempDir()
	setBaseDir(tmp)
	defer func() { setBaseDir(oldDir) }()

	if got := configuredFrontingSNI(); got != "" {
		t.Errorf("expected empty fronting SNI, got %q", got)
	}
	_ = os.WriteFile(filepath.Join(tmp, "fronting-sni"), []byte("sprinthost.ru\n"), 0600)
	if got := configuredFrontingSNI(); got != "sprinthost.ru" {
		t.Errorf("expected sprinthost.ru, got %q", got)
	}
	_ = os.WriteFile(filepath.Join(tmp, "fronting-sni"), []byte("disable\n"), 0600)
	if got := configuredFrontingSNI(); got != "" {
		t.Errorf("expected disabled fronting SNI, got %q", got)
	}
}

func TestCustomCFDomainPrecedence(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "teleweb-custom-domain-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	origBase := getBaseDir()
	setBaseDir(tmpDir)
	defer func() { setBaseDir(origBase) }()

	if got := readCustomCFDomain(); got != "" {
		t.Errorf("expected empty custom domain initially, got %s", got)
	}

	custom := "my-custom-cf.workers.dev"
	if err := writeCustomCFDomain(custom); err != nil {
		t.Fatalf("failed to write custom domain: %v", err)
	}

	if got := readCustomCFDomain(); got != custom {
		t.Fatalf("readCustomCFDomain() = %q, want %q", got, custom)
	}

	domains := cfDomains()
	if len(domains) == 0 {
		t.Fatal("expected non-empty domains list")
	}
	if domains[0] != custom {
		t.Errorf("expected custom domain %q as first element, got %q", custom, domains[0])
	}

	// Clearing custom domain
	if err := writeCustomCFDomain(""); err != nil {
		t.Fatalf("failed to clear custom domain: %v", err)
	}
	if got := readCustomCFDomain(); got != "" {
		t.Errorf("expected empty domain after clear, got %s", got)
	}
}

func TestDCOverridesParsing(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "teleweb-dc-overrides-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	origBase := getBaseDir()
	setBaseDir(tmpDir)
	defer func() { setBaseDir(origBase) }()

	input := "1:149.154.175.55, 2:149.154.167.50, 4:149.154.167.99"
	if err := writeDCOverrides(input); err != nil {
		t.Fatalf("writeDCOverrides failed: %v", err)
	}

	overrides := readDCOverrides()
	if len(overrides) != 3 {
		t.Fatalf("expected 3 overrides, got %d: %#v", len(overrides), overrides)
	}
	if overrides[1] != "149.154.175.55" || overrides[2] != "149.154.167.50" || overrides[4] != "149.154.167.99" {
		t.Errorf("overrides mismatch: %#v", overrides)
	}

	// Check preferredIngressForDC respects override
	if got := preferredIngressForDC(1); got != "149.154.175.55" {
		t.Errorf("preferredIngressForDC(1) = %q, want %q", got, "149.154.175.55")
	}

	// Invalid input format validation
	badInput := "99:not-an-ip"
	if err := writeDCOverrides(badInput); err == nil {
		t.Error("expected error on invalid DC override input")
	}
}

func TestCFPriorityAndBalanceStorage(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "teleweb-flags-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	origBase := getBaseDir()
	setBaseDir(tmpDir)
	defer func() { setBaseDir(origBase) }()

	if readCFPriority() {
		t.Error("expected cfPriority to be false by default")
	}
	if err := writeCFPriority(true); err != nil {
		t.Fatal(err)
	}
	if !readCFPriority() {
		t.Error("expected cfPriority to be true after write")
	}

	if readCFBalance() {
		t.Error("expected cfBalance to be false by default")
	}
	if err := writeCFBalance(true); err != nil {
		t.Fatal(err)
	}
	if !readCFBalance() {
		t.Error("expected cfBalance to be true after write")
	}
}

func TestFlagStorageDefaultsAndValues(t *testing.T) {
	oldDir := getBaseDir()
	setBaseDir(t.TempDir())
	t.Cleanup(func() { setBaseDir(oldDir) })
	flags := []struct {
		name         string
		defaultValue bool
		read         func() bool
		write        func(bool) error
	}{
		{"cf-priority", false, readCFPriority, writeCFPriority},
		{"cf-balance", false, readCFBalance, writeCFBalance},
		{"force_test_dc", false, readForceTestDC, writeForceTestDC},
		{"doh_enabled", true, readDoHEnabled, writeDoHEnabled},
		{"h2_media_enabled", false, readH2MediaEnabled, writeH2MediaEnabled},
		{"dc203_direct_tcp", true, readDC203DirectTCP, writeDC203DirectTCP},
		{"zone_sni", true, readZoneSNI, writeZoneSNI},
	}
	for _, flag := range flags {
		t.Run(flag.name, func(t *testing.T) {
			if got := flag.read(); got != flag.defaultValue {
				t.Fatalf("missing file: got %t, want %t", got, flag.defaultValue)
			}
			for _, raw := range []string{"", "garbage", "0", "1", " 1\r\n", " 0\n"} {
				if err := os.WriteFile(path(flag.name), []byte(raw), 0600); err != nil {
					t.Fatal(err)
				}
				want := strings.TrimSpace(raw) == "1"
				if flag.defaultValue {
					want = strings.TrimSpace(raw) != "0"
				}
				if got := flag.read(); got != want {
					t.Errorf("value %q: got %t, want %t", raw, got, want)
				}
			}
			for _, value := range []bool{false, true} {
				if err := flag.write(value); err != nil {
					t.Fatal(err)
				}
				if got := flag.read(); got != value {
					t.Errorf("roundtrip: got %t, want %t", got, value)
				}
			}
		})
	}
}

func TestNormalizeWorkerAddress(t *testing.T) {
	for _, prefix := range []string{"", "https://", "http://", "wss://", "ws://"} {
		for _, address := range []string{"worker.example", "worker.example/apiws?token=a%2Fb%3D"} {
			if got := normalizeWorkerAddress(" \n" + prefix + address + "/\r\n"); got != address {
				t.Errorf("prefix %q: got %q, want %q", prefix, got, address)
			}
		}
	}
	if got := normalizeWorkerAddress(" \n"); got != "" {
		t.Errorf("empty address: got %q", got)
	}
}

func TestCustomCFWorkerConfig(t *testing.T) {
	oldDir := getBaseDir()
	tmp := t.TempDir()
	setBaseDir(tmp)
	defer func() { setBaseDir(oldDir) }()

	if got := readCustomCFWorker(); got != "" {
		t.Errorf("expected empty worker initially, got %q", got)
	}

	workerURL := "https://my-tg-worker.example.workers.dev/"
	if err := writeCustomCFWorker(workerURL); err != nil {
		t.Fatalf("failed to write worker: %v", err)
	}

	expected := "my-tg-worker.example.workers.dev"
	if got := readCustomCFWorker(); got != expected {
		t.Errorf("worker mismatch: got %q, want %q", got, expected)
	}

	// Clearing
	if err := writeCustomCFWorker(""); err != nil {
		t.Fatalf("failed to clear worker: %v", err)
	}
	if got := readCustomCFWorker(); got != "" {
		t.Errorf("expected empty worker after clear, got %q", got)
	}
}

func TestTestDC_MappingAndConfig(t *testing.T) {
	origBase := getBaseDir()
	setBaseDir(t.TempDir())
	invalidateCfgFileCache("force_test_dc")
	t.Cleanup(func() {
		invalidateCfgFileCache("force_test_dc")
		closeTestLogAndRestoreDir(origBase)
	})

	if readForceTestDC() {
		t.Fatalf("expected false default for force_test_dc")
	}
	if err := writeForceTestDC(true); err != nil {
		t.Fatalf("writeForceTestDC error: %v", err)
	}
	if !readForceTestDC() {
		t.Fatalf("expected true after writeForceTestDC(true)")
	}
	if err := writeForceTestDC(false); err != nil {
		t.Fatalf("writeForceTestDC(false) error: %v", err)
	}
	if readForceTestDC() {
		t.Fatalf("expected false after writeForceTestDC(false)")
	}

	ip1 := netip.MustParseAddr("149.154.175.10")
	ip2 := netip.MustParseAddr("149.154.167.40")
	ip3 := netip.MustParseAddr("149.154.175.117")

	if dc := dcFor(ip1); dc != 1 {
		t.Errorf("dcFor(%s) = %d, want 1", ip1, dc)
	}
	if dc := dcFor(ip2); dc != 2 {
		t.Errorf("dcFor(%s) = %d, want 2", ip2, dc)
	}
	if dc := dcFor(ip3); dc != 3 {
		t.Errorf("dcFor(%s) = %d, want 3", ip3, dc)
	}
}

func TestDC203DirectTCP_Config(t *testing.T) {
	dir := t.TempDir()
	origDir := getBaseDir()
	setBaseDir(dir)
	defer func() { setBaseDir(origDir) }()

	// Default should be true
	if !readDC203DirectTCP() {
		t.Fatalf("expected DC203 direct TCP to be enabled by default")
	}

	if err := writeDC203DirectTCP(false); err != nil {
		t.Fatalf("writeDC203DirectTCP(false) failed: %v", err)
	}
	if readDC203DirectTCP() {
		t.Fatalf("expected DC203 direct TCP to be false after write")
	}

	if err := writeDC203DirectTCP(true); err != nil {
		t.Fatalf("writeDC203DirectTCP(true) failed: %v", err)
	}
	if !readDC203DirectTCP() {
		t.Fatalf("expected DC203 direct TCP to be true after write")
	}
}

func TestCachedFileReadInvalidation(t *testing.T) {
	dir := t.TempDir()
	origBase := getBaseDir()
	setBaseDir(dir)
	defer func() { setBaseDir(origBase) }()

	p := filepath.Join(dir, "cached-flag")
	if err := os.WriteFile(p, []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}

	calls := 0
	load := func() any {
		calls++
		b, err := os.ReadFile(p)
		return err == nil && strings.TrimSpace(string(b)) == "1"
	}
	if got := cachedFileRead("cached-flag", load).(bool); !got {
		t.Fatal("want true on first read")
	}
	if got := cachedFileRead("cached-flag", load).(bool); !got {
		t.Fatal("want true on cached read")
	}
	if calls != 1 {
		t.Fatalf("expected load() to run once, ran %d times", calls)
	}

	// Rewriting with a different size must invalidate via the Stat signature.
	if err := os.WriteFile(p, []byte("0\n\n"), 0600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if got := cachedFileRead("cached-flag", load).(bool); got {
		t.Fatal("want false after file change")
	}
	if calls != 2 {
		t.Fatalf("expected load() to re-run after change, ran %d times", calls)
	}
}

// TestTestDCRouting guards F4: force_test_dc is a global toggle, but Telegram
// defines test endpoints only for DC1-DC3. DC4/DC5 must keep production
// routing instead of a guaranteed-empty candidate list.
func TestTestDCRouting(t *testing.T) {
	cases := []struct {
		name            string
		dc              int
		force, explicit bool
		want            bool
	}{
		{"DC2 has a test IP", 2, true, false, true},
		{"DC3 has a test IP", 3, false, true, true},
		{"DC4 has none", 4, true, false, false},
		{"DC5 has none", 5, true, false, false},
		{"explicit tag on DC4 still guarded", 4, false, true, false},
		{"no toggle", 1, false, false, false},
		{"DC203 is not testable", 203, true, false, false},
	}
	for _, tc := range cases {
		if got := testDCRouting(tc.dc, tc.force, tc.explicit); got != tc.want {
			t.Errorf("%s: testDCRouting(%d, %v, %v) = %v, want %v", tc.name, tc.dc, tc.force, tc.explicit, got, tc.want)
		}
	}
}

func TestCFDomainsMirrorURL_Defined(t *testing.T) {
	if mirrorCFDomainsURL == "" {
		t.Fatal("mirrorCFDomainsURL must not be empty")
	}
	if !strings.HasPrefix(mirrorCFDomainsURL, "https://") {
		t.Errorf("mirrorCFDomainsURL must be https, got %s", mirrorCFDomainsURL)
	}
}

func TestDC203FrontHostAndSpecs(t *testing.T) {
	gotHost := frontHost(203, "pclead.co.uk")
	if gotHost != "kws203.pclead.co.uk" {
		t.Fatalf("frontHost(203, pclead.co.uk) = %q, want kws203.pclead.co.uk", gotHost)
	}

	cands := frontCandidatesForRace(203, []string{"pclead.co.uk"}, 0, 1)
	if len(cands) != 1 || cands[0] != "kws203.pclead.co.uk" {
		t.Fatalf("frontCandidatesForRace(203, ...) = %v, want [kws203.pclead.co.uk]", cands)
	}

	spec, ok := dcSpecs[203]
	if !ok {
		t.Fatal("dcSpecs[203] not found")
	}
	if spec.ingress != cdn203IP || len(spec.candidates) == 0 || spec.candidates[0] != cdn203IP || spec.workerDst != cdn203IP {
		t.Fatalf("unexpected dcSpecs[203]: %+v", spec)
	}
}

func TestPublicTunnelWorkersRoundRobin(t *testing.T) {
	if len(publicTunnelWorkers) == 0 {
		t.Fatal("publicTunnelWorkers is empty")
	}
	seen := make(map[string]bool)
	for i := 0; i < len(publicTunnelWorkers)*2; i++ {
		avail := availablePublicWorkers(2)
		if len(avail) == 0 || avail[0] == "" {
			t.Fatal("availablePublicWorkers(2) returned empty slice")
		}
		seen[avail[0]] = true
	}
	for _, w := range publicTunnelWorkers {
		if !seen[w] {
			t.Errorf("worker %s was not returned as first candidate by availablePublicWorkers", w)
		}
	}
}

func TestOutboundProxyChangeInvalidatesIdleTransports(t *testing.T) {
	h2ClientsMu.Lock()
	origH2 := h2Clients
	origUsed := h2LastUsed
	h2Clients = map[string]*http.Client{"cached.cf.test": {Transport: &http.Transport{}}}
	h2LastUsed = map[string]time.Time{"cached.cf.test": time.Now()}
	h2ClientsMu.Unlock()
	t.Cleanup(func() {
		h2ClientsMu.Lock()
		h2Clients = origH2
		h2LastUsed = origUsed
		h2ClientsMu.Unlock()
	})

	outboundSigMu.Lock()
	origInit, origSig := outboundSigInit, lastOutboundSig
	outboundSigInit = true
	lastOutboundSig = "http://old-proxy:8080\x00"
	outboundSigMu.Unlock()
	t.Cleanup(func() {
		outboundSigMu.Lock()
		outboundSigInit, lastOutboundSig = origInit, origSig
		outboundSigMu.Unlock()
	})

	noteOutboundProxyConfig("http://new-proxy:8080", "")

	h2ClientsMu.RLock()
	remaining := len(h2Clients)
	h2ClientsMu.RUnlock()
	if remaining != 0 {
		t.Fatalf("expected H2 client cache to clear on proxy change, got %d entries", remaining)
	}
}

func TestConfigInvalidationAndWorkerValidation(t *testing.T) {
	origBase := getBaseDir()
	setBaseDir(t.TempDir())
	t.Cleanup(func() {
		setBaseDir(origBase)
	})

	if err := writeCustomCFDomain("alpha.example.com"); err != nil {
		t.Fatalf("writeCustomCFDomain alpha: %v", err)
	}
	if got := cfDomainsCached(); len(got) == 0 || got[0] != "alpha.example.com" {
		t.Fatalf("cfDomainsCached = %v, want alpha.example.com first", got)
	}
	if err := writeCustomCFDomain("beta.example.com"); err != nil {
		t.Fatalf("writeCustomCFDomain beta: %v", err)
	}
	if got := cfDomainsCached(); len(got) == 0 || got[0] != "beta.example.com" {
		t.Fatalf("cfDomainsCached did not reflect invalidated write: %v", got)
	}

	if err := writeDCOverrides("2:1.1.1.1"); err != nil {
		t.Fatalf("writeDCOverrides 1: %v", err)
	}
	if m := dcOverridesCached(); m[2] != "1.1.1.1" {
		t.Fatalf("dcOverridesCached[2] = %q, want 1.1.1.1", m[2])
	}
	if err := writeDCOverrides("2:1.0.0.1"); err != nil {
		t.Fatalf("writeDCOverrides 2: %v", err)
	}
	if m := dcOverridesCached(); m[2] != "1.0.0.1" {
		t.Fatalf("dcOverridesCached[2] = %q, want 1.0.0.1", m[2])
	}

	if err := writeCustomCFWorker("good.workers.dev"); err != nil {
		t.Fatalf("writeCustomCFWorker valid: %v", err)
	}
	for _, bad := range []string{"bad\nworker.dev", "worker.dev:8443", "bad worker.dev"} {
		if err := writeCustomCFWorker(bad); err == nil {
			t.Errorf("writeCustomCFWorker(%q) succeeded, expected rejection", bad)
		}
	}
	if got := readCustomCFWorker(); got != "good.workers.dev" {
		t.Fatalf("invalid worker overwrite altered saved worker: got %q", got)
	}
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "cfg.txt")

	if err := writeFileAtomic(dst, []byte("alpha\n"), 0600); err != nil {
		t.Fatalf("initial writeFileAtomic error: %v", err)
	}
	b, err := os.ReadFile(dst)
	if err != nil || string(b) != "alpha\n" {
		t.Fatalf("initial read = (%q, %v), want (%q, nil)", b, err, "alpha\n")
	}

	if err := writeFileAtomic(dst, []byte("beta\n"), 0644); err != nil {
		t.Fatalf("overwrite writeFileAtomic error: %v", err)
	}
	b, err = os.ReadFile(dst)
	if err != nil || string(b) != "beta\n" {
		t.Fatalf("overwrite read = (%q, %v), want (%q, nil)", b, err, "beta\n")
	}

	// Empty data write should succeed cleanly without leaving temp files.
	if err := writeFileAtomic(dst, nil, 0600); err != nil {
		t.Fatalf("empty writeFileAtomic error: %v", err)
	}
	b, err = os.ReadFile(dst)
	if err != nil || len(b) != 0 {
		t.Fatalf("empty read = (%q, %v), want empty", b, err)
	}

	// Failed rename (destination is an existing directory) must clean up temp file.
	dirTarget := filepath.Join(dir, "occupied-dir")
	if err := os.MkdirAll(filepath.Join(dirTarget, "keep"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(dirTarget, []byte("cannot-replace"), 0600); err == nil {
		t.Fatalf("writeFileAtomic over directory unexpectedly succeeded")
	}

	// Concurrent writers to the same file must never drop or corrupt contents or leak temp files.
	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			payload := "1\n"
			if id%2 == 0 {
				payload = "0\n"
			}
			if err := writeFileAtomic(dst, []byte(payload), 0600); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent writeFileAtomic error: %v", err)
	}
	b, err = os.ReadFile(dst)
	if err != nil || (string(b) != "0\n" && string(b) != "1\n") {
		t.Fatalf("post-concurrent read = (%q, %v), want 0\\n or 1\\n", b, err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leftover temp file %q after writeFileAtomic", e.Name())
		}
	}
}

func TestWave1_NoSyncStatusPeriodicAndCachedAccessors(t *testing.T) {
	origBase := getBaseDir()
	tmp := t.TempDir()
	setBaseDir(tmp)
	invalidateCfgFileCache("dc-override")
	invalidateCfgFileCache("dc-override-raw")
	invalidateCfgFileCache("pool_size")
	statusWriteMu.Lock()
	oldSnapPath, oldSnap, oldWriteAt := lastStatusPath, lastStatusSnapshot, lastStatusWriteAt
	lastStatusPath, lastStatusSnapshot, lastStatusWriteAt = "", nil, time.Time{}
	statusWriteMu.Unlock()
	t.Cleanup(func() {
		statusWriteMu.Lock()
		lastStatusPath, lastStatusSnapshot, lastStatusWriteAt = oldSnapPath, oldSnap, oldWriteAt
		statusWriteMu.Unlock()
		invalidateCfgFileCache("dc-override")
		invalidateCfgFileCache("dc-override-raw")
		invalidateCfgFileCache("pool_size")
		setBaseDir(origBase)
	})

	if err := writeFileAtomicNoSync(filepath.Join(tmp, "ephemeral.json"), []byte(`{"ok":true}`), 0600); err != nil {
		t.Fatalf("writeFileAtomicNoSync error: %v", err)
	}
	if err := writeDCOverrides("2:149.154.167.50"); err != nil {
		t.Fatal(err)
	}
	if got := dcOverridesRawCached(); got != "2:149.154.167.50" {
		t.Fatalf("dcOverridesRawCached() = %q, want 2:149.154.167.50", got)
	}
	if err := writeDCOverrides(""); err != nil {
		t.Fatal(err)
	}
	if got := dcOverridesRawCached(); got != "" {
		t.Fatalf("dcOverridesRawCached() after clear = %q, want empty", got)
	}

	if err := writePoolSize(3); err != nil {
		t.Fatal(err)
	}
	if got := poolSizeCached(); got != 3 {
		t.Fatalf("poolSizeCached() = %d, want 3", got)
	}

	t0 := time.Now().Add(-5 * time.Second).Truncate(time.Second)
	writeStatusPeriodic(t0)
	st0, err := os.Stat(path("status.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Within 10s with unchanged metrics: mtime advances via Chtimes without rewriting file.
	t1 := t0.Add(5 * time.Second)
	writeStatusPeriodic(t1)
	st1, err := os.Stat(path("status.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !st1.ModTime().After(st0.ModTime()) && st1.ModTime().Equal(st0.ModTime()) {
		t.Fatalf("expected Chtimes to update status.json mtime (%v -> %v)", st0.ModTime(), st1.ModTime())
	}
	if got := statusMetrics(); got.Stealth == nil {
		t.Fatalf("statusMetrics() lost Stealth snapshot field")
	}
	stCopied := StealthStatus{SusfsFound: true, DetectedModeCode: 9, DetectedModeName: "ksu_susfs_bind_kstat"}
	if err := os.WriteFile(path("no_stealth"), []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	applyStealthOverrideToStatus(&stCopied)
	if stCopied.Active || stCopied.Override != "off" || stCopied.ModeCode != 0 {
		t.Fatalf("applyStealthOverrideToStatus failed off override: %+v", stCopied)
	}
	_ = os.Remove(path("no_stealth"))
	applyStealthOverrideToStatus(&stCopied)
	if !stCopied.Active || stCopied.Override != "auto" || stCopied.ModeCode != 9 {
		t.Fatalf("applyStealthOverrideToStatus failed auto restore: %+v", stCopied)
	}
}

func TestWave1_2_EmptyAppCooldownIPv6BackoffAndIdleHeapGate(t *testing.T) {
	origBase := getBaseDir()
	tmp := t.TempDir()
	setBaseDir(tmp)
	appCacheMu.Lock()
	oldAttemptBase, oldAttemptAt := appScanAttemptedBase, appScanAttemptedAt
	appScanAttemptedBase, appScanAttemptedAt = tmp, time.Now()
	appCacheMu.Unlock()
	t.Cleanup(func() {
		appCacheMu.Lock()
		appScanAttemptedBase, appScanAttemptedAt = oldAttemptBase, oldAttemptAt
		appCacheMu.Unlock()
		setBaseDir(origBase)
	})

	now := time.Now()
	if !shouldSkipEmptyAppScan(tmp, now) {
		t.Fatal("expected shouldSkipEmptyAppScan to skip within cooldown for same base dir")
	}
	if shouldSkipEmptyAppScan(filepath.Join(tmp, "other"), now) {
		t.Fatal("shouldSkipEmptyAppScan must not match different base dir")
	}
	if shouldSkipEmptyAppScan(tmp, now.Add(appScanRetryCooldown+time.Second)) {
		t.Fatal("shouldSkipEmptyAppScan must allow rescan after cooldown expires")
	}

	if got := nextIPv6RetryBackoffSec(300, true); got != 600 {
		t.Fatalf("nextIPv6RetryBackoffSec(300, true) = %d, want 600", got)
	}
	if got := nextIPv6RetryBackoffSec(4800, true); got != 7200 {
		t.Fatalf("nextIPv6RetryBackoffSec(4800, true) = %d, want 7200 cap", got)
	}
	if got := nextIPv6RetryBackoffSec(4800, false); got != 300 {
		t.Fatalf("nextIPv6RetryBackoffSec(4800, false) = %d, want 300 reset", got)
	}

	if shouldReleaseIdleHeap(^uint64(0)) {
		t.Fatal("shouldReleaseIdleHeap(max) unexpectedly returned true")
	}
	if err := writeEnabled(true); err != nil {
		t.Fatal(err)
	}
	if desc := formatActiveStatusDesc(); !strings.Contains(desc, "status: active") {
		t.Fatalf("formatActiveStatusDesc() = %q", desc)
	}
}

func TestConfigChange_WorkerAndDCOverridesDiscardIdlePool(t *testing.T) {
	origBase := getBaseDir()
	setBaseDir(t.TempDir())
	invalidateCfgFileCache("custom-cf-worker")
	invalidateCfgFileCache("dc-override")
	invalidateCfgFileCache("dc-override-raw")
	defer func() {
		invalidateCfgFileCache("custom-cf-worker")
		invalidateCfgFileCache("dc-override")
		invalidateCfgFileCache("dc-override-raw")
		closeTestLogAndRestoreDir(origBase)
	}()

	origPool := globalWsPool
	p := newWsPool(context.Background(), 2)
	globalWsPool = p
	defer func() {
		p.Close()
		globalWsPool = origPool
	}()

	seed := func(isWorker bool) {
		c1, c2 := net.Pipe()
		t.Cleanup(func() { _ = c2.Close() })
		q, _ := p.getQueue(poolSlot{dc: 2})
		q <- &poolEntry{
			ws:        &wsConn{conn: c1, host: "old.example", isWorker: isWorker},
			createdAt: time.Now(),
		}
	}

	seed(true)
	if err := writeCustomCFWorker("fresh-worker.workers.dev"); err != nil {
		t.Fatalf("writeCustomCFWorker failed: %v", err)
	}
	if idle := p.IdleCount(); idle != 0 {
		t.Fatalf("changing custom worker must discard idle pooled worker sockets, got IdleCount=%d", idle)
	}

	seed(false)
	if err := writeDCOverrides("2:149.154.167.99"); err != nil {
		t.Fatalf("writeDCOverrides failed: %v", err)
	}
	if idle := p.IdleCount(); idle != 0 {
		t.Fatalf("changing DC overrides must discard idle pooled sockets, got IdleCount=%d", idle)
	}
}
