package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestInitMemoryTuningDoesNotClampHeap(t *testing.T) {
	t.Setenv("GOGC", "100") // keep the global GC target untouched
	before := debug.SetMemoryLimit(-1)
	initMemoryTuning()
	if after := debug.SetMemoryLimit(-1); after != before {
		t.Fatalf("initMemoryTuning changed the heap limit: %d -> %d", before, after)
	}
}

func TestLoopbackPprofAddr(t *testing.T) {
	cases := map[string]string{
		"":                  "",
		"127.0.0.1:6060":    "127.0.0.1:6060",
		"localhost:6060":    "127.0.0.1:6060",
		"[::1]:6060":        "[::1]:6060",
		"0.0.0.0:6060":      "",
		"192.168.1.10:6060": "",
		"8.8.8.8:0":         "",
		"6060":              "",
		"127.0.0.1":         "",
	}
	for raw, want := range cases {
		if got := loopbackPprofAddr(raw); got != want {
			t.Errorf("loopbackPprofAddr(%q)=%q, want %q", raw, got, want)
		}
	}
}

func TestFillGCStatsReportsCollectionProgress(t *testing.T) {
	// A few real collections, so every field has something to report.
	for i := 0; i < 4; i++ {
		drain := make([]byte, 1<<20)
		for j := range drain {
			drain[j] = byte(j)
		}
		runtime.GC()
		_ = drain
	}
	var s Status
	fillGCStats(&s)
	if s.GCNum < 4 {
		t.Fatalf("gcNum = %d, want the four forced collections to be counted", s.GCNum)
	}
	if s.HeapLiveBytes <= 0 {
		t.Fatalf("heapLiveBytes = %d, want the live heap reported", s.HeapLiveBytes)
	}
	if s.GCPauseAvgMs <= 0 || s.GCPauseAvgMs > 5000 {
		t.Fatalf("gcPauseAvgMs = %f, want the mean stop-the-world pause in milliseconds", s.GCPauseAvgMs)
	}
	if s.GCCPUPercent < 0 || s.GCCPUPercent > 100 {
		t.Fatalf("gcCpuPercent = %f, want a share of the CPU time available", s.GCCPUPercent)
	}
}

func TestGCMetricsReachACLIStatusReader(t *testing.T) {
	// The daemon persists its snapshot and a CLI process rebuilds the status
	// from that file; a metric the second leg forgets never reaches the device.
	oldDir := getBaseDir()
	setBaseDir(t.TempDir())
	t.Cleanup(func() { setBaseDir(oldDir) })
	runtime.GC()
	writeStatus()
	b, err := os.ReadFile(path("status.json"))
	if err != nil {
		t.Fatal(err)
	}
	var persisted Status
	if err := json.Unmarshal(b, &persisted); err != nil {
		t.Fatal(err)
	}
	if persisted.GCNum == 0 || persisted.HeapLiveBytes == 0 {
		t.Fatalf("daemon snapshot has no GC metrics: %+v", persisted)
	}
	got := status()
	if got.GCNum < persisted.GCNum || got.GCCPUPercent != persisted.GCCPUPercent ||
		got.GCPauseAvgMs != persisted.GCPauseAvgMs || got.HeapLiveBytes != persisted.HeapLiveBytes {
		t.Fatalf("status() lost the GC metrics: got num=%d cpu=%f pause=%f heap=%d, want num>=%d cpu=%f pause=%f heap=%d",
			got.GCNum, got.GCCPUPercent, got.GCPauseAvgMs, got.HeapLiveBytes,
			persisted.GCNum, persisted.GCCPUPercent, persisted.GCPauseAvgMs, persisted.HeapLiveBytes)
	}
}

func TestApiMainSetConfig(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "teleweb-api-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	origBase := getBaseDir()
	setBaseDir(tmpDir)
	defer func() { setBaseDir(origBase) }()

	cfPri := true
	cfBal := true
	customDom := "worker.test-api.co.uk"
	dcOver := "1:149.154.175.50, 2:149.154.167.220"

	req := apiRequest{
		Cmd:            "setConfig",
		CFPriority:     &cfPri,
		CFBalance:      &cfBal,
		CustomCFDomain: &customDom,
		DCOverrides:    &dcOver,
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString(b)

	// Capture stdout
	oldStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	apiMain(encoded)

	w.Close()
	os.Stdout = oldStdout
	outBytes, _ := io.ReadAll(r)

	var resp struct {
		OK   bool   `json:"ok"`
		Data Status `json:"data"`
	}
	if err := json.Unmarshal(outBytes, &resp); err != nil {
		t.Fatalf("failed to parse API response: %v, raw: %s", err, string(outBytes))
	}
	if !resp.OK {
		t.Fatalf("expected ok=true in API response, got: %s", string(outBytes))
	}
	if !resp.Data.CFPriority || !resp.Data.CFBalance || resp.Data.CustomCFDomain != customDom || resp.Data.DCOverrides != dcOver {
		t.Errorf("status data mismatch in API response: %#v", resp.Data)
	}

	if !readCFPriority() || !readCFBalance() || readCustomCFDomain() != customDom || readDCOverridesRaw() != dcOver {
		t.Errorf("persisted configuration mismatch: cfPriority=%t cfBalance=%t customDomain=%s dcOverrides=%s",
			readCFPriority(), readCFBalance(), readCustomCFDomain(), readDCOverridesRaw())
	}
}

func TestStatusRefreshesDC203Config(t *testing.T) {
	oldDir := getBaseDir()
	setBaseDir(t.TempDir())
	appCacheMu.Lock()
	oldApps, oldUIDs := appCache, uidCache
	appCache = []App{{Pkg: "org.telegram.messenger", UID: 10001}}
	uidCache = []int{10001}
	appCacheMu.Unlock()
	t.Cleanup(func() {
		setBaseDir(oldDir)
		appCacheMu.Lock()
		appCache, uidCache = oldApps, oldUIDs
		appCacheMu.Unlock()
	})
	for _, enabled := range []bool{true, false} {
		saved, err := json.Marshal(Status{DC203DirectTCP: !enabled})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path("status.json"), saved, 0600); err != nil {
			t.Fatal(err)
		}
		if err := writeDC203DirectTCP(enabled); err != nil {
			t.Fatal(err)
		}
		if got := status().DC203DirectTCP; got != enabled {
			t.Fatalf("status returned stale CDN203 config: got %t, want %t", got, enabled)
		}
	}
}

func TestApiMain_PoolSize_And_DoH_Config(t *testing.T) {
	tmpDir := t.TempDir()
	origBase := getBaseDir()
	setBaseDir(tmpDir)
	defer func() { setBaseDir(origBase) }()

	poolSz := 4
	dohEn := false
	req := apiRequest{
		Cmd:        "setConfig",
		PoolSize:   &poolSz,
		DoHEnabled: &dohEn,
	}
	b, _ := json.Marshal(req)
	encoded := base64.StdEncoding.EncodeToString(b)

	// Capture stdout
	oldStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	apiMain(encoded)

	_ = w.Close()
	os.Stdout = oldStdout
	out, _ := io.ReadAll(r)

	var resp struct {
		OK   bool   `json:"ok"`
		Data Status `json:"data"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("failed to parse api response: %v, raw: %s", err, string(out))
	}
	if !resp.OK {
		t.Fatalf("expected api response OK=true, got false")
	}

	if readPoolSize() != 4 {
		t.Fatalf("expected poolSize 4, got %d", readPoolSize())
	}
	if readDoHEnabled() != false {
		t.Fatalf("expected dohEnabled false, got %t", readDoHEnabled())
	}
}

func TestApiMain_NewFeaturesConfig(t *testing.T) {
	tmpDir := t.TempDir()
	origBase := getBaseDir()
	setBaseDir(tmpDir)
	defer func() { closeTestLogAndRestoreDir(origBase) }()

	forceTest := true
	h2Media := true
	dc203Direct := false
	req := apiRequest{
		Cmd:            "setConfig",
		ForceTestDC:    &forceTest,
		H2MediaEnabled: &h2Media,
		DC203DirectTCP: &dc203Direct,
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString(b)
	apiMain(encoded)

	if !readForceTestDC() {
		t.Fatalf("expected forceTestDc = true")
	}
	if !readH2MediaEnabled() {
		t.Fatalf("expected h2MediaEnabled = true")
	}
	if readDC203DirectTCP() {
		t.Fatalf("expected dc203DirectTcp = false")
	}

	st := status()
	if !st.ForceTestDC {
		t.Fatalf("st.ForceTestDC is false")
	}
	if !st.H2MediaEnabled {
		t.Fatalf("st.H2MediaEnabled is false")
	}
	if st.DC203DirectTCP {
		t.Fatalf("st.DC203DirectTCP should be false")
	}
}

func TestWriteStatusOmitsAppsAndLog(t *testing.T) {
	oldDir := getBaseDir()
	setBaseDir(t.TempDir())
	appCacheMu.Lock()
	oldApps, oldUIDs := appCache, uidCache
	appCache = []App{{Name: "Telegram", Pkg: "org.telegram.messenger", UID: 10123, IconNormal: "aGVsbG8=", IconMonet: "d29ybGQ="}}
	uidCache = []int{10123}
	appCacheMu.Unlock()
	t.Cleanup(func() {
		setBaseDir(oldDir)
		appCacheMu.Lock()
		appCache, uidCache = oldApps, oldUIDs
		appCacheMu.Unlock()
	})

	// A log with content, so "the file must not carry the log" is a real
	// assertion instead of a vacuous one over an empty directory.
	if err := os.WriteFile(path("tgws.log"), []byte("line one\nline two\n"), 0600); err != nil {
		t.Fatal(err)
	}

	writeStatus()
	b, err := os.ReadFile(path("status.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "aGVsbG8=") || strings.Contains(string(b), "iconNormal") {
		t.Fatalf("status.json still carries base64 icons: %s", string(b))
	}
	var persisted Status
	if err := json.Unmarshal(b, &persisted); err != nil {
		t.Fatal(err)
	}
	if len(persisted.Apps) != 0 || persisted.Log != "" {
		t.Fatalf("persisted snapshot kept apps or log: %d apps, log %q", len(persisted.Apps), persisted.Log)
	}
	if !persisted.Running {
		t.Fatal("live metrics disappeared along with the app list")
	}
	// The API answer still carries the icons, because it rebuilds the list
	// from the app cache rather than from this file. buildStatus is used
	// directly: installedApps() answers nothing at all on desktop platforms.
	if got := buildStatus(appCache); len(got.Apps) != 1 || got.Apps[0].IconNormal != "aGVsbG8=" {
		t.Fatalf("status snapshot lost the app list: %#v", got.Apps)
	}
	// ...and the log: dropping it from the file must not drop it from the answer.
	if got := status(); got.Log == "" {
		t.Fatal("the API answer lost the log tail together with the file copy")
	}
}

func TestStatusCLICopiesLogSuppressed(t *testing.T) {
	oldDir := getBaseDir()
	setBaseDir(t.TempDir())
	t.Cleanup(func() { setBaseDir(oldDir) })
	if err := os.WriteFile(path("status.json"), []byte(`{"logSuppressed":42}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := status().LogSuppressed; got != 42 {
		t.Fatalf("CLI status lost LogSuppressed: got %d, want 42", got)
	}
}

func TestStatusSnapshotsDifferOnlyInAppsAndLog(t *testing.T) {
	// The API answer and the persisted snapshot are assembled from the same two
	// pieces: buildStatus for the flags and liveMetrics for the counters. This
	// keeps a field added to Status from being wired into one path only - the
	// mistake that a hand-rolled second mapping invites.
	oldDir := getBaseDir()
	setBaseDir(t.TempDir())
	appCacheMu.Lock()
	oldApps, oldUIDs := appCache, uidCache
	appCache = []App{{Name: "Telegram", Pkg: "org.telegram.messenger", UID: 10123, IconNormal: "aGVsbG8="}}
	uidCache = []int{10123}
	appCacheMu.Unlock()
	t.Cleanup(func() {
		setBaseDir(oldDir)
		appCacheMu.Lock()
		appCache, uidCache = oldApps, oldUIDs
		appCacheMu.Unlock()
	})

	// Seed the log so the Apps/Log split below compares real content.
	if err := os.WriteFile(path("tgws.log"), []byte("line one\nline two\n"), 0600); err != nil {
		t.Fatal(err)
	}

	api := currentStatus()
	persisted := statusMetrics()

	if len(api.Apps) != 1 || api.Apps[0].IconNormal == "" {
		t.Fatalf("the API snapshot lost the app list: %#v", api.Apps)
	}
	if api.Log == "" {
		t.Fatal("the API snapshot has no log to compare against; seed tgws.log in the setup")
	}
	if persisted.Apps != nil || persisted.Log != "" {
		t.Fatalf("the persisted snapshot carries the API-only fields: %d apps, log %q", len(persisted.Apps), persisted.Log)
	}
	if !persisted.Running || persisted.Port == 0 {
		// Only the fields that are filled unconditionally: Uptime stays zero in
		// a fresh test process, and the GC counters need a cycle to run, which
		// TestFillGCStatsReportsCollectionProgress covers on its own.
		t.Fatalf("the persisted snapshot lost its live metrics: %#v", persisted)
	}

	// Volatile fields are read from the process between the two calls, so only
	// the stable half is compared; the values themselves are asserted above.
	api.Apps, api.Log = nil, ""
	for _, s := range []*Status{&api, &persisted} {
		s.Uptime, s.Active, s.WS, s.Fail, s.NonMTProto = 0, 0, 0, 0, 0
		s.DC = nil
		s.MemNowBytes, s.MemPeakBytes = 0, 0
		s.TrafficUpBytes, s.TrafficDownBytes, s.TrafficTotalBytes = 0, 0, 0
		s.PoolHits, s.PoolMisses, s.PoolIdle = 0, 0, 0
		s.GCNum, s.GCCPUPercent, s.GCPauseAvgMs, s.HeapLiveBytes = 0, 0, 0, 0
		s.LogSuppressed = 0
	}
	if !reflect.DeepEqual(api, persisted) {
		t.Fatalf("the two snapshots disagree outside Apps and Log:\n api       %#v\n persisted %#v", api, persisted)
	}
}

func TestStatusWithOptions_OmitsAppsAndLog(t *testing.T) {
	tmp := t.TempDir()
	origDir := getBaseDir()
	setBaseDir(tmp)
	invalidateCfgFileCache("")
	defer func() {
		invalidateCfgFileCache("")
		closeTestLogAndRestoreDir(origDir)
	}()

	if err := os.WriteFile(filepath.Join(tmp, "tgws.log"), []byte("line 1\nline 2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	appsPayload, _ := json.Marshal([]App{{UID: 10123, Pkg: "org.telegram.messenger", Name: "Telegram"}})
	if err := os.WriteFile(filepath.Join(tmp, "apps.json"), appsPayload, 0600); err != nil {
		t.Fatal(err)
	}
	appCacheMu.Lock()
	oldAppCache, oldUIDCache := appCache, uidCache
	appCache = []App{{UID: 10123, Pkg: "org.telegram.messenger", Name: "Telegram"}}
	uidCache = []int{10123}
	appCacheMu.Unlock()
	defer func() {
		appCacheMu.Lock()
		appCache, uidCache = oldAppCache, oldUIDCache
		appCacheMu.Unlock()
	}()
	writeStatus()

	full := statusWithOptions(false, false)
	if len(full.Apps) == 0 || !strings.Contains(full.Log, "line 2") {
		t.Fatalf("expected full status to include apps and log tail, got apps=%d log=%q", len(full.Apps), full.Log)
	}

	compactRaw, err := executeAPIPayload(`{"cmd":"status","omitApps":true,"omitLog":true}`)
	if err != nil {
		t.Fatalf("compact status error: %v", err)
	}
	var resp struct {
		OK   bool   `json:"ok"`
		Data Status `json:"data"`
	}
	if err := json.Unmarshal(compactRaw, &resp); err != nil || !resp.OK {
		t.Fatalf("compact status invalid json: %s (%v)", string(compactRaw), err)
	}
	if len(resp.Data.Apps) != 0 || resp.Data.Log != "" {
		t.Fatalf("expected compact status to omit apps & log, got apps=%d log=%q", len(resp.Data.Apps), resp.Data.Log)
	}
}

func TestExecuteAPIPayload_InProcess(t *testing.T) {
	tmpDir := t.TempDir()
	origBase := getBaseDir()
	setBaseDir(tmpDir)
	defer func() { setBaseDir(origBase) }()

	// 1. Base64 payload
	b64Req := base64.StdEncoding.EncodeToString([]byte(`{"cmd":"status"}`))
	out, err := executeAPIPayload(b64Req)
	if err != nil {
		t.Fatalf("executeAPIPayload(b64) error: %v", err)
	}
	var resp struct {
		OK   bool   `json:"ok"`
		Data Status `json:"data"`
	}
	if err := json.Unmarshal(out, &resp); err != nil || !resp.OK {
		t.Fatalf("invalid status response: %s (err: %v)", string(out), err)
	}

	// 2. Direct raw JSON payload (no base64)
	outRaw, err := executeAPIPayload(`{"cmd":"clearlogs"}`)
	if err != nil {
		t.Fatalf("executeAPIPayload(raw) error: %v", err)
	}
	var clearResp struct {
		OK   bool           `json:"ok"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(outRaw, &clearResp); err != nil || !clearResp.OK || clearResp.Data["cleared"] != true {
		t.Fatalf("invalid clearlogs response: %s (err: %v)", string(outRaw), err)
	}
}

func TestTetherMSSRules(t *testing.T) {
	if len(tetherMSSBody) == 0 {
		t.Fatal("expected tetherMSSBody to be non-empty")
	}
	expected := []string{"-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "teleweb-mss", "-j", "TCPMSS", "--clamp-mss-to-pmtu"}
	if strings.Join(tetherMSSBody, " ") != strings.Join(expected, " ") {
		t.Errorf("tetherMSSBody mismatch: got %v, want %v", tetherMSSBody, expected)
	}
}

func TestInitMemoryTuning(t *testing.T) {
	initMemoryTuning()
}

// TestShutdownHooksRunOnce guards F5's mechanism: every GUI exit path goes
// through os.Exit, so cleanup has to live in hooks and run exactly once.
func TestShutdownHooksRunOnce(t *testing.T) {
	var calls atomic.Int32
	registerShutdownHook(func() { calls.Add(1) })
	registerShutdownHook(func() { calls.Add(1) })
	runShutdownHooks()
	runShutdownHooks()
	if got := calls.Load(); got != 2 {
		t.Fatalf("hooks must run exactly once each, got %d calls", got)
	}
}

// TestLaunchScriptsDoNotExportGOMEMLIMIT is the in-repo twin of the CI step
// "Reject a forced GOMEMLIMIT in daemon launch scripts". service.sh exists
// only in the android branch; the test skips elsewhere.
func TestLaunchScriptsDoNotExportGOMEMLIMIT(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "service.sh"))
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("service.sh not present on this branch")
		}
		t.Fatalf("read service.sh: %v", err)
	}
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "export GOMEMLIMIT=") {
			t.Fatalf("service.sh:%d exports GOMEMLIMIT: the runtime honours it even though the Go code no longer sets it", i+1)
		}
	}
}

// TestIPv6RulesInstalledTracking guards F12: an ip6tables rules corruption or
// wipe triggers recovery rather than leaving IPv6 bypassing WSS indefinitely.
func TestIPv6RulesInstalledTracking(t *testing.T) {
	origInstalled := ip6RulesInstalled.Load()
	origFailed := ip6RulesFailed.Load()
	defer func() {
		ip6RulesInstalled.Store(origInstalled)
		ip6RulesFailed.Store(origFailed)
	}()

	ip6RulesInstalled.Store(true)
	ip6RulesFailed.Store(false)
	if !ip6RulesInstalled.Load() || ip6RulesFailed.Load() {
		t.Fatalf("unexpected flag state")
	}

	// On machines without installed ip6tables rules, ip6RulesHealthy returns false
	if !ip6RulesHealthy() {
		ip6RulesFailed.Store(true)
	}
	if !ip6RulesFailed.Load() {
		t.Fatalf("expected ip6RulesFailed to be set on missing rules")
	}
}

func TestExecuteAPICommand_CFTest(t *testing.T) {
	resetDoHOutage()
	t.Cleanup(func() {
		dohCache.Delete("kws2.127.0.0.1.invalid")
		dohCache.Delete("127.0.0.1.invalid")
		resetDoHOutage()
	})
	target := "127.0.0.1.invalid"
	res, err := executeAPICommand(apiRequest{Cmd: "cftest", Target: &target})
	if err != nil {
		t.Fatalf("executeAPICommand cftest error: %v", err)
	}
	resMap, ok := res.(map[string]any)
	if !ok {
		t.Fatalf("expected map[string]any result, got %T", res)
	}
	reachable, _ := resMap["reachable"].(bool)
	if reachable {
		t.Errorf("expected reachable=false for invalid host: %v", resMap)
	}
}

func TestRedactSensitive(t *testing.T) {
	input := "Connecting to 149.154.167.51:443 from 127.0.0.1 and IPv6 2001:b28:f23d:f001::a"
	got := redactSensitive(input)

	if strings.Contains(got, "149.154.167.51") {
		t.Fatalf("expected public IPv4 to be redacted, got: %s", got)
	}
	if !strings.Contains(got, "149.154.***.***") {
		t.Fatalf("expected masked IPv4 149.154.***.***, got: %s", got)
	}
	if !strings.Contains(got, "127.0.0.1") {
		t.Fatalf("loopback 127.0.0.1 must be preserved, got: %s", got)
	}
	if strings.Contains(got, "2001:b28:f23d:f001::a") {
		t.Fatalf("expected IPv6 to be redacted, got: %s", got)
	}
	if !strings.Contains(got, "[ipv6-redacted]") {
		t.Fatalf("expected [ipv6-redacted], got: %s", got)
	}
}

func TestExportDiagnosticsAPI(t *testing.T) {
	tmpDir := t.TempDir()
	origBase := getBaseDir()
	setBaseDir(tmpDir)
	defer func() { setBaseDir(origBase) }()

	// Write mock log containing IP
	_ = os.WriteFile(path("tgws.log"), []byte("test dial to 91.108.56.100:443 ok\n"), 0600)

	req := apiRequest{Cmd: "exportDiagnostics"}
	res, err := executeAPICommand(req)
	if err != nil {
		t.Fatalf("exportDiagnostics failed: %v", err)
	}
	diag, ok := res.(map[string]any)
	if !ok {
		t.Fatalf("expected map[string]any from exportDiagnostics, got %T", res)
	}
	logStr, ok := diag["log"].(string)
	if !ok {
		t.Fatalf("expected log string in diagnostics")
	}
	if strings.Contains(logStr, "91.108.56.100") {
		t.Fatalf("log in exportDiagnostics must be sanitized, got: %s", logStr)
	}
	if !strings.Contains(logStr, "91.108.***.***") {
		t.Fatalf("log in exportDiagnostics must contain redacted IP, got: %s", logStr)
	}
}

func TestLockFreeDCCounts(t *testing.T) {
	// Snapshot initial
	initial := snapshotDCCounts()
	c1Before := initial["1"]
	c2Before := initial["2"]
	c203Before := initial["203"]

	var wg sync.WaitGroup
	const iterations = 500
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				recordDCConnection(1)
				recordDCConnection(2)
				recordDCConnection(203)
			}
		}()
	}
	wg.Wait()

	snap := snapshotDCCounts()
	if snap["1"] != c1Before+4*iterations {
		t.Fatalf("DC1 count mismatch: got %d, want %d", snap["1"], c1Before+4*iterations)
	}
	if snap["2"] != c2Before+4*iterations {
		t.Fatalf("DC2 count mismatch: got %d, want %d", snap["2"], c2Before+4*iterations)
	}
	if snap["203"] != c203Before+4*iterations {
		t.Fatalf("DC203 count mismatch: got %d, want %d", snap["203"], c203Before+4*iterations)
	}
}

func TestExecuteAPIPayload_FastPathJSON(t *testing.T) {
	// Raw JSON
	jsonPayload := `{"cmd":"status"}`
	res, err := executeAPIPayload(jsonPayload)
	if err != nil {
		t.Fatalf("executeAPIPayload failed on raw JSON: %v", err)
	}
	if !strings.Contains(string(res), `"ok":true`) {
		t.Fatalf("expected ok:true in response, got %s", string(res))
	}

	// Base64 encoded JSON
	b64Payload := base64.StdEncoding.EncodeToString([]byte(jsonPayload))
	res2, err := executeAPIPayload(b64Payload)
	if err != nil {
		t.Fatalf("executeAPIPayload failed on base64 JSON: %v", err)
	}
	if !strings.Contains(string(res2), `"ok":true`) {
		t.Fatalf("expected ok:true in base64 response, got %s", string(res2))
	}
}

func closeTestLogAndRestoreDir(origDir string) {
	logMu.Lock()
	if logFile != nil {
		_ = logFile.Close()
		logFile = nil
	}
	logMu.Unlock()
	setBaseDir(origDir)
}

func TestSetConfig_PreValidatesBeforeMutating(t *testing.T) {
	origBase := getBaseDir()
	setBaseDir(t.TempDir())
	t.Cleanup(func() { closeTestLogAndRestoreDir(origBase) })

	if err := writeCFPriority(true); err != nil {
		t.Fatal(err)
	}
	for _, payload := range []string{
		`{"cmd":"set","cfPriority":false,"customCFWorker":"bad\nworker.dev"}`,
		`{"cmd":"set","cfPriority":false,"customCFDomain":"web.telegram.org"}`,
		`{"cmd":"set","cfPriority":false,"dcOverrides":"9=invalid.dc"}`,
		`{"cmd":"set","cfPriority":false,"tlsEvasion":"broken-mode"}`,
	} {
		out, err := executeAPIJSON([]byte(payload))
		if err == nil && !strings.Contains(string(out), `"ok":false`) {
			t.Fatalf("payload %s should fail validation, got out=%s", payload, string(out))
		}
		if !readCFPriority() {
			t.Fatalf("payload %s partially mutated cf_priority despite validation error", payload)
		}
	}
}

func TestStatus_DeadPIDClearsActiveTelemetry(t *testing.T) {
	origBase := getBaseDir()
	setBaseDir(t.TempDir())
	t.Cleanup(func() { closeTestLogAndRestoreDir(origBase) })

	stale := Status{
		Running:    true,
		Redirector: true,
		Active:     7,
		WS:         4,
		Uptime:     95,
		PoolHits:   12,
	}
	raw, err := json.Marshal(stale)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path("status.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}

	got := status()
	if got.Running || got.Redirector || got.Active != 0 || got.WS != 0 || got.Uptime != 0 {
		t.Fatalf("expected dead daemon status() to zero active/redirector/uptime, got %+v", got)
	}
}

func TestFramerRetainsPartialPacketOwnership(t *testing.T) {
	// A 400 KiB frame leaves <128 KiB of capacity in a 512 KiB lease.
	// Exercise tails on both sides of the 4 KiB compaction threshold.
	for _, size := range []int{2048, 8192} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			f, stream := createFramerForTest(t)
			defer f.releaseRawPoolLocked()
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			go io.Copy(io.Discard, b)
			ws := &wsConn{conn: a}
			const first = 400*1024 + 4
			data := make([]byte, first+size)
			copy(data, []byte{0x7f, 0, 144, 1})
			copy(data[first:], []byte{0x7f, 0, 64, 0})
			stream.XORKeyStream(data, data)
			var leased *[]byte
			for p := data; len(p) > 0; {
				n := min(len(p), 32*1024)
				if err := f.feed(p[:n], ws); err != nil {
					t.Fatal(err)
				}
				if f.rawPoolPtr != nil {
					leased = f.rawPoolPtr
				}
				p = p[n:]
			}
			if leased == nil || !bytes.Equal(f.raw, data[first:]) {
				t.Fatal("partial packet lost")
			}
			if size <= cap(f.rawStorage) {
				if f.rawPoolPtr != nil || &f.raw[0] != &f.rawStorage[:size][0] {
					t.Fatal("small tail must move to owned storage")
				}
			} else if f.rawPoolPtr != leased {
				t.Fatal("live tail lost its pool lease")
			}
		})
	}
}

func TestPoolConnAliveAfterTCPEOF(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if !isPoolConnAlive(c) {
		t.Fatal("idle TCP connection rejected")
	}
	peer.Close()
	if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var one [1]byte
	if _, err := c.Read(one[:]); err != io.EOF {
		t.Fatalf("expected EOF, got %v", err)
	}
	if isPoolConnAlive(c) {
		t.Fatal("pool accepted TCP connection after EOF")
	}
}

func TestFallbackUsesFinalDC(t *testing.T) {
	for _, tc := range []struct {
		tag   int16
		ip    string
		force bool
		dc    int
		test  bool
	}{
		{0, "149.154.167.50", true, 2, true},
		{2, "149.154.167.43", true, 4, false},
		{10002, "149.154.167.43", false, 4, false},
		{0, "149.154.167.40", false, 2, true},
	} {
		t.Run(fmt.Sprintf("%d-%s", tc.tag, tc.ip), func(t *testing.T) {
			learnedDCMu.Lock()
			old, ok := learnedDCs.LoadAndDelete(tc.ip)
			learnedDCMu.Unlock()
			defer func() {
				learnedDCMu.Lock()
				defer learnedDCMu.Unlock()
				if ok {
					learnedDCs.Store(tc.ip, old)
				} else {
					learnedDCs.Delete(tc.ip)
				}
			}()
			_, err, dc, _, test, parsed, _ := resolveInitDCTargetInfo(makeObfuscatedInit(t, tc.tag, 0xeeeeeeee), netip.MustParseAddr(tc.ip), tc.force)
			if err != nil || parsed || dc != tc.dc || test != tc.test {
				t.Fatalf("dc=%d test=%t parsed=%t err=%v", dc, test, parsed, err)
			}
		})
	}
}

func TestConfigExternalUpdates(t *testing.T) {
	old := getBaseDir()
	setBaseDir(t.TempDir())
	defer setBaseDir(old)
	for _, name := range []string{"cf-domains", "custom-cf-domain", "review-setting"} {
		invalidateCfgFileCache(name)
		defer invalidateCfgFileCache(name)
	}
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(path(name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("cf-domains", "base.example.org")
	if got := cfDomainsCached(); len(got) != 1 || got[0] != "base.example.org" {
		t.Fatal(got)
	}
	write("custom-cf-domain", "new.example.org")
	if got := cfDomainsCached(); len(got) != 2 || got[0] != "new.example.org" {
		t.Fatal(got)
	}
	if err := os.Remove(path("custom-cf-domain")); err != nil {
		t.Fatal(err)
	}
	if got := cfDomainsCached(); len(got) != 1 || got[0] != "base.example.org" {
		t.Fatal(got)
	}
	cachedFileRead("review-setting", func() any { write("review-setting", "new"); return "old" })
	if got := cachedFileRead("review-setting", func() any { return "new" }); got != "new" {
		t.Fatal("stale value cached under new signature")
	}
}

func TestPoolWriteFailurePreservesLiveSize(t *testing.T) {
	old, prev := getBaseDir(), globalWsPool
	setBaseDir(t.TempDir())
	p := newWsPool(context.Background(), 2)
	globalWsPool = p
	defer func() { globalWsPool = prev; p.Close(); setBaseDir(old) }()
	if err := os.Mkdir(path("pool_size"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := writePoolSize(0); err == nil || p.size.Load() != 2 {
		t.Fatalf("size=%d err=%v", p.size.Load(), err)
	}
}

func TestH2EmptyAckDoesNotReportProgress(t *testing.T) {
	writes := 0
	s := newH2ReplySequencer(func(body []byte) error { writes++; return nil })
	for _, n := range []uint64{1, 0, 2} {
		data := []byte{}
		if n == 0 {
			data = []byte{1, 2, 3, 4}
		}
		if err := s.push(n, data); err != nil {
			t.Fatal(err)
		}
	}
	if writes != 1 || s.next != 3 || s.bufferedCount != 0 {
		t.Fatalf("writes=%d next=%d buffered=%d", writes, s.next, s.bufferedCount)
	}
}

func TestIPv6FallbackReportsPartialFailure(t *testing.T) {
	for _, chain := range []string{"", "OUTPUT", "FORWARD"} {
		run := func(_ string, args ...string) error {
			if args[3] == chain || args[2] == "-C" || args[len(args)-1] != "DROP" {
				return errors.New("unavailable")
			}
			return nil
		}
		err := setupIPv6FilterBlock("ip6tables", []string{"2001:db8::/32"}, run)
		if (err != nil) != (chain != "") {
			t.Fatalf("chain=%q err=%v", chain, err)
		}
	}
}

func TestServiceWaitsForStartupResult(t *testing.T) {
	for _, result := range []error{nil, errors.New("late failure")} {
		done := make(chan error, 1)
		ticks := make(chan time.Time, 1)
		ticks <- time.Time{}
		progress := 0
		err := awaitRuntimeStartup(done, ticks, func() { progress++; done <- result })
		if progress != 1 || err != result {
			t.Fatalf("progress=%d err=%v", progress, err)
		}
	}
}

func TestWorkerAcceptsMaximumFrame(t *testing.T) {
	source, err := os.ReadFile("../worker/cloudflare-worker.js")
	if os.IsNotExist(err) {
		t.Skip("worker not packaged on this platform branch")
	}
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "const MAX_PENDING_BYTES = "
	_, rest, ok := strings.Cut(string(source), prefix)
	var mib int
	if !ok {
		t.Fatal("missing worker queue bound")
	}
	if _, err := fmt.Sscanf(rest, "%d * 1024 * 1024;", &mib); err != nil || mib<<20 < maxWSFrame {
		t.Fatalf("worker queue=%d MiB, max frame=%d", mib, maxWSFrame)
	}
}

func TestPeriodicStatusHeartbeatAndRewrite(t *testing.T) {
	oldDir := getBaseDir()
	setBaseDir(t.TempDir())
	defer setBaseDir(oldDir)
	statusWriteMu.Lock()
	oldSnapPath, oldSnap, oldWriteAt := lastStatusPath, lastStatusSnapshot, lastStatusWriteAt
	lastStatusPath, lastStatusSnapshot, lastStatusWriteAt = "", nil, time.Time{}
	statusWriteMu.Unlock()
	t.Cleanup(func() {
		statusWriteMu.Lock()
		lastStatusPath, lastStatusSnapshot, lastStatusWriteAt = oldSnapPath, oldSnap, oldWriteAt
		statusWriteMu.Unlock()
	})
	dst := path("status.json")
	read := func() Status {
		t.Helper()
		b, err := os.ReadFile(dst)
		if err != nil {
			t.Fatal(err)
		}
		var got Status
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	// Supply a fixed snapshot so RSS and GC fluctuations cannot force a rewrite.
	t0 := time.Unix(1700000000, 0)
	s := Status{Running: true, Uptime: 1}
	writeStatusPeriodic(t0, s)
	if err := os.Chtimes(dst, t0, t0); err != nil {
		t.Fatal(err)
	}
	t1 := t0.Add(4 * time.Second)
	s.Uptime = 5
	writeStatusPeriodic(t1, s)
	st, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !st.ModTime().Equal(t1) || read().Uptime != 1 {
		t.Fatalf("idle tick must only refresh mtime to %v, got %v", t1, st.ModTime())
	}
	s.Uptime = 11
	writeStatusPeriodic(t0.Add(10*time.Second), s)
	if got := read().Uptime; got != 11 {
		t.Fatalf("stale snapshot uptime=%d, want 11", got)
	}
	s.Active = 2
	writeStatusPeriodic(t0.Add(11*time.Second), s)
	if got := read().Active; got != 2 {
		t.Fatalf("changed metrics not persisted, active=%d", got)
	}
	if err := os.Remove(dst); err != nil {
		t.Fatal(err)
	}
	writeStatusPeriodic(t0.Add(12*time.Second), s)
	if got := read().Active; got != 2 {
		t.Fatalf("missing snapshot not restored, active=%d", got)
	}
}
