package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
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
		Media:      mediaStatus{Active: 2, Waiting: 3, Connecting: 1, Pending: 2, Bps5: 1024},
	}
	raw, err := json.Marshal(stale)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path("status.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}

	got := status()
	if got.Running || got.Redirector || got.Active != 0 || got.WS != 0 || got.Uptime != 0 || got.Media != (mediaStatus{}) {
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

func isolateRecoveryTest(t *testing.T) {
	t.Helper()
	prevDir := getBaseDir()
	setBaseDir(t.TempDir())
	routeHealthMu.Lock()
	oldRoutes := routeHealth
	routeHealth = make(map[string]routeHealthState)
	routeHealthMu.Unlock()
	dcDomainAffinityMu.Lock()
	affinity, had := dcDomainAffinity[2]
	delete(dcDomainAffinity, 2)
	dcDomainAffinityMu.Unlock()
	oldFails := directDialFails
	directDialFails = newFailCache(time.Minute)
	prevCB := globalMediaCircuitBreaker
	globalMediaCircuitBreaker = newMediaCircuitBreaker()
	t.Cleanup(func() {
		globalMediaCircuitBreaker = prevCB
		directDialFails = oldFails
		dcDomainAffinityMu.Lock()
		if had {
			dcDomainAffinity[2] = affinity
		} else {
			delete(dcDomainAffinity, 2)
		}
		dcDomainAffinityMu.Unlock()
		routeHealthMu.Lock()
		routeHealth = oldRoutes
		routeHealthMu.Unlock()
		closeTestLogAndRestoreDir(prevDir)
	})
}

func TestRecoveryKeepsRestrictionsAndCoalescesBurst(t *testing.T) {
	isolateRecoveryTest(t)
	const limited = "kws2.quota.invalid"
	const slow = "kws2.delayed.invalid"
	const denied = "kws2.denied.invalid"
	state := func() routeHealthState {
		routeHealthMu.RLock()
		defer routeHealthMu.RUnlock()
		return routeHealth[limited]
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 5 {
		wg.Add(1)
		go func() { defer wg.Done(); <-start; noteRouteHTTPFailure(limited, errors.New("HTTP 429")) }()
	}
	close(start)
	wg.Wait()
	if s := state(); s.failures != 1 || time.Until(s.until) > 34*time.Second {
		t.Fatalf("burst escalated: %+v", s)
	}
	noteRouteHTTPFailure(limited, &RateLimitError{StatusCode: 429, HasRetryAfter: true, RetryAfter: 240 * time.Second})
	expected := state().until
	noteRouteHTTPFailure(limited, errors.New("HTTP 429"))
	if s := state(); s.until != expected || time.Until(s.until) < 235*time.Second || s.failures != 1 {
		t.Fatalf("lost Retry-After: %+v", s)
	}
	noteRouteHTTPFailure(denied, errors.New("HTTP 403"))
	noteRouteHTTPFailure(slow, context.DeadlineExceeded)
	domains := []string{"quota.invalid", "denied.invalid", "delayed.invalid"}
	if got := frontCandidatesForRace(2, domains, 0, 3); len(got) != 1 || got[0] != slow {
		t.Fatalf("recovery candidate: %v", got)
	}
	if got := frontCandidatesForRace(2, domains[:2], 0, 3); len(got) != 1 {
		t.Fatalf("missing fallback: %v", got)
	}
	if _, err := reserveFront(context.Background(), limited, currentNetworkEpoch()); !errors.Is(err, errFrontCooling) {
		t.Fatal("provider restriction bypassed")
	}
	resetFrontNetworkFailures()
	if routeCoolingDown(slow) || !routeCoolingDown(denied) || state().until != expected {
		t.Fatal("incorrect selective reset")
	}
}

func TestCancelledDirectDialIsNeutral(t *testing.T) {
	isolateRecoveryTest(t)
	spec := dcSpecs[2]
	defer func() { dcSpecs[2] = spec }()
	local := spec
	local.testIP = "127.0.0.1"
	dcSpecs[2] = local
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := dialTelegramWS(ctx, 2, false, true)
	if !errors.Is(err, context.Canceled) || directDialBlockedRecently(local.testIP) {
		t.Fatalf("cancelled dial penalized: %v", err)
	}
}

func TestRecoveryEpochAndFrontReservation(t *testing.T) {
	isolateRecoveryTest(t)
	now := time.Unix(100, 0)
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	d := routeChangeDetector{active: a}
	for i, s := range []struct {
		ip   netip.Addr
		want bool
	}{
		{a, false}, {b, false}, {a, false}, {b, false}, {b, true}, {b, false}, {netip.Addr{}, false}, {b, false}, {b, true},
	} {
		if d.observe(s.ip, now.Add(time.Duration(i)*time.Second)) != s.want {
			t.Fatalf("network event %d", i)
		}
	}
	ctx, stop, epoch := networkSetupContext(context.Background())
	defer stop()
	const host = "kws2.reserved.invalid"
	release, err := reserveFront(ctx, host, epoch)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	done := make(chan error, 1)
	go func() {
		unlock, err := reserveFront(ctx, host, epoch)
		if unlock != nil {
			unlock()
		}
		done <- err
	}()
	bumpNetworkEpoch()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("obsolete setup still active")
	}
	if err := <-done; !errors.Is(err, context.Canceled) && !errors.Is(err, errNetworkEpochChanged) {
		t.Fatalf("duplicate reservation: %v", err)
	}
	unlock, err := reserveFront(context.Background(), host, currentNetworkEpoch())
	if err != nil {
		t.Fatal(err)
	}
	unlock()
}

func TestMediaIncompletePacketNeverArmsWatchdog(t *testing.T) {
	prevFirst, prevGap := mediaTotals.first.Load(), mediaTotals.maxGap.Load()
	defer mediaTotals.first.Store(prevFirst)
	defer mediaTotals.maxGap.Store(prevGap)
	f, stream := createFramerForTest(t)
	defer f.releaseRawPoolLocked()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ws := &wsConn{conn: a}
	frame := make([]byte, 4100)
	copy(frame, []byte{0x7f, 0, 4, 0})
	stream.XORKeyStream(frame, frame)
	var p mediaProgress
	defer p.finish()
	now := time.Unix(100, 0).UnixNano()
	f.onPacket = func(n int, seq uint64) {
		if ws.replies.Load() == seq {
			p.sent(int64(n), now)
		}
	}
	if err := f.feed(frame[:1500], ws); err != nil {
		t.Fatal(err)
	}
	if p.up != 0 || p.stalled(now+int64(time.Minute), mediaStallTimeout) {
		t.Fatal("watchdog started before WS write")
	}
	go io.Copy(io.Discard, b)
	if err := f.feed(frame[1500:], ws); err != nil {
		t.Fatal(err)
	}
	if p.up != 4100 || !p.stalled(now+int64(time.Minute), mediaStallTimeout) {
		t.Fatalf("missing completed frame: %+v", p)
	}
	p.received(1, now+int64(14*time.Second), 2)
	if p.stalled(now+int64(16*time.Second), mediaStallTimeout) {
		t.Fatal("partial data failed to extend watchdog")
	}
	p.sent(2048, now+int64(18*time.Second))
	p.writing = true
	if p.stalled(now+int64(time.Minute), mediaStallTimeout) {
		t.Fatal("slow client write penalized the upstream")
	}
	p.writing = false
	if !p.stalled(now+int64(30*time.Second), mediaStallTimeout) {
		t.Fatal("additional uploads masked a stall")
	}
}

func TestSharedMediaPreflight(t *testing.T) {
	isolateRecoveryTest(t)
	const host = "kws2.coalesced.invalid"
	h2FailsMu.Lock()
	oldFails := h2Fails
	h2Fails = make(map[string]time.Time)
	h2FailsMu.Unlock()
	h2SuccessMu.Lock()
	oldSuccess := h2Success
	h2Success = make(map[string]time.Time)
	h2SuccessMu.Unlock()
	h2OutageMu.Lock()
	prevCount, prevUntil, prevProbe := h2ConsecPreflightFails, h2OutageUntil, h2OutageProbeInFlight
	h2OutageMu.Unlock()
	resetH2OutageState()
	defer func() {
		h2FailsMu.Lock()
		h2Fails = oldFails
		h2FailsMu.Unlock()
		h2SuccessMu.Lock()
		h2Success = oldSuccess
		h2SuccessMu.Unlock()
		h2OutageMu.Lock()
		h2ConsecPreflightFails, h2OutageUntil, h2OutageProbeInFlight = prevCount, prevUntil, prevProbe
		h2OutageMu.Unlock()
	}()
	var calls atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	client := &http.Client{Transport: fakeRoundTripper(func(req *http.Request) (*http.Response, error) {
		if req.Method != "HEAD" {
			t.Errorf("unexpected method %s", req.Method)
		}
		if calls.Add(1) == 1 {
			close(entered)
		}
		select {
		case <-release:
		case <-req.Context().Done():
		}
		return nil, errors.New("mock unavailable")
	})}
	done := make(chan bool, 8)
	for range 8 {
		go func() { done <- checkH2Preflight(context.Background(), host, client) }()
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("missing preflight")
	}
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if checkH2Preflight(cancelCtx, host, client) {
		t.Error("canceled caller got success")
	}
	close(release)
	for range 8 {
		if <-done {
			t.Error("bad preflight accepted")
		}
	}
	h2OutageMu.Lock()
	n, paused := h2ConsecPreflightFails, !h2OutageUntil.IsZero()
	h2OutageMu.Unlock()
	if n != 1 || paused || calls.Load() != 1 {
		t.Fatalf("calls=%d failures=%d paused=%t", calls.Load(), n, paused)
	}
}

func TestDiagnosticMTProtoResult(t *testing.T) {
	for _, valid := range []bool{false, true} {
		a, b := net.Pipe()
		ws := &wsConn{conn: a, r: bufio.NewReader(a)}
		peer := &wsConn{conn: b, r: bufio.NewReader(b)}
		done := make(chan error, 1)
		go func() {
			defer b.Close()
			_, init, ptr, err := peer.readFrame()
			if err != nil {
				done <- err
				return
			}
			defer releaseFrame(ptr)
			_, _, dec, _, _, err := decryptMTProtoInitWithState(init)
			if err != nil {
				done <- err
				return
			}
			enc, err := newMTProtoServerDecryptStream(init)
			if err != nil {
				done <- err
				return
			}
			_, req, buf, err := peer.readFrame()
			if err != nil {
				done <- err
				return
			}
			defer releaseFrame(buf)
			if len(req) != reqPQMultiLen {
				done <- errors.New("bad probe request")
				return
			}
			dec.XORKeyStream(req, req)
			reply := make([]byte, 60)
			binary.LittleEndian.PutUint32(reply, 56)
			binary.LittleEndian.PutUint32(reply[20:], 36)
			binary.LittleEndian.PutUint32(reply[24:], resPQCtor)
			copy(reply[28:], req[28:44])
			if !valid {
				reply[28] ^= 1
			}
			enc.XORKeyStream(reply, reply)
			done <- peer.writeFrame(2, reply)
		}()
		result := endpointProbeResult(ws, true, "front.invalid", "kws2.front.invalid", "127.0.0.1", 8)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if result["ok"] != valid || result["mtproto_ok"] != valid || result["reachable"] != true || result["latency_ms"] != int64(8) {
			t.Fatalf("valid=%t result=%v", valid, result)
		}
	}
}

func TestMediaCountersAndSpeedScope(t *testing.T) {
	var counters mediaCounters
	for sec := int64(40); sec <= 100; sec++ {
		counters.record(sec, 100)
	}
	if s := counters.status(100); s.Bps5 != 100 || s.Bps15 != 100 || s.Bps60 != 100 {
		t.Fatalf("rates=%+v", s)
	}
	counters.record(105, 1000)
	counters.record(44, 1000)
	if s := counters.status(106); s.Bps5 != 200 {
		t.Fatalf("late bucket overwrite: %+v", s)
	}
	if s := counters.status(166); s.Bps60 != 0 {
		t.Fatal("stale rate")
	}
	mediaSpeeds.Lock()
	prev := mediaSpeeds.values
	mediaSpeeds.values = make(map[mediaRoute]mediaSpeed)
	mediaSpeeds.Unlock()
	defer func() { mediaSpeeds.Lock(); mediaSpeeds.values = prev; mediaSpeeds.Unlock() }()
	const host = "kws2.media-speed.invalid"
	k := mediaRoute{2, host}
	now := time.Now()
	base := 100 * time.Millisecond
	for i := 1; i <= 3; i++ {
		storeMediaSpeed(k, currentNetworkEpoch(), 4<<20, now)
		rtt := mediaRankRTT(2, host, base, now)
		if i < 3 && rtt != base || i == 3 && (rtt >= base || rtt < 90*time.Millisecond) {
			t.Fatalf("sample %d: %v", i, rtt)
		}
	}
	if mediaRankRTT(4, host, base, now) != base || mediaRankRTT(2, host, base, now.Add(time.Hour)) != base {
		t.Fatal("cross-DC or stale media ranking")
	}
}

func TestExperimentalDirectMedia(t *testing.T) {
	isolateRecoveryTest(t)
	ctx := context.Background()
	if mediaQueueEnabled() || mediaDirectDNSEnabled() {
		t.Fatal("experiments enabled by default")
	}
	for _, key := range []string{"media_direct_dns", "media_queue"} {
		if err := writeFlag(key, true); err != nil {
			t.Fatal(err)
		}
		defer invalidateCfgFileCache(key)
	}
	if !allowDirectTrial(ctx, 2, true, false) || !mediaQueueEnabled() {
		t.Fatal("opt-in lost")
	}
	if allowDirectTrial(ctx, 203, true, false) || allowDirectTrial(ctx, 2, true, true) || allowDirectTrial(ctx, 2, false, false) || allowDirectTrial(withBackgroundDial(ctx), 2, true, false) {
		t.Fatal("trial outside scope")
	}
	globalMediaCircuitBreaker.RecordStall(2)
	if allowDirectTrial(ctx, 2, true, false) {
		t.Fatal("circuit breaker ignored")
	}
	globalMediaCircuitBreaker.Reset()
	if err := writeDCOverrides("2:149.154.167.51"); err != nil {
		t.Fatal(err)
	}
	defer invalidateCfgFileCache("dc-override")
	if allowDirectTrial(ctx, 2, true, false) {
		t.Fatal("override ignored")
	}
	const host = "kws2-1.web.telegram.org"
	ips := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("91.105.192.100"), netip.MustParseAddr("149.154.167.220"), netip.MustParseAddr("149.154.167.99")}
	if ip := trialEndpoint(ips, host, []directWSEndpoint{{ip: "149.154.167.220", host: host}}); ip != "149.154.167.99" {
		t.Fatalf("unexpected trial IP %s", ip)
	}
	var state directTrialState
	epoch, now := currentNetworkEpoch(), time.Now()
	trial := state.begin(epoch, now)
	if trial == nil || state.begin(epoch, now) != nil {
		t.Fatal("must admit only one session")
	}
	trial.finish(true)
	if state.begin(epoch, now.Add(89*time.Second)) != nil {
		t.Fatal("premature retry")
	}
	next := state.begin(epoch, now.Add(91*time.Second))
	if next == nil || !next.alternate {
		t.Fatal("alternate missing")
	}
	next.finish(false)
}

func TestAdaptiveQueueFairnessAndCancellation(t *testing.T) {
	now := time.Now()
	q := mediaScheduler{active: map[*mediaLease]bool{}}
	for range 3 {
		q.active[&mediaLease{dc: 2, since: now}] = true
	}
	first := &mediaLease{dc: 2, since: now}
	other := &mediaLease{dc: 4, since: now}
	q.waiting = []*mediaLease{first, other}
	if q.next(now) != nil || q.next(now.Add(2*time.Second)) != other || q.next(now.Add(3*time.Second)) != first {
		t.Fatal("unfair fourth slot")
	}
	q.active[&mediaLease{dc: 2, since: now}] = true
	if q.next(now.Add(time.Second)) != other {
		t.Fatal("unserved DC starved")
	}
	for l := range q.active {
		l.lastPayload.Store(now.UnixNano())
	}
	if q.next(now.Add(time.Second)) != nil {
		t.Fatal("fifth session while four flowing")
	}
	q.active[&mediaLease{dc: 4, since: now}] = true
	if q.next(now.Add(time.Minute)) != nil {
		t.Fatal("exceeded lifetime limit")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := q.acquire(ctx, 2); !errors.Is(err, context.Canceled) || len(q.waiting) != 2 {
		t.Fatal("leaked canceled waiter")
	}
	var fresh mediaScheduler
	lease, err := fresh.acquire(context.Background(), 2)
	if err != nil {
		t.Fatal(err)
	}
	fresh.release(lease)
	if len(fresh.active) != 0 || len(fresh.waiting) != 0 {
		t.Fatal("leaked lease")
	}
}

func TestOneEarlyTimeoutAfterExhaustion(t *testing.T) {
	isolateRecoveryTest(t)
	const host = "kws2.exhausted.invalid"
	now := time.Now()
	ctx := context.Background()
	epoch := currentNetworkEpoch()
	noteFrontUnreachable(host, context.DeadlineExceeded)
	if release, err := reserveFront(ctx, host, epoch); err == nil {
		release()
		t.Fatal("timeout immediately retried")
	}
	routeHealthMu.Lock()
	st := routeHealth[host]
	st.retryAt = now.Add(-time.Millisecond)
	routeHealth[host] = st
	routeHealthMu.Unlock()
	if waitForFrontRecovery(withBackgroundDial(ctx), host) || !waitForFrontRecovery(ctx, host) {
		t.Fatal("recovery eligibility")
	}
	release, err := reserveFront(ctx, host, epoch)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if release, err := reserveFront(ctx, host, epoch); err == nil {
		release()
		t.Fatal("duplicate timeout retry")
	}
	for _, code := range []int{403, 429, 503} {
		h := fmt.Sprintf("kws2.provider%d.invalid", code)
		noteProviderResponse(h, &http.Response{StatusCode: code, Header: http.Header{"Retry-After": {"900"}}})
		resetFrontNetworkFailures()
		routeHealthMu.RLock()
		until := routeHealth[h].providerUntil
		routeHealthMu.RUnlock()
		if time.Until(until) < 899*time.Second || waitForFrontRecovery(ctx, h) {
			t.Fatalf("HTTP %d restriction shortened", code)
		}
	}
}

func TestRejectedWorkerLimitDoesNotShrink(t *testing.T) {
	isolateRecoveryTest(t)
	const host = "coalescing.invalid"
	prev, exists := workerCooldowns.LoadAndDelete(host)
	defer func() {
		workerCooldowns.Delete(host)
		if exists {
			workerCooldowns.Store(host, prev)
		}
	}()
	markWorkerCooldownDC(host, 0, 20*time.Minute)
	markWorkerCooldownDC(host, 0, 10*time.Second)
	v, ok := workerCooldowns.Load(host)
	if !ok || v.(workerCooldownState).strikes != 1 || workerCooldownRemaining(host, 2) < 19*time.Minute {
		t.Fatal("duplicate worker failure overwrote restriction")
	}
}

func TestMediaSpeedExcludesIdleAndClientBackpressure(t *testing.T) {
	s := mediaSample{}
	first := time.Unix(100, 0)
	s.delivered(first, first.Add(20*time.Second), 16384)
	s.delivered(first.Add(20*time.Second+time.Millisecond), first.Add(21*time.Second), 16384)
	s.delivered(first.Add(time.Minute), first.Add(time.Minute), 16384)
	if s.elapsed != time.Millisecond || s.bytes != 16384 {
		t.Fatalf("active time=%v bytes=%d", s.elapsed, s.bytes)
	}
}

func TestMediaOptionsAPIRoundTrip(t *testing.T) {
	isolateRecoveryTest(t)
	defer invalidateCfgFileCache("media_direct_dns")
	defer invalidateCfgFileCache("media_queue")
	for _, on := range []bool{true, false} {
		req := fmt.Sprintf(`{"cmd":"setConfig","mediaDirectDNS":%t,"mediaQueue":%t}`, on, on)
		out, err := executeAPIJSON([]byte(req))
		if err != nil {
			t.Fatal(err)
		}
		var resp struct {
			OK   bool
			Data Status
		}
		if err := json.Unmarshal(out, &resp); err != nil || !resp.OK || resp.Data.MediaDirectDNS != on || resp.Data.MediaQueue != on {
			t.Fatalf("config roundtrip: %v, %s", err, out)
		}
	}
}
