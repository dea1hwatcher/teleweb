// TeleWEB transparent WebSocket transport for Telegram.
// SPDX-License-Identifier: MIT
package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	_ "net/http/pprof" // gated behind TELEWEB_PPROF, loopback only
	"net/netip"
	"os"
	"os/exec"
	stdpath "path"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	utls "github.com/refraction-networking/utls"
)

const (
	defaultPort     = 17841
	maxWSFrame      = 16 << 20
	maxPlainPadding = 256
	wsGUID          = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

var (
	baseDirMu        sync.RWMutex
	baseDir          = envOr("TELEWEB_DIR", defaultBaseDir())
	startAt          = time.Now()
	active           int64
	wsCount          int64
	failCnt          int64
	nonMTProtoCnt    int64
	trafficUpBytes   int64 // Telegram client -> WSS, cumulative for this daemon lifetime
	trafficDownBytes int64 // WSS -> Telegram client, cumulative for this daemon lifetime
	connSeq          int64
	dcCountsArr      [6]atomic.Int64 // lock-free counters: indices 0..4 for DC1..5, index 5 for DC203
	logMu            sync.Mutex
	logFile          *os.File
	logWrites        uint64
	rotateMu         sync.Mutex
	rotateScheduled  atomic.Bool
	lastLogRaw       string
	repeatLogCount   int
	lastRepeatLog    time.Time
	// logSuppressed counts the lines the dedupe folded into a summary, so a
	// storm that looks quiet in the log is still visible in the status.
	logSuppressed      atomic.Uint64
	appCacheMu         sync.Mutex
	appCache           []App
	uidCache           []int
	cfHostCache        sync.Map // route key -> last working Cloudflare-fronted KWS hostname
	routeCacheMu       sync.Mutex
	routeCacheDisk     = map[string]persistedRoute{}
	routeHealthMu      sync.RWMutex
	routeHealth        = map[string]routeHealthState{} // host -> repeated early remote-close state
	cfBalanceSeq       uint64
	cfFrontSeq         uint64
	dcDomainAffinityMu sync.RWMutex
	dcDomainAffinity   = map[int]string{} // dc -> preferred working front domain
	domainHealthMu     sync.RWMutex
	domainHealth       = map[string]domainHealthEntry{} // base domain -> scoped (chat/media) health and RTT stats
	domainChatRankGen  atomic.Uint64
	domainMediaRankGen atomic.Uint64
	ioBufPool          = sync.Pool{
		New: func() any {
			b := make([]byte, 32*1024)
			return &b
		},
	}
	frameBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 64*1024)
			return &b
		},
	}
)

func recordDCConnection(dc int) {
	if dc >= 1 && dc <= 5 {
		dcCountsArr[dc-1].Add(1)
	} else if dc == 203 {
		dcCountsArr[5].Add(1)
	}
}

func snapshotDCCounts() map[string]int {
	m := make(map[string]int, 6)
	for i := 0; i < 5; i++ {
		if c := dcCountsArr[i].Load(); c > 0 {
			m[strconv.Itoa(i+1)] = int(c)
		}
	}
	if c := dcCountsArr[5].Load(); c > 0 {
		m["203"] = int(c)
	}
	return m
}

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
// Callers must hold routeCacheMu.
func persistRouteCacheLocked() {
	b, err := json.MarshalIndent(routeCacheDisk, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(getBaseDir(), 0700); err != nil {
		return
	}
	tmp := path("route-cache.json.tmp")
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return
	}
	if err := os.Rename(tmp, path("route-cache.json")); err != nil {
		_ = os.Remove(tmp)
	}
}

func saveRouteCache(key, host string) {
	if host == "" {
		return
	}
	routeCacheMu.Lock()
	defer routeCacheMu.Unlock()
	entry := routeCacheDisk[key]
	if entry.Host == host {
		// Keep the in-memory freshness stamp current without rewriting the
		// file on every dial; the persisted timestamp only matters across
		// daemon restarts.
		entry.UpdatedAt = time.Now()
		routeCacheDisk[key] = entry
		return
	}
	entry.Host = host
	entry.UpdatedAt = time.Now()
	routeCacheDisk[key] = entry
	persistRouteCacheLocked()
}

func deleteStaleRouteCache(key, host string) {
	if key == "" {
		return
	}
	routeCacheMu.Lock()
	defer routeCacheMu.Unlock()
	entry, ok := routeCacheDisk[key]
	if !ok || (host != "" && entry.Host != host) {
		return
	}
	delete(routeCacheDisk, key)
	persistRouteCacheLocked()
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
	var b [2]byte
	_, _ = rand.Read(b[:])
	val := float64(uint16(b[0])<<8 | uint16(b[1]))
	norm := (val/65535.0)*2.0 - 1.0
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

type App struct {
	Name       string `json:"name"`
	Pkg        string `json:"pkg"`
	UID        int    `json:"uid"`
	IconNormal string `json:"iconNormal,omitempty"`
	IconMonet  string `json:"iconMonet,omitempty"`
}
type Status struct {
	Enabled           bool           `json:"enabled"`
	Running           bool           `json:"running"`
	Uptime            int64          `json:"uptime"`
	Port              int            `json:"port"`
	Apps              []App          `json:"apps"`
	Active            int64          `json:"active"`
	WS                int64          `json:"ws"`
	Fail              int64          `json:"fail"`
	NonMTProto        int64          `json:"nonMTProto"`
	DC                map[string]int `json:"dc"`
	MemNowBytes       int64          `json:"memNowBytes"`
	MemPeakBytes      int64          `json:"memPeakBytes"`
	TrafficUpBytes    int64          `json:"trafficUpBytes"`
	TrafficDownBytes  int64          `json:"trafficDownBytes"`
	TrafficTotalBytes int64          `json:"trafficTotalBytes"`
	GCNum             uint32         `json:"gcNum"`
	GCCPUPercent      float64        `json:"gcCpuPercent"`
	GCPauseAvgMs      float64        `json:"gcPauseAvgMs"`
	HeapLiveBytes     int64          `json:"heapLiveBytes"`
	Log               string         `json:"log"`
	LogSuppressed     uint64         `json:"logSuppressed"`
	CFPriority        bool           `json:"cfPriority"`
	CFBalance         bool           `json:"cfBalance"`
	CustomCFDomain    string         `json:"customCFDomain"`
	CustomCFWorker    string         `json:"customCFWorker"`
	DCOverrides       string         `json:"dcOverrides"`
	PoolSize          int            `json:"poolSize"`
	PoolHits          int64          `json:"poolHits"`
	PoolMisses        int64          `json:"poolMisses"`
	PoolIdle          int            `json:"poolIdle"`
	DoHEnabled        bool           `json:"dohEnabled"`
	LastCFPoP         string         `json:"lastCfPoP"`
	LastCFRay         string         `json:"lastCfRay"`
	ForceTestDC       bool           `json:"forceTestDc"`
	H2MediaEnabled    bool           `json:"h2MediaEnabled"`
	DC203DirectTCP    bool           `json:"dc203DirectTcp"`
	ZoneSNI           bool           `json:"zoneSni"`
	TLSEvasion        string         `json:"tlsEvasion"`
	Redirector        bool           `json:"redirector"`
	IsAndroid         bool           `json:"isAndroid"`
	Stealth           *StealthStatus `json:"stealth,omitempty"`
}

// StealthStatus описывает активный режим скрытия модуля (таксономия bindhosts)
// и обнаруженную подсистему скрытия на устройстве Android.
type StealthStatus struct {
	Active           bool     `json:"active"`
	Override         string   `json:"override"` // "auto" | "on" | "off"
	ModeCode         int      `json:"modeCode"` // bindhosts: 0, 1, 2, 6, 9, 10
	ModeName         string   `json:"modeName"`
	DetectedModeCode int      `json:"detectedModeCode"`
	DetectedModeName string   `json:"detectedModeName"`
	RootManager      string   `json:"rootManager,omitempty"`
	RootVersion      string   `json:"rootVersion,omitempty"`
	SusfsFound       bool     `json:"susfsFound"`
	SusfsBin         string   `json:"susfsBin,omitempty"`
	SusfsVersion     string   `json:"susfsVersion,omitempty"`
	SusfsFeatures    []string `json:"susfsFeatures,omitempty"`
	KsudUmount       bool     `json:"ksudUmount"`
	KsuSourceUmount  bool     `json:"ksuSourceUmount"`
	ZygiskHandlers   []string `json:"zygiskHandlers,omitempty"`
	PropLocked       bool     `json:"propLocked"`
	SELinuxEnforcing bool     `json:"selinuxEnforcing"`
}

type apiRequest struct {
	Cmd            string  `json:"cmd"`
	Target         *string `json:"target,omitempty"`
	Enabled        *bool   `json:"enabled,omitempty"`
	CFPriority     *bool   `json:"cfPriority,omitempty"`
	CFBalance      *bool   `json:"cfBalance,omitempty"`
	CustomCFDomain *string `json:"customCFDomain,omitempty"`
	CustomCFWorker *string `json:"customCFWorker,omitempty"`
	DCOverrides    *string `json:"dcOverrides,omitempty"`
	PoolSize       *int    `json:"poolSize,omitempty"`
	DoHEnabled     *bool   `json:"dohEnabled,omitempty"`
	ForceTestDC    *bool   `json:"forceTestDc,omitempty"`
	H2MediaEnabled *bool   `json:"h2MediaEnabled,omitempty"`
	DC203DirectTCP *bool   `json:"dc203DirectTcp,omitempty"`
	ZoneSNI        *bool   `json:"zoneSni,omitempty"`
	TLSEvasion     *string `json:"tlsEvasion,omitempty"`
	StealthMode    *string `json:"stealthMode,omitempty"`
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func getBaseDir() string {
	baseDirMu.RLock()
	defer baseDirMu.RUnlock()
	return baseDir
}

func setBaseDir(d string) {
	baseDirMu.Lock()
	defer baseDirMu.Unlock()
	baseDir = d
}

func path(name string) string { return filepath.Join(getBaseDir(), name) }
func ensureDir()              { _ = os.MkdirAll(getBaseDir(), 0700) }

const defaultDescBase = "Прозрачный WSS-транспорт для Telegram (DC1-DC5)"

var (
	descMu          sync.Mutex
	lastWrittenDesc string
)

var susfsCandidatePaths = []string{
	"/data/adb/ksu/bin/ksu_susfs",
	"/data/adb/ap/bin/ksu_susfs",
	"/data/adb/ap/bin/ap_susfs",
	"/data/adb/bin/ksu_susfs",
	"/system/bin/ksu_susfs",
}

func getModuleDir() string {
	for _, c := range []string{
		os.Getenv("TELEWEB_MOD"),
		"/data/adb/modules/teleweb",
		"/data/adb/modules_update/teleweb",
	} {
		if c == "" {
			continue
		}
		if fi, err := os.Stat(c); err == nil && fi.IsDir() {
			return c
		}
	}
	return ""
}

func getModulePropPath() string {
	if modDir := getModuleDir(); modDir != "" {
		p := filepath.Join(modDir, "module.prop")
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

func currentStatusDesc() string {
	if !readEnabled() {
		return "status: disabled ❌"
	}
	running := daemonHealthy()
	rules := rulesHealthy()
	if !running || !rules {
		return "status: failed ⚠️"
	}
	mode := "WSS"
	if readCFPriority() {
		mode = "WSS (CF Priority)"
	}
	return "status: active ✅ | " + mode + " · DC1-DC5"
}

type stealthProbeDeps struct {
	isAndroid bool
	stat      func(string) (os.FileInfo, error)
	readFile  func(string) ([]byte, error)
	runCmd    func(timeout time.Duration, bin string, args ...string) (string, error)
}

type stealthEnvSnapshot struct {
	rootManager      string
	rootVersion      string
	susfsFound       bool
	susfsBin         string
	susfsVersion     string
	susfsFeatures    []string
	hasKstat         bool
	ksudUmount       bool
	ksuSourceUmount  bool
	zygiskHandlers   []string
	selinuxEnforcing bool
}

var (
	stealthCacheMu sync.Mutex
	stealthCache   struct {
		valid     bool
		expiresAt time.Time
		snap      stealthEnvSnapshot
	}
	reKSUVerParen = regexp.MustCompile(`\((\d+)\)`)
)

func runProbeCmd(timeout time.Duration, bin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = nil
	cmd.WaitDelay = 500 * time.Millisecond
	setCmdNoWindow(cmd)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func defaultStealthProbeDeps() stealthProbeDeps {
	return stealthProbeDeps{
		isAndroid: isAndroidRuntime(),
		stat:      os.Stat,
		readFile:  os.ReadFile,
		runCmd:    runProbeCmd,
	}
}

func invalidateStealthCache() {
	stealthCacheMu.Lock()
	stealthCache.valid = false
	stealthCacheMu.Unlock()
}

func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			if len(trimmed) > 64 {
				return trimmed[:64]
			}
			return trimmed
		}
	}
	return ""
}

func parseKSUVersionCode(s string) int {
	if m := reKSUVerParen.FindStringSubmatch(s); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil {
			return n
		}
	}
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool {
		return r < '0' || r > '9'
	}) {
		if n, err := strconv.Atoi(tok); err == nil && n >= 10000 {
			return n
		}
	}
	return 0
}

func probeStealthEnv(deps stealthProbeDeps) stealthEnvSnapshot {
	var snap stealthEnvSnapshot
	if !deps.isAndroid {
		return snap
	}

	if b, err := deps.readFile("/sys/fs/selinux/enforce"); err == nil {
		snap.selinuxEnforcing = strings.TrimSpace(string(b)) == "1"
	}

	for _, p := range susfsCandidatePaths {
		if fi, err := deps.stat(p); err == nil && !fi.IsDir() {
			snap.susfsFound = true
			snap.susfsBin = p
			break
		}
	}
	if snap.susfsFound {
		if vOut, _ := deps.runCmd(400*time.Millisecond, snap.susfsBin, "show", "version"); vOut != "" {
			snap.susfsVersion = firstNonEmptyLine(vOut)
		}
		featOut, _ := deps.runCmd(400*time.Millisecond, snap.susfsBin, "show", "enabled_features")
		if featOut == "" {
			featOut, _ = deps.runCmd(400*time.Millisecond, snap.susfsBin)
		}
		featureTable := []struct {
			token string
			alt   string
			name  string
			kstat bool
		}{
			{"CONFIG_KSU_SUSFS_SUS_PATH", "add_sus_path", "add_sus_path", false},
			{"CONFIG_KSU_SUSFS_SUS_MOUNT", "add_sus_mount", "add_sus_mount", false},
			{"CONFIG_KSU_SUSFS_TRY_UMOUNT", "add_try_umount", "add_try_umount", false},
			{"CONFIG_KSU_SUSFS_SUS_KSTAT", "add_sus_kstat", "add_sus_kstat", true},
		}
		for _, item := range featureTable {
			if strings.Contains(featOut, item.token) || strings.Contains(featOut, item.alt) {
				snap.susfsFeatures = append(snap.susfsFeatures, item.name)
				if item.kstat {
					snap.hasKstat = true
				}
			}
		}
	}

	statExists := func(p string) bool {
		_, err := deps.stat(p)
		return err == nil
	}
	statIsFile := func(p string) bool {
		fi, err := deps.stat(p)
		return err == nil && !fi.IsDir()
	}

	if statExists("/data/adb/ksud") || statExists("/data/adb/ksu") {
		snap.rootManager = "KernelSU"
		if statIsFile("/data/adb/ksud") {
			vOut, _ := deps.runCmd(350*time.Millisecond, "/data/adb/ksud", "-V")
			if vOut == "" {
				vOut, _ = deps.runCmd(350*time.Millisecond, "/data/adb/ksud", "--version")
			}
			snap.rootVersion = firstNonEmptyLine(vOut)
			lowerV := strings.ToLower(vOut)
			if strings.Contains(lowerV, "next") || statExists("/data/adb/ksu/.ksu_next") {
				snap.rootManager = "KernelSU Next"
			} else if strings.Contains(lowerV, "suki") {
				snap.rootManager = "SukiSU"
			}
			verCode := parseKSUVersionCode(vOut)
			if strings.Contains(snap.rootManager, "Next") && verCode >= 12183 {
				snap.ksuSourceUmount = true
			}
			if verCode >= 22106 {
				snap.ksudUmount = true
			} else if kHelp, _ := deps.runCmd(350*time.Millisecond, "/data/adb/ksud", "kernel", "--help"); strings.Contains(kHelp, "umount") {
				snap.ksudUmount = true
			}
		}
	} else if statExists("/data/adb/ap") || statExists("/data/adb/apd") {
		snap.rootManager = "APatch"
	} else if statExists("/data/adb/magisk") || statExists("/sbin/magisk") {
		snap.rootManager = "Magisk"
	}

	zygiskModules := []struct {
		id           string
		label        string
		checkEnforce bool
	}{
		{"rezygisk", "ReZygisk", false},
		{"zygisk-assistant", "Zygisk-Assistant", false},
		{"zygisk_nohello", "NoHello", false},
		{"neozygisk", "NeoZygisk", false},
		{"NeoZygisk", "NeoZygisk", false},
		{"zygisksu", "ZygiskNext", true},
		{"shamiko", "Shamiko", false},
	}
	seenHandler := map[string]bool{}
	for _, zm := range zygiskModules {
		if seenHandler[zm.label] {
			continue
		}
		modPath := "/data/adb/modules/" + zm.id
		fi, err := deps.stat(modPath)
		if err != nil || !fi.IsDir() {
			continue
		}
		if statExists(modPath+"/disable") || statExists(modPath+"/remove") {
			continue
		}
		if zm.checkEnforce {
			b, err := deps.readFile("/data/adb/zygisksu/denylist_enforce")
			if err != nil {
				continue
			}
			v, _ := strconv.Atoi(strings.TrimSpace(string(b)))
			if v <= 0 {
				continue
			}
		}
		seenHandler[zm.label] = true
		snap.zygiskHandlers = append(snap.zygiskHandlers, zm.label)
	}
	return snap
}

func cachedStealthEnv() stealthEnvSnapshot {
	deps := defaultStealthProbeDeps()
	if !deps.isAndroid {
		return stealthEnvSnapshot{}
	}
	now := time.Now()
	stealthCacheMu.Lock()
	if stealthCache.valid && now.Before(stealthCache.expiresAt) {
		snap := stealthCache.snap
		stealthCacheMu.Unlock()
		return snap
	}
	stealthCacheMu.Unlock()

	snap := probeStealthEnv(deps)
	stealthCacheMu.Lock()
	stealthCache.snap = snap
	stealthCache.expiresAt = time.Now().Add(30 * time.Second)
	stealthCache.valid = true
	stealthCacheMu.Unlock()
	return snap
}

func resolveStealthStatus(base string, snap stealthEnvSnapshot, statFn func(string) (os.FileInfo, error)) *StealthStatus {
	override := "auto"
	if _, err := statFn(filepath.Join(base, "stealth")); err == nil {
		override = "on"
	} else if _, err := statFn(filepath.Join(base, "no_stealth")); err == nil {
		override = "off"
	}

	detCode, detName := 0, "Default"
	switch {
	case snap.susfsFound && snap.hasKstat:
		detCode, detName = 9, "ksu_susfs_bind_kstat"
	case snap.susfsFound:
		detCode, detName = 1, "ksu_susfs_bind"
	case snap.ksuSourceUmount:
		detCode, detName = 6, "ksu_source_mod"
	case snap.ksudUmount:
		detCode, detName = 10, "ksud_kernel_umount"
	case len(snap.zygiskHandlers) > 0:
		detCode, detName = 2, "zygisk_umount"
	}

	st := &StealthStatus{
		Override:         override,
		DetectedModeCode: detCode,
		DetectedModeName: detName,
		RootManager:      snap.rootManager,
		RootVersion:      snap.rootVersion,
		SusfsFound:       snap.susfsFound,
		SusfsBin:         snap.susfsBin,
		SusfsVersion:     snap.susfsVersion,
		SusfsFeatures:    snap.susfsFeatures,
		KsudUmount:       snap.ksudUmount,
		KsuSourceUmount:  snap.ksuSourceUmount,
		ZygiskHandlers:   snap.zygiskHandlers,
		SELinuxEnforcing: snap.selinuxEnforcing,
	}

	switch override {
	case "on":
		st.Active = true
		st.PropLocked = true
		st.ModeCode = detCode
		st.ModeName = detName
	case "off":
		st.Active = false
		st.PropLocked = false
		st.ModeCode = 0
		st.ModeName = "Default"
	default:
		st.Active = snap.susfsFound
		st.PropLocked = st.Active
		st.ModeCode = detCode
		st.ModeName = detName
	}
	return st
}

func detectStealthStatus() *StealthStatus {
	return resolveStealthStatus(getBaseDir(), cachedStealthEnv(), os.Stat)
}

func isStealthMode() bool {
	if _, err := os.Stat(path("stealth")); err == nil {
		return true
	}
	if _, err := os.Stat(path("no_stealth")); err == nil {
		return false
	}
	for _, p := range susfsCandidatePaths {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return true
		}
	}
	return false
}

func applyHidingRulesShell() {
	if !isAndroidRuntime() {
		return
	}
	modDir := getModuleDir()
	if modDir == "" {
		return
	}
	libPath := filepath.Join(modDir, "lib.sh")
	if _, err := os.Stat(libPath); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	script := fmt.Sprintf(`. %q && apply_susfs_hiding %q`, libPath, modDir)
	cmd := exec.CommandContext(ctx, "/system/bin/sh", "-c", script)
	cmd.Stdin = nil
	cmd.WaitDelay = 500 * time.Millisecond
	if out, err := cmd.CombinedOutput(); err != nil {
		logf("stealth: apply_susfs_hiding failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
}

func setStealthMode(mode string) error {
	norm := strings.ToLower(strings.TrimSpace(mode))
	ensureDir()
	stealthFile := path("stealth")
	noStealthFile := path("no_stealth")
	switch norm {
	case "auto":
		_ = os.Remove(stealthFile)
		_ = os.Remove(noStealthFile)
	case "on":
		_ = os.Remove(noStealthFile)
		if err := os.WriteFile(stealthFile, []byte("1\n"), 0600); err != nil {
			return err
		}
	case "off":
		_ = os.Remove(stealthFile)
		if err := os.WriteFile(noStealthFile, []byte("1\n"), 0600); err != nil {
			return err
		}
	default:
		return fmt.Errorf("invalid stealth mode: %s", mode)
	}
	invalidateStealthCache()
	if isStealthMode() {
		updateModuleDescription(defaultDescBase)
		applyHidingRulesShell()
	} else {
		updateModuleDescription(currentStatusDesc())
	}
	return nil
}

func updateModuleDescription(statusText string) {
	descMu.Lock()
	defer descMu.Unlock()

	if isStealthMode() && statusText != defaultDescBase {
		return
	}

	propPath := getModulePropPath()
	if propPath == "" {
		return
	}

	data, err := os.ReadFile(propPath)
	if err != nil {
		return
	}

	fullDesc := statusText
	if fullDesc == "" {
		fullDesc = defaultDescBase
	}

	if fullDesc == lastWrittenDesc {
		return
	}

	lines := strings.Split(string(data), "\n")
	var newLines []string
	found := false
	changed := false

	for _, line := range lines {
		trimmed := strings.TrimRight(line, "\r")
		if strings.HasPrefix(trimmed, "description=") {
			currentVal := strings.TrimPrefix(trimmed, "description=")
			if currentVal != fullDesc {
				newLines = append(newLines, "description="+fullDesc)
				changed = true
			} else {
				newLines = append(newLines, trimmed)
			}
			found = true
		} else {
			newLines = append(newLines, trimmed)
		}
	}
	if !found {
		newLines = append(newLines, "description="+fullDesc)
		changed = true
	}
	if !changed {
		lastWrittenDesc = fullDesc
		return
	}

	out := strings.Join(newLines, "\n")
	if !strings.HasSuffix(out, "\n") {
		out += "\n"
	}

	tmp := propPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(out), 0644); err == nil {
		if err := os.Rename(tmp, propPath); err == nil {
			lastWrittenDesc = fullDesc
		} else {
			_ = os.Remove(tmp)
		}
	}
}
func flushRepeatLocked(now time.Time) {
	if repeatLogCount > 0 {
		repeatMsg := now.Format("2006/01/02 15:04:05 ") + fmt.Sprintf("[last message repeated %d times]", repeatLogCount)
		fmt.Fprintln(os.Stderr, repeatMsg)
		if logFile != nil {
			_, _ = fmt.Fprintln(logFile, repeatMsg)
			logWrites++
		}
		repeatLogCount = 0
		lastRepeatLog = now
	}
}

func flushLogDedupe() {
	logMu.Lock()
	defer logMu.Unlock()
	flushRepeatLocked(time.Now())
	lastLogRaw = ""
	logSuppressed.Store(0)
}

func logf(format string, a ...any) {
	raw := fmt.Sprintf(format, a...)
	now := time.Now()

	logMu.Lock()
	defer logMu.Unlock()

	if raw == lastLogRaw {
		repeatLogCount++
		logSuppressed.Add(1)
		// Flush summary periodically during extended duplicate storms
		if now.Sub(lastRepeatLog) >= 5*time.Second || repeatLogCount >= 50 {
			flushRepeatLocked(now)
		}
		return
	}

	flushRepeatLocked(now)
	lastLogRaw = raw
	lastRepeatLog = now

	msg := now.Format("2006/01/02 15:04:05 ") + raw
	fmt.Fprintln(os.Stderr, msg)
	if logFile == nil {
		ensureDir()
		f, err := os.OpenFile(path("tgws.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err == nil {
			logFile = f
		}
	}
	if logFile != nil {
		_, _ = fmt.Fprintln(logFile, msg)
		// Avoid fsync on every connection event. Android flash syncs are expensive;
		// append writes are enough for routine diagnostics.
		logWrites++
		if logWrites%64 == 0 && !rotateScheduled.Load() {
			rotateScheduled.Store(true)
			go rotateLogFile()
		}
	}
}

// rotateLogFile trims tgws.log to its last 128 KiB. The rotation runs off
// the logging path under its own lock. Crucially it reads ONLY the tail via
// ReadAt: os.ReadFile of a multi-GB log allocated the whole file in one
// slice (observed: 2.8 GiB log -> 2.9 GiB heapLiveBytes and 5.7 GiB RSS on
// Windows), and when that allocation failed the file was never trimmed at
// all -- a self-sustaining leak.
func rotateLogFile() {
	defer rotateScheduled.Store(false)
	rotateMu.Lock()
	defer rotateMu.Unlock()
	logMu.Lock()
	defer logMu.Unlock()
	f := logFile
	if f == nil {
		return
	}
	const keepSize = 128 * 1024
	info, err := f.Stat()
	if err != nil || info.Size() <= 2*keepSize {
		return
	}
	_ = f.Sync()
	tail, ok := readLogTailBytes(path("tgws.log"), keepSize)
	if !ok || len(tail) == 0 {
		return
	}
	_ = f.Truncate(0)
	_, _ = f.Seek(0, io.SeekStart)
	_, _ = f.Write(tail)
	_ = f.Sync()
}

// readLogTailBytes returns the last limit bytes of a file, aligned to the
// next line boundary. It never allocates more than limit bytes regardless
// of the file size.
func readLogTailBytes(file string, limit int) ([]byte, bool) {
	f, err := os.Open(file)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, false
	}
	readLen := int64(limit)
	offset := int64(0)
	if fi.Size() > readLen {
		offset = fi.Size() - readLen
	} else {
		readLen = fi.Size()
	}
	if readLen <= 0 {
		return nil, true
	}
	buf := make([]byte, readLen)
	if _, err := f.ReadAt(buf, offset); err != nil && err != io.EOF {
		return nil, false
	}
	if offset > 0 {
		if idx := bytes.IndexByte(buf, '\n'); idx >= 0 {
			buf = buf[idx+1:]
		}
	}
	return buf, true
}

func runtimeVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		return bi.GoVersion
	}
	return "unknown"
}

func logStack(prefix string) {
	logf("%s\n%s", prefix, string(debug.Stack()))
}

func procSummary(pid int) string {
	if pid <= 1 {
		return "pid=none"
	}
	cmd, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	state := "?"
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "State:") {
				state = strings.TrimSpace(strings.TrimPrefix(line, "State:"))
				break
			}
		}
	}
	oom, _ := os.ReadFile(fmt.Sprintf("/proc/%d/oom_score_adj", pid))
	cgText := "unknown"
	if cg, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid)); err == nil {
		var parts []string
		for _, entry := range parseProcCgroups(string(cg)) {
			part := fmt.Sprintf("%s:%s", entry.controllers, entry.path)
			if processFrozen(entry) {
				part += "(frozen=1)"
			}
			parts = append(parts, part)
		}
		if len(parts) > 0 {
			cgText = strings.Join(parts, ",")
		}
	}
	return fmt.Sprintf("pid=%d state=%q oom_score_adj=%q cgroup=%q cmd=%q", pid, state, strings.TrimSpace(string(oom)), cgText, strings.ReplaceAll(strings.TrimSpace(string(cmd)), "\x00", " "))
}

var (
	shutdownMu    sync.Mutex
	shutdownHooks []func()
)

func registerShutdownHook(fn func()) {
	shutdownMu.Lock()
	defer shutdownMu.Unlock()
	shutdownHooks = append(shutdownHooks, fn)
}

func runShutdownHooks() {
	shutdownMu.Lock()
	hooks := append(([]func())(nil), shutdownHooks...)
	shutdownHooks = nil
	shutdownMu.Unlock()
	for _, h := range hooks {
		func() {
			defer func() { _ = recover() }()
			h()
		}()
	}
}

func startSignalLogger() {
	ch := make(chan os.Signal, 4)
	notifySignals(ch)
	go func() {
		for sig := range ch {
			logf("process: received signal %s; shutting down gracefully", sig)
			runShutdownHooks()
			os.Exit(0)
		}
	}()
}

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
// Entries are validated by a single Stat (mtime+size) signature, so a dial
// performs one cheap syscall instead of several full file reads and regex
// passes, while external edits are picked up on the next call. The signature is
// the whole invalidation mechanism: there is no time limit, which holds while
// the filesystem reports nanosecond mtime (ext4, f2fs and NTFS all do) and a
// rewrite of a flag file changes its size or timestamp.
var cfgFileCache = struct {
	mu      sync.Mutex
	entries map[string]cfgFileEntry
}{entries: map[string]cfgFileEntry{}}

type cfgFileEntry struct {
	sig   uint64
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
	sig := cfgFileSig(name)
	cfgFileCache.mu.Lock()
	if e, ok := cfgFileCache.entries[name]; ok && e.sig == sig {
		v := e.value
		cfgFileCache.mu.Unlock()
		return v
	}
	cfgFileCache.mu.Unlock()

	v := load()

	newSig := cfgFileSig(name)
	cfgFileCache.mu.Lock()
	cfgFileCache.entries[name] = cfgFileEntry{sig: newSig, value: v}
	cfgFileCache.mu.Unlock()
	return v
}

func dcOverridesCached() map[int]string {
	return cachedFileRead("dc-override", func() any { return readDCOverrides() }).(map[int]string)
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

func invalidateCfgFileCache(name string) {
	cfgFileCache.mu.Lock()
	delete(cfgFileCache.entries, name)
	cfgFileCache.mu.Unlock()
}

func writeFlag(name string, v bool) error {
	ensureDir()
	value := "0\n"
	if v {
		value = "1\n"
	}
	err := os.WriteFile(path(name), []byte(value), 0600)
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
	if d != "" && domainPattern.MatchString(d) && !strings.HasSuffix(d, ".web.telegram.org") && d != "web.telegram.org" {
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
		bumpAllDomainRankGens()
		return nil
	}
	if !domainPattern.MatchString(d) || strings.HasSuffix(d, ".web.telegram.org") || d == "web.telegram.org" {
		return fmt.Errorf("invalid domain: %s", d)
	}
	err := os.WriteFile(path("custom-cf-domain"), []byte(d+"\n"), 0600)
	if err == nil {
		invalidateCfgFileCache("custom-cf-domain")
		bumpAllDomainRankGens()
	}
	return err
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

func writeCustomCFWorker(w string) error {
	ensureDir()
	prevHost := workerHostOnly(readCustomCFWorker())
	w = normalizeWorkerAddress(w)
	newHost := workerHostOnly(w)
	if prevHost != "" {
		clearWorkerCooldown(prevHost)
	}
	if newHost != "" && newHost != prevHost {
		clearWorkerCooldown(newHost)
	}
	if globalWsPool != nil {
		globalWsPool.ResetAllBackoffs()
	}
	if w == "" {
		_ = os.Remove(path("custom-cf-worker"))
		invalidateCfgFileCache("custom-cf-worker")
		return nil
	}
	err := os.WriteFile(path("custom-cf-worker"), []byte(w+"\n"), 0600)
	if err == nil {
		invalidateCfgFileCache("custom-cf-worker")
	}
	return err
}

var (
	lastCFRay atomic.Pointer[string]
	lastCFPoP atomic.Pointer[string]
)

// noteCFRay records Cloudflare edge telemetry from a response header and
// updates domain affinity when a host is supplied. Both the WSS and H2
// paths used to carry their own copy of this sequence.
func noteCFRay(cfRay, host string) {
	cfRay = strings.TrimSpace(cfRay)
	if cfRay == "" {
		return
	}
	lastCFRay.Store(&cfRay)
	if pop := parseCFRayPoP(cfRay); pop != "" {
		lastCFPoP.Store(&pop)
		if host != "" {
			noteDomainPoP(host, pop)
		}
	}
}

func parseCFRayPoP(ray string) string {
	ray = strings.TrimSpace(ray)
	if idx := strings.LastIndex(ray, "-"); idx != -1 && idx < len(ray)-1 {
		pop := strings.ToUpper(strings.TrimSpace(ray[idx+1:]))
		if len(pop) >= 3 && len(pop) <= 4 {
			for _, r := range pop {
				if !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') {
					return ""
				}
			}
			return pop
		}
	}
	return ""
}

func readForceTestDC() bool         { return readFlag("force_test_dc", false) }
func writeForceTestDC(v bool) error { return writeFlag("force_test_dc", v) }

func readDCOverridesRaw() string {
	b, err := os.ReadFile(path("dc-override"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func readDCOverrides() map[int]string {
	raw := readDCOverridesRaw()
	if raw == "" {
		return nil
	}
	out := make(map[int]string)
	pairs := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t' || r == ';'
	})
	for _, pair := range pairs {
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

func writeDCOverrides(raw string) error {
	ensureDir()
	raw = strings.TrimSpace(raw)
	if raw == "" {
		_ = os.Remove(path("dc-override"))
		return nil
	}
	pairs := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t' || r == ';'
	})
	var cleaned []string
	for _, pair := range pairs {
		parts := strings.SplitN(pair, ":", 2)
		if len(parts) != 2 {
			return fmt.Errorf("invalid DC:IP pair format (%s)", pair)
		}
		dc, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil || dc < 1 || dc > 5 {
			return fmt.Errorf("invalid DC number (1-5): %s", parts[0])
		}
		ipStr := strings.TrimSpace(parts[1])
		addr, err := netip.ParseAddr(ipStr)
		if err != nil || !addr.IsValid() || !addr.Is4() {
			return fmt.Errorf("invalid IPv4 address for DC%d: %s", dc, ipStr)
		}
		cleaned = append(cleaned, fmt.Sprintf("%d:%s", dc, addr.String()))
	}
	content := strings.Join(cleaned, ", ") + "\n"
	return os.WriteFile(path("dc-override"), []byte(content), 0600)
}
func pidAlive() bool {
	b, e := os.ReadFile(path("tgws.pid"))
	if e != nil {
		return false
	}
	p, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if p <= 1 {
		return false
	}
	if !isPidAlive(p) {
		return false
	}
	if _, err := os.Stat("/proc"); err == nil {
		return processHasArg(p, "serve")
	}
	return true
}
func tailLog(n int) string {
	logMu.Lock()
	buf, ok := readLogTailBytes(path("tgws.log"), 32*1024)
	logMu.Unlock()
	if !ok || len(buf) == 0 {
		return ""
	}
	trimmed := strings.TrimRight(string(buf), " \t\r\n")
	if trimmed == "" {
		return ""
	}
	lines := strings.Split(trimmed, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

var packageNames = []struct{ Pkg, Name string }{
	{"com.exteragram.messenger", "exteraGram"},
	{"org.telegram.messenger", "Telegram"},
	{"org.telegram.messenger.beta", "Telegram Beta"},
	{"org.telegram.plus", "Plus Messenger"},
	{"org.telegram.plus.beta", "Plus Messenger Beta"},
	{"org.thunderdog.challegram", "Telegram X"},
	{"com.nicegram", "Nicegram"},
	{"nekox.messenger", "Nekogram X"},
	{"com.nekox.messenger", "Nekogram"},
	{"com.iMe.android", "iMe"},
	{"com.radolyn.ayugram", "Ayugram"},
	{"it.octogram.android", "Octogram"},
	{"com.octogram", "Octogram"},
	{"org.forkgram.messenger", "Forkgram"},
	{"com.telegram.messenger", "Telegram"},
	{"org.nemogram.messenger", "Nemogram"},
	{"org.nemogram", "Nemogram"},
	{"org.swiftgram.messenger", "Swiftgram"},
	{"org.telegram.messenger.cherry", "Cherrygram"},
	{"com.cherrygram.messenger", "Cherrygram"},
	{"org.telegram.messenger.mdgram", "MDGram"},
	{"com.turrit.chat", "Turrit"},
	{"org.telegram.bgram", "BGram"},
	{"ir.ilmili.telegraph", "Telegraph"},
	{"org.catogram.messenger", "Catogram"},
}

var curatedClientNames = func() map[string]string {
	m := make(map[string]string, len(packageNames))
	for _, p := range packageNames {
		m[p.Pkg] = p.Name
	}
	return m
}()

// telegramClientName decides whether a package belongs in the detected
// clients list. A curated name always qualifies; anything else has to prove
// itself with Telegram's native libraries inside its APK.
//
// The old substring keyword guess over package names is gone: "gram", "tele",
// "ime", "plus" and "tg" matched Instagram, the telecom and telephony
// services, the realme/OnePlus system packages and a large part of any
// Android install, and every match became a UI entry, a freezer target and an
// apps.json record with two base64 icons.
func telegramClientName(pkg, apkPath string) (string, bool) {
	if name, ok := curatedClientNames[pkg]; ok {
		return name, true
	}
	if isTelegramAPK(apkPath) {
		return humanizePackageName(pkg), true
	}
	return "", false
}

func humanizePackageName(pkg string) string {
	if name, ok := curatedClientNames[pkg]; ok {
		return name
	}
	parts := strings.Split(pkg, ".")
	last := parts[len(parts)-1]
	if (last == "messenger" || last == "android" || last == "chat" || last == "app" || last == "client") && len(parts) > 1 {
		last = parts[len(parts)-2]
	}
	if len(last) > 0 {
		return strings.ToUpper(last[:1]) + last[1:]
	}
	return pkg
}

func isTelegramAPK(apkPath string) bool {
	if apkPath == "" {
		return false
	}
	zr, err := zip.OpenReader(apkPath)
	if err != nil {
		return false
	}
	defer zr.Close()

	for _, f := range zr.File {
		name := strings.ToLower(f.Name)
		if strings.Contains(name, "libtmessages") ||
			strings.Contains(name, "libtgnet") ||
			strings.Contains(name, "libtdjson") ||
			strings.Contains(name, "libtdjni") ||
			strings.Contains(name, "libtelegram") {
			return true
		}
	}
	return false
}

func parseProcNetTCPIP(hexAddr string) (netip.Addr, uint16, bool) {
	parts := strings.Split(hexAddr, ":")
	if len(parts) != 2 || len(parts[1]) != 4 {
		return netip.Addr{}, 0, false
	}
	portNum, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	// /proc/net/tcp stores IPv4 as little-endian 32-bit uint (8 hex digits)
	if len(parts[0]) == 8 {
		ipNum, err := strconv.ParseUint(parts[0], 16, 32)
		if err != nil {
			return netip.Addr{}, 0, false
		}
		b0 := byte(ipNum & 0xff)
		b1 := byte((ipNum >> 8) & 0xff)
		b2 := byte((ipNum >> 16) & 0xff)
		b3 := byte((ipNum >> 24) & 0xff)
		addr := netip.AddrFrom4([4]byte{b0, b1, b2, b3})
		return addr, uint16(portNum), true
	}
	// /proc/net/tcp6 stores IPv6 as four 32-bit little-endian words (32 hex digits)
	if len(parts[0]) == 32 {
		var b [16]byte
		for i := 0; i < 4; i++ {
			wordHex := parts[0][i*8 : (i+1)*8]
			w, err := strconv.ParseUint(wordHex, 16, 32)
			if err != nil {
				return netip.Addr{}, 0, false
			}
			b[i*4] = byte(w & 0xff)
			b[i*4+1] = byte((w >> 8) & 0xff)
			b[i*4+2] = byte((w >> 16) & 0xff)
			b[i*4+3] = byte((w >> 24) & 0xff)
		}
		addr := netip.AddrFrom16(b).Unmap()
		return addr, uint16(portNum), true
	}
	return netip.Addr{}, 0, false
}

func parseProcNetTCPContent(content string) []int {
	seen := map[int]bool{}
	var uids []int
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		st := fields[3]
		// 01 = ESTABLISHED, 02 = SYN_SENT, 03 = SYN_RECV
		if st != "01" && st != "02" && st != "03" {
			continue
		}
		addr, _, ok := parseProcNetTCPIP(fields[2])
		if !ok || !isTelegramAggregate(addr) {
			continue
		}
		uid, err := strconv.Atoi(fields[7])
		if err == nil && uid > 0 && !seen[uid] {
			seen[uid] = true
			uids = append(uids, uid)
		}
	}
	return uids
}

func scanActiveTelegramSockets() []int {
	if !isAndroidRuntime() && runtime.GOOS != "linux" {
		return nil
	}
	seen := map[int]bool{}
	var out []int
	for _, procPath := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(procPath)
		if err != nil {
			continue
		}
		for _, uid := range parseProcNetTCPContent(string(data)) {
			if !seen[uid] {
				seen[uid] = true
				out = append(out, uid)
			}
		}
	}
	return out
}

func resolveUIDToPackage(uid int) string {
	// 1. Try reading /data/system/packages.list on rooted Android
	if b, err := os.ReadFile(packagesListPath); err == nil {
		target := strconv.Itoa(uid)
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[1] == target {
				return fields[0]
			}
		}
	}
	// 2. Try inspecting running processes in /proc
	entries, err := os.ReadDir("/proc")
	if err == nil {
		for _, de := range entries {
			if !de.IsDir() {
				continue
			}
			pid, e := strconv.Atoi(de.Name())
			if e != nil || pid <= 1 {
				continue
			}
			puid, ok := processUID(pid)
			if ok && puid == uid {
				if cmd, err := os.ReadFile(filepath.Join("/proc", de.Name(), "cmdline")); err == nil {
					cmdline := strings.SplitN(string(cmd), "\x00", 2)[0]
					cmdline = strings.TrimSpace(cmdline)
					if cmdline != "" && !strings.HasPrefix(cmdline, "/") {
						pkg := strings.Split(cmdline, ":")[0]
						return pkg
					}
				}
			}
		}
	}
	// 3. Fallback to pm / cmd
	for _, cmd := range [][]string{{"cmd", "package", "list", "packages", "-U"}, {"pm", "list", "packages", "-U"}} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		c := exec.CommandContext(ctx, cmd[0], cmd[1:]...)
		c.Stdin = nil
		c.WaitDelay = 500 * time.Millisecond
		setCmdNoWindow(c)
		out, err := c.CombinedOutput()
		cancel()
		if err == nil {
			if pkg := packageFromPMListing(string(out), uid); pkg != "" {
				return pkg
			}
		}
	}
	return ""
}

// packageFromPMListing returns the package that owns uid in
// `pm list packages -U` output. The uid is compared as a whole field: looking
// for it as a substring made "uid:10234" match the line of uid:102345 and
// report another app's package name as the detected client.
func packageFromPMListing(out string, uid int) string {
	target := "uid:" + strconv.Itoa(uid)
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "package:") {
			continue
		}
		fields := strings.Fields(line)
		for _, field := range fields[1:] {
			if field == target {
				return strings.TrimPrefix(fields[0], "package:")
			}
		}
	}
	return ""
}

// rejectedLiveUIDs remembers UIDs that a live-traffic probe showed not to be
// Telegram clients, so the watchdog's 30 second tick does not resolve and
// open the same APK over and over. Bounded to 256 entries to prevent unbounded growth.
var (
	rejectedLiveUIDsMu sync.RWMutex
	rejectedLiveUIDs   = map[int]bool{}
)

func isRejectedLiveUID(uid int) bool {
	rejectedLiveUIDsMu.RLock()
	defer rejectedLiveUIDsMu.RUnlock()
	return rejectedLiveUIDs[uid]
}

func markRejectedLiveUID(uid int) {
	rejectedLiveUIDsMu.Lock()
	defer rejectedLiveUIDsMu.Unlock()
	if len(rejectedLiveUIDs) >= 256 {
		rejectedLiveUIDs = make(map[int]bool, 256)
	}
	rejectedLiveUIDs[uid] = true
}

func discoverActiveTelegramClients() {
	activeUIDs := scanActiveTelegramSockets()
	if len(activeUIDs) == 0 {
		return
	}
	appCacheMu.Lock()
	known := map[int]bool{}
	for _, u := range uidCache {
		known[u] = true
	}
	appCacheMu.Unlock()

	var newApps []App
	var newUIDs []int
	for _, uid := range activeUIDs {
		if known[uid] || isRejectedLiveUID(uid) {
			continue
		}
		pkg := resolveUIDToPackage(uid)
		if pkg == "" {
			markRejectedLiveUID(uid)
			continue
		}
		apkPath := findPackageAPK(pkg)
		name, wanted := telegramClientName(pkg, apkPath)
		if !wanted {
			// Something else in this UID's traffic reached a Telegram address
			// — a browser on t.me, a mail checker. Not a client, and inventing
			// "unknown.telegram.uidN" for it only grew apps.json and the
			// base64 icons carried in every status write.
			markRejectedLiveUID(uid)
			continue
		}
		normalIco, monetIco := extractAPKIcons(apkPath)
		newApps = append(newApps, App{Name: name, Pkg: pkg, UID: uid, IconNormal: normalIco, IconMonet: monetIco})
		newUIDs = append(newUIDs, uid)
		known[uid] = true
		logf("detected Telegram client by live traffic: %s (uid=%d)", pkg, uid)
	}
	if len(newApps) > 0 {
		appCacheMu.Lock()
		existing := map[int]bool{}
		for _, u := range uidCache {
			existing[u] = true
		}
		for i, u := range newUIDs {
			if !existing[u] {
				appCache = append(appCache, newApps[i])
				uidCache = append(uidCache, u)
				existing[u] = true
			}
		}
		appsCopy := append([]App(nil), appCache...)
		appCacheMu.Unlock()
		saveCachedApps(appsCopy)
	}
}

// pmUIDRe parses the uid field of `pm list packages -U` output.
var (
	pmUIDRe         = regexp.MustCompile(`uid:(\d+)`)
	dumpsysUserIdRe = regexp.MustCompile(`userId=(\d+)`)
	dumpsysAppIdRe  = regexp.MustCompile(`appId=(\d+)`)
)

func packageUID(pkg string) int {
	if !isAndroidRuntime() {
		return 0
	}
	// 1. Fast direct resolution from /data/system/packages.list (0 subprocesses)
	if b, err := os.ReadFile(packagesListPath); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == pkg {
				if n, _ := strconv.Atoi(fields[1]); n > 0 {
					return n
				}
			}
		}
	}
	// 2. Subprocess fallback with bounded timeout and leak protection
	for _, cmd := range [][]string{{"cmd", "package", "list", "packages", "-U", pkg}, {"pm", "list", "packages", "-U", pkg}} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		c := exec.CommandContext(ctx, cmd[0], cmd[1:]...)
		c.WaitDelay = 500 * time.Millisecond
		setCmdNoWindow(c)
		out, err := c.CombinedOutput()
		cancel()
		if err == nil {
			m := pmUIDRe.FindSubmatch(out)
			if len(m) > 1 {
				n, _ := strconv.Atoi(string(m[1]))
				if n > 0 {
					return n
				}
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	c := exec.CommandContext(ctx, "dumpsys", "package", pkg)
	c.WaitDelay = 500 * time.Millisecond
	setCmdNoWindow(c)
	out, _ := c.CombinedOutput()
	cancel()
	for _, re := range []*regexp.Regexp{dumpsysUserIdRe, dumpsysAppIdRe} {
		m := re.FindSubmatch(out)
		if len(m) > 1 {
			n, _ := strconv.Atoi(string(m[1]))
			if n > 0 {
				return n
			}
		}
	}
	return 0
}

func findPackageAPK(pkg string) string {
	if !isAndroidRuntime() {
		return ""
	}
	// 1. Fast direct filesystem probe on Android (0 subprocesses)
	for _, pattern := range []string{
		"/data/app/*/" + pkg + "*/base.apk",
		"/data/app/" + pkg + "*/base.apk",
		"/system/app/" + pkg + "*/base.apk",
		"/system/priv-app/" + pkg + "*/base.apk",
		"/product/app/" + pkg + "*/base.apk",
		"/product/priv-app/" + pkg + "*/base.apk",
	} {
		if matches, err := filepath.Glob(pattern); err == nil && len(matches) > 0 {
			return matches[0]
		}
	}
	// 2. Fallback to cmd/pm with bounded timeout and pipe leak guard
	for _, cmd := range [][]string{{"cmd", "package", "path", pkg}, {"pm", "path", pkg}} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		c := exec.CommandContext(ctx, cmd[0], cmd[1:]...)
		c.WaitDelay = 500 * time.Millisecond
		setCmdNoWindow(c)
		out, err := c.CombinedOutput()
		cancel()
		if err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "package:") {
					p := strings.TrimPrefix(line, "package:")
					if strings.HasSuffix(p, "base.apk") || strings.HasSuffix(p, ".apk") {
						return p
					}
				}
			}
		}
	}
	return ""
}

func scoreDensity(name string) int {
	score := 1
	if strings.Contains(name, "xxxhdpi") {
		score = 6
	} else if strings.Contains(name, "xxhdpi") {
		score = 5
	} else if strings.Contains(name, "xhdpi") {
		score = 4
	} else if strings.Contains(name, "hdpi") {
		score = 3
	} else if strings.Contains(name, "mdpi") {
		score = 2
	}
	if strings.Contains(name, "mipmap") {
		score += 1
	}
	return score
}

func extractPathFromAXML(data []byte) string {
	if len(data) < 32 {
		return ""
	}
	xmlType := binary.LittleEndian.Uint16(data[0:2])
	if xmlType != 0x0003 {
		return ""
	}
	spType := binary.LittleEndian.Uint16(data[8:10])
	if spType != 0x0001 {
		return ""
	}
	spHeaderSize := binary.LittleEndian.Uint16(data[10:12])
	strCount := binary.LittleEndian.Uint32(data[16:20])
	flags := binary.LittleEndian.Uint32(data[24:28])
	strStart := binary.LittleEndian.Uint32(data[28:32])

	isUTF8 := (flags & 0x100) != 0
	poolBase := 8
	stringsBase := poolBase + int(strStart)
	offsetsStart := poolBase + int(spHeaderSize)

	if strCount > 2000 || int(offsetsStart)+int(strCount)*4 > len(data) {
		return ""
	}

	for i := 0; i < int(strCount); i++ {
		off := int(binary.LittleEndian.Uint32(data[offsetsStart+i*4 : offsetsStart+i*4+4]))
		pos := stringsBase + off
		if pos >= len(data) {
			continue
		}
		var str string
		if isUTF8 {
			if pos >= len(data) {
				continue
			}
			u16len := int(data[pos])
			pos++
			if (u16len & 0x80) != 0 {
				pos++
			}
			if pos >= len(data) {
				continue
			}
			u8len := int(data[pos])
			pos++
			if (u8len & 0x80) != 0 {
				pos++
			}
			if pos+u8len <= len(data) {
				str = string(data[pos : pos+u8len])
			}
		} else {
			if pos+2 > len(data) {
				continue
			}
			u16len := int(binary.LittleEndian.Uint16(data[pos : pos+2]))
			pos += 2
			if (u16len & 0x8000) != 0 {
				pos += 2
			}
			byteLen := u16len * 2
			if pos+byteLen <= len(data) {
				runes := make([]rune, 0, u16len)
				for j := 0; j < byteLen; j += 2 {
					runes = append(runes, rune(binary.LittleEndian.Uint16(data[pos+j:pos+j+2])))
				}
				str = string(runes)
			}
		}

		strTrim := strings.TrimSpace(str)
		if (strings.HasPrefix(strTrim, "M") || strings.HasPrefix(strTrim, "m")) && len(strTrim) > 15 {
			if strings.ContainsAny(strTrim, "zZlLcChHvV") {
				return strTrim
			}
		}
	}
	return ""
}

func readAPKIconDataURI(f *zip.File) string {
	if f == nil || f.UncompressedSize64 >= 1<<20 {
		return ""
	}
	rc, err := f.Open()
	if err != nil {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(rc, 1<<20))
	_ = rc.Close()
	if err != nil || len(data) == 0 {
		return ""
	}
	mime := "image/png"
	if strings.HasSuffix(strings.ToLower(f.Name), ".webp") {
		mime = "image/webp"
	}
	return "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(data)
}

func extractAPKIcons(apkPath string) (normalB64 string, monetB64 string) {
	if apkPath == "" {
		return "", ""
	}
	zr, err := zip.OpenReader(apkPath)
	if err != nil {
		return "", ""
	}
	defer zr.Close()

	var bestNormalFile *zip.File
	var bestNormalScore int
	var bestMonetFile *zip.File
	var bestMonetScore int
	var monetXMLFile *zip.File

	for _, f := range zr.File {
		name := strings.ToLower(f.Name)
		isPNG := strings.HasSuffix(name, ".png")
		isWebP := strings.HasSuffix(name, ".webp")
		isXML := strings.HasSuffix(name, ".xml")

		if !isPNG && !isWebP && !isXML {
			continue
		}

		if strings.Contains(name, "monochrome") || strings.Contains(name, "themed") {
			if isXML && monetXMLFile == nil {
				monetXMLFile = f
			} else if isPNG || isWebP {
				score := scoreDensity(name)
				if score > bestMonetScore {
					bestMonetScore = score
					bestMonetFile = f
				}
			}
			continue
		}

		if (isPNG || isWebP) && (strings.Contains(name, "launcher") || strings.Contains(name, "icon")) {
			if strings.Contains(name, "foreground") || strings.Contains(name, "background") {
				continue
			}
			score := scoreDensity(name)
			if strings.Contains(name, "round") {
				score += 2
			}
			if strings.Contains(name, "ic_launcher") {
				score += 3
			}
			if score > bestNormalScore {
				bestNormalScore = score
				bestNormalFile = f
			}
		}
	}

	normalB64 = readAPKIconDataURI(bestNormalFile)
	monetB64 = readAPKIconDataURI(bestMonetFile)

	if monetB64 == "" && monetXMLFile != nil && monetXMLFile.UncompressedSize64 < 256*1024 {
		if rc, err := monetXMLFile.Open(); err == nil {
			data, err := io.ReadAll(io.LimitReader(rc, 256*1024))
			_ = rc.Close()
			if err == nil && len(data) > 8 {
				svgPath := extractPathFromAXML(data)
				if svgPath != "" {
					svgMarkup := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 108 108"><path fill="currentColor" d="` + svgPath + `"/></svg>`
					monetB64 = "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(svgMarkup))
				}
			}
		}
	}

	return normalB64, monetB64
}

// pmPackage is one entry of a package manager listing.
type pmPackage struct {
	pkg     string
	uid     int
	apkPath string
}

// parsePMPackagesListing reads both shapes of `pm list packages`:
//
//	package:com.example.fork uid:10234
//	/data/app/~~abcd==/com.example.fork-EF12==/base.apk=com.example.fork uid:10234
//
// The -f form carries the APK path, which is what the scan needs to prove a
// package is a Telegram client. Installed paths contain '=' themselves, so
// the package name starts after the last one.
func parsePMPackagesListing(out string) []pmPackage {
	var res []pmPackage
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "package:") {
			line = strings.TrimPrefix(line, "package:")
		}
		var rest, apkPath string
		if sep := strings.LastIndex(line, "="); sep >= 0 {
			apkPath = line[:sep]
			rest = line[sep+1:]
		} else {
			rest = line
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 || fields[0] == "" {
			continue
		}
		uid := 0
		for _, field := range fields[1:] {
			if m := pmUIDRe.FindStringSubmatch(field); len(m) == 2 {
				uid, _ = strconv.Atoi(m[1])
			}
		}
		if uid <= 0 {
			continue
		}
		res = append(res, pmPackage{pkg: fields[0], uid: uid, apkPath: apkPath})
	}
	return res
}

var packagesListPath = "/data/system/packages.list"

func discoverAppsFromSystem() ([]App, []int) {
	listBytes, err := os.ReadFile(packagesListPath)
	if err != nil {
		return nil, nil
	}
	var apps []App
	var uids []int
	seen := map[int]bool{}

	for _, line := range strings.Split(string(listBytes), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pkg := fields[0]
		uid, err := strconv.Atoi(fields[1])
		if err != nil || uid <= 0 || seen[uid] {
			continue
		}
		name, wanted := telegramClientName(pkg, "")
		if !wanted {
			lower := strings.ToLower(pkg)
			if strings.Contains(lower, "telegram") || strings.Contains(lower, "nekogram") ||
				strings.Contains(lower, "nemogram") || strings.Contains(lower, "challegram") ||
				strings.Contains(lower, "ayugram") || strings.Contains(lower, "forkgram") {
				name = humanizePackageName(pkg)
				wanted = true
			}
		}
		if wanted {
			apkPath := findPackageAPK(pkg)
			normalIco, monetIco := extractAPKIcons(apkPath)
			apps = append(apps, App{Name: name, Pkg: pkg, UID: uid, IconNormal: normalIco, IconMonet: monetIco})
			uids = append(uids, uid)
			seen[uid] = true
		}
	}

	return apps, uids
}

func discoverApps() ([]App, []int) {
	if !isAndroidRuntime() {
		return nil, nil
	}
	// 1. Direct system DB read: instant, zero subprocesses, zero binder IPC
	if apps, uids := discoverAppsFromSystem(); len(apps) > 0 {
		return apps, uids
	}
	var apps []App
	var uids []int
	seen := map[int]bool{}
	// A single listing per form. With -f the APK path comes out of the listing
	// itself, so the scan stopped shelling out to `pm path` once for every
	// installed package - several hundred subprocesses on a phone.
	for _, cmd := range [][]string{
		{"cmd", "package", "list", "packages", "-f", "-U"},
		{"pm", "list", "packages", "-f", "-U"},
		{"cmd", "package", "list", "packages", "-U"},
		{"pm", "list", "packages", "-U"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		c := exec.CommandContext(ctx, cmd[0], cmd[1:]...)
		c.WaitDelay = 500 * time.Millisecond
		setCmdNoWindow(c)
		out, err := c.CombinedOutput()
		cancel()
		if err != nil {
			continue
		}
		for _, entry := range parsePMPackagesListing(string(out)) {
			if seen[entry.uid] {
				continue
			}
			apkPath := entry.apkPath
			if apkPath == "" {
				// This pm build or listing form carried no paths: resolve the
				// path per package instead.
				apkPath = findPackageAPK(entry.pkg)
			}
			name, wanted := telegramClientName(entry.pkg, apkPath)
			if !wanted {
				continue
			}
			normalIco, monetIco := extractAPKIcons(apkPath)
			apps = append(apps, App{Name: name, Pkg: entry.pkg, UID: entry.uid, IconNormal: normalIco, IconMonet: monetIco})
			uids = append(uids, entry.uid)
			seen[entry.uid] = true
		}
		if len(apps) > 0 {
			return apps, uids
		}
	}
	// Fallback for Android builds that don't support the -U listing option.
	for _, p := range packageNames {
		uid := packageUID(p.Pkg)
		if uid > 0 && !seen[uid] {
			normalIco, monetIco := extractAPKIcons(findPackageAPK(p.Pkg))
			apps = append(apps, App{Name: p.Name, Pkg: p.Pkg, UID: uid, IconNormal: normalIco, IconMonet: monetIco})
			uids = append(uids, uid)
			seen[uid] = true
		}
	}
	return apps, uids
}

func loadCachedApps() ([]App, []int) {
	b, err := os.ReadFile(path("apps.json"))
	if err != nil {
		return nil, nil
	}
	var apps []App
	if err := json.Unmarshal(b, &apps); err != nil || len(apps) == 0 {
		return nil, nil
	}
	var uids []int
	seen := map[int]bool{}
	kept := apps[:0]
	for _, a := range apps {
		// Older builds invented a package name whenever a live-traffic UID
		// could not be resolved. Those are not clients.
		if strings.HasPrefix(a.Pkg, "unknown.telegram.uid") {
			continue
		}
		kept = append(kept, a)
		if a.UID > 0 && !seen[a.UID] {
			uids = append(uids, a.UID)
			seen[a.UID] = true
		}
	}
	return kept, uids
}

func saveCachedApps(apps []App) {
	if len(apps) == 0 {
		return
	}
	b, err := json.Marshal(apps)
	if err == nil {
		ensureDir()
		_ = os.WriteFile(path("apps.json"), b, 0600)
	}
}

// discoverMu serializes full package scans: a cold-start scan takes seconds
// (hundreds of pm/cmd subprocesses and APK opens), and it must never run
// under appCacheMu — watchdog and writeStatus would otherwise block on every
// 5s tick while the scan holds the lock.
var discoverMu sync.Mutex

func installedApps() ([]App, []int) {
	// Fast path: serve a copy of the warm cache without scanning.
	appCacheMu.Lock()
	if len(appCache) > 0 {
		apps, uids := append([]App(nil), appCache...), append([]int(nil), uidCache...)
		appCacheMu.Unlock()
		return apps, uids
	}
	appCacheMu.Unlock()

	if !isAndroidRuntime() {
		return nil, nil
	}

	discoverMu.Lock()
	defer discoverMu.Unlock()

	// Another caller may have completed the scan while we waited for it.
	appCacheMu.Lock()
	if len(appCache) > 0 {
		apps, uids := append([]App(nil), appCache...), append([]int(nil), uidCache...)
		appCacheMu.Unlock()
		return apps, uids
	}
	appCacheMu.Unlock()

	apps, uids := loadCachedApps()
	if len(apps) == 0 {
		apps, uids = discoverApps()
		if len(apps) > 0 {
			saveCachedApps(apps)
		}
	} else {
		// Trigger asynchronous verification to keep app cache up to date
		go func() {
			freshApps, freshUIDs := discoverApps()
			if len(freshApps) > 0 {
				appCacheMu.Lock()
				appCache, uidCache = freshApps, freshUIDs
				appCacheMu.Unlock()
				saveCachedApps(freshApps)
			}
		}()
	}

	appCacheMu.Lock()
	appCache, uidCache = apps, uids
	appCacheMu.Unlock()

	return append([]App(nil), apps...), append([]int(nil), uids...)
}

// telegramSubnets is the single source of Telegram IPv4 aggregates: the
// iptables REDIRECT list (telegramV4) and dcFor's prefix lookup are derived
// from it. dc 0 marks the shared 149.154.160.0/20 pool, which dcFor resolves
// by octet because it hosts several DCs.
var telegramSubnets = []struct {
	cidr string
	dc   int
}{
	{"149.154.160.0/20", 0},
	{"91.108.4.0/22", 1},
	{"91.108.8.0/22", 2},
	{"91.108.12.0/22", 3},
	{"91.108.16.0/22", 4},
	{"91.108.20.0/22", 5},
	{"91.108.56.0/22", 5},
	{"95.161.64.0/20", 2},
	{"185.76.151.0/24", 2},
	{"91.105.192.0/23", 2},
	{"172.121.110.0/24", 2},
	{"142.252.58.0/24", 2},
}

var telegramV4 = func() []string {
	out := make([]string, len(telegramSubnets))
	for i, sub := range telegramSubnets {
		out[i] = sub.cidr
	}
	return out
}()

// telegramV6 lists the broad IPv6 aggregates handed to ip6tables. It is the
// single source for telegramV6Prefixes (the transparency checks); the
// finer telegramV6Subnets table refines some of these aggregates into per-DC
// /48-/64 mappings for dcFor and is deliberately kept separate.
var telegramV6 = []string{
	"2001:b28::/32",
	"2001:67c:4e8::/48",
	"2a0a:f280::/32",
	"2001:b88::/32", // legacy compatibility alias
}

var telegramV6Prefixes = func() []netip.Prefix {
	out := make([]netip.Prefix, len(telegramV6))
	for i, c := range telegramV6 {
		out[i] = netip.MustParsePrefix(c)
	}
	return out
}()

func runCmd(name string, args ...string) error {
	base := strings.ToLower(filepath.Base(name))
	base = strings.TrimSuffix(base, ".exe")
	isIptables := base == "iptables" || base == "ip6tables" || strings.HasPrefix(base, "iptables-") || strings.HasPrefix(base, "ip6tables-")

	cmdArgs := args
	hasW := false
	if isIptables {
		for _, a := range args {
			if a == "-w" || strings.HasPrefix(a, "-w") {
				hasW = true
				break
			}
		}
		if !hasW {
			cmdArgs = append([]string{"-w", "5"}, args...)
		}
	}

	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		c := exec.CommandContext(ctx, name, cmdArgs...)
		setCmdNoWindow(c)
		b, e := c.CombinedOutput()
		cancel()
		if e == nil {
			return nil
		}
		outStr := strings.TrimSpace(string(b))
		outLower := strings.ToLower(outStr)

		// Fallback if iptables implementation does not support -w
		if isIptables && !hasW && (strings.Contains(outLower, "unrecognized option") || strings.Contains(outLower, "unknown option") || strings.Contains(outLower, "bad option")) {
			cmdArgs = args
			hasW = true
			attempt--
			continue
		}

		lastErr = fmt.Errorf("%s %s: %v (%s)", name, strings.Join(cmdArgs, " "), e, outStr)
		if strings.Contains(outLower, "xtables") ||
			strings.Contains(outLower, "lock") ||
			strings.Contains(outLower, "temporarily unavailable") ||
			strings.Contains(outLower, "holding") {
			time.Sleep(time.Duration(100*(1<<attempt)) * time.Millisecond)
			continue
		}
		return lastErr
	}
	return lastErr
}
func findBin(name string) string {
	if p, e := exec.LookPath(name); e == nil {
		return p
	}
	for _, p := range []string{"/system/bin/" + name, "/system/xbin/" + name, "/vendor/bin/" + name} {
		if _, e := os.Stat(p); e == nil {
			return p
		}
	}
	return ""
}

// deleteChainJumps removes the jumps an earlier run installed on OUTPUT: the
// global one, the root-excluding one and the per-UID ones. Each loop repeats
// until iptables reports nothing left to delete, which clears rules from every
// version this project has shipped before a new mode is installed.
func deleteChainJumps(bin string, uids []int, chain string) {
	for i := 0; i < 16; i++ {
		if runCmd(bin, "-t", "nat", "-D", "OUTPUT", "-j", chain) != nil {
			break
		}
	}
	for i := 0; i < 16; i++ {
		if runCmd(bin, "-t", "nat", "-D", "OUTPUT", "-m", "owner", "!", "--uid-owner", "0", "-j", chain) != nil {
			break
		}
	}
	for _, uid := range uids {
		for i := 0; i < 16; i++ {
			if runCmd(bin, "-t", "nat", "-D", "OUTPUT", "-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", chain) != nil {
				break
			}
		}
	}
	for i := 0; i < 16; i++ {
		if runCmd(bin, "-t", "nat", "-D", "PREROUTING", "-p", "tcp", "-j", chain) != nil {
			break
		}
	}
	for i := 0; i < 16; i++ {
		if runCmd(bin, "-t", "nat", "-D", "PREROUTING", "-j", chain) != nil {
			break
		}
	}
}

func iptSetup(bin string, uids []int, cidrs []string, chain string, family string) error {
	if bin == "" {
		return fmt.Errorf("%s is missing", family)
	}
	// Remove both previous global, root-excluding and UID-scoped jumps before
	// selecting a mode.
	deleteChainJumps(bin, uids, chain)
	_ = runCmd(bin, "-t", "nat", "-F", chain)
	if err := runCmd(bin, "-t", "nat", "-N", chain); err != nil { // likely already exists
		if e := runCmd(bin, "-t", "nat", "-F", chain); e != nil {
			return fmt.Errorf("failed to create chain %s: %w", chain, err)
		}
	}
	// 1. Root exclusion inside chain: the daemon's own WSS and direct dials to Telegram
	// must never be looped back into its listener.
	uid0SkipErr := runCmd(bin, "-t", "nat", "-A", chain, "-m", "owner", "--uid-owner", "0", "-j", "RETURN")

	// 2. Telegram destination redirects
	for _, cidr := range cidrs {
		if e := runCmd(bin, "-t", "nat", "-A", chain, "-p", "tcp", "-d", cidr, "-j", "REDIRECT", "--to-ports", strconv.Itoa(defaultPort)); e != nil {
			logf("rule %s skipped: %v", cidr, e)
		}
	}
	// 3. Universal non-root redirection: every local TCP flow to a Telegram DC
	// aggregate is redirected. This ensures 100% compatibility with all Telegram
	// clients, mods, and clones regardless of package name.
	var outputErr error
	if err := runCmd(bin, "-t", "nat", "-I", "OUTPUT", "1", "-m", "owner", "!", "--uid-owner", "0", "-j", chain); err != nil {
		if uid0SkipErr != nil {
			outputErr = fmt.Errorf("%s owner module unavailable (%w); refusing root-looping OUTPUT jump", family, err)
		} else {
			outputErr = runCmd(bin, "-t", "nat", "-I", "OUTPUT", "1", "-j", chain)
		}
	}

	// 4. Hotspot / Tethering redirection: forwarded inbound TCP flows from
	// Wi-Fi hotspot / USB tethering traverse PREROUTING (not OUTPUT).
	_ = runCmd(bin, "-t", "nat", "-I", "PREROUTING", "1", "-p", "tcp", "-j", chain)

	return outputErr
}
func iptCleanup(bin string, uids []int, chain string) {
	if bin == "" {
		return
	}
	// Remove the previous v1.2 global jump as well as this version's UID-scoped
	// and desktop (root-excluding) jumps.
	deleteChainJumps(bin, uids, chain)
	_ = runCmd(bin, "-t", "nat", "-F", chain)
	_ = runCmd(bin, "-t", "nat", "-X", chain)
}

// Locally generated packets traverse OUTPUT only (PREROUTING is skipped for
// on-device flows), so the STUN/TURN bypass must live there; PREROUTING is
// kept for forwarded traffic (e.g. hotspot) where DPI chains also attach.
var callsBypassBody = []string{"-p", "udp", "-m", "multiport", "--dports", "3478,596:599", "-m", "comment", "--comment", "teleweb-calls", "-j", "RETURN"}

func setupCallsBypass(bin string) {
	if bin == "" {
		return
	}
	for _, chain := range []string{"OUTPUT", "PREROUTING"} {
		check := append([]string{"-t", "mangle", "-C", chain}, callsBypassBody...)
		if runCmd(bin, check...) == nil {
			continue
		}
		insert := append([]string{"-t", "mangle", "-I", chain, "1"}, callsBypassBody...)
		_ = runCmd(bin, insert...)
	}
}

func cleanupCallsBypass(bin string) {
	if bin == "" {
		return
	}
	for _, chain := range []string{"OUTPUT", "PREROUTING"} {
		del := append([]string{"-t", "mangle", "-D", chain}, callsBypassBody...)
		for i := 0; i < 4; i++ {
			if runCmd(bin, del...) != nil {
				break
			}
		}
	}
}

// tetherMSSBody clamps TCP MSS to PMTU for forwarded hotspot/tethering traffic,
// preventing silent packet drops on mobile carrier interfaces with MTU < 1500.
var tetherMSSBody = []string{"-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "teleweb-mss", "-j", "TCPMSS", "--clamp-mss-to-pmtu"}

func setupTetherMSS(bin string) {
	if bin == "" {
		return
	}
	check := append([]string{"-t", "mangle", "-C", "FORWARD"}, tetherMSSBody...)
	if runCmd(bin, check...) == nil {
		return
	}
	insert := append([]string{"-t", "mangle", "-I", "FORWARD", "1"}, tetherMSSBody...)
	_ = runCmd(bin, insert...)
}

func cleanupTetherMSS(bin string) {
	if bin == "" {
		return
	}
	del := append([]string{"-t", "mangle", "-D", "FORWARD"}, tetherMSSBody...)
	for i := 0; i < 4; i++ {
		if runCmd(bin, del...) != nil {
			break
		}
	}
}

// setupIPv6FilterBlock rejects direct Telegram IPv6 traffic with a TCP reset when the
// kernel lacks IPv6 NAT support. This forces clients to immediately fall back to IPv4
// (intercepted by WSS) rather than hanging on ISP/TSPU DPI timeouts or leaking direct.
func setupIPv6FilterBlock(bin string, cidrs []string) {
	if bin == "" {
		return
	}
	for _, ch := range []string{"OUTPUT", "FORWARD"} {
		for _, cidr := range cidrs {
			if runCmd(bin, "-t", "filter", "-C", ch, "-p", "tcp", "-d", cidr, "-j", "REJECT", "--reject-with", "tcp-reset") != nil {
				if runCmd(bin, "-t", "filter", "-I", ch, "1", "-p", "tcp", "-d", cidr, "-j", "REJECT", "--reject-with", "tcp-reset") != nil {
					if runCmd(bin, "-t", "filter", "-C", ch, "-p", "tcp", "-d", cidr, "-j", "DROP") != nil {
						_ = runCmd(bin, "-t", "filter", "-I", ch, "1", "-p", "tcp", "-d", cidr, "-j", "DROP")
					}
				}
			}
		}
	}
}

func cleanupIPv6FilterBlock(bin string, cidrs []string) {
	if bin == "" {
		return
	}
	for _, ch := range []string{"OUTPUT", "FORWARD"} {
		for _, cidr := range cidrs {
			for i := 0; i < 4; i++ {
				if runCmd(bin, "-t", "filter", "-D", ch, "-p", "tcp", "-d", cidr, "-j", "REJECT", "--reject-with", "tcp-reset") != nil {
					break
				}
			}
			for i := 0; i < 4; i++ {
				if runCmd(bin, "-t", "filter", "-D", ch, "-p", "tcp", "-d", cidr, "-j", "DROP") != nil {
					break
				}
			}
		}
	}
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
			return time.Duration(sec) * time.Second, true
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
			workerCooldowns.Delete(k)
		}
	}
	if v, ok := workerCooldowns.Load(host); ok {
		cd := v.(workerCooldownState)
		if now.Before(cd.until) {
			return true
		}
		workerCooldowns.Delete(host)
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
				workerCooldowns.Delete(k)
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
			workerCooldowns.Delete(host)
		}
	}
	return maxRem
}

func markWorkerCooldownDC(host string, dc int, retryAfter time.Duration) {
	key := host
	if dc > 0 {
		key = workerCooldownKey(host, dc)
	}
	var strikes int
	if v, ok := workerCooldowns.Load(key); ok {
		strikes = v.(workerCooldownState).strikes + 1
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
	if errors.As(err, &rle) && rle.StatusCode == http.StatusTooManyRequests {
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
	learnedDCs     sync.Map // ipStr -> learnedDCEntry
	learnedDCMu    sync.Mutex
	learnedDCDirty bool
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
		learnedDCMu.Unlock()
		queuePersistLearnedDCs()
	}
}

var persistLearnedDCWG sync.WaitGroup

func queuePersistLearnedDCs() {
	persistLearnedDCWG.Add(1)
	go func() {
		defer persistLearnedDCWG.Done()
		persistLearnedDCs()
	}()
}

func persistLearnedDCs() {
	ensureDir()
	learnedDCMu.Lock()
	defer learnedDCMu.Unlock()
	if !learnedDCDirty {
		return
	}
	m := make(map[string]learnedDCEntry)
	learnedDCs.Range(func(key, value any) bool {
		m[key.(string)] = value.(learnedDCEntry)
		return true
	})
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return
	}
	tmp := path("dc-learned.json.tmp")
	dst := path("dc-learned.json")
	if err := os.WriteFile(tmp, b, 0600); err == nil {
		if err := os.Rename(tmp, dst); err != nil {
			// A failed rename (AV lock, ENOSPC) must not silently drop the
			// learned map: the dirty flag stays set, so the next learnDC
			// retries the persist, and the orphaned tmp file is removed.
			logf("dc-learn: persist failed: %v", err)
			_ = os.Remove(tmp)
			return
		}
		learnedDCDirty = false
	}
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
	learnedDCMu.Lock()
	if val, ok := learnedDCs.Load(ip); ok {
		entry := val.(learnedDCEntry)
		if entry.DC == dc && entry.IsMedia == isMedia {
			learnedDCMu.Unlock()
			return
		}
	}
	type dcItem struct {
		key       string
		updatedAt int64
	}
	var count int
	var items []dcItem
	learnedDCs.Range(func(k, v any) bool {
		count++
		if e, ok := v.(learnedDCEntry); ok {
			items = append(items, dcItem{key: k.(string), updatedAt: e.UpdatedAt})
		}
		return true
	})
	if count >= learnedDCCap {
		sort.Slice(items, func(i, j int) bool {
			return items[i].updatedAt < items[j].updatedAt
		})
		toDelete := count - learnedDCLive
		if toDelete > len(items) {
			toDelete = len(items)
		}
		for i := 0; i < toDelete; i++ {
			learnedDCs.Delete(items[i].key)
		}
	}
	learnedDCs.Store(ip, learnedDCEntry{DC: dc, IsMedia: isMedia, UpdatedAt: time.Now().Unix()})
	learnedDCDirty = true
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

func setupRules() error {
	if redirectorSupported() {
		return ensureRedirector()
	}
	if runtime.GOOS == "windows" {
		if err := redirectorUnsupportedReason(); err != nil {
			return err
		}
	}
	apps, uids := installedApps()
	if err := iptSetup(findBin("iptables"), uids, telegramV4, "TELEWEB", "IPv4"); err != nil {
		return err
	}
	if ip6tables := findBin("ip6tables"); ip6tables != "" {
		if err := iptSetup(ip6tables, uids, telegramV6, "TELEWEB", "IPv6"); err != nil {
			// Not fatal: some kernels ship without usable ip6tables NAT; IPv6
			// Telegram traffic (2001:b28::/32, 2a0a:f280::/32) then bypasses the WSS
			// transport undiagnosed. rulesHealthy deliberately ignores the
			// IPv6 family so the watchdog does not flap on such devices,
			// so block direct IPv6 to force an immediate fallback to IPv4 WSS.
			ip6RulesInstalled.Store(false)
			ip6RulesFailed.Store(true)
			setupIPv6FilterBlock(ip6tables, telegramV6)
			if strings.Contains(err.Error(), "Table does not exist") || strings.Contains(err.Error(), "can't initialize") {
				logf("redirect: kernel lacks IPv6 NAT table; blocking direct Telegram IPv6 to force instant IPv4 fallback")
			} else {
				logf("redirect: IPv6 rules failed: %v — blocked direct Telegram IPv6 to force instant IPv4 fallback", err)
			}
		} else {
			cleanupIPv6FilterBlock(ip6tables, telegramV6)
			ip6RulesInstalled.Store(true)
			ip6RulesFailed.Store(false)
		}
	} else {
		ip6RulesInstalled.Store(false)
		ip6RulesFailed.Store(false)
	}
	setupCallsBypass(findBin("iptables"))
	setupCallsBypass(findBin("ip6tables"))
	setupTetherMSS(findBin("iptables"))
	setupTetherMSS(findBin("ip6tables"))
	if len(apps) > 0 {
		logf("redirection enabled; apps: %s (+ universal package-agnostic scope)", appNames(apps))
	} else {
		logf("redirection enabled; package-agnostic universal scope=all local TCP to Telegram DC ranges")
	}
	return nil
}
func appNames(a []App) string {
	x := make([]string, 0, len(a))
	for _, v := range a {
		x = append(x, fmt.Sprintf("%s(uid=%d)", v.Pkg, v.UID))
	}
	return strings.Join(x, ", ")
}
func cleanupRules() {
	if redirectorSupported() || runtime.GOOS == "windows" {
		return
	}
	ip6RulesInstalled.Store(false)
	ip6RulesFailed.Store(false)
	cleanupIPv6FilterBlock(findBin("ip6tables"), telegramV6)
	_, uids := installedApps()
	iptCleanup(findBin("iptables"), uids, "TELEWEB")
	// Remove the previous release's IPv6 chain as well: setupRules installs
	// TELEWEB into ip6tables whenever ip6tables exists, so cleanup must not
	// leave a stale chain behind.
	iptCleanup(findBin("ip6tables"), uids, "TELEWEB")
	cleanupCallsBypass(findBin("iptables"))
	cleanupCallsBypass(findBin("ip6tables"))
	cleanupTetherMSS(findBin("iptables"))
	cleanupTetherMSS(findBin("ip6tables"))
}
func ensureServer() error {
	if pidAlive() {
		return nil
	}
	self, e := os.Executable()
	if e != nil {
		return e
	}
	lf, e := os.OpenFile(path("daemon.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	cmd := exec.Command(self, "serve")
	cmd.Stdout = lf
	cmd.Stderr = lf
	cmd.Stdin = nil
	setDaemonProcAttr(cmd)
	if e = cmd.Start(); e != nil {
		lf.Close()
		return e
	}
	_ = cmd.Process.Release()
	_ = lf.Close()
	return nil
}

// procCgroupEntry describes one line from /proc/<pid>/cgroup. On Android,
// a unified cgroup-v2 entry has hierarchy "0", no controller list and a path
// such as /uid_XXXXX/pid_YYYY. Legacy Android may expose a separate cpuset
// controller whose processes can also be moved to its root group.
type procCgroupEntry struct {
	hierarchy   string
	controllers string
	path        string
}

func parseProcCgroups(raw string) []procCgroupEntry {
	var entries []procCgroupEntry
	for _, line := range strings.Split(raw, "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 || parts[2] == "" {
			continue
		}
		entries = append(entries, procCgroupEntry{hierarchy: parts[0], controllers: parts[1], path: stdpath.Clean("/" + strings.TrimPrefix(parts[2], "/"))})
	}
	return entries
}

var protectWarnings sync.Map // pid -> last warning string; avoids log spam

func writePIDToCgroup(pid int, file string) error {
	if _, err := os.Stat(file); err != nil {
		return err
	}
	return os.WriteFile(file, []byte(strconv.Itoa(pid)), 0644)
}

func processFrozen(entry procCgroupEntry) bool {
	if entry.path == "/" {
		return false
	}
	if entry.hierarchy == "0" && entry.controllers == "" {
		b, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", entry.path, "cgroup.events"))
		if err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				if strings.TrimSpace(line) == "frozen 1" {
					return true
				}
			}
		}
	}
	if strings.Contains(","+entry.controllers+",", ",freezer,") {
		b, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", entry.path, "freezer.state"))
		if err == nil && strings.EqualFold(strings.TrimSpace(string(b)), "FROZEN") {
			return true
		}
	}
	return false
}

// protectProcess applies both protections needed by long-lived Android network
// daemons: LMK protection and best-effort migration out of app/uid cgroups so
// cached-app freezer policies cannot suspend the transport. It intentionally
// does not return early when oom_score_adj succeeds: that setting alone does
// not prevent freezing. Some ROMs reject cgroup migration; report that once.
func protectProcess(pid int) {
	if pid <= 1 {
		return
	}
	if !isAndroidRuntime() {
		// Desktop systemd/service managers already handle restarts and OOM
		// policy; Android cgroup/oom plumbing would only add log noise.
		return
	}
	if err := os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", pid), []byte("-1000\n"), 0644); err != nil {
		if oldErr := os.WriteFile(fmt.Sprintf("/proc/%d/oom_adj", pid), []byte("-17\n"), 0644); oldErr != nil {
			warnProtect(pid, "failed to set oom protection: "+oldErr.Error())
		}
	}

	cgRaw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		warnProtect(pid, "failed to read cgroup: "+err.Error())
		return
	}
	entries := parseProcCgroups(string(cgRaw))
	for _, entry := range entries {
		if processFrozen(entry) {
			logf("protect: PID %d was in frozen cgroup %s (controllers=%s); moving to root group", pid, entry.path, entry.controllers)
		}
		if entry.path == "/" {
			continue
		}
		var target string
		if entry.hierarchy == "0" && entry.controllers == "" {
			target = "/sys/fs/cgroup/cgroup.procs"
		} else if strings.Contains(","+entry.controllers+",", ",cpuset,") {
			// Android cgroup-v1 cpuset commonly mounts at /dev/cpuset.
			for _, candidate := range []string{"/dev/cpuset/tasks", "/dev/cpuset/cgroup.procs"} {
				if _, statErr := os.Stat(candidate); statErr == nil {
					target = candidate
					break
				}
			}
		}
		if target == "" {
			continue
		}
		if moveErr := writePIDToCgroup(pid, target); moveErr != nil {
			warnProtect(pid, fmt.Sprintf("failed to move PID %d from cgroup %s to %s: %v", pid, entry.path, target, moveErr))
			continue
		}
		logf("protect: PID %d moved from cgroup %s to root group via %s", pid, entry.path, target)
	}
}

func processUID(pid int) (int, bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			f := strings.Fields(strings.TrimPrefix(line, "Uid:"))
			if len(f) > 0 {
				n, e := strconv.Atoi(f[0])
				return n, e == nil
			}
		}
	}
	return 0, false
}

// protectTargetAppProcesses attempts to keep Telegram client processes
// out of Android's cached-app freezer, regardless of package name.
func protectTargetAppProcesses() {
	if !isAndroidRuntime() {
		return
	}
	apps, uids := installedApps()
	if len(apps) == 0 && len(uids) == 0 {
		return
	}
	uidSet := map[int]bool{}
	for _, u := range uids {
		uidSet[u] = true
	}
	for _, a := range apps {
		if a.UID > 0 {
			uidSet[a.UID] = true
		}
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	for _, de := range entries {
		if !de.IsDir() {
			continue
		}
		pid, e := strconv.Atoi(de.Name())
		if e != nil || pid <= 1 {
			continue
		}
		uid, ok := processUID(pid)
		if !ok || !uidSet[uid] {
			continue
		}
		protectAppPID(pid)
	}
}

func protectAppPID(pid int) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return
	}
	for _, entry := range parseProcCgroups(string(b)) {
		if entry.path == "/" {
			continue
		}
		if entry.hierarchy == "0" && entry.controllers == "" {
			// On cgroup v2 the freezer is integrated into the unified hierarchy.
			// Moving only the target app process to the root opts it out of
			// cached-app freezing; Android may move it back, so watchdog retries.
			target := "/sys/fs/cgroup/cgroup.procs"
			if err := writePIDToCgroup(pid, target); err != nil {
				warnProtect(pid, fmt.Sprintf("failed to move app process out of cgroup freezer: %v", err))
			} else {
				logf("protect-app: PID %d moved from %s to root cgroup (oom_score_adj untouched)", pid, entry.path)
			}
			return
		}
		if strings.Contains(","+entry.controllers+",", ",freezer,") {
			var target string
			for _, candidate := range []string{"/sys/fs/cgroup/freezer/tasks", "/sys/fs/cgroup/freezer/cgroup.procs", "/dev/freezer/tasks", "/dev/freezer/cgroup.procs"} {
				if _, statErr := os.Stat(candidate); statErr == nil {
					target = candidate
					break
				}
			}
			if target == "" {
				warnProtect(pid, "cgroup-v1 freezer detected, but root migration file not found")
				return
			}
			if err := writePIDToCgroup(pid, target); err != nil {
				warnProtect(pid, fmt.Sprintf("failed to move app process out of freezer cgroup %s: %v", entry.path, err))
			} else {
				logf("protect-app: PID %d moved from freezer cgroup %s to root", pid, entry.path)
			}
			return
		}
	}
}

func warnProtect(pid int, message string) {
	var count int
	protectWarnings.Range(func(key, _ any) bool {
		count++
		return true
	})
	if count >= 128 {
		protectWarnings.Range(func(key, _ any) bool {
			if p, ok := key.(int); ok && !isPidAlive(p) {
				protectWarnings.Delete(key)
				count--
			}
			return true
		})
		if count >= 128 {
			protectWarnings.Range(func(key, _ any) bool {
				protectWarnings.Delete(key)
				count--
				return count > 64
			})
		}
	}
	if previous, loaded := protectWarnings.LoadOrStore(pid, message); !loaded {
		logf("protect: %s", message)
	} else if previous != message {
		protectWarnings.Store(pid, message)
		logf("protect: %s", message)
	}
}

func readPIDFile(name string) int {
	b, err := os.ReadFile(path(name))
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return pid
}

func processHasArg(pid int, want string) bool {
	if pid <= 1 {
		return false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		// Platforms without procfs (Windows): fall back to a liveness check so
		// watchdogAlive/stopWatchdog keep working with just the PID file.
		return isPidAlive(pid)
	}
	for _, arg := range strings.Split(string(b), "\x00") {
		if arg == want {
			return true
		}
	}
	return false
}

func watchdogAlive() bool {
	pid := readPIDFile("watchdog.pid")
	return pid > 1 && isPidAlive(pid) && processHasArg(pid, "watchdog")
}

func ensureWatchdog() error {
	if watchdogAlive() {
		return nil
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	lf, err := os.OpenFile(path("watchdog.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	cmd := exec.Command(self, "watchdog")
	cmd.Stdout = lf
	cmd.Stderr = lf
	cmd.Stdin = nil
	setDaemonProcAttr(cmd)
	if err = cmd.Start(); err != nil {
		_ = lf.Close()
		return err
	}
	_ = os.WriteFile(path("watchdog.pid"), []byte(strconv.Itoa(cmd.Process.Pid)+"\n"), 0600)
	_ = cmd.Process.Release()
	_ = lf.Close()
	return nil
}

func stopPID(pid int) {
	if pid > 1 && pid != os.Getpid() {
		_ = killProcess(pid)
		for i := 0; i < 20; i++ {
			if !isPidAlive(pid) {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		// Grace period exhausted: force-kill so a stuck daemon cannot keep the
		// listen port forever while the supervisor respawns a failing successor.
		_ = killProcessForce(pid)
		for i := 0; i < 10; i++ {
			if !isPidAlive(pid) {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		logf("stop: PID %d survived SIGKILL; leaving it to the kernel", pid)
	}
}

func stopWatchdog() {
	pid := readPIDFile("watchdog.pid")
	if pid > 1 && pid != os.Getpid() && processHasArg(pid, "watchdog") {
		stopPID(pid)
	}
	_ = os.Remove(path("watchdog.pid"))
}

func daemonHealthy() bool {
	if !pidAlive() {
		return false
	}
	if b, e := os.ReadFile(path("tgws.pid")); e == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid == os.Getpid() {
			return true
		}
	}
	// If the daemon wrote a fresh status snapshot within the last 15s, it is
	// actively executing its loop; avoid an unnecessary TCP probe.
	if st, err := os.Stat(path("status.json")); err == nil && time.Since(st.ModTime()) < 15*time.Second {
		return true
	}
	return serverListening()
}

// waitForListener polls the kernel socket table until the daemon's listen
// port appears. REDIRECT rules must only be installed after this returns
// true: rules pointing at a not-yet-listening port blackhole Telegram traffic.
func waitForListener(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for !serverListening() {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
	return true
}

// startRuntime is the single startup contract used by every entry point:
// bring the listener up, wait for it, install redirect rules, protect the
// target apps and start the watchdog. Rules are never installed before the
// listener answers, otherwise a slow start blackholes Telegram traffic.
// Callers that need boot-specific retries or extra error cleanup do it
// around this helper.
func startRuntime(timeout time.Duration, retries int) error {
	if err := ensureServer(); err != nil {
		return err
	}
	if !waitForListener(timeout) {
		stopServer()
		return fmt.Errorf("tgws failed to listen on port %d", defaultPort)
	}
	var lastErr error
	for attempt := 1; attempt <= retries; attempt++ {
		if lastErr = setupRules(); lastErr == nil {
			break
		}
		if attempt < retries {
			logf("runtime: redirect setup attempt #%d failed: %v; retrying in 2s", attempt, lastErr)
			time.Sleep(2 * time.Second)
		}
	}
	if lastErr != nil {
		stopServer()
		return lastErr
	}
	protectTargetAppProcesses()
	if err := ensureWatchdog(); err != nil {
		logf("runtime: failed to start watchdog: %v", err)
	}
	return nil
}

// restoreDaemon replaces a dead or unresponsive daemon and reinstalls the
// redirect rules: stopServer drops stale rules before the listener is
// replaced, and rules return only once the new listener is up so traffic is
// never pointed at a port nobody listens on.
func restoreDaemon() error {
	stopServer()
	if err := startRuntime(4*time.Second, 1); err != nil {
		return fmt.Errorf("restore daemon: %w", err)
	}
	return nil
}

func familyRulesHealthy(bin string, cidrs []string) bool {
	if bin == "" {
		return false
	}
	for _, cidr := range cidrs {
		if runCmd(bin, "-t", "nat", "-C", "TELEWEB", "-p", "tcp", "-d", cidr, "-j", "REDIRECT", "--to-ports", strconv.Itoa(defaultPort)) != nil {
			return false
		}
	}
	return runCmd(bin, "-t", "nat", "-C", "OUTPUT", "-m", "owner", "!", "--uid-owner", "0", "-j", "TELEWEB") == nil ||
		runCmd(bin, "-t", "nat", "-C", "OUTPUT", "-j", "TELEWEB") == nil
}

func rulesHealthy() bool {
	if redirectorSupported() {
		return redirectorHealthy()
	}
	return familyRulesHealthy(findBin("iptables"), telegramV4)
}

func ip6RulesHealthy() bool {
	return familyRulesHealthy(findBin("ip6tables"), telegramV6)
}

// ip6RulesFailed remembers that the ip6tables setup failed at least once, so
// the watchdog can retry it: a boot-time xtables.lock contention or a
// not-yet-ready netd used to leave Telegram IPv6 bypassing the WSS transport
// for the daemon's entire lifetime.
var (
	ip6RulesInstalled atomic.Bool
	ip6RulesFailed    atomic.Bool
	ip6LastRetry      atomic.Int64
)

const ip6RetryInterval = 5 * time.Minute

// retryFailedIPv6Rules re-attempts the ip6tables setup after a failure. It is
// rate-limited so a device without a usable ip6tables does not spawn extra
// subprocesses on every watchdog tick; the flag stays set until a retry
// succeeds.
func retryFailedIPv6Rules() {
	if !ip6RulesFailed.Load() {
		return
	}
	now := time.Now().Unix()
	if last := ip6LastRetry.Load(); last != 0 && now-last < int64(ip6RetryInterval/time.Second) {
		return
	}
	ip6LastRetry.Store(now)
	bin := findBin("ip6tables")
	if bin == "" {
		// Device has no ip6tables at all: stay quiet, the flag simply
		// remains set and nothing is retried.
		return
	}
	_, uids := installedApps()
	if err := iptSetup(bin, uids, telegramV6, "TELEWEB", "IPv6"); err != nil {
		ip6RulesInstalled.Store(false)
		setupIPv6FilterBlock(bin, telegramV6)
		if !strings.Contains(err.Error(), "Table does not exist") && !strings.Contains(err.Error(), "can't initialize") {
			logf("redirect: IPv6 rules retry failed: %v", err)
		}
		return
	}
	cleanupIPv6FilterBlock(bin, telegramV6)
	setupCallsBypass(bin)
	setupTetherMSS(bin)
	ip6RulesInstalled.Store(true)
	ip6RulesFailed.Store(false)
	logf("redirect: IPv6 rules restored on retry; Telegram IPv6 is back on the WSS transport")
}

func watchdog() {
	ensureDir()
	pid := os.Getpid()
	_ = os.WriteFile(path("watchdog.pid"), []byte(strconv.Itoa(pid)+"\n"), 0600)
	protectProcess(pid)
	discoverActiveTelegramClients()
	protectTargetAppProcesses()
	logf("watchdog: started, checking every 30s; %s", procSummary(pid))
	tickCount := 0
	lastDaemonOK, lastRulesOK := daemonHealthy(), rulesHealthy()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	defer func() {
		if readPIDFile("watchdog.pid") == pid {
			_ = os.Remove(path("watchdog.pid"))
		}
	}()
	for range ticker.C {
		tickCount++
		if !readEnabled() {
			if tickCount%20 == 0 {
				logf("watchdog: heartbeat enabled=false daemon_ok=%t rules_ok=%t; daemon{%s}", daemonHealthy(), rulesHealthy(), procSummary(readPIDFile("tgws.pid")))
			}
			continue
		}
		protectProcess(pid)
		discoverActiveTelegramClients()
		protectTargetAppProcesses()
		daemonOK, rulesOK := daemonHealthy(), rulesHealthy()
		if tickCount%20 == 0 {
			logf("watchdog: heartbeat enabled=true daemon_ok=%t rules_ok=%t; daemon{%s}", daemonOK, rulesOK, procSummary(readPIDFile("tgws.pid")))
		}
		if daemonOK != lastDaemonOK || rulesOK != lastRulesOK {
			logf("watchdog: state change daemon %t->%t, rules %t->%t; %s", lastDaemonOK, daemonOK, lastRulesOK, rulesOK, procSummary(readPIDFile("tgws.pid")))
			updateModuleDescription(currentStatusDesc())
		}
		lastDaemonOK, lastRulesOK = daemonOK, rulesOK
		if !daemonOK {
			logf("watchdog: tgws unresponsive, auto-restarting; %s; listener=%t", procSummary(readPIDFile("tgws.pid")), serverListening())
			if err := restoreDaemon(); err != nil {
				logf("watchdog: auto-restart failed: %v", err)
				continue
			}
			rulesOK = rulesHealthy()
			lastRulesOK = rulesOK
		}
		protectProcess(readPIDFile("tgws.pid"))
		if ip6RulesInstalled.Load() && !ip6RulesFailed.Load() && !ip6RulesHealthy() {
			logf("watchdog: ip6tables rules reset or corrupted, scheduling restore")
			ip6RulesFailed.Store(true)
			ip6LastRetry.Store(0)
		}
		retryFailedIPv6Rules()
		if !rulesOK {
			if redirectorSupported() {
				logf("watchdog: redirector not healthy, attempting restore")
				if err := setupRules(); err != nil {
					logf("watchdog: setupRules failed: %v; recycling daemon to restore WinDivert", err)
					if rerr := restoreDaemon(); rerr != nil {
						logf("watchdog: daemon restore failed: %v", rerr)
					}
				}
			} else {
				logf("watchdog: iptables rules reset or corrupted, restoring; iptables=%q", findBin("iptables"))
				if err := setupRules(); err != nil {
					logf("watchdog: failed to restore iptables: %v", err)
				}
			}
			lastRulesOK = rulesHealthy()
		}
	}
}

// ensureRuntime is intentionally idempotent so the Android service loop can
// recover from boot races (Telegram package/iptables not ready yet) without
// restarting a healthy transport on every pass.
func ensureRuntime() error {
	if !readEnabled() {
		stopWatchdog()
		stopServer()
		updateModuleDescription("status: disabled ❌")
		return nil
	}
	if !daemonHealthy() {
		logf("supervisor: daemon/listener missing, restoring")
		if err := restoreDaemon(); err != nil {
			return err
		}
	} else if !rulesHealthy() {
		logf("supervisor: redirection rules missing, restoring")
		if err := setupRules(); err != nil {
			return err
		}
	}
	protectProcess(readPIDFile("tgws.pid"))
	protectTargetAppProcesses()
	if err := ensureWatchdog(); err != nil {
		return err
	}
	return nil
}

func stopServer() {
	pid := readPIDFile("tgws.pid")
	if pid > 1 && pid != os.Getpid() {
		hasProc := false
		if _, err := os.Stat("/proc"); err == nil {
			hasProc = true
		}
		if !hasProc || processHasArg(pid, "serve") {
			stopPID(pid)
		}
	}
	_ = os.Remove(path("tgws.pid"))
	cleanupRules()
	if redirectorSupported() {
		stopRedirector()
	}
}
func processMemoryBytes() (current, peak int64) {
	// Linux /proc reports resident set size and its high-water mark in kB.
	// Reading our own status file is cheap and avoids spawning `ps` on Android.
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		var value int64
		if strings.HasPrefix(line, "VmRSS:") {
			if _, err := fmt.Sscanf(strings.TrimPrefix(line, "VmRSS:"), "%d", &value); err == nil {
				current = value * 1024
			}
		} else if strings.HasPrefix(line, "VmHWM:") {
			if _, err := fmt.Sscanf(strings.TrimPrefix(line, "VmHWM:"), "%d", &value); err == nil {
				peak = value * 1024
			}
		}
	}
	return current, peak
}

// fillGCStats overlays this process's GC telemetry on the snapshot. During the
// on-device CPU incident these numbers separate a GC death spiral (gcNum
// climbing fast, gcCpuPercent far above the runtime's 25% pacing target,
// heapLiveBytes pinned near the limit) from a dial storm, where the counters
// barely move while ws and fail race.
//
// runtime/metrics rather than runtime.ReadMemStats: the latter stops the world
// to take its sample, which is exactly the cost being measured here, and its
// pause bookkeeping reads back as zero on newer toolchains.
func fillGCStats(s *Status) {
	samples := []metrics.Sample{
		{Name: "/gc/cycles/total:gc-cycles"},
		{Name: "/cpu/classes/gc/total:cpu-seconds"},
		{Name: "/cpu/classes/total:cpu-seconds"},
		{Name: "/gc/heap/live:bytes"},
		{Name: "/gc/pauses:seconds"},
	}
	metrics.Read(samples)
	var gcCPU, totalCPU float64
	for _, sample := range samples {
		switch sample.Name {
		case "/gc/cycles/total:gc-cycles":
			s.GCNum = uint32(sample.Value.Uint64())
		case "/gc/heap/live:bytes":
			s.HeapLiveBytes = int64(sample.Value.Uint64())
		case "/cpu/classes/gc/total:cpu-seconds":
			gcCPU = sample.Value.Float64()
		case "/cpu/classes/total:cpu-seconds":
			totalCPU = sample.Value.Float64()
		case "/gc/pauses:seconds":
			// Pauses arrive bucketed, so the mean is an estimate rounded up to
			// each bucket's upper edge. The overflow bucket is ignored: a pause
			// longer than the largest measurable one is a different problem.
			h := sample.Value.Float64Histogram()
			var count uint64
			var weighted float64
			for i, c := range h.Counts {
				if c == 0 || i+1 >= len(h.Buckets) {
					continue
				}
				edge := h.Buckets[i+1]
				if math.IsInf(edge, 1) {
					continue
				}
				count += c
				weighted += float64(c) * edge
			}
			if count > 0 {
				s.GCPauseAvgMs = weighted / float64(count) * float64(time.Second/time.Millisecond)
			}
		}
	}
	if totalCPU > 0 {
		s.GCCPUPercent = gcCPU / totalCPU * 100
	}
}

// buildStatus assembles the invariant part of every status snapshot: flags
// read from the config files, the app list, the log tail and this process's
// Cloudflare telemetry. Callers overlay the live metrics on top — from
// process globals inside the daemon, or from the persisted status.json when
// a CLI process reports on a running daemon. A new status field is added
// here exactly once.
func buildStatus(apps []App) Status {
	s := Status{
		Enabled:        readEnabled(),
		Port:           defaultPort,
		Apps:           apps,
		Log:            tailLog(60),
		CFPriority:     readCFPriority(),
		CFBalance:      readCFBalance(),
		CustomCFDomain: readCustomCFDomain(),
		CustomCFWorker: readCustomCFWorker(),
		DCOverrides:    readDCOverridesRaw(),
		PoolSize:       readPoolSize(),
		DoHEnabled:     readDoHEnabled(),
		ForceTestDC:    readForceTestDC(),
		H2MediaEnabled: readH2MediaEnabled(),
		DC203DirectTCP: readDC203DirectTCP(),
		ZoneSNI:        readZoneSNI(),
		TLSEvasion:     readTLSEvasionMode(),
		Redirector:     localRedirectorHealthy(),
		IsAndroid:      isAndroidRuntime(),
		Stealth:        detectStealthStatus(),
		LastCFPoP: func() string {
			if p := lastCFPoP.Load(); p != nil {
				return *p
			}
			return ""
		}(),
		LastCFRay: func() string {
			if p := lastCFRay.Load(); p != nil {
				return *p
			}
			return ""
		}(),
	}
	if globalWsPool != nil {
		s.PoolHits, s.PoolMisses, s.PoolIdle = globalWsPool.Stats()
	}
	return s
}

// liveMetrics overlays this process's live counters on an already assembled
// snapshot. Every path that reports on a running daemon goes through here, so a
// new counter is added once instead of in each caller.
func liveMetrics(s *Status) {
	memNow, memPeak := processMemoryBytes()
	up := atomic.LoadInt64(&trafficUpBytes)
	down := atomic.LoadInt64(&trafficDownBytes)
	s.Running = true
	s.Uptime = int64(time.Since(startAt).Seconds())
	s.Active = atomic.LoadInt64(&active)
	s.WS = atomic.LoadInt64(&wsCount)
	s.Fail = atomic.LoadInt64(&failCnt)
	s.NonMTProto = atomic.LoadInt64(&nonMTProtoCnt)
	s.LogSuppressed = logSuppressed.Load()
	s.DC = snapshotDCCounts()
	s.MemNowBytes = memNow
	s.MemPeakBytes = memPeak
	s.TrafficUpBytes = up
	s.TrafficDownBytes = down
	s.TrafficTotalBytes = up + down
	fillGCStats(s)
}

// statusMetrics is the snapshot that gets persisted: the config flags and the
// live counters, without the app list and the log tail, which status() rebuilds
// from apps.json and the log file for the API answer.
func statusMetrics() Status {
	s := buildStatus(nil)
	// The persisted snapshot is rewritten every five seconds and its log tail
	// is never read back: status() rebuilds it from the log file for the API
	// answer. buildStatus fills Log for that answer, so drop it here.
	s.Log = ""
	liveMetrics(&s)
	return s
}

func currentStatus() Status {
	apps, _ := installedApps()
	s := buildStatus(apps)
	liveMetrics(&s)
	return s
}
func status() Status {
	if b, e := os.ReadFile(path("tgws.pid")); e == nil {
		pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
		if pid == os.Getpid() {
			return currentStatus()
		}
	}
	apps, _ := installedApps()
	if b, e := os.ReadFile(path("status.json")); e == nil {
		var file Status
		if json.Unmarshal(b, &file) == nil {
			s := buildStatus(apps)
			s.Running = pidAlive()
			// Live metrics come from the daemon's persisted snapshot: this
			// process may be a CLI invocation whose own counters are empty.
			s.Uptime = file.Uptime
			s.Active = file.Active
			s.WS = file.WS
			s.Fail = file.Fail
			s.NonMTProto = file.NonMTProto
			s.DC = file.DC
			s.MemNowBytes = file.MemNowBytes
			s.MemPeakBytes = file.MemPeakBytes
			s.TrafficUpBytes = file.TrafficUpBytes
			s.TrafficDownBytes = file.TrafficDownBytes
			s.TrafficTotalBytes = file.TrafficTotalBytes
			s.GCNum = file.GCNum
			s.GCCPUPercent = file.GCCPUPercent
			s.GCPauseAvgMs = file.GCPauseAvgMs
			s.HeapLiveBytes = file.HeapLiveBytes
			s.LogSuppressed = file.LogSuppressed
			if globalWsPool == nil {
				s.PoolHits, s.PoolMisses, s.PoolIdle = file.PoolHits, file.PoolMisses, file.PoolIdle
			}
			// The redirector state belongs to the daemon, not this process.
			s.Redirector = file.Redirector
			// Telemetry captured by this process (if any) is fresher than
			// the file; otherwise fall back to the persisted values.
			if s.LastCFPoP == "" {
				s.LastCFPoP = file.LastCFPoP
			}
			if s.LastCFRay == "" {
				s.LastCFRay = file.LastCFRay
			}
			return s
		}
	}
	s := buildStatus(apps)
	s.Running = pidAlive()
	s.Uptime = int64(time.Since(startAt).Seconds())
	s.Active = atomic.LoadInt64(&active)
	s.WS = atomic.LoadInt64(&wsCount)
	s.Fail = atomic.LoadInt64(&failCnt)
	s.NonMTProto = atomic.LoadInt64(&nonMTProtoCnt)
	s.DC = map[string]int{}
	return s
}
func writeStatus() {
	s := statusMetrics()
	b, err := json.Marshal(s)
	if err != nil {
		return
	}
	tmp := path("status.json.tmp")
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return
	}
	if err := os.Rename(tmp, path("status.json")); err != nil {
		_ = os.Remove(tmp)
	}
}
func executeAPICommand(q apiRequest) (any, error) {
	switch q.Cmd {
	case "status":
		return status(), nil
	case "resume":
		if !readEnabled() {
			return status(), nil
		}
		if err := startRuntime(4*time.Second, 1); err != nil {
			return nil, err
		}
		logf("WebUI resume: redirection rules reapplied without restarting live daemon")
		return status(), nil
	case "restart":
		stopWatchdog()
		stopServer()
		if err := writeEnabled(true); err != nil {
			return nil, err
		}
		if err := startRuntime(6*time.Second, 1); err != nil {
			return nil, err
		}
		logf("API restart: daemon restarted and redirection rules reapplied")
		return status(), nil
	case "set", "setConfig":
		if q.Enabled != nil {
			if err := writeEnabled(*q.Enabled); err != nil {
				return nil, err
			}
			if *q.Enabled {
				if err := startRuntime(4*time.Second, 1); err != nil {
					_ = writeEnabled(false)
					updateModuleDescription("status: failed ⚠️")
					return nil, err
				}
				updateModuleDescription(currentStatusDesc())
			} else {
				stopWatchdog()
				stopServer()
				updateModuleDescription("status: disabled ❌")
			}
		}
		if q.CFPriority != nil {
			if err := writeCFPriority(*q.CFPriority); err != nil {
				return nil, err
			}
			updateModuleDescription(currentStatusDesc())
		}
		if q.CFBalance != nil {
			if err := writeCFBalance(*q.CFBalance); err != nil {
				return nil, err
			}
		}
		if q.CustomCFDomain != nil {
			if err := writeCustomCFDomain(*q.CustomCFDomain); err != nil {
				return nil, err
			}
			if globalWsPool != nil {
				globalWsPool.ResetAllBackoffs()
			}
		}
		if q.CustomCFWorker != nil {
			if err := writeCustomCFWorker(*q.CustomCFWorker); err != nil {
				return nil, err
			}
		}
		if q.DCOverrides != nil {
			if err := writeDCOverrides(*q.DCOverrides); err != nil {
				return nil, err
			}
		}
		if q.PoolSize != nil {
			if err := writePoolSize(*q.PoolSize); err != nil {
				return nil, err
			}
		}
		if q.DoHEnabled != nil {
			if err := writeDoHEnabled(*q.DoHEnabled); err != nil {
				return nil, err
			}
			resetDoHIdleConnections()
		}
		if q.ForceTestDC != nil {
			if err := writeForceTestDC(*q.ForceTestDC); err != nil {
				return nil, err
			}
		}
		if q.H2MediaEnabled != nil {
			if err := writeH2MediaEnabled(*q.H2MediaEnabled); err != nil {
				return nil, err
			}
			resetH2IdleConnections()
		}
		if q.DC203DirectTCP != nil {
			if err := writeDC203DirectTCP(*q.DC203DirectTCP); err != nil {
				return nil, err
			}
		}
		if q.ZoneSNI != nil {
			if err := writeZoneSNI(*q.ZoneSNI); err != nil {
				return nil, err
			}
		}
		if q.TLSEvasion != nil {
			if err := writeTLSEvasionMode(*q.TLSEvasion); err != nil {
				return nil, err
			}
			resetDoHIdleConnections()
			resetH2IdleConnections()
		}
		return status(), nil
	case "clearlogs":
		flushLogDedupe()
		for _, name := range []string{"tgws.log", "daemon.log", "supervisor.log", "watchdog.log"} {
			_ = os.Truncate(path(name), 0)
		}
		return map[string]any{"cleared": true}, nil
	case "exportDiagnostics", "export_diagnostics":
		diag := map[string]any{
			"status":   status(),
			"version":  runtimeVersion(),
			"platform": runtime.GOOS + "/" + runtime.GOARCH,
			"uptime":   time.Since(startAt).Round(time.Second).String(),
		}
		// Never read a multi-GB log into memory just to keep 64 KiB.
		logMu.Lock()
		logContent, _ := readLogTailBytes(path("tgws.log"), 64*1024)
		logMu.Unlock()
		diag["log"] = redactSensitive(string(logContent))
		return diag, nil
	case "netRenew", "net_renew":
		modDir := getModuleDir()
		if modDir != "" {
			actionPath := filepath.Join(modDir, "action.sh")
			if _, err := os.Stat(actionPath); err == nil {
				cmdCtx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
				defer cancel()
				cmd := exec.CommandContext(cmdCtx, "/system/bin/sh", actionPath, "net-renew")
				cmd.Stdin = nil
				cmd.WaitDelay = 500 * time.Millisecond
				out, err := cmd.CombinedOutput()
				if err != nil {
					return map[string]any{"ok": false, "output": string(out), "error": err.Error()}, nil
				}
				return map[string]any{"ok": true, "output": string(out)}, nil
			}
		}
		return map[string]any{"ok": false, "error": "net-renew is supported on Android with action.sh only"}, nil
	case "setStealth", "set_stealth":
		mode := ""
		if q.StealthMode != nil {
			mode = *q.StealthMode
		} else if q.Target != nil {
			mode = *q.Target
		}
		if err := setStealthMode(mode); err != nil {
			return nil, err
		}
		return status(), nil
	case "applyStealth", "apply_stealth":
		invalidateStealthCache()
		if isStealthMode() {
			updateModuleDescription(defaultDescBase)
			applyHidingRulesShell()
		}
		return status(), nil
	case "cftest", "cfTest", "test_cf":
		target := ""
		if q.Target != nil {
			target = *q.Target
		}
		return runCFTestProbe(target)
	default:
		return nil, fmt.Errorf("unknown command: %s", q.Cmd)
	}
}

// apiDispatch is the in-process entry point the native GUI uses instead of
// spawning a child for every click.
var apiDispatch = executeAPICommand

func executeAPIPayload(arg string) ([]byte, error) {
	b, err := apiPayload([]byte(arg))
	if err != nil {
		return json.Marshal(map[string]any{"ok": false, "error": err.Error()})
	}
	var q apiRequest
	if err := json.Unmarshal(b, &q); err != nil {
		return json.Marshal(map[string]any{"ok": false, "error": err.Error()})
	}
	res, err := executeAPICommand(q)
	if err != nil {
		return json.Marshal(map[string]any{"ok": false, "error": err.Error()})
	}
	return json.Marshal(map[string]any{"ok": true, "data": res})
}

func apiMain(arg string) {
	out, err := executeAPIPayload(arg)
	if err != nil {
		emitErr(err)
		return
	}
	fmt.Println(string(out))
}
func emitOK(v any) {
	b, _ := json.Marshal(map[string]any{"ok": true, "data": v})
	fmt.Println(string(b))
}
func emitErr(e error) {
	b, _ := json.Marshal(map[string]any{"ok": false, "error": e.Error()})
	fmt.Println(string(b))
}

// loopbackPprofAddr validates the TELEWEB_PPROF value and returns the address
// to bind, or "" when profiling stays off. A pprof endpoint hands out heap
// dumps and CPU profiles, so it is refused anywhere but on loopback.
func loopbackPprofAddr(raw string) string {
	if raw == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil || port == "" {
		return ""
	}
	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return ""
	}
	return net.JoinHostPort(ip.String(), port)
}

// maybeStartPprof serves net/http/pprof on TELEWEB_PPROF, e.g.
// TELEWEB_PPROF=127.0.0.1:6060. Off unless the variable is set; used to tell a
// GC spiral from a dial storm on the device without rebuilding.
func maybeStartPprof() {
	addr := loopbackPprofAddr(os.Getenv("TELEWEB_PPROF"))
	if addr == "" {
		if raw := os.Getenv("TELEWEB_PPROF"); raw != "" {
			logf("pprof: TELEWEB_PPROF=%q ignored: profiling only binds a loopback address", raw)
		}
		return
	}
	go func() {
		logf("pprof: listening on %s", addr)
		// Explicit timeouts: a stalled loopback client must not hold a
		// handler goroutine forever.
		srv := &http.Server{
			Addr:              addr,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      120 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logf("pprof: server exited: %v", err)
		}
	}()
}

func initMemoryTuning() {
	// No forced GOMEMLIMIT: clamping the heap at 48 MB drove the GC into a
	// death spiral whenever media buffers or the socket pool pushed the live
	// heap past the limit (observed as ~220% user CPU on-device). An explicit
	// GOMEMLIMIT environment variable is still honoured by the runtime itself.
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50)
	}
}

func main() {
	defer func() {
		if r := recover(); r != nil {
			logStack(fmt.Sprintf("FATAL panic in main: %v", r))
			os.Exit(2)
		}
	}()
	startConsole()
	initMemoryTuning()
	ensureDir()
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "api":
			if len(os.Args) < 3 {
				emitErr(errors.New("usage: tgws api BASE64_JSON"))
			} else {
				apiMain(os.Args[2])
			}
			return
		case "status":
			emitOK(status())
			return
		case "cftest":
			target := ""
			if len(os.Args) > 2 {
				target = os.Args[2]
			}
			res, err := runCFTestProbe(target)
			if err != nil {
				emitErr(err)
			} else {
				emitOK(res)
			}
			return
		case "boot":
			// Clean up stale instances from prior boot or upgrade
			stopWatchdog()
			stopServer()
			if !readEnabled() {
				updateModuleDescription("status: disabled ❌")
				fmt.Println("TeleWEB disabled")
				return
			}
			// Start the listener before installing REDIRECT rules: rules that
			// point at a not-yet-listening port blackhole Telegram traffic.
			if e := startRuntime(4*time.Second, 5); e != nil {
				logf("boot: failed to start runtime: %v", e)
				fmt.Fprintln(os.Stderr, e)
				updateModuleDescription("status: failed ⚠️")
				os.Exit(1)
			}
			updateModuleDescription(currentStatusDesc())
			fmt.Println("TeleWEB transport started")
			return
		case "stop":
			stopWatchdog()
			stopServer()
			updateModuleDescription("status: disabled ❌")
			fmt.Println("TeleWEB stopped")
			return
		case "watchdog":
			watchdog()
			return
		case "ensure":
			if err := ensureRuntime(); err != nil {
				logf("supervisor: %v", err)
				fmt.Fprintln(os.Stderr, err)
				updateModuleDescription("status: failed ⚠️")
				os.Exit(1)
			}
			updateModuleDescription(currentStatusDesc())
			return
		case "serve":
			serve()
			return
		case "check", "--check":
			redact := false
			for _, arg := range os.Args[2:] {
				if arg == "--redact" || arg == "-r" {
					redact = true
				}
			}
			runChecks(redact)
			return
		case "run":
			cmdRun()
			return
		case "webui":
			if !isAndroidRuntime() {
				fmt.Fprintln(os.Stderr, "webui: WebUI is not available in desktop versions; use the native GUI dashboard or CLI commands")
				os.Exit(1)
			}
			addr := ""
			if len(os.Args) > 2 {
				addr = os.Args[2]
			}
			cmdWebUI(addr)
			return
		case "gui":
			addr := ""
			if len(os.Args) > 2 {
				addr = os.Args[2]
			}
			cmdGui(addr)
			return
		case "svc-install":
			if err := svcInstall(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		case "svc-uninstall":
			if err := svcUninstall(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		case "svc-run":
			if err := svcRun(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		case "net-reset":
			if err := resetNetworkStack(); err != nil {
				fmt.Fprintf(os.Stderr, "net-reset: %v\n", err)
				os.Exit(1)
			}
			fmt.Println("Network stack reset completed successfully")
			return
		}
	}
	if !isAndroidRuntime() {
		// Desktop double-click: launch the native GUI dashboard on Windows, or print usage.
		cmdGui("")
		return
	}
	fmt.Println("TeleWEB transparent WebSocket engine\ncommands: boot | ensure | status | stop | watchdog | run | gui [addr] | api BASE64_JSON | check | svc-install | svc-uninstall | svc-run | net-reset")
}

func serve() {
	serveOnPort(defaultPort)
}

func serveOnPort(port int) {
	ensureDir()
	lf, e := os.OpenFile(path("tgws.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e == nil {
		logMu.Lock()
		logFile = lf
		logMu.Unlock()
		defer func() {
			logMu.Lock()
			if logFile == lf {
				logFile = nil
			}
			logMu.Unlock()
			_ = lf.Close()
		}()
	}
	listenHost4, listenHost6 := "127.0.0.1", "[::1]"
	if runtime.GOOS != "windows" {
		// On Linux/Android, iptables PREROUTING redirects tethered flows to the primary
		// address of the incoming interface (e.g. 192.168.43.1:1080), so the listener
		// must accept non-loopback packets. Security is guaranteed by SO_ORIGINAL_DST
		// verification in handleClient.
		listenHost4, listenHost6 = "0.0.0.0", "[::]"
	}
	ln, e := net.Listen("tcp4", fmt.Sprintf("%s:%d", listenHost4, port))
	if e != nil {
		logf("failed to open local port %d: %v", port, e)
		if pidBytes, err := os.ReadFile(path("tgws.pid")); err == nil {
			pidStr := strings.TrimSpace(string(pidBytes))
			logf("port %d occupied: existing tgws.pid=%s, my pid=%d", port, pidStr, os.Getpid())
		}
		return
	}
	defer ln.Close()

	startSignalLogger()
	_ = os.Remove(path("status.json"))
	_ = os.WriteFile(path("tgws.pid"), []byte(strconv.Itoa(os.Getpid())+"\n"), 0600)
	protectProcess(os.Getpid())
	maybeStartPprof()
	// Load last-known-good routes before accepting any client sockets. Otherwise
	// a burst of connections at boot can race the cache load and trigger a full scan.
	loadRouteCache()
	loadLearnedDCs()
	// Both background workers get a cancellable context so a graceful stop
	// can reach them; closing globalWsPool drains idle sockets and joins any
	// in-flight refill goroutines cleanly.
	checkFDLimit()
	workerCtx, workerStop := context.WithCancel(context.Background())
	defer workerStop()
	startCFDomainsUpdater(workerCtx)
	initGlobalWsPool(workerCtx)
	if globalWsPool != nil {
		globalWsPool.Warmup([]int{1, 2, 4})
	}
	registerShutdownHook(func() {
		_ = ln.Close()
		if globalWsPool != nil {
			globalWsPool.Close()
		}
		workerStop()
		if redirectorSupported() {
			stopRedirector()
		}
		cleanupRules()
		_ = os.Remove(path("tgws.pid"))
	})
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-workerCtx.Done():
				return
			case <-t.C:
				sweepRouteCaches()
			}
		}
	}()

	if ln6, e6 := net.Listen("tcp6", fmt.Sprintf("%s:%d", listenHost6, port)); e6 == nil {
		defer ln6.Close()
		registerShutdownHook(func() { _ = ln6.Close() })
		go func() {
			for {
				c, err := ln6.Accept()
				if err != nil {
					if handleAcceptError(err, "tcp6") {
						return
					}
					continue
				}
				noteAcceptedConn()
				go func(conn net.Conn) {
					defer func() {
						if r := recover(); r != nil {
							logStack(fmt.Sprintf("FATAL panic in handleClient remote=%s: %v", conn.RemoteAddr(), r))
							_ = conn.Close()
						}
					}()
					handleClient(conn)
				}(c)
			}
		}()
		logf("local proxy listening on %s:%d; IPv6 ready", listenHost6, defaultPort)
	}
	go selfDialJanitor(workerCtx)
	if redirectorSupported() {
		if err := startRedirector(); err != nil {
			logf("redirector: failed to start: %v", err)
		} else {
			defer stopRedirector()
		}
	}
	logf("local proxy listening on %s:%d; %s; go=%s", listenHost4, defaultPort, procSummary(os.Getpid()), runtimeVersion())
	writeStatus()
	sleepWake := newSleepWakeDetector()
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-workerCtx.Done():
				return
			case <-t.C:
				if drift, woke := sleepWake.observe(time.Now(), sleepWakeDriftThreshold); woke {
					resetTransientStateOnWake(fmt.Sprintf("sleep/doze wake (+%s)", drift.Round(time.Second)))
				}
				if redirectorSupported() && readEnabled() && !localRedirectorHealthy() {
					logf("redirector: local redirector stopped unexpectedly; attempting restart")
					_ = startRedirector()
				}
				writeStatus()
			}
		}
	}()
	go func() {
		t := time.NewTicker(60 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-workerCtx.Done():
				return
			case <-t.C:
				// When there are no active flows, return unused heap pages to OS.
				// This prevents RSS from lingering at peak watermarks on legacy Android kernels.
				if atomic.LoadInt64(&active) == 0 {
					debug.FreeOSMemory()
				}
			}
		}
	}()
	for {
		c, e := ln.Accept()
		if e != nil {
			if handleAcceptError(e, "tcp4") {
				return
			}
			continue
		}
		noteAcceptedConn()
		go func(conn net.Conn) {
			defer func() {
				if r := recover(); r != nil {
					logStack(fmt.Sprintf("FATAL panic in handleClient remote=%s: %v", conn.RemoteAddr(), r))
					_ = conn.Close()
				}
			}()
			handleClient(conn)
		}(c)
	}
}

// knownTestDCMap is derived from dcSpecs so test endpoints are defined once.
var knownTestDCMap = func() map[string]int {
	out := make(map[string]int)
	for dc, spec := range dcSpecs {
		if spec.testIP != "" {
			out[spec.testIP] = dc
		}
	}
	return out
}()

var (
	knownDCMap = map[string]int{
		"149.154.175.50": 1, "149.154.175.51": 1, "149.154.175.53": 1, "149.154.175.54": 1, "149.154.175.55": 1,
		"149.154.175.100": 3, "149.154.175.101": 3, "149.154.175.211": 1,
		"149.154.167.41": 2, "149.154.167.43": 4, "149.154.167.50": 2, "149.154.167.51": 2, "149.154.167.52": 2, "149.154.167.91": 4, "149.154.167.92": 4,
		"149.154.167.99": 2, "149.154.167.118": 4, "149.154.167.151": 2, "149.154.167.220": 2, "149.154.167.222": 2,
		"149.154.167.223": 2, "149.154.167.255": 4, "149.154.162.123": 2, "149.154.164.250": 4, "149.154.165.111": 4, "149.154.166.120": 4,
		"149.154.166.121": 4, "149.154.175.52": 1, "149.154.175.102": 3, "149.154.174.100": 1, "149.154.170.100": 5,
		"149.154.171.5": 5, "91.108.56.100": 5, "91.108.56.102": 5, "91.108.56.118": 5, "91.108.56.128": 5, "91.108.56.151": 5,
		cdn203IP: 203,
	}

	// sharedIngressIPs are endpoints that appear in more than one DC's
	// candidate list. 149.154.174.100 is listed for both DC1 and DC3, so for
	// them the destination IP says nothing authoritative about the DC and the
	// tag parsed from the init header must win (a DC3 session to that ingress
	// used to be re-labelled DC1 and rejected by the far side).
	sharedIngressIPs = func() map[string]bool {
		count := map[string]int{}
		for _, spec := range dcSpecs {
			for _, ip := range spec.candidates {
				count[ip]++
			}
		}
		shared := make(map[string]bool)
		for ip, n := range count {
			if n > 1 {
				shared[ip] = true
			}
		}
		return shared
	}()

	// telegramParsedSubnets mirrors telegramSubnets with parsed prefixes; the
	// octet-resolved 149.154.160.0/20 entry is skipped in dcFor's prefix loop.
	telegramParsedSubnets = func() []telegramSubnet {
		out := make([]telegramSubnet, len(telegramSubnets))
		for i, sub := range telegramSubnets {
			out[i] = telegramSubnet{prefix: netip.MustParsePrefix(sub.cidr), dc: sub.dc}
		}
		return out
	}()

	prefix149_160 = telegramParsedSubnets[0].prefix

	telegramV6Subnets = []telegramSubnet{
		{prefix: netip.MustParsePrefix("2001:b28:f23d:f001::/64"), dc: 1},
		{prefix: netip.MustParsePrefix("2001:67c:4e8:f002::/64"), dc: 2},
		{prefix: netip.MustParsePrefix("2001:b28:f23d:f003::/64"), dc: 3},
		{prefix: netip.MustParsePrefix("2001:67c:4e8:f004::/64"), dc: 4},
		{prefix: netip.MustParsePrefix("2001:b28:f23f:f005::/64"), dc: 5},
		{prefix: netip.MustParsePrefix("2001:b28:f23d::/48"), dc: 1},
		{prefix: netip.MustParsePrefix("2001:b28:f23f::/48"), dc: 5},
		{prefix: netip.MustParsePrefix("2001:b28:f23c::/48"), dc: 1},
		{prefix: netip.MustParsePrefix("2001:67c:4e8::/48"), dc: 2},
		{prefix: netip.MustParsePrefix("2001:b28::/32"), dc: 2},
		{prefix: netip.MustParsePrefix("2a0a:f280::/32"), dc: 2},
		// Legacy compatibility aliases for tests
		{prefix: netip.MustParsePrefix("2001:b88:0::/48"), dc: 1},
		{prefix: netip.MustParsePrefix("2001:b88:2::/48"), dc: 3},
		{prefix: netip.MustParsePrefix("2001:b88:3::/48"), dc: 5},
		{prefix: netip.MustParsePrefix("2001:b88::/32"), dc: 2},
	}
)

type telegramSubnet struct {
	prefix netip.Prefix
	dc     int
}

// siblingDC returns the paired datacenter for sites sharing physical hosting:
// Miami pair DC 1 <-> DC 3, Amsterdam pair DC 2 <-> DC 4. When a guessed IP
// yields -444 (Invalid DC), the traffic is retried on its sibling DC.
func siblingDC(dc int) int {
	switch dc {
	case 1:
		return 3
	case 3:
		return 1
	case 2:
		return 4
	case 4:
		return 2
	}
	return 0
}

// dcInitContradictsKnownIP reports whether a DC tag parsed from the MTProto
// init has to be discarded as random CTR keystream noise. Only an
// unambiguous single-DC endpoint may override the tag; for a shared ingress
// the tag is the only real signal.
func dcInitContradictsKnownIP(ip string, dc int) bool {
	if sharedIngressIPs[ip] {
		return false
	}
	known := knownDCMap[ip]
	return known != 0 && known != dc
}

func dcFor(ip netip.Addr) int {
	// SO_ORIGINAL_DST may yield IPv4-mapped IPv6 addresses such as
	// ::ffff:149.154.167.51. Normalize these before IPv4 DC matching.
	ip = ip.Unmap()
	if !ip.Is4() {
		if dc, _, ok := lookupLearnedDC(ip.String()); ok {
			return dc
		}
		for _, sub := range telegramV6Subnets {
			if sub.dc != 0 && sub.prefix.Contains(ip) {
				return sub.dc
			}
		}
		return 0
	}
	ipStr := ip.String()
	if d := knownDCMap[ipStr]; d != 0 {
		return d
	}
	if d := knownTestDCMap[ipStr]; d != 0 {
		return d
	}
	if dc, _, ok := lookupLearnedDC(ipStr); ok {
		return dc
	}
	if ip.IsPrivate() {
		return 0
	}
	if prefix149_160.Contains(ip) {
		b := ip.As4()
		// Telegram has several DC pools in the same aggregate. These rules
		// cover common production addresses; explicit addresses above take
		// precedence where the aggregate alone is ambiguous.
		switch {
		case b[2] >= 160 && b[2] <= 163:
			return 2
		case b[2] == 167:
			if b[3] >= 128 {
				return 4
			}
			return 2
		case b[2] == 175:
			if b[3] >= 128 {
				return 3
			}
			return 1
		case b[2] == 164 || b[2] == 166:
			return 4
		case b[2] == 165:
			// 149.154.165.x belongs to the DC4 pool; observed media endpoint 149.154.165.111 is MEDIA DcId{4}.
			return 4
		case b[2] >= 168 && b[2] <= 171:
			// 149.154.168.0/22 contains Telegram DC5 addresses (including
			// the documented 149.154.171.5 endpoint). Do not classify this
			// Singapore range as DC3 merely because it sits in the aggregate.
			return 5
		case b[2] >= 172 && b[2] <= 174:
			return 1
		}
	}
	for _, sub := range telegramParsedSubnets {
		if sub.dc != 0 && sub.prefix.Contains(ip) {
			return sub.dc
		}
	}
	return 0
}

// isTelegramEndpoint reports whether ip falls into a Telegram DC aggregate
// that the transparent mode intercepts as well. Every aggregate, including the
// CDN203 /23, comes from telegramSubnets, so this stays in sync with both the
// iptables REDIRECT list and the WinDivert filter by construction.
func isTelegramEndpoint(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is4() {
		return false
	}
	if isCDN203IP(ip) {
		return true
	}
	for _, sub := range telegramParsedSubnets {
		if sub.prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// isTelegramAggregate reports whether ip (either address family) belongs to a
// Telegram network aggregate. It guards learned-DC bookkeeping against
// pollution from forged init packets.
func isTelegramAggregate(ip netip.Addr) bool {
	return isTelegramEndpoint(ip) || isTelegramEndpointV6(ip)
}

func isTelegramEndpointV6(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is6() {
		return false
	}
	for _, prefix := range telegramV6Prefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func setConnSockOpts(conn net.Conn) {
	if conn == nil {
		return
	}
	type tcpConnSetter interface {
		SetNoDelay(bool) error
		SetReadBuffer(int) error
		SetWriteBuffer(int) error
	}
	if tc, ok := conn.(tcpConnSetter); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetReadBuffer(256 * 1024)
		_ = tc.SetWriteBuffer(256 * 1024)
	}
	type tcpKeepAliveSetter interface {
		SetKeepAlive(bool) error
		SetKeepAlivePeriod(time.Duration) error
	}
	if tk, ok := conn.(tcpKeepAliveSetter); ok {
		_ = tk.SetKeepAlive(true)
		_ = tk.SetKeepAlivePeriod(30 * time.Second)
	}
}

var errNoOriginalDst = errors.New("no intercepted flow mapping for this socket")

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func isNeutralError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) || errors.Is(err, errNoOriginalDst) || isSocketResetOrAbortErr(err) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "use of closed network connection") ||
		strings.Contains(msg, "context canceled")
}

func handleClient(c net.Conn) {
	setConnSockOpts(c)
	orig, err := originalDestination(c)
	if err != nil {
		if !isNeutralError(err) {
			count := atomic.AddInt64(&nonMTProtoCnt, 1)
			if count <= 2 || (count&(count-1) == 0) || (count%1000 == 0) {
				logf("failed to determine original destination: %v (#%d)", err, count)
			}
		}
		_ = c.Close()
		return
	}
	serveConn(c, orig)
}

// serveConn runs the MTProto-over-WSS pipeline for an established client
// socket with a known original destination (transparent redirect).
// acceptPause decides how an accept loop reacts to Accept() returning an
// error. A closed listener (-1) means the loop must stop; a transient failure
// such as EMFILE/ENFILE returns immediately and would otherwise busy-spin the
// CPU, so the loop pauses briefly before retrying; anything else retries at
// once (0).
func acceptPause(err error) time.Duration {
	if err == nil {
		return 0
	}
	if errors.Is(err, net.ErrClosed) {
		return -1
	}
	return 50 * time.Millisecond
}

var (
	lastAcceptWarnNs      atomic.Int64
	lastFDPressureCheckNs atomic.Int64
)

func shouldWarnFDPressure(open, limit uint64) bool {
	if limit == 0 || limit == ^uint64(0) {
		return false
	}
	return open >= limit-limit/10
}

func noteAcceptedConn() {
	if shouldLogThrottled(&lastFDPressureCheckNs, time.Now(), 30*time.Second) {
		warnFDPressure()
	}
}

// shouldLogThrottled updates lastNs atomically using now and reports whether
// interval has elapsed since the previous emitted log.
func shouldLogThrottled(lastNs *atomic.Int64, now time.Time, interval time.Duration) bool {
	nowNs := now.UnixNano()
	prev := lastNs.Load()
	if prev != 0 && time.Duration(nowNs-prev) < interval {
		return false
	}
	return lastNs.CompareAndSwap(prev, nowNs)
}

func isFDLimitError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "too many open files")
}

func handleAcceptError(err error, proto string) bool {
	pause := acceptPause(err)
	if pause < 0 {
		return true
	}
	if pause > 0 {
		fdLimit := isFDLimitError(err)
		discarded := 0
		if fdLimit {
			discarded = globalWsPool.DiscardIdle()
			resetH2IdleConnections()
		}
		if shouldLogThrottled(&lastAcceptWarnNs, time.Now(), 30*time.Second) {
			if fdLimit {
				logf("accept (%s): open file descriptor limit reached (%v); evicted %d idle pool sockets, throttling every %s", proto, err, discarded, pause)
			} else {
				logf("accept (%s): %v; retrying in %s", proto, err, pause)
			}
		}
		time.Sleep(pause)
	}
	return false
}

var clientWatchBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// watchedClientConn performs a single read-ahead on the client socket while an
// upstream dial race is in flight so an immediate client EOF/RST cancels the
// dial context without spawning a permanent concurrent reader.
type watchedClientConn struct {
	net.Conn
	bufMu          sync.Mutex
	bufPtr         *[]byte
	pending        []byte
	err            error
	done           chan struct{}
	cancel         context.CancelFunc
	releaseBufOnce sync.Once
	closeOnce      sync.Once
	closeErr       error
}

func (w *watchedClientConn) releaseBuf() {
	w.releaseBufOnce.Do(func() {
		if w.bufPtr != nil {
			w.pending = nil
			clientWatchBufPool.Put(w.bufPtr)
			w.bufPtr = nil
		}
	})
}

func watchClientDuringDial(ctx context.Context, c net.Conn) (context.Context, *watchedClientConn) {
	watchCtx, cancel := context.WithCancel(ctx)
	w := &watchedClientConn{
		Conn:   c,
		done:   make(chan struct{}),
		cancel: cancel,
	}
	go func() {
		defer close(w.done)
		bp := clientWatchBufPool.Get().(*[]byte)
		n, err := c.Read(*bp)
		if n > 0 {
			w.bufPtr = bp
			w.pending = (*bp)[:n]
		} else {
			clientWatchBufPool.Put(bp)
		}
		w.err = err
		if n == 0 && err != nil {
			cancel()
		}
	}()
	return watchCtx, w
}

func (w *watchedClientConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	<-w.done
	w.bufMu.Lock()
	if len(w.pending) > 0 {
		n := copy(p, w.pending)
		w.pending = w.pending[n:]
		rem := len(w.pending)
		if rem == 0 {
			w.releaseBuf()
			err := w.err
			w.bufMu.Unlock()
			return n, err
		}
		w.bufMu.Unlock()
		return n, nil
	}
	err := w.err
	w.bufMu.Unlock()
	if err != nil {
		return 0, err
	}
	return w.Conn.Read(p)
}

func (w *watchedClientConn) Close() error {
	w.closeOnce.Do(func() {
		w.cancel()
		w.closeErr = w.Conn.Close()
	})
	<-w.done
	w.bufMu.Lock()
	w.releaseBuf()
	w.bufMu.Unlock()
	return w.closeErr
}

func serveConn(c net.Conn, orig netip.AddrPort) {
	id := atomic.AddInt64(&connSeq, 1)
	atomic.AddInt64(&active, 1)
	defer atomic.AddInt64(&active, -1)
	defer c.Close()
	setConnSockOpts(c)

	// Read the obfuscated MTProto init before selecting the WSS frontend. Its
	// decrypted DC index is signed: negative values identify media-only DC
	// connections. This avoids guessing DC/media from overlapping IP pools.
	init := make([]byte, 64)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := io.ReadFull(c, init)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		if !isNeutralError(err) {
			cls := classifyNonMTProtoStream(init[:n])
			count := atomic.AddInt64(&nonMTProtoCnt, 1)
			if count <= 2 || (count&(count-1) == 0) || (count%1000 == 0) {
				logf("conn #%d %s: failed to read MTProto init (%d bytes, class=%s, %v); refusing WSS tunnel (#%d)", id, orig, n, cls, err, count)
			}
		}
		return
	}
	dc, isMedia, parsed := parseMTProtoDC(init)
	// testDCRouting scopes the WebUI force_test_dc toggle to DCs that actually
	// define a test endpoint (DC1-DC3). DC4/DC5 have none: marking them "test"
	// removed every Cloudflare front and left zero routes (28.10 incident).
	isTestDC := testDCRouting(dc, forceTestDCCached(), dc >= 10000)
	if dc >= 10000 {
		dc -= 10000
	}
	if parsed {
		// If the destination IP is an authoritative known Telegram endpoint,
		// check if parsed DC contradicts it. In direct MTProto connections,
		// bytes 60..62 of init are random CTR keystream padding. If random
		// bytes happen to form a valid DC tag that differs from the target IP's
		// DC, it is random keystream noise and MUST NOT be trusted.
		if dcInitContradictsKnownIP(orig.Addr().String(), dc) {
			logf("conn #%d %s: ignoring random CTR noise in init (parsed DC%d, known DC%d)", id, orig, dc, knownDCMap[orig.Addr().String()])
			parsed = false
		}
	}
	if parsed {
		if !isTestDC {
			learnDC(orig.Addr().String(), dc, isMedia)
		}
	} else {
		if isCDN203IP(orig.Addr()) {
			// Unknown/unparseable transport to a CDN203 address: pass it
			// through verbatim instead of guessing a DC from the IP (the
			// 91.105.192.0/23 aggregate maps to DC2 in dcFor, which would
			// feed non-MTProto garbage into the WSS path).
			handleCDN203(c, orig, init, id)
			return
		}
		// Validate whether init is recognizable MTProto transport. If decryptMTProtoInit
		// fails, newMTProtoPacketFramer will fail inside pipeTCPToWSCount anyway; refusing
		// here avoids dialing a useless WSS connection to Cloudflare.
		if _, _, _, protoErr := decryptMTProtoInit(init); protoErr != nil {
			cls := classifyNonMTProtoStream(init)
			logNonMTProtoRejection(id, orig, cls, protoErr)
			return
		}
		if testDC, ok := knownTestDCMap[orig.Addr().String()]; ok {
			dc = testDC
			isTestDC = true
		} else {
			dc = dcFor(orig.Addr())
		}
		isMedia = mediaForIP(orig.Addr())
		logf("conn #%d %s: DC not recognized in init, fallback by IP -> DC%d (test=%t) media=%t", id, orig, dc, isTestDC, isMedia)
	}
	if cdn203Dispatch(orig, dc) {
		handleCDN203(c, orig, init, id)
		return
	}
	if dc == 203 {
		// DC203 in the init marks a CDN203 media session. A DC203 tag aimed
		// at a destination outside the CDN203 aggregate means the client
		// forged the tag to obtain a raw TCP tunnel to an arbitrary host.
		count := atomic.AddInt64(&nonMTProtoCnt, 1)
		if count <= 2 || (count&(count-1) == 0) || (count%1000 == 0) {
			logf("conn #%d %s: refusing forged CDN203 for non-Telegram dst (#%d)", id, orig, count)
		}
		return
	}
	if dc < 1 || dc > 5 {
		count := atomic.AddInt64(&nonMTProtoCnt, 1)
		if count <= 2 || (count&(count-1) == 0) || (count%1000 == 0) {
			logf("unknown DC for %s (conn %d); refusing direct send (#%d)", orig, id, count)
		}
		return
	}
	recordDCConnection(dc)

	// HTTP/2 Media Multiplexing route
	if isMedia && h2MediaEnabledCached() {
		if tryBridgeH2Media(c, init, id, dc, isTestDC) {
			return
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	clientConn := c
	var ws *wsConn
	if globalWsPool != nil && globalWsPool.size.Load() > 0 {
		ws = globalWsPool.Get(dc, isMedia, isTestDC)
	}
	if ws == nil {
		var watched *watchedClientConn
		ctx, watched = watchClientDuringDial(ctx, c)
		defer watched.Close()
		clientConn = watched

		var err error
		ws, err = dialTelegramWS(ctx, dc, isMedia, isTestDC)
		if err != nil {
			if !isNeutralError(err) {
				atomic.AddInt64(&failCnt, 1)
				logf("DC%d (test=%t) media=%t WSS failed: %v; WSS-only, connection closed", dc, isTestDC, isMedia, err)
				pauseBeforeFailedRouteClose(ctx)
			}
			return
		}
		if globalWsPool != nil && globalWsPool.size.Load() > 0 {
			globalWsPool.ResetBackoff(dc, isMedia, isTestDC)
			globalWsPool.Refill(dc, isMedia, isTestDC)
		}
	}
	atomic.AddInt64(&wsCount, 1)
	defer atomic.AddInt64(&wsCount, -1)
	defer ws.Close()

	rayInfo := ""
	if ws.cfRay != "" {
		rayInfo = fmt.Sprintf(" [CF-Ray: %s PoP: %s]", ws.cfRay, ws.cfPoP)
	}
	testTag := ""
	if isTestDC {
		testTag = " (test)"
	}
	logf("conn #%d %s -> DC%d%s media=%t via WSS (%s)%s", id, orig, dc, testTag, isMedia, ws.host, rayInfo)
	pipeWSTunnel(clientConn, ws, init, id, dc, isMedia, orig.Addr().String(), !parsed)
}

func readDC203DirectTCP() bool         { return readFlag("dc203_direct_tcp", true) }
func writeDC203DirectTCP(v bool) error { return writeFlag("dc203_direct_tcp", v) }

// cdn203Prefix is the CDN203 aggregate from telegramSubnets (91.105.192.0/23).
var cdn203Prefix = netip.MustParsePrefix("91.105.192.0/23")

func isCDN203IP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.Is4() && (cdn203Prefix.Contains(ip) || ip.String() == cdn203IP)
}

// cdn203Dispatch reports whether a connection must take the CDN203 path: the
// client dialed the dedicated CDN203 endpoint, or sent a DC203 init tag while
// aiming at an address inside the CDN203 aggregate. A DC203 tag combined with
// a destination outside the aggregate is a forgery (open-proxy attempt) and
// must be refused by the caller.
func cdn203Dispatch(orig netip.AddrPort, dc int) bool {
	if orig.Addr().String() == cdn203IP {
		return true
	}
	return dc == 203 && isCDN203IP(orig.Addr())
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
	lastAnyCFTCPWin     atomic.Int64 // unix nano of latest successful CF edge TCP connect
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

func recordAnyCFTCPWin() {
	lastAnyCFTCPWin.Store(time.Now().UnixNano())
}

func anyCFTCPWinRecently(window time.Duration) bool {
	ts := lastAnyCFTCPWin.Load()
	return ts > 0 && time.Since(time.Unix(0, ts)) < window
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
	recordAnyCFTCPWin()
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
	lastAnyCFTCPWin.Store(0)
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

func handleCDN203(c net.Conn, orig netip.AddrPort, init []byte, id int64) {
	recordDCConnection(203)

	if !isCDN203IP(orig.Addr()) {
		// Defense in depth: a forged DC203 tag must never turn this function
		// into a raw TCP tunnel to an arbitrary destination (Rule 5: Allowlist stays an allowlist).
		logf("conn #%d %s: refusing forged CDN203 for non-Telegram dst", id, orig)
		return
	}
	// The transparent redirect matches the CDN203 aggregate on destination IP
	// only (no --dport), and SO_ORIGINAL_DST preserves whatever port the local
	// client dialed. Using that port here would turn the allowlist into a raw
	// TCP tunnel to an arbitrary port inside the Telegram range. The service
	// only ever speaks MTProto on 443, so refuse anything else.
	if orig.Port() != 443 {
		logf("conn #%d %s: refusing CDN203 non-443 port %d", id, orig, orig.Port())
		return
	}

	// Level 1: Personal Cloudflare Worker (if configured)
	worker := customCFWorkerCached()
	if worker != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		ws, err := dialCFWorker(ctx, 203, cdn203IP, worker, false)
		cancel()
		if err == nil {
			atomic.AddInt64(&wsCount, 1)
			defer atomic.AddInt64(&wsCount, -1)
			logf("conn #%d %s -> CDN203 via Cloudflare Worker %s", id, orig, worker)
			defer ws.Close()
			pipeWSTunnel(c, ws, init, id, 203, false, orig.Addr().String(), false)
			return
		}
		logf("conn #%d CDN203: Cloudflare Worker %s did not respond: %v; falling back", id, worker, err)
	}

	cfPri := cfPriorityCached()
	directTCP := dc203DirectTCPCached()

	if !directTCP && !cfPri && worker == "" {
		logf("conn #%d CDN203 direct TCP disabled by configuration", id)
		return
	}

	// Always dial the canonical CDN203 endpoint: orig.Addr() is only used for
	// the allowlist check above, never for the outbound address (see the port
	// guard). Keeping one dst also keeps the negative cache stable.
	dst := net.JoinHostPort(cdn203IP, "443")

	// Helper to dial Cloudflare Fronts or Public Workers (WSS fallback)
	dialWSSFallback := func() bool {
		domains := cfDomainsCached()
		if len(domains) > 0 {
			resolver := systemDNSResolver()
			start := int(atomic.AddUint64(&cfFrontSeq, 1) % uint64(len(domains)))
			frontHosts := frontCandidatesForRaceForScope(203, true, domains, start, 2)
			if len(frontHosts) > 0 {
				var candList []dialCandidate
				for _, host := range frontHosts {
					h := host
					candList = append(candList, dialCandidate{
						name: fmt.Sprintf("cf-domain (%s)", h),
						dial: func(ctx context.Context) (*wsConn, error) {
							return dialCFHostForScope(ctx, resolver, h, true)
						},
					})
				}
				raceCtx, raceCancel := context.WithTimeout(context.Background(), 8*time.Second)
				ws, winner, err := raceCandidates(raceCtx, candList, 250*time.Millisecond, 2)
				raceCancel()
				if err == nil {
					atomic.AddInt64(&wsCount, 1)
					defer atomic.AddInt64(&wsCount, -1)
					logf("conn #%d %s -> CDN203 via Cloudflare front %s", id, orig, winner)
					defer ws.Close()
					pipeWSTunnel(c, ws, init, id, 203, true, orig.Addr().String(), false)
					return true
				}
				logf("conn #%d CDN203: Cloudflare fronts did not respond: %v; falling back", id, err)
			}
		}

		if worker == "" {
			for _, pubWorker := range availablePublicWorkers(203) {
				ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				ws, err := dialCFWorker(ctx, 203, cdn203IP, pubWorker, false)
				cancel()
				if err == nil {
					atomic.AddInt64(&wsCount, 1)
					defer atomic.AddInt64(&wsCount, -1)
					logf("conn #%d %s -> CDN203 via public Cloudflare Worker %s", id, orig, pubWorker)
					defer ws.Close()
					pipeWSTunnel(c, ws, init, id, 203, false, orig.Addr().String(), false)
					return true
				}
				logf("conn #%d CDN203: public Cloudflare Worker %s did not respond: %v", id, pubWorker, err)
			}
		}
		return false
	}

	// If CF priority is forced, try WSS first
	if cfPri {
		if dialWSSFallback() {
			return
		}
	}

	// Try dedicated native TCP pass-through if enabled and not blocked recently
	if directTCP && !cdn203BlockedRecently(dst) {
		remote, err := trackedDial(context.Background(), "tcp4", dst, 3*time.Second)
		if err == nil {
			defer remote.Close()
			setConnSockOpts(remote)
			if err := writeFull(remote, init); err == nil {
				atomic.AddInt64(&trafficUpBytes, int64(len(init)))
				logf("conn #%d %s -> CDN203 (%s) via direct TCP pass-through", id, orig, dst)
				pipeTCPToTCP(c, remote, id, 203, func(up, down int64) {
					if down >= directProofBytes {
						cdn203MarkReachable(dst)
					} else if (up > 0 || len(init) > 0) && down < directProofBytes {
						logf("conn #%d CDN203 (%s) direct TCP cut early (%d up, %d down < %d bytes threshold); marking fail", id, dst, up+int64(len(init)), down, directProofBytes)
						atomic.AddInt64(&failCnt, 1)
						cdn203MarkFail(dst)
					}
				})
				return
			}
			logf("conn #%d CDN203 write init failed: %v", id, err)
		}
		if err != nil && !isNeutralError(err) {
			atomic.AddInt64(&failCnt, 1)
			cdn203MarkFail(dst)
		}
	}

	// Direct TCP was blocked, failed, or disabled; fall back to WSS (Cloudflare Fronts & Public Workers)
	if !cfPri {
		if dialWSSFallback() {
			return
		}
	}
}

// startIdleWatchdog closes the connection through onIdle once no bytes have
// moved for the 5-minute idle limit, and stops as soon as the relay tears the
// connection down for any other reason (stopIdle is closed by closeBoth).
// Shared by pipeTCPToTCP and pipeWSTunnel, which previously carried two
// verbatim copies of this goroutine.
func startIdleWatchdog(stopIdle <-chan struct{}, lastActivity *atomic.Int64, onIdle func()) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stopIdle:
			return
		case <-ticker.C:
			if time.Since(time.Unix(0, lastActivity.Load())) > 5*time.Minute {
				onIdle()
				return
			}
		}
	}
}

func pipeTCPToTCP(c, remote net.Conn, id int64, dc int, onFinish func(up, down int64)) {
	setConnSockOpts(c)
	setConnSockOpts(remote)
	var upBytes, downBytes int64
	var once sync.Once
	stopIdle := make(chan struct{})
	closeBoth := func() {
		once.Do(func() {
			close(stopIdle)
			_ = c.Close()
			_ = remote.Close()
		})
	}
	defer closeBoth()

	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())
	go startIdleWatchdog(stopIdle, &lastActivity, func() {
		logf("conn #%d DC%d (raw TCP) closed due to idle timeout (5m)", id, dc)
		closeBoth()
	})

	// halfClose marks one direction finished. For a TCP peer that means
	// shutting down our write side, so the other direction can drain: a client
	// that half-closes after its request still gets the final reply instead of
	// an abrupt close. Peers without half-close support fall back to a full
	// close, and so does a hard error -- those kill the session either way.
	halfClose := func(dst net.Conn) {
		if tc, ok := dst.(*net.TCPConn); ok && tc.CloseWrite() == nil {
			return
		}
		closeBoth()
	}
	directionDone := func(err error, dst net.Conn) {
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			closeBoth()
			return
		}
		halfClose(dst)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		bufPtr := ioBufPool.Get().(*[]byte)
		defer ioBufPool.Put(bufPtr)
		buf := *bufPtr
		for {
			nr, err := c.Read(buf)
			if nr > 0 {
				lastActivity.Store(time.Now().UnixNano())
				if ew := writeFull(remote, buf[:nr]); ew != nil {
					closeBoth()
					return
				}
				atomic.AddInt64(&upBytes, int64(nr))
				atomic.AddInt64(&trafficUpBytes, int64(nr))
			}
			if err != nil {
				directionDone(err, remote)
				return
			}
		}
	}()

	go func() {
		defer wg.Done()
		bufPtr := ioBufPool.Get().(*[]byte)
		defer ioBufPool.Put(bufPtr)
		buf := *bufPtr
		for {
			nr, err := remote.Read(buf)
			if nr > 0 {
				lastActivity.Store(time.Now().UnixNano())
				if ew := writeFull(c, buf[:nr]); ew != nil {
					closeBoth()
					return
				}
				atomic.AddInt64(&downBytes, int64(nr))
				atomic.AddInt64(&trafficDownBytes, int64(nr))
			}
			if err != nil {
				directionDone(err, c)
				return
			}
		}
	}()
	wg.Wait()
	if onFinish != nil {
		onFinish(atomic.LoadInt64(&upBytes), atomic.LoadInt64(&downBytes))
	}
}

var (
	relayStallCloseNs         atomic.Int64
	relayAnswerDueNs          atomic.Int64
	relayGaveUpWithinNs       atomic.Int64
	mediaStallTimeoutNs       atomic.Int64
	frontChatResponseDelayNs  atomic.Int64
	failedRouteCloseDelayNs   atomic.Int64
	silentClientAbortMinAgeNs atomic.Int64
)

func init() {
	relayStallCloseNs.Store(int64(8 * time.Second))
	relayAnswerDueNs.Store(int64(150 * time.Millisecond))
	relayGaveUpWithinNs.Store(int64(300 * time.Millisecond))
	mediaStallTimeoutNs.Store(int64(mediaStallTimeout))
	frontChatResponseDelayNs.Store(int64(15 * time.Second))
	failedRouteCloseDelayNs.Store(int64(500 * time.Millisecond))
	silentClientAbortMinAgeNs.Store(int64(3 * time.Second))
}

func getSilentClientAbortMinAge() time.Duration {
	if ns := silentClientAbortMinAgeNs.Load(); ns > 0 {
		return time.Duration(ns)
	}
	return 3 * time.Second
}

// newMTProtoServerDecryptStream derives the AES-256-CTR decrypt stream for
// server->client payloads from a client 64-byte Obfuscated2 init header.
func newMTProtoServerDecryptStream(init []byte) (cipher.Stream, error) {
	if len(init) < 56 {
		return nil, fmt.Errorf("mtproto init too short: %d", len(init))
	}
	var rev [48]byte
	for i := 0; i < len(rev); i++ {
		rev[i] = init[55-i]
	}
	decBlock, err := aes.NewCipher(rev[:32])
	if err != nil {
		return nil, err
	}
	return cipher.NewCTR(decBlock, rev[32:48]), nil
}

// detectMTProtoTransportError inspects the first downstream payload for -444
// (Invalid DC) or -404 (KEY_NOT_FOUND), supporting both synthetic raw 4-byte
// frames and Obfuscated2-encrypted Abridged/Intermediate/PaddedIntermediate errors.
func detectMTProtoTransportError(payload []byte, proto uint32, decStream cipher.Stream) (int32, bool) {
	if len(payload) < 4 {
		return 0, false
	}
	if len(payload) <= 7 {
		code := int32(binary.LittleEndian.Uint32(payload[:4]))
		if code == -444 || code == -404 {
			return code, true
		}
	}
	if decStream == nil || len(payload) < 5 || len(payload) > 23 {
		return 0, false
	}
	var decBuf [23]byte
	dec := decBuf[:len(payload)]
	decStream.XORKeyStream(dec, payload)
	var rawCode []byte
	switch proto {
	case 0xEFEFEFEF:
		if len(dec) == 5 && (dec[0]&0x7f) == 1 {
			rawCode = dec[1:5]
		}
	case 0xEEEEEEEE:
		if len(dec) == 8 {
			n := binary.LittleEndian.Uint32(dec[:4]) & 0x7fffffff
			if n == 4 {
				rawCode = dec[4:8]
			}
		}
	case 0xDDDDDDDD:
		if len(dec) >= 8 {
			n := binary.LittleEndian.Uint32(dec[:4]) & 0x7fffffff
			pad := int(n) - 4
			if pad >= 0 && pad <= 15 && len(dec) == 4+int(n) {
				rawCode = dec[4:8]
			}
		}
	}
	if len(rawCode) != 4 {
		return 0, false
	}
	code := int32(binary.LittleEndian.Uint32(rawCode))
	if code == -444 || code == -404 {
		return code, true
	}
	return 0, false
}

func formatWSCloseDetail(payload []byte) (uint16, string) {
	if len(payload) < 2 {
		return 0, "ws close (empty)"
	}
	code := binary.BigEndian.Uint16(payload[:2])
	reasonRaw := payload[2:]
	if len(reasonRaw) == 0 {
		return code, fmt.Sprintf("ws close %d", code)
	}
	var b strings.Builder
	for _, r := range string(reasonRaw) {
		if r >= 0x20 && r <= 0x7e {
			b.WriteRune(r)
			if b.Len() >= 80 {
				break
			}
		}
	}
	reason := strings.TrimSpace(b.String())
	if reason == "" {
		return code, fmt.Sprintf("ws close %d", code)
	}
	return code, fmt.Sprintf("ws close %d (%s)", code, reason)
}

func evictCFHostCacheEntry(key, host string) {
	if key == "" || host == "" {
		return
	}
	if cached, ok := cfHostCache.Load(key); ok && cached == host {
		cfHostCache.Delete(key)
	}
}

func getRelayStallClose() time.Duration {
	return time.Duration(relayStallCloseNs.Load())
}

func getRelayAnswerDue() time.Duration {
	return time.Duration(relayAnswerDueNs.Load())
}

func getMediaStallTimeout() time.Duration {
	return time.Duration(mediaStallTimeoutNs.Load())
}

func getRelayGaveUpWithin() time.Duration {
	return time.Duration(relayGaveUpWithinNs.Load())
}

func getFrontChatResponseTimeout() time.Duration {
	return time.Duration(frontChatResponseDelayNs.Load())
}

func getFailedRouteCloseDelay() time.Duration {
	return time.Duration(failedRouteCloseDelayNs.Load())
}

func pauseBeforeFailedRouteClose(ctx context.Context) {
	d := getFailedRouteCloseDelay()
	if d <= 0 || ctx.Err() != nil {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func pipeWSTunnel(c net.Conn, ws *wsConn, init []byte, id int64, dc int, isMedia bool, targetIP string, guessedDC bool) {
	startedAt := time.Now()
	atomic.AddInt64(&trafficUpBytes, int64(len(init)))
	var upBytes int64   // client -> WSS payload bytes observed after the init header
	var downBytes int64 // WSS -> client payload bytes
	initProto, _, _, initErr := decryptMTProtoInit(init)
	var s2cDecStream cipher.Stream
	if initErr == nil {
		s2cDecStream, _ = newMTProtoServerDecryptStream(init)
	}
	var once sync.Once
	var closeStarted atomic.Bool
	stopIdle := make(chan struct{})
	closeBoth := func() {
		closeStarted.Store(true)
		once.Do(func() {
			close(stopIdle)
			_ = c.Close()
			_ = ws.Close()
		})
	}
	defer closeBoth()
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())
	// A WebSocket has no half-close: once one side is done the session ends,
	// so this relay keeps the plain closeBoth semantics.
	go startIdleWatchdog(stopIdle, &lastActivity, func() {
		logf("conn #%d DC%d closed due to idle timeout (5m)", id, dc)
		closeBoth()
	})

	var lastUp atomic.Int64
	var secondUp atomic.Int64
	var upWrites atomic.Int64
	var upSinceDown atomic.Int64
	var lastDown atomic.Int64
	var stallReported atomic.Bool

	var mediaPendingSince atomic.Int64
	var mediaPendingUp atomic.Int64
	var mediaPendingDown atomic.Int64

	startNano := time.Now().UnixNano()
	lastDown.Store(startNano)

	noteUp := func(n int) {
		now := time.Now().UnixNano()
		lastUp.Store(now)
		if isMedia {
			// Start the stall clock only once cumulative pending upload reaches
			// mediaMinPendingUp; small keep-alives/ACKs must not pre-age the window.
			if mediaPendingUp.Add(int64(n)) >= mediaMinPendingUp {
				mediaPendingSince.CompareAndSwap(0, now)
			}
		}
		if upSinceDown.Add(int64(n)) == int64(n) {
			upWrites.Store(0)
		}
		if upWrites.Load() == 1 {
			secondUp.Store(now)
		}
		upWrites.Add(1)
	}

	noteDown := func() {
		lastDown.Store(time.Now().UnixNano())
		upSinceDown.Store(0)
		upWrites.Store(0)
		// Any server frame while no >=1KB media burst is pending confirms the socket
		// is alive and resets small uplink byte accumulation.
		if isMedia && mediaPendingSince.Load() == 0 {
			mediaPendingUp.Store(0)
			mediaPendingDown.Store(0)
		}
	}

	stallClose := getRelayStallClose()
	answerDue := getRelayAnswerDue()
	gaveUpWithin := getRelayGaveUpWithin()

	stalled := func() bool {
		if ws == nil || !ws.isWorker || isMedia {
			return false
		}
		if upSinceDown.Load() == 0 || upWrites.Load() < 2 {
			return false
		}
		now := time.Now()
		return now.Sub(time.Unix(0, secondUp.Load())) >= stallClose &&
			now.Sub(time.Unix(0, lastUp.Load())) >= answerDue
	}

	gaveUp := func() bool {
		if ws == nil || !ws.isWorker || isMedia {
			return false
		}
		if upSinceDown.Load() == 0 {
			return false
		}
		now := time.Now()
		return now.Sub(time.Unix(0, lastDown.Load())) >= stallClose &&
			now.Sub(time.Unix(0, lastUp.Load())) <= gaveUpWithin
	}

	reportStall := func() {
		if !stallReported.Swap(true) {
			if ws != nil && ws.isWorker {
				recordWorkerStall(ws.host, dc)
			}
		}
	}

	if !isMedia {
		if ws != nil && ws.isWorker {
			go func() {
				tick := stallClose / 8
				if tick > time.Second {
					tick = time.Second
				}
				if tick < 10*time.Millisecond {
					tick = 10 * time.Millisecond
				}
				ticker := time.NewTicker(tick)
				defer ticker.Stop()
				for {
					select {
					case <-stopIdle:
						return
					case <-ticker.C:
						if stalled() {
							logf("conn #%d DC%d: %s silent for >%v with %d B awaiting answer; cutting stalled relay",
								id, dc, ws.host, stallClose, upSinceDown.Load())
							reportStall()
							closeBoth()
							return
						}
					}
				}
			}()
		} else if frontDur := getFrontChatResponseTimeout(); frontDur > 0 {
			go func() {
				tick := frontDur / 8
				if tick > time.Second {
					tick = time.Second
				}
				if tick < 10*time.Millisecond {
					tick = 10 * time.Millisecond
				}
				ticker := time.NewTicker(tick)
				defer ticker.Stop()
				for {
					select {
					case <-stopIdle:
						return
					case <-ticker.C:
						pending := upSinceDown.Load()
						sentAt := lastUp.Load()
						if pending > 0 && sentAt > 0 && time.Since(time.Unix(0, sentAt)) >= frontDur && upSinceDown.Load() > 0 {
							host := ""
							if ws != nil {
								host = ws.host
							}
							logf("conn #%d DC%d: front %s silent for >%v with %d B awaiting answer; cutting stalled relay",
								id, dc, host, frontDur, pending)
							if host != "" {
								noteDomainFailureForScope(host, false)
							}
							closeBoth()
							return
						}
					}
				}
			}()
		}
	}

	if isMedia {
		go func() {
			stallDur := getMediaStallTimeout()
			if stallDur <= 0 {
				stallDur = mediaStallTimeout
			}
			tick := stallDur / 4
			if tick > time.Second {
				tick = time.Second
			}
			if tick < 10*time.Millisecond {
				tick = 10 * time.Millisecond
			}
			ticker := time.NewTicker(tick)
			defer ticker.Stop()
			for {
				select {
				case <-stopIdle:
					return
				case <-ticker.C:
					since := mediaPendingSince.Load()
					if since > 0 &&
						mediaPendingUp.Load() >= mediaMinPendingUp &&
						mediaPendingDown.Load() < mediaMinMeaningfulDown &&
						time.Since(time.Unix(0, since)) >= stallDur {
						host := ""
						if ws != nil {
							host = ws.host
						}
						logf("conn #%d DC%d media relay stalled on %s (>%v with %d B sent, <4KB received); cutting stalled relay",
							id, dc, host, stallDur, mediaPendingUp.Load())
						strikes, blockedFor := globalMediaCircuitBreaker.RecordStall(dc)
						if host != "" {
							parkFront(host, blockedFor, fmt.Sprintf("media relay stall strike %d", strikes), nil)
							noteDomainFailureForScope(host, true)
						}
						closeBoth()
						return
					}
				}
			}
		}()
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := pipeTCPToWSCount(c, ws, init, &upBytes, &lastActivity, noteUp); err != nil && !isNeutralError(err) {
			logf("conn #%d DC%d client->WSS error: %T: %v (up=%d down=%d)", id, dc, err, err, atomic.LoadInt64(&upBytes), atomic.LoadInt64(&downBytes))
		}
		relayClosedFirst := closeStarted.Load()
		if gaveUp() {
			logf("conn #%d DC%d: client gave up waiting for %s after >8s; recording stall", id, dc, ws.host)
			reportStall()
		} else if !relayClosedFirst && ws != nil && atomic.LoadInt64(&downBytes) == 0 && upSinceDown.Load() > 0 {
			age := time.Since(startedAt)
			if age >= getSilentClientAbortMinAge() {
				up := atomic.LoadInt64(&upBytes)
				logf("conn #%d DC%d (media=%t) closed by client without upstream reply after %s (host=%s up=%d)", id, dc, isMedia, age.Round(time.Millisecond), ws.host, up)
				if ws.isWorker {
					if isMedia {
						reportStall()
					}
				} else if ws.host != "" {
					noteEarlyRemoteClose(routeKey(dc, isMedia), ws.host, io.EOF, age, up, 0)
					noteDomainFailureForScope(ws.host, isMedia)
					evictCFHostCacheEntry(routeKey(dc, isMedia), ws.host)
				}
			}
		}
		closeBoth()
	}()
	go func() {
		defer wg.Done()
		var lastWriteDeadline time.Time
		var frontProofRecorded bool
		for {
			_ = ws.conn.SetReadDeadline(time.Now().Add(10 * time.Minute))
			op, payload, bufPtr, readErr := ws.readFrame()
			if readErr != nil {
				if !strings.Contains(readErr.Error(), "use of closed network connection") {
					noteEarlyRemoteClose(routeKey(dc, isMedia), ws.host, readErr, time.Since(startedAt), atomic.LoadInt64(&upBytes), atomic.LoadInt64(&downBytes))
					logf("conn #%d DC%d WSS->client error: %T: %v (up=%d down=%d)", id, dc, readErr, readErr, atomic.LoadInt64(&upBytes), atomic.LoadInt64(&downBytes))
				}
				releaseFrame(bufPtr)
				break
			}
			lastActivity.Store(time.Now().UnixNano())
			switch op {
			case 2:
				if len(payload) > 0 {
					// Intercept 4-byte MTProto transport error from DC (e.g. -444 Invalid DC),
					// including obfuscated2-encrypted first frames.
					if atomic.LoadInt64(&downBytes) == 0 {
						code, matched := detectMTProtoTransportError(payload, initProto, s2cDecStream)
						s2cDecStream = nil
						if matched && code == -444 {
							logf("conn #%d DC%d: upstream returned -444 (Invalid DC); suppressing from client", id, dc)
							if guessedDC && targetIP != "" {
								if alt := siblingDC(dc); alt != 0 {
									learnDC(targetIP, alt, isMedia)
									logf("conn #%d %s: remapped to sibling DC%d (was DC%d) after -444", id, targetIP, alt, dc)
								}
							}
							releaseFrame(bufPtr)
							closeBoth()
							return
						}
						if matched && code == -404 {
							logf("conn #%d DC%d: upstream returned -404 (KEY_NOT_FOUND); suppressing from client to preserve session key", id, dc)
							releaseFrame(bufPtr)
							closeBoth()
							return
						}
					}
					noteDown()
					if isMedia {
						down := mediaPendingDown.Add(int64(len(payload)))
						if down >= mediaMinMeaningfulDown {
							mediaPendingSince.Store(0)
							mediaPendingUp.Store(0)
							mediaPendingDown.Store(0)
							globalMediaCircuitBreaker.RecordResponsive(dc)
						}
					}
					now := time.Now()
					if now.Sub(lastWriteDeadline) > 5*time.Second {
						_ = c.SetWriteDeadline(now.Add(30 * time.Second))
						lastWriteDeadline = now
					}
					if readErr = writeFull(c, payload); readErr != nil {
						releaseFrame(bufPtr)
						logf("conn #%d DC%d write WSS->client finished: %v (up=%d down=%d)", id, dc, readErr, atomic.LoadInt64(&upBytes), atomic.LoadInt64(&downBytes))
						closeBoth()
						return
					}
					atomic.AddInt64(&downBytes, int64(len(payload)))
					atomic.AddInt64(&trafficDownBytes, int64(len(payload)))
					if !frontProofRecorded && ws != nil && !ws.isWorker && isCFFrontHost(ws.host) {
						proofThreshold := int64(32)
						if isMedia {
							proofThreshold = directProofBytes
						}
						if atomic.LoadInt64(&downBytes) >= proofThreshold {
							frontProofRecorded = true
							noteDomainSuccessForScope(ws.host, isMedia, 0)
						}
					}
				}
				releaseFrame(bufPtr)
			case 9:
				_ = ws.writeFrame(10, payload)
				releaseFrame(bufPtr)
			case 8:
				wsCode, detail := formatWSCloseDetail(payload)
				releaseFrame(bufPtr)
				up := atomic.LoadInt64(&upBytes)
				down := atomic.LoadInt64(&downBytes)
				age := time.Since(startedAt)
				if down == 0 || (wsCode != 0 && wsCode != 1000 && wsCode != 1001) {
					logf("conn #%d DC%d WSS closed by %s: %s (age=%s up=%d down=%d)", id, dc, ws.host, detail, age.Round(time.Millisecond), up, down)
				}
				noteEarlyRemoteClose(routeKey(dc, isMedia), ws.host, fmt.Errorf("%s", detail), age, up, down)
				if down == 0 && upSinceDown.Load() > 0 && ws.host != "" {
					if ws.isWorker {
						reportStall()
					} else {
						noteDomainFailureForScope(ws.host, isMedia)
						evictCFHostCacheEntry(routeKey(dc, isMedia), ws.host)
					}
				} else if ws.host != "" && !ws.isWorker && age <= 45*time.Second && down <= 64 && wsCode >= 1002 && wsCode != 1005 {
					noteDomainFailureForScope(ws.host, isMedia)
				}
				closeBoth()
				return
			case 10:
				releaseFrame(bufPtr)
			default:
				releaseFrame(bufPtr)
				logf("DC%d unknown WebSocket opcode: %d", dc, op)
			}
		}
		closeBoth()
	}()
	wg.Wait()
}

// classifyNonMTProtoStream classifies non-MTProto incoming traffic (such as HTTP probes,
// TLS records, or zeroed scans) without logging raw payloads or secrets.
func classifyNonMTProtoStream(b []byte) string {
	if len(b) == 0 {
		return "zero_bytes"
	}
	allZero := true
	for _, v := range b {
		if v != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return "zero_bytes"
	}
	// Plain HTTP methods and HTTP/2 connection preface
	httpPrefixes := []string{"GET ", "POST ", "HEAD ", "OPTIONS ", "PUT ", "DELETE ", "CONNECT ", "PRI * HTTP/2.0"}
	for _, prefix := range httpPrefixes {
		if len(b) >= len(prefix) && string(b[:len(prefix)]) == prefix {
			return "plain_http"
		}
	}
	// TLS records (0x14 CCS, 0x15 Alert, 0x16 Handshake, 0x17 AppData) with TLS version major 0x03
	if len(b) >= 2 && b[1] == 0x03 {
		switch b[0] {
		case 0x16: // Handshake
			if len(b) >= 6 && b[5] == 0x01 {
				return "tls_client_hello"
			}
			return "tls_record"
		case 0x14, 0x15, 0x17:
			return "tls_record"
		}
	}
	return "unrecognized_binary"
}

func logNonMTProtoRejection(id int64, orig netip.AddrPort, cls string, err error) {
	count := atomic.AddInt64(&nonMTProtoCnt, 1)
	if count <= 2 || (count&(count-1) == 0) || (count%1000 == 0) {
		logf("conn #%d %s: transparent non-MTProto stream (class=%s, %v); refusing WSS tunnel (#%d)", id, orig, cls, err, count)
	}
}

// decryptMTProtoInit decrypts the obfuscated MTProto init header's control
// tail and returns the transport tag plus a CTR stream positioned exactly at
// payload offset 64. Obfuscated2 keeps bytes 0:56 as key/IV material: the
// keystream is advanced over those 56 bytes before decrypting the encrypted
// 8-byte tail at offset 56; payload decryption starts at offset 64. The
// original encrypted bytes must still be forwarded verbatim to the relay —
// this stream is for inspection and parallel framing only.
func decryptMTProtoInit(init []byte) (proto uint32, plainTail [8]byte, stream cipher.Stream, err error) {
	if len(init) != 64 {
		return 0, plainTail, nil, fmt.Errorf("MTProto init length %d, want 64", len(init))
	}
	block, err := aes.NewCipher(init[8:40])
	if err != nil {
		return 0, plainTail, nil, err
	}
	// Normal direct MTProto obfuscation uses an empty secret: the IV is part
	// of the init itself. Copy it so the stream cannot alias the caller's slice.
	stream = cipher.NewCTR(block, append([]byte(nil), init[40:56]...))
	var zero56 [56]byte
	stream.XORKeyStream(zero56[:], zero56[:])
	stream.XORKeyStream(plainTail[:], init[56:64])
	proto = binary.LittleEndian.Uint32(plainTail[0:4])
	if proto != 0xEFEFEFEF && proto != 0xEEEEEEEE && proto != 0xDDDDDDDD {
		return 0, plainTail, nil, fmt.Errorf("unsupported MTProto transport tag %#x", proto)
	}
	return proto, plainTail, stream, nil
}

func parseMTProtoDC(init []byte) (dc int, isMedia bool, ok bool) {
	_, plainTail, _, err := decryptMTProtoInit(init)
	if err != nil {
		return 0, false, false
	}
	idx := int(int16(binary.LittleEndian.Uint16(plainTail[4:6])))
	if idx == 0 {
		return 0, false, false
	}
	isMedia = idx < 0
	if idx < 0 {
		idx = -idx
	}
	if idx == 203 {
		return 203, isMedia, true
	}
	if (idx >= 1 && idx <= 5) || (idx >= 10001 && idx <= 10005) {
		return idx, isMedia, true
	}
	return 0, false, false
}

func mediaForIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is4() {
		return false
	}
	// Bootstrap list of media endpoints observed in Telegram client/proxy
	// tables: lookupLearnedDC below is empty until the first learned session,
	// so this list cannot be dropped. Authoritative static classification
	// takes precedence over the learned cache; do NOT extend it by hand when
	// an endpoint can be learned instead. Match via [4]byte array for zero heap allocations.
	b := ip.As4()
	switch b {
	case [4]byte{149, 154, 175, 52},
		[4]byte{149, 154, 175, 211},
		[4]byte{149, 154, 167, 151},
		[4]byte{149, 154, 167, 222},
		[4]byte{149, 154, 167, 223},
		[4]byte{149, 154, 162, 123},
		[4]byte{149, 154, 167, 35},
		[4]byte{149, 154, 175, 102},
		[4]byte{149, 154, 164, 250},
		[4]byte{149, 154, 166, 120},
		[4]byte{149, 154, 166, 121},
		[4]byte{149, 154, 167, 118},
		[4]byte{149, 154, 165, 111},
		[4]byte{149, 154, 165, 136},
		[4]byte{149, 154, 171, 255},
		[4]byte{91, 108, 56, 102},
		[4]byte{91, 108, 56, 128},
		[4]byte{91, 108, 56, 151}:
		return true
	}
	if _, isMedia, ok := lookupLearnedDC(ip.String()); ok {
		return isMedia
	}
	return false
}

type wsConn struct {
	conn       net.Conn
	host       string
	cfRay      string
	cfPoP      string
	r          *bufio.Reader
	mu         sync.Mutex
	fragOpcode byte
	fragData   []byte
	isWorker   bool
}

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
// additively appends PEM certificates found in extraDirs without replacing it.
func buildRootCertPool(extraDirs []string) (*x509.CertPool, int) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	added := 0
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
			if err == nil && len(data) > 0 && pool.AppendCertsFromPEM(data) {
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
		pool, added := buildRootCertPool(defaultAndroidCADirs)
		if added > 0 {
			logf("tls: successfully loaded %d Android system CA certificates", added)
		}
		systemRootCAs = pool
	})
	return systemRootCAs
}

var (
	dnsCacheMu      sync.RWMutex
	dnsCacheServers []string
	dnsCacheAt      time.Time
)

// androidDNSServers finds resolver addresses exposed by Android's netd.
// Caches discovered resolvers for 45 seconds to avoid repeatedly spawning getprop processes.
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

	// Discovery runs without holding dnsCacheMu: it spawns several getprop
	// subprocesses and reads /etc/resolv.conf, and holding the write lock here
	// stalled every systemDNSResolver lookup for seconds. A rare duplicate
	// discovery is harmless — both runs produce the same resolver list.
	out := discoverAndroidDNSServers()

	dnsCacheMu.Lock()
	dnsCacheServers = out
	dnsCacheAt = time.Now()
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

func wsHostsForDC(dc int, isMedia bool) []string {
	if dc < 1 || dc > 5 {
		return nil
	}
	primary := fmt.Sprintf("kws%d.web.telegram.org", dc)
	alternate := fmt.Sprintf("kws%d-1.web.telegram.org", dc)
	if isMedia {
		return []string{alternate, primary}
	}
	return []string{primary, alternate}
}

// cdn203IP is the CDN203 endpoint, shared by the worker ?dst= target and the
// native TCP pass-through.
const cdn203IP = "91.105.192.100"

// dcSpec is the single source of truth for per-DC endpoint tables: the
// preferred ingress IP, the direct-dial candidate list, the Cloudflare Worker
// ?dst= target and the test-DC endpoint (empty when Telegram defines none).
type dcSpec struct {
	ingress    string
	candidates []string
	workerDst  string
	testIP     string
}

var dcSpecs = map[int]dcSpec{
	1: {
		ingress:    "149.154.175.50",
		candidates: []string{"149.154.175.50", "149.154.175.51", "149.154.175.53", "149.154.175.54", "149.154.175.55", "149.154.174.100"},
		workerDst:  "149.154.175.50",
		testIP:     "149.154.175.10",
	},
	2: {
		ingress:    "149.154.167.220",
		candidates: []string{"149.154.167.220", "149.154.167.99", "149.154.167.51", "149.154.167.50", "149.154.167.41", "149.154.167.35", "149.154.167.36"},
		workerDst:  "149.154.167.51",
		testIP:     "149.154.167.40",
	},
	3: {
		ingress:    "",
		candidates: []string{"149.154.175.100", "149.154.175.101", "149.154.174.100"},
		workerDst:  "149.154.175.100",
		testIP:     "149.154.175.117",
	},
	4: {
		ingress:    "149.154.167.220",
		candidates: []string{"149.154.167.220", "149.154.167.99", "149.154.167.91", "149.154.167.92"},
		workerDst:  "149.154.167.91",
	},
	5: {
		ingress:    "",
		candidates: []string{"91.108.56.100", "91.108.56.101", "91.108.56.116", "91.108.56.126", "91.108.56.198", "149.154.171.5", "149.154.170.100"},
		workerDst:  "149.154.171.5",
	},
	203: {
		ingress:    cdn203IP,
		candidates: []string{cdn203IP},
		workerDst:  cdn203IP,
	},
}

func preferredIngressForDC(dc int) string {
	if overrides := dcOverridesCached(); len(overrides) > 0 {
		if ip, ok := overrides[dc]; ok && ip != "" {
			return ip
		}
	}
	return dcSpecs[dc].ingress
}

func candidateIngressesForDC(dc int) []string {
	if overrides := dcOverridesCached(); len(overrides) > 0 {
		if ip, ok := overrides[dc]; ok && ip != "" {
			return []string{ip}
		}
	}
	return dcSpecs[dc].candidates
}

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

func nextPublicWorker() string {
	if len(publicTunnelWorkers) == 0 {
		return ""
	}
	idx := int(publicWorkerSeq.Add(1) % uint64(len(publicTunnelWorkers)))
	return publicTunnelWorkers[idx]
}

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

func cfDomains() []string {
	var list []string
	if b, err := os.ReadFile(path("cf-domains")); err == nil {
		input := strings.Split(string(b), "\n")
		seen := map[string]bool{}
		for _, raw := range input {
			d := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(raw, ".")))
			if d == "" || strings.HasPrefix(d, "#") || !domainPattern.MatchString(d) || d == "web.telegram.org" || strings.HasSuffix(d, ".web.telegram.org") || seen[d] {
				continue
			}
			seen[d] = true
			list = append(list, d)
		}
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

func routeKey(dc int, isMedia bool) string {
	if isMedia {
		return fmt.Sprintf("%d:m", dc)
	}
	return fmt.Sprintf("%d", dc)
}

// mtprotoPacketFramer converts the encrypted TCP byte stream into WebSocket
// messages aligned to individual MTProto transport packets. Telegram's WSS
// relay silently discards bytes after the first packet in a frame, so forwarding
// arbitrary TCP Read() chunks as frames is not safe.
type mtprotoPacketFramer struct {
	proto        uint32
	stream       cipher.Stream
	raw          []byte
	plain        []byte
	rawStorage   []byte
	plainStorage []byte
	initial      []byte
	headerSent   bool
}

func newMTProtoPacketFramer(initial []byte) (*mtprotoPacketFramer, error) {
	proto, _, stream, err := decryptMTProtoInit(initial)
	if err != nil {
		return nil, err
	}
	rawBuf := make([]byte, 0, 64*1024)
	plainBuf := make([]byte, 0, 64*1024)
	return &mtprotoPacketFramer{
		proto:        proto,
		stream:       stream,
		raw:          rawBuf,
		plain:        plainBuf,
		rawStorage:   rawBuf,
		plainStorage: plainBuf,
		initial:      append([]byte(nil), initial...),
	}, nil
}

// nextPacketSize returns total encrypted packet length (including transport
// length prefix). The prefix is decrypted only in a parallel inspection buffer;
// the exact original encrypted bytes are forwarded unchanged.
func (f *mtprotoPacketFramer) nextPacketSize() (int, bool, error) {
	switch f.proto {
	case 0xEFEFEFEF: // abridged: length in 4-byte words; high bit requests Quick ACK
		if len(f.plain) < 1 {
			return 0, false, nil
		}
		marker := f.plain[0]
		prefix, words := 1, uint32(marker&0x7f)
		// Abridged transport uses 0x7f for an ordinary extended length and
		// 0xff for the same 3-byte length with Quick ACK requested. For short
		// packets, bit 7 is the Quick ACK flag, not an invalid length marker.
		if marker == 0x7f || marker == 0xff {
			if len(f.plain) < 4 {
				return 0, false, nil
			}
			prefix = 4
			words = uint32(f.plain[1]) | uint32(f.plain[2])<<8 | uint32(f.plain[3])<<16
		}
		if words == 0 {
			return 0, false, fmt.Errorf("zero-length abridged packet")
		}
		if uint64(words)*4+uint64(prefix) > maxWSFrame {
			return 0, false, fmt.Errorf("abridged packet exceeds limit")
		}
		total := prefix + int(words)*4
		return total, len(f.plain) >= total, nil
	case 0xEEEEEEEE, 0xDDDDDDDD: // intermediate / padded intermediate
		if len(f.plain) < 4 {
			return 0, false, nil
		}
		// High bit marks Quick ACK in Intermediate/PaddedIntermediate; strip it when
		// measuring frame size while leaving encrypted wire bytes intact.
		n := binary.LittleEndian.Uint32(f.plain[:4]) & 0x7fffffff
		if n == 0 {
			return 0, false, fmt.Errorf("zero-length intermediate packet")
		}
		if uint64(n)+4 > maxWSFrame {
			return 0, false, fmt.Errorf("intermediate packet exceeds limit")
		}
		total := 4 + int(n)
		return total, len(f.plain) >= total, nil
	}
	return 0, false, fmt.Errorf("unsupported MTProto transport tag %#x", f.proto)
}

// shrinkBuffers releases oversized framer buffers once the residual data is
// small, so one large media packet does not pin megabytes for the lifetime of
// the connection.
func shrinkSliceWithBacking(s, backing []byte) []byte {
	if len(s) == 0 {
		if backing != nil {
			return backing[:0]
		}
		if cap(s) > 128*1024 {
			return nil
		}
		if s != nil {
			return s[:0]
		}
		return s
	}
	if cap(s) > 128*1024 && len(s) < 32*1024 {
		if backing != nil && len(s) <= cap(backing) {
			dst := backing[:len(s)]
			copy(dst, s)
			return dst
		}
		dst := make([]byte, len(s), 64*1024)
		copy(dst, s)
		return dst
	}
	return s
}

func (f *mtprotoPacketFramer) shrinkBuffers() {
	f.raw = shrinkSliceWithBacking(f.raw, f.rawStorage)
	f.plain = shrinkSliceWithBacking(f.plain, f.plainStorage)
}

// popPackets drains every complete packet currently buffered and advances the
// framer past them. It returns, per packet, both the original encrypted frame
// (with the transport length prefix, forwarded verbatim by the WSS relay) and
// the decrypted packet (same prefix, POSTed by the H2 bridge). Consumers that
// only feed the decrypted side -- the H2 bridge -- leave raw empty and get nil
// frames. This is the single framing loop shared by both transports, which
// previously carried two divergent copies.
func (f *mtprotoPacketFramer) popPackets() (frames, packets [][]byte, err error) {
	for {
		n, ready, err := f.nextPacketSize()
		if err != nil {
			return frames, packets, err
		}
		if !ready {
			return frames, packets, nil
		}
		if len(f.raw) >= n {
			frames = append(frames, f.raw[:n])
		} else {
			frames = append(frames, nil)
		}
		packets = append(packets, f.plain[:n])
		f.raw = f.raw[min(n, len(f.raw)):]
		f.plain = f.plain[n:]
		f.shrinkBuffers()
	}
}

func (f *mtprotoPacketFramer) feed(encrypted []byte, ws *wsConn) error {
	if len(encrypted) == 0 {
		return nil
	}
	prevPlain := len(f.plain)
	f.plain = append(f.plain, encrypted...)
	f.stream.XORKeyStream(f.plain[prevPlain:], encrypted)
	f.raw = append(f.raw, encrypted...)
	frames, _, err := f.popPackets()
	if err != nil {
		return err
	}
	for _, frame := range frames {
		if !f.headerSent {
			payload := make([]byte, 0, len(f.initial)+len(frame))
			payload = append(payload, f.initial...)
			payload = append(payload, frame...)
			if err := ws.writeFrame(2, payload); err != nil {
				return err
			}
			f.headerSent = true
			f.initial = nil
		} else if err := ws.writeFrame(2, frame); err != nil {
			return err
		}
	}
	if len(f.raw) == 0 && f.rawStorage != nil {
		f.raw = f.rawStorage[:0]
	}
	if len(f.plain) == 0 && f.plainStorage != nil {
		f.plain = f.plainStorage[:0]
	}
	return nil
}

func pipeTCPToWSCount(src net.Conn, ws *wsConn, initial []byte, counter *int64, activity *atomic.Int64, onWrite ...func(n int)) error {
	framer, err := newMTProtoPacketFramer(initial)
	if err != nil {
		return err
	}
	bufPtr := ioBufPool.Get().(*[]byte)
	defer ioBufPool.Put(bufPtr)
	buf := *bufPtr
	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			if activity != nil {
				activity.Store(time.Now().UnixNano())
			}
			if counter != nil {
				atomic.AddInt64(counter, int64(n))
			}
			atomic.AddInt64(&trafficUpBytes, int64(n))
			if len(onWrite) > 0 && onWrite[0] != nil {
				onWrite[0](n)
			}
			if err := framer.feed(buf[:n], ws); err != nil {
				return err
			}
		}
		if readErr != nil {
			return readErr
		}
	}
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

// clearRouteHealth resets the failure history after a successful dial so a
// single later timeout cannot inherit a fully grown 30-minute backoff.
func clearRouteHealth(host string) {
	if host == "" {
		return
	}
	routeHealthMu.Lock()
	delete(routeHealth, host)
	routeHealthMu.Unlock()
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
	now := time.Now()
	parkJittered := jitterDuration(park, 0.10)
	routeHealthMu.Lock()
	state := routeHealth[host]
	if until := now.Add(parkJittered); until.After(state.until) {
		state.until = until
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
	parkFront(host, frontTimeoutPark, "front unreachable", err)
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

func extractBaseDomain(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return ""
	}
	if strings.HasPrefix(host, "kws") {
		if idx := strings.IndexByte(host, '.'); idx > 0 && idx+1 < len(host) {
			return host[idx+1:]
		}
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

func domainHealthRankForScope(domain string, isMedia bool, now time.Time) (tier int, ewmaRTT time.Duration) {
	domain = extractBaseDomain(domain)
	domainHealthMu.RLock()
	entry, ok := domainHealth[domain]
	domainHealthMu.RUnlock()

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
	hosts := make([]string, 0, max)
	seen := map[string]bool{}

	// If a preferred affinity domain exists in the active domain pool for this DC,
	// try it first when healthy in this scope.
	if pref := getDCDomainAffinity(dc); pref != "" {
		for _, d := range domains {
			if d == pref {
				tier, _ := domainHealthRankForScope(pref, isMedia, now)
				host := frontHost(dc, pref)
				if tier <= 1 && !routeCoolingDown(host) {
					hosts = append(hosts, host)
					seen[pref] = true
				}
				break
			}
		}
	}

	type tierAItem struct {
		host   string
		rtt    time.Duration
		rotIdx int
	}
	var tierA []tierAItem
	var tierB []string
	var tierC []string

	for i := 0; i < len(domains); i++ {
		domain := domains[(start+i)%len(domains)]
		if seen[domain] {
			continue
		}
		seen[domain] = true
		host := frontHost(dc, domain)
		if routeCoolingDown(host) {
			continue
		}
		tier, rtt := domainHealthRankForScope(domain, isMedia, now)
		switch tier {
		case 0:
			tierA = append(tierA, tierAItem{host: host, rtt: rtt, rotIdx: i})
		case 1:
			tierB = append(tierB, host)
		default:
			tierC = append(tierC, host)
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
		if cfBalanceCached() {
			rot := start % len(tierA)
			tierA = append(tierA[rot:], tierA[:rot]...)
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
		for _, h := range tierB {
			if len(hosts) >= max {
				break
			}
			hosts = append(hosts, h)
		}
		for ; takenA < len(tierA) && len(hosts) < max; takenA++ {
			hosts = append(hosts, tierA[takenA].host)
		}
	} else {
		for _, h := range tierB {
			if len(hosts) >= max {
				break
			}
			hosts = append(hosts, h)
		}
	}

	for _, h := range tierC {
		if len(hosts) >= max {
			break
		}
		hosts = append(hosts, h)
	}

	// When every front is parked, still return one candidate preferring lowest
	// tier and fastest RTT rather than collapsing to direct-only dials.
	if len(hosts) == 0 {
		bestHost := frontHost(dc, domains[start%len(domains)])
		bestTier := 3
		bestRTT := time.Duration(0)
		for i := 0; i < len(domains); i++ {
			d := domains[(start+i)%len(domains)]
			tier, rtt := domainHealthRankForScope(d, isMedia, now)
			if tier < bestTier || (tier == bestTier && rtt > 0 && (bestRTT == 0 || rtt < bestRTT)) {
				bestTier = tier
				bestRTT = rtt
				bestHost = frontHost(dc, d)
			}
		}
		hosts = append(hosts, bestHost)
	}
	return hosts
}

// frontHost is the single source of the Cloudflare front naming scheme, shared
// by candidate building and by the parked-front check.
func frontHost(dc int, domain string) string {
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
	var seen bool
	if pref := preferredIngressForDC(dc); pref != "" {
		seen = true
		if !directDialBlockedRecently(pref) {
			return false
		}
	}
	for _, cip := range candidateIngressesForDC(dc) {
		if cip == "" {
			continue
		}
		seen = true
		if !directDialBlockedRecently(cip) {
			return false
		}
	}
	return seen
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

// resetTransientStateOnWake clears idle sockets and transient route/DNS/edge
// backoff caches after suspend/Doze wakeup without altering persistent config.
func resetTransientStateOnWake(reason string) {
	if reason != "" {
		logf("power: %s; resetting idle pools and transient cooldowns", reason)
	}
	resetDoHIdleConnections()
	resetH2IdleConnections()
	clearDoHCache()

	routeHealthMu.Lock()
	clear(routeHealth)
	routeHealthMu.Unlock()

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
		globalWsPool.ResetAllBackoffs()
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
				workerCooldowns.Delete(key)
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
		state.until = now.Add(routeBackoffWithJitter(state.failures))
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

	raceCtx, cancelAll := context.WithCancel(ctx)
	defer cancelAll()

	type raceRes struct {
		cand dialCandidate
		ws   *wsConn
		err  error
	}

	resCh := make(chan raceRes, len(candidates))
	nextIdx := 0
	active := 0
	var errorsSeen []string

	startNext := func() bool {
		if nextIdx >= len(candidates) || active >= maxParallel {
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
			if active > 0 {
				go func(rem int) {
					for i := 0; i < rem; i++ {
						r := <-resCh
						if r.ws != nil {
							_ = r.ws.Close()
						}
					}
				}(active)
			}
			return nil, "", raceCtx.Err()

		case <-timer.C:
			if active < maxParallel && nextIdx < len(candidates) {
				startNext()
			}
			if nextIdx < len(candidates) {
				timer.Reset(stagger)
			}

		case res := <-resCh:
			active--
			if res.err == nil && res.ws != nil {
				cancelAll()
				if active > 0 {
					go func(rem int) {
						for i := 0; i < rem; i++ {
							r := <-resCh
							if r.ws != nil {
								_ = r.ws.Close()
							}
						}
					}(active)
				}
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

	// When every Cloudflare front for this DC is parked, the candidate list
	// would collapse to direct-only dials, which are blocked on censored
	// networks, so the client gets an instant close. Wait for the nearest park
	// to expire (bounded by the caller's dial budget), and
	// frontCandidatesForRace additionally keeps one dialable front for the
	// case where the whole pool is parked for longer than the budget.
	if !isTest && worker == "" {
		if wait, parked := allFrontsParked(dc, isMedia); parked && wait > 0 {
			if pause := clampFrontRetryWait(ctx, wait); pause > 0 {
				if !sleepWithContext(ctx, pause) {
					return nil, ctx.Err()
				}
			}
		}
	}

	var candidates []dialCandidate
	var deferCandidates []dialCandidate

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
				return dialCFWorker(c, dc, dst, workerHost, isTest)
			},
		}
		if cfPriority {
			// When CF front domains are available, do not start Worker ahead of
			// them at 0ms. Putting Worker ahead causes it to always win at ~190ms
			// and cancel stable fronts, risking mid-session stalls. Place Worker
			// in deferCandidates so fronts are raced first, with Worker dialed
			// seamlessly if fronts are slow or fail.
			if len(cfDomainsCached()) > 0 {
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
				candDC1 := dialCandidate{
					name: fmt.Sprintf("cf-preferred (%s)", preferredDC1Host),
					dial: func(c context.Context) (*wsConn, error) {
						return dialCFHostForScope(c, resolver, preferredDC1Host, isMedia)
					},
				}
				candidates = append(candidates, candDC1)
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
					h := host
					candCached := dialCandidate{
						name: fmt.Sprintf("cf-cached (%s)", h),
						dial: func(c context.Context) (*wsConn, error) {
							return dialCFHostForScope(c, resolver, h, isMedia)
						},
					}
					candidates = append(candidates, candCached)
				}
			}
		}

		// 4. Pre-warmed route pool candidates: see cf-cached fast path above.
	}

	// 5. Direct IP routes (cached DNS or fallback IPs / Test DC IPs)
	var directIPs []netip.Addr
	targetHost := hosts[0]
	wsUpgradePath := "/apiws"
	if isTest {
		wsUpgradePath = "/apiws_test"
		if testIPStr := dcSpecs[dc].testIP; testIPStr != "" {
			if ip, err := netip.ParseAddr(testIPStr); err == nil {
				directIPs = []netip.Addr{ip}
			}
		}
	} else {
		preferredIP := preferredIngressForDC(dc)
		candIPs := candidateIngressesForDC(dc)
		if preferredIP != "" {
			directIPs = appendUniqueIP(directIPs, netip.MustParseAddr(preferredIP))
		}
		for _, cip := range candIPs {
			if parsed, err := netip.ParseAddr(cip); err == nil {
				directIPs = appendUniqueIP(directIPs, parsed)
			}
		}
		// Supplement static ingress IPs with live DNS only when direct routes will be
		// raced immediately (or no static ingress exists), avoiding a 50ms stall on
		// CF-priority dials when ISP DNS is slow or blocked.
		if !cfPriority || len(directIPs) == 0 {
			resolved := make([][]netip.Addr, len(hosts))
			var dnsWG sync.WaitGroup
			dnsCtx := ctx
			if len(directIPs) > 0 {
				var dnsCancel context.CancelFunc
				dnsCtx, dnsCancel = context.WithTimeout(ctx, 50*time.Millisecond)
				defer dnsCancel()
			}
			for i, h := range hosts {
				dnsWG.Add(1)
				go func(i int, h string) {
					defer dnsWG.Done()
					if ips, err := resolver.LookupNetIP(dnsCtx, "ip4", h); err == nil {
						resolved[i] = ips
					}
				}(i, h)
			}
			dnsWG.Wait()
			for _, ips := range resolved {
				for _, ip := range filterIPv4Addrs(ips) {
					directIPs = appendUniqueIP(directIPs, ip)
				}
			}
		}
	}

	for _, ip := range directIPs {
		ipAddr := ip
		ipStr := ipAddr.String()
		if directDialBlockedRecently(ipStr) {
			continue
		}
		candDirect := dialCandidate{
			name: fmt.Sprintf("direct (%s@%s)", targetHost, ipAddr),
			dial: func(c context.Context) (*wsConn, error) {
				for escalations := 0; ; escalations++ {
					attemptCtx, cancel := context.WithTimeout(c, 2500*time.Millisecond)
					raw, err := trackedDial(attemptCtx, "tcp4", net.JoinHostPort(ipStr, "443"), 1200*time.Millisecond)
					if err != nil {
						cancel()
						directDialMarkFail(ipStr)
						return nil, err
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
		if !cfPriority && !(isMedia && globalMediaCircuitBreaker.IsBlocked(dc)) {
			candidates = append(candidates, candDirect)
		} else {
			deferCandidates = append(deferCandidates, candDirect)
		}
	}

	if !isTest {
		// 6. Cloudflare Fronting Domains, capped and rotating (see
		// maxFrontsPerRace): an uncapped list cannot be raced within the
		// client's dial budget, and every attempt would end in a ctx expiry
		// instead of a verdict.
		domains := cfDomainsCached()
		if len(domains) > 0 {
			start := int(atomic.AddUint64(&cfFrontSeq, 1) % uint64(len(domains)))
			for _, host := range frontCandidatesForRaceForScope(dc, isMedia, domains, start, maxFrontsPerRace) {
				candDomain := dialCandidate{
					name: fmt.Sprintf("cf-domain (%s)", host),
					dial: func(c context.Context) (*wsConn, error) {
						return dialCFHostForScope(c, resolver, host, isMedia)
					},
				}
				candidates = append(candidates, candDomain)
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
							return dialCFWorker(c, dc, dst, w, false)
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

	if len(candidates) == 0 {
		return nil, fmt.Errorf("no available routes for DC%d media=%t", dc, isMedia)
	}

	// Parallel Happy Eyeballs v2 connection racing with 250ms stagger
	ws, winningRoute, err := raceCandidates(ctx, candidates, 250*time.Millisecond, 3)
	if err != nil {
		return nil, err
	}

	logf("DC%d media=%t Happy Eyeballs winner: %s", dc, isMedia, winningRoute)
	if strings.HasPrefix(winningRoute, "cf-") {
		if start := strings.IndexByte(winningRoute, '('); start != -1 {
			if end := strings.IndexByte(winningRoute[start:], ')'); end != -1 {
				h := winningRoute[start+1 : start+end]
				if !cfBalance && h != "" && !strings.HasPrefix(winningRoute, "cf-worker") {
					cfHostCache.Store(key, h)
					saveRouteCache(key, h)
					parts := strings.SplitN(h, ".", 2)
					if len(parts) == 2 && parts[1] != "" && (!isMedia || getDCDomainAffinity(dc) == "") {
						setDCDomainAffinity(dc, parts[1])
					}
				}
			}
		}
	}

	return ws, nil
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

func appendUniqueIP(dst []netip.Addr, ip netip.Addr) []netip.Addr {
	for _, old := range dst {
		if old == ip {
			return dst
		}
	}
	return append(dst, ip)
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

func noteRouteHTTPFailure(host string, err error) {
	if host == "" || err == nil {
		return
	}
	msg := strings.ToLower(err.Error())
	var cooldown time.Duration
	var reason string

	switch routeHTTPRejection(msg) {
	case routeRejectServer:
		// 5xx comes from the shared upstream behind every front, not from the
		// host itself: park it briefly and never escalate (see noteServerBusy).
		noteServerBusy(host, err)
		return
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
	// A failure long after the previous series must start a fresh escalation:
	// without this decay a single 429 weeks later inherits the fully grown
	// backoff accumulated by past incidents. 10 min exceeds any cooldown this
	// loop can produce below the sweep threshold, so ongoing incidents keep
	// escalating while a quiet host starts over at the base 30s.
	if !state.last.IsZero() && now.Sub(state.last) > 10*time.Minute {
		state.failures = 0
	}
	state.failures++
	cooldown = routeBackoffWithJitter(state.failures)
	var rle *RateLimitError
	if errors.As(err, &rle) && rle.RetryAfter > 0 {
		if rle.RetryAfter > cooldown {
			cooldown = rle.RetryAfter
		}
	}
	if cooldown > 5*time.Minute {
		cooldown = 5 * time.Minute
	}
	wasCooling := now.Before(state.until)
	state.until = now.Add(cooldown)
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

const (
	maxConcurrentCFDials = 8
	maxBackgroundCFDials = 2
)

var (
	cfDialSem   = make(chan struct{}, maxConcurrentCFDials)
	bgCFDialSem = make(chan struct{}, maxBackgroundCFDials)
)

func acquireCFDialSlot(ctx context.Context) (func(), error) {
	bgAcquired := false
	if isBackgroundDial(ctx) {
		select {
		case bgCFDialSem <- struct{}{}:
			bgAcquired = true
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	select {
	case cfDialSem <- struct{}{}:
		return func() {
			<-cfDialSem
			if bgAcquired {
				<-bgCFDialSem
			}
		}, nil
	case <-ctx.Done():
		if bgAcquired {
			<-bgCFDialSem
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
	cfAnycastFallbackAddrs = []netip.Addr{
		netip.MustParseAddr("104.16.132.229"),
		netip.MustParseAddr("172.67.153.159"),
		netip.MustParseAddr("162.159.192.1"),
		netip.MustParseAddr("188.114.97.1"),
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
	if cw := workerHostOnly(readCustomCFWorker()); cw != "" && strings.EqualFold(cw, h) {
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
	if doHEnabledCached() {
		dohCtx, dohCancel := context.WithTimeout(ctx, dohTimeout)
		dohIPs, err := resolveDoHRace(dohCtx, host)
		dohCancel()
		if err == nil {
			if cleaned := filterAddrs(dohIPs); len(cleaned) > 0 {
				return cleaned, nil
			}
		}
	}
	if resolver == nil {
		resolver = systemDNSResolver()
	}
	dnsCtx := ctx
	var dnsCancel context.CancelFunc
	if dnsTimeout > 0 {
		dnsCtx, dnsCancel = context.WithTimeout(ctx, dnsTimeout)
		defer dnsCancel()
	}
	ips, err := resolver.LookupNetIP(dnsCtx, "ip4", host)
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
		raw, e := trackedDial(attemptCtx, "tcp4", net.JoinHostPort(ipStr, port), cfg.dialTimeout)
		if e != nil {
			cancel()
			if cfg.onAttemptDone != nil {
				cfg.onAttemptDone(ipStr, true, e)
			}
			if cfg.trackEdgeIP && (isTimeout(e) || isTimeoutText(e.Error())) {
				cfEdgeIPMarkFail(ipStr)
				if cfg.onFailure != nil && cfg.onFailure(e, false) {
					return nil, ipStr, e
				}
			}
			if ctx.Err() != nil {
				return nil, ipStr, ctx.Err()
			}
			lastErr = e
			continue
		}
		setConnSockOpts(raw)
		if cfg.trackEdgeIP {
			recordAnyCFTCPWin()
		}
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
		if cfg.trackEdgeIP && !escalated && (isTLSFail || isTimeout(e) || isTimeoutText(e.Error())) {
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

func dialCFHostForScope(ctx context.Context, resolver *net.Resolver, host string, isMedia bool) (*wsConn, error) {
	ips, err := resolveCloudflareIPv4(ctx, resolver, host, 1500*time.Millisecond, 0)
	if err != nil {
		return nil, fmt.Errorf("DNS: %w", err)
	}
	release, err := acquireCFDialSlot(ctx)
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
			if !escalated && rej != routeRejectNone && shouldPenalizeRoute(ctx, e) {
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
		if ctx.Err() == nil && !isLocalNetworkDownError(err) {
			rej := routeHTTPRejection(strings.ToLower(err.Error()))
			if rej == routeRejectNone && shouldPenalizeRoute(ctx, err) {
				noteRouteHTTPFailure(host, err)
			}
			if rej != routeRejectServer {
				noteDomainFailureForScope(host, isMedia)
			}
		}
		return nil, err
	}
	clearRouteHealth(host)
	touchTLSEvasionHost(tlsEvasionHostKey(host, true))
	noteDomainDialRTTForScope(host, isMedia, time.Since(dialStart))
	if ws.cfPoP != "" {
		noteDomainPoP(host, ws.cfPoP)
	}
	return ws, nil
}

func configuredFrontingSNI() string {
	b, err := os.ReadFile(path("fronting-sni"))
	if err == nil {
		s := strings.TrimSpace(string(b))
		if s != "" && !strings.EqualFold(s, "none") && !strings.EqualFold(s, "disable") {
			return s
		}
	}
	return ""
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
	dot := strings.IndexByte(h, '.')
	if dot <= 3 || dot+1 >= len(h) {
		return ""
	}
	sub := h[3:dot]
	if dash := strings.IndexByte(sub, '-'); dash >= 0 {
		if !isASCIIDigits(sub[:dash]) || !isASCIIDigits(sub[dash+1:]) {
			return ""
		}
	} else if !isASCIIDigits(sub) {
		return ""
	}
	base := h[dot+1:]
	if !strings.Contains(base, ".") {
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

func prepareUTLSForHTTP1WithProfile(conn *utls.UConn, profile tlsEvasionProfile) error {
	if err := conn.BuildHandshakeState(); err != nil {
		return err
	}
	found := false
	for _, extension := range conn.Extensions {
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
		conn.Extensions = append(conn.Extensions, &utls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}})
	}
	applyPreSNIPadding(conn, profile)
	return conn.BuildHandshakeState()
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
	uConn := utls.UClient(wrappedRaw, uConfig, helloID)
	if err := prepareUTLSForHTTP1WithProfile(uConn, profile); err != nil {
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
	var err error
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

func websocketUpgradePath(conn net.Conn, host string, path string) (*wsConn, error) {
	r := bufio.NewReaderSize(conn, 32*1024)
	ws, _, err := websocketUpgradePathWithReader(conn, r, host, path, false)
	return ws, err
}

func websocketUpgradePathWithReader(conn net.Conn, r *bufio.Reader, host string, path string, allow503Reuse bool) (*wsConn, bool, error) {
	if path == "" {
		path = "/apiws"
	}
	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		return nil, false, err
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nOrigin: https://web.telegram.org\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\nUser-Agent: Mozilla/5.0 (Linux; Android 14; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Mobile Safari/537.36\r\n\r\n", path, host, key)
	if _, err := io.WriteString(conn, req); err != nil {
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
			!resp.Close &&
			readErr == nil &&
			len(body) <= maxDrainBody &&
			(resp.ContentLength >= 0 || len(resp.TransferEncoding) > 0) &&
			!containsStatusCode(strings.ToLower(msg), "1015") &&
			!containsStatusCode(strings.ToLower(msg), "1027")
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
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

	ips, err := resolveCloudflareIPv4(ctx, nil, host, 1500*time.Millisecond, 0)
	if err != nil {
		return nil, fmt.Errorf("worker DNS %s: %w", host, err)
	}

	// Worker handshakes go to the same Cloudflare edge as the fronts, so they
	// share cfDialSem: without this, a custom worker plus fronts plus a
	// warm H2 pool could open far more concurrent Cloudflare handshakes than
	// the 429 budget the cap was introduced to protect.
	release, err := acquireCFDialSlot(ctx)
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
				if shouldPenalizeRoute(ctx, e) {
					markWorkerRateLimit(host, dc, rle)
				}
				return true
			}
			if routeHTTPRejection(strings.ToLower(e.Error())) == routeRejectForbidden {
				if shouldPenalizeRoute(ctx, e) {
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
		clearWorkerCooldown(host, dc)
		return ws, nil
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

	hostPart := target
	if slash := strings.IndexByte(hostPart, '/'); slash != -1 {
		hostPart = hostPart[:slash]
	}
	if idx := strings.IndexByte(hostPart, '?'); idx != -1 {
		hostPart = hostPart[:idx]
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
	cfPop := ws.cfPoP
	cfRay := ws.cfRay
	_ = ws.Close()
	touchTLSEvasionHost(tlsEvasionHostKey(host, honorFrontingSNI))
	if isWorker && host != "" {
		clearWorkerCooldown(host)
	}

	return map[string]any{
		"ok":         true,
		"reachable":  true,
		"target":     target,
		"host":       host,
		"ip":         usedIP,
		"latency_ms": latencyMs,
		"pop":        cfPop,
		"cf_ray":     cfRay,
		"error":      "",
	}, nil
}

var (
	reIPv4 = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b`)
	reIPv6 = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b`)
)

func redactSensitive(s string) string {
	s = reIPv4.ReplaceAllStringFunc(s, func(ip string) string {
		if ip == "127.0.0.1" || ip == "0.0.0.0" {
			return ip
		}
		parts := strings.Split(ip, ".")
		if len(parts) == 4 {
			return parts[0] + "." + parts[1] + ".***.***"
		}
		return "[ip-redacted]"
	})
	s = reIPv6.ReplaceAllStringFunc(s, func(ip string) string {
		if ip == "::1" || ip == "::" {
			return ip
		}
		return "[ipv6-redacted]"
	})
	return s
}

const (
	reqPQMultiLen        = 44
	reqPQMultiCtor       = uint32(0xbe7e8ef1)
	resPQCtor            = uint32(0x05162463)
	maxMTProtoProbeReply = 1028
)

// generateMTProtoRelayInit creates a 64-byte PaddedIntermediate obfuscated2 init
// packet for dc and returns the matching encrypt (post-init) and decrypt CTR streams.
func generateMTProtoRelayInit(dc int16) (init [64]byte, encStream, decStream cipher.Stream, err error) {
	for {
		if _, err = rand.Read(init[:]); err != nil {
			return init, nil, nil, err
		}
		if init[0] == 0xef {
			continue
		}
		head := string(init[:4])
		if head == "HEAD" || head == "POST" || head == "GET " || head == "OPTI" {
			continue
		}
		tag32 := binary.LittleEndian.Uint32(init[:4])
		if tag32 == 0xeeeeeeee || tag32 == 0xdddddddd || tag32 == 0x02010316 {
			continue
		}
		if binary.LittleEndian.Uint32(init[4:8]) == 0 {
			continue
		}
		break
	}

	encBlock, err := aes.NewCipher(init[8:40])
	if err != nil {
		return init, nil, nil, err
	}
	encStream = cipher.NewCTR(encBlock, append([]byte(nil), init[40:56]...))
	var zero56 [56]byte
	encStream.XORKeyStream(zero56[:], zero56[:])

	var tailPlain [8]byte
	binary.LittleEndian.PutUint32(tailPlain[0:4], 0xdddddddd)
	binary.LittleEndian.PutUint16(tailPlain[4:6], uint16(dc))
	copy(tailPlain[6:8], init[62:64])
	encStream.XORKeyStream(init[56:64], tailPlain[:])

	decStream, err = newMTProtoServerDecryptStream(init[:])
	if err != nil {
		return init, nil, nil, err
	}
	return init, encStream, decStream, nil
}

// buildReqPQMulti constructs an unencrypted PaddedIntermediate req_pq_multi frame
// with a fractional fixed-point Unix msg_id and fresh 128-bit nonce.
func buildReqPQMulti(now time.Time) ([reqPQMultiLen]byte, error) {
	var frame [reqPQMultiLen]byte
	fraction := (uint64(now.Nanosecond()) << 32) / 1_000_000_000
	sub := fraction &^ 3
	if sub == 0 {
		sub = 4
	}
	msgID := (uint64(now.Unix()) << 32) | sub
	binary.LittleEndian.PutUint32(frame[0:4], reqPQMultiLen-4)
	binary.LittleEndian.PutUint64(frame[12:20], msgID)
	binary.LittleEndian.PutUint32(frame[20:24], 20)
	binary.LittleEndian.PutUint32(frame[24:28], reqPQMultiCtor)
	if _, err := rand.Read(frame[28:44]); err != nil {
		return frame, err
	}
	return frame, nil
}

// matchesResPQ validates a decrypted PaddedIntermediate reply against req.
func matchesResPQ(req [reqPQMultiLen]byte, reply []byte) bool {
	if len(reply) < reqPQMultiLen {
		return false
	}
	frameLen := binary.LittleEndian.Uint32(reply[0:4])
	if int(frameLen) != len(reply)-4 {
		return false
	}
	if binary.LittleEndian.Uint64(reply[4:12]) != 0 {
		return false
	}
	bodyLen := int(binary.LittleEndian.Uint32(reply[20:24]))
	if bodyLen < 36 || bodyLen > len(reply)-24 {
		return false
	}
	if binary.LittleEndian.Uint32(reply[24:28]) != resPQCtor {
		return false
	}
	return bytes.Equal(reply[28:44], req[28:44])
}

func probeWSRouteMTProto(ws *wsConn, dc int16, timeout time.Duration) error {
	if ws == nil || ws.conn == nil {
		return errors.New("nil websocket")
	}
	init, encStream, decStream, err := generateMTProtoRelayInit(dc)
	if err != nil {
		return err
	}
	req, err := buildReqPQMulti(time.Now())
	if err != nil {
		return err
	}
	wire := req
	encStream.XORKeyStream(wire[:], wire[:])

	_ = ws.conn.SetDeadline(time.Now().Add(timeout))
	defer ws.conn.SetDeadline(time.Time{})

	if err := ws.writeFrame(2, init[:]); err != nil {
		return err
	}
	if err := ws.writeFrame(2, wire[:]); err != nil {
		return err
	}

	reply := make([]byte, 0, maxMTProtoProbeReply)
	for {
		op, payload, bufPtr, err := ws.readFrame()
		if err != nil {
			if bufPtr != nil {
				frameBufPool.Put(bufPtr)
			}
			return err
		}
		if op == 8 {
			if bufPtr != nil {
				frameBufPool.Put(bufPtr)
			}
			return errors.New("server closed websocket before resPQ")
		}
		if op == 9 || op == 10 {
			if bufPtr != nil {
				frameBufPool.Put(bufPtr)
			}
			continue
		}
		decChunk := make([]byte, len(payload))
		decStream.XORKeyStream(decChunk, payload)
		if bufPtr != nil {
			frameBufPool.Put(bufPtr)
		}
		if len(decChunk) > maxMTProtoProbeReply-len(reply) {
			return errors.New("oversized MTProto probe reply")
		}
		reply = append(reply, decChunk...)
		if len(reply) >= 4 {
			frameLen := int(binary.LittleEndian.Uint32(reply[0:4]))
			if frameLen < 40 || frameLen > maxMTProtoProbeReply-4 {
				return fmt.Errorf("unexpected MTProto reply length %d", frameLen)
			}
			if len(reply) >= frameLen+4 {
				if !matchesResPQ(req, reply[:frameLen+4]) {
					return errors.New("invalid or mismatched resPQ response")
				}
				return nil
			}
		}
	}
}

func runCheckDiagnostic(redact ...bool) bool {
	isRedact := len(redact) > 0 && redact[0]
	fmt.Println("======================================================================")
	fmt.Println("  TeleWEB Active Connectivity & Route Diagnostic")
	fmt.Println("======================================================================")
	fmt.Println()

	var anyOK bool

	// 1. Check DoH bootstrap & DNS
	fmt.Println("1. DNS & DoH Bootstrap:")
	dohCheckPassed := 0
	for _, ep := range []string{"cloudflare-dns.com", "dns.google", "dns.adguard-dns.com"} {
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
		ips, err := resolveDoHRace(ctx, ep)
		cancel()
		dur := time.Since(start).Round(time.Millisecond)
		if err == nil && len(ips) > 0 {
			ipDisp := ips[0].String()
			if isRedact {
				ipDisp = redactSensitive(ipDisp)
			}
			fmt.Printf("  %-38s ... [OK ]  %v (%s)\n", ep, dur, ipDisp)
			dohCheckPassed++
		} else {
			fmt.Printf("  %-38s ... [FAIL] %v (%v)\n", ep, dur, err)
		}
	}
	if dohCheckPassed > 0 {
		anyOK = true
	}

	// 2. Check Cloudflare Fronting Pool (WebSocket 101 + MTProto req_pq_multi -> resPQ)
	fmt.Println()
	fmt.Println("2. Cloudflare Fronting Pool (WSS + MTProto DC2):")
	domains := cfDomainsCached()
	if len(domains) == 0 {
		loadRemoteCFDomainsCache()
		domains = cfDomainsCached()
	}
	maxProbeDomains := len(domains)
	if maxProbeDomains > 10 {
		maxProbeDomains = 10
	}
	probeHosts := frontCandidatesForRace(2, domains, 0, maxProbeDomains)
	cfCheckPassed := 0
	for _, host := range probeHosts {
		if cfCheckPassed >= 3 {
			break
		}
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		ws, err := dialCFHost(ctx, systemDNSResolver(), host)
		cancel()
		if err == nil && ws != nil {
			pop := ws.cfPoP
			if pop == "" {
				pop = "CF"
			}
			mtErr := probeWSRouteMTProto(ws, 2, 2500*time.Millisecond)
			_ = ws.Close()
			dur := time.Since(start).Round(time.Millisecond)
			if mtErr == nil {
				noteDomainSuccess(host, dur)
				fmt.Printf("  %-38s ... [OK ]  %v (PoP: %s, resPQ OK)\n", host, dur, pop)
				cfCheckPassed++
			} else {
				noteDomainFailure(host)
				fmt.Printf("  %-38s ... [WARN] %v (PoP: %s, WS OK but resPQ failed: %v)\n", host, dur, pop, mtErr)
			}
		} else {
			dur := time.Since(start).Round(time.Millisecond)
			fmt.Printf("  %-38s ... [FAIL] %v (%v)\n", host, dur, err)
		}
	}
	if cfCheckPassed > 0 {
		anyOK = true
	}

	// 3. Check Cloudflare Worker
	fmt.Println()
	fmt.Println("3. Cloudflare Worker Tunnel:")
	var workerTargets []string
	if customW := customCFWorkerCached(); customW != "" {
		workerTargets = []string{customW}
	} else {
		workerTargets = availablePublicWorkers(2)
	}
	if len(workerTargets) > 0 {
		dst := workerDstForDC(2)
		for _, w := range workerTargets {
			start := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			ws, err := dialCFWorker(ctx, 2, dst, w, false)
			cancel()
			if err == nil && ws != nil {
				mtErr := probeWSRouteMTProto(ws, 2, 2500*time.Millisecond)
				_ = ws.Close()
				dur := time.Since(start).Round(time.Millisecond)
				if mtErr == nil {
					fmt.Printf("  %-38s ... [OK ]  %v (resPQ OK)\n", w, dur)
					anyOK = true
					break
				}
				fmt.Printf("  %-38s ... [WARN] %v (WS OK but resPQ failed: %v)\n", w, dur, mtErr)
			} else {
				dur := time.Since(start).Round(time.Millisecond)
				fmt.Printf("  %-38s ... [FAIL] %v (%v)\n", w, dur, err)
			}
		}
	} else {
		fmt.Println("  (no worker configured or available)         ... [SKIP]")
	}

	// 4. Check Direct Telegram Core DC (TCP 443 to DC2/DC4)
	fmt.Println()
	fmt.Println("4. Direct Telegram Core DC (TCP 443):")
	for _, dcTest := range []struct {
		name string
		addr string
	}{
		{"DC2 (" + dcSpecs[2].workerDst + ":443)", dcSpecs[2].workerDst + ":443"},
		{"DC4 (149.154.167.91:443)", "149.154.167.91:443"},
	} {
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		conn, err := trackedDial(ctx, "tcp4", dcTest.addr, 1200*time.Millisecond)
		cancel()
		dur := time.Since(start).Round(time.Millisecond)
		displayName := dcTest.name
		if isRedact {
			displayName = redactSensitive(displayName)
		}
		if err == nil && conn != nil {
			_ = conn.Close()
			fmt.Printf("  %-38s ... [OK ]  %v (direct reachable)\n", displayName, dur)
			anyOK = true
		} else {
			fmt.Printf("  %-38s ... [FAIL] %v (filtered by ISP)\n", displayName, dur)
		}
	}

	fmt.Println()
	fmt.Println("======================================================================")
	if anyOK {
		fmt.Println("  Summary: TeleWEB bypass routes operational [SUCCESS]")
	} else {
		fmt.Println("  Summary: All tested routes failed [FAILURE]")
	}
	fmt.Println("======================================================================")

	return anyOK
}

func sha1Sum(b []byte) []byte  { h := sha1.Sum(b); return h[:] }
func (w *wsConn) Close() error { return w.conn.Close() }
func (w *wsConn) writeFrame(op byte, p []byte) error {
	n := len(p)
	if n > maxWSFrame {
		return errors.New("WebSocket frame too large")
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	var hBuf [14]byte
	hBuf[0] = 0x80 | (op & 0x0f)
	var hLen int
	switch {
	case n < 126:
		hBuf[1] = 0x80 | byte(n)
		hLen = 2
	case n <= 65535:
		hBuf[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hBuf[2:4], uint16(n))
		hLen = 4
	default:
		hBuf[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hBuf[2:10], uint64(n))
		hLen = 10
	}
	if _, e := rand.Read(hBuf[hLen : hLen+4]); e != nil {
		return e
	}
	mask := hBuf[hLen : hLen+4]
	hLen += 4
	header := hBuf[:hLen]

	var payload []byte
	var bufPtr *[]byte
	if n <= 64*1024 {
		bufPtr = frameBufPool.Get().(*[]byte)
		payload = (*bufPtr)[:n]
	} else {
		payload = make([]byte, n)
	}

	var m8 [8]byte
	m8[0], m8[1], m8[2], m8[3] = mask[0], mask[1], mask[2], mask[3]
	m8[4], m8[5], m8[6], m8[7] = mask[0], mask[1], mask[2], mask[3]
	m64 := binary.NativeEndian.Uint64(m8[:])
	i := 0
	for ; i+8 <= n; i += 8 {
		w64 := binary.NativeEndian.Uint64(p[i:])
		binary.NativeEndian.PutUint64(payload[i:], w64^m64)
	}
	for ; i < n; i++ {
		payload[i] = p[i] ^ mask[i&3]
	}

	// Large media frames on a slow uplink can take well over 10s to flush;
	// scale the deadline with payload size so healthy transfers are not cut.
	writeTimeout := 10 * time.Second
	if n > 1<<20 {
		writeTimeout = 60 * time.Second
	}
	_ = w.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	err := writeFull(w.conn, header)
	if err == nil {
		err = writeFull(w.conn, payload)
	}
	_ = w.conn.SetWriteDeadline(time.Time{})

	if bufPtr != nil {
		frameBufPool.Put(bufPtr)
	}
	return err
}
func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}
func releaseFrame(bufPtr *[]byte) {
	if bufPtr != nil {
		frameBufPool.Put(bufPtr)
	}
}

func (w *wsConn) readFrame() (byte, []byte, *[]byte, error) {
	for {
		var h [2]byte
		if _, err := io.ReadFull(w.r, h[:]); err != nil {
			return 0, nil, nil, err
		}
		fin, op, masked := h[0]&0x80 != 0, h[0]&0x0f, h[1]&0x80 != 0
		n := uint64(h[1] & 0x7f)
		if n == 126 {
			var x [2]byte
			if _, err := io.ReadFull(w.r, x[:]); err != nil {
				return 0, nil, nil, err
			}
			n = uint64(binary.BigEndian.Uint16(x[:]))
		} else if n == 127 {
			var x [8]byte
			if _, err := io.ReadFull(w.r, x[:]); err != nil {
				return 0, nil, nil, err
			}
			n = binary.BigEndian.Uint64(x[:])
		}
		if n > maxWSFrame {
			return 0, nil, nil, fmt.Errorf("WebSocket frame exceeds %d bytes", maxWSFrame)
		}
		if op >= 8 && (!fin || n > 125) {
			return 0, nil, nil, errors.New("invalid WebSocket control frame")
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(w.r, mask[:]); err != nil {
				return 0, nil, nil, err
			}
		}
		var p []byte
		var bufPtr *[]byte
		if n <= 64*1024 {
			bufPtr = frameBufPool.Get().(*[]byte)
			p = (*bufPtr)[:int(n)]
		} else {
			p = make([]byte, int(n))
		}
		if _, err := io.ReadFull(w.r, p); err != nil {
			if bufPtr != nil {
				frameBufPool.Put(bufPtr)
			}
			return 0, nil, nil, err
		}
		if masked {
			for i := range p {
				p[i] ^= mask[i&3]
			}
		}
		// Control frames may be interleaved with fragmented data messages.
		if op >= 8 {
			return op, p, bufPtr, nil
		}
		switch op {
		case 1, 2:
			if w.fragOpcode != 0 {
				if bufPtr != nil {
					frameBufPool.Put(bufPtr)
				}
				return 0, nil, nil, errors.New("new data frame before fragmented message completed")
			}
			if fin {
				return op, p, bufPtr, nil
			}
			w.fragOpcode, w.fragData = op, append([]byte(nil), p...)
			if bufPtr != nil {
				frameBufPool.Put(bufPtr)
			}
		case 0:
			if w.fragOpcode == 0 {
				if bufPtr != nil {
					frameBufPool.Put(bufPtr)
				}
				return 0, nil, nil, errors.New("unexpected continuation frame")
			}
			if len(w.fragData)+len(p) > maxWSFrame {
				if bufPtr != nil {
					frameBufPool.Put(bufPtr)
				}
				return 0, nil, nil, errors.New("fragmented WebSocket message too large")
			}
			w.fragData = append(w.fragData, p...)
			if bufPtr != nil {
				frameBufPool.Put(bufPtr)
			}
			if fin {
				outOp, out := w.fragOpcode, w.fragData
				w.fragOpcode, w.fragData = 0, nil
				return outOp, out, nil, nil
			}
		default:
			if bufPtr != nil {
				frameBufPool.Put(bufPtr)
			}
			return 0, nil, nil, fmt.Errorf("unsupported WebSocket opcode %d", op)
		}
	}
}

func runChecks(redact ...bool) {
	isRedact := len(redact) > 0 && redact[0]
	fmt.Println("TeleWEB engine checks")
	for ip, want := range map[string]int{"149.154.175.54": 1, "149.154.167.51": 2, "149.154.175.211": 1, "149.154.167.223": 2, "91.108.56.100": 5} {
		a := netip.MustParseAddr(ip)
		got := dcFor(a)
		ipDisp := ip
		if isRedact {
			ipDisp = redactSensitive(ip)
		}
		fmt.Printf("DC mapping %-18s got=%d expected=%d\n", ipDisp, got, want)
		if got != want {
			os.Exit(1)
		}
	}
	fmt.Println("DC mapping smoke test passed")
	fmt.Println()
	if !runCheckDiagnostic(isRedact) {
		os.Exit(1)
	}
}
