package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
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
	smallIOBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 4*1024)
			return &b
		},
	}
	frameBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 64*1024+14)
			return &b
		},
	}
	largeFrameBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 512*1024+14)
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

type App struct {
	Name       string `json:"name"`
	Pkg        string `json:"pkg"`
	UID        int    `json:"uid"`
	IconNormal string `json:"iconNormal,omitempty"`
	IconMonet  string `json:"iconMonet,omitempty"`
}

type Status struct {
	Media             mediaStatus    `json:"media"`
	MediaQueue        bool           `json:"mediaQueue"`
	MediaDirectDNS    bool           `json:"mediaDirectDNS"`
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
	MediaQueue     *bool   `json:"mediaQueue,omitempty"`
	MediaDirectDNS *bool   `json:"mediaDirectDNS,omitempty"`
	ProbeMTProto   bool    `json:"probeMTProto,omitempty"`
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
	OmitApps       *bool   `json:"omitApps,omitempty"`
	OmitLog        *bool   `json:"omitLog,omitempty"`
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

func path(name string) string { return filepath.Join(getBaseDir(), name) }

func ensureDir() { _ = os.MkdirAll(getBaseDir(), 0700) }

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
			flushLogDedupe()
			runShutdownHooks()
			flushLogDedupe()
			os.Exit(0)
		}
	}()
}

func processMemoryBytes() (current, peak int64) {
	return osProcessMemoryBytes()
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

// buildStatusBase assembles the invariant part of every status snapshot: flags
// read from the config files, the app list, the log tail and this process's
// Cloudflare telemetry. Callers overlay the live metrics on top — from
// process globals inside the daemon, or from the persisted status.json when
// a CLI process reports on a running daemon. A new status field is added
// here exactly once.
func buildStatusBase(apps []App, includeLog, includeStealth bool) Status {
	logTail := ""
	if includeLog {
		logTail = tailLog(60)
	}
	var stealth *StealthStatus
	if includeStealth {
		stealth = detectStealthStatus()
	}
	s := Status{
		Enabled:        enabledCached(),
		Port:           defaultPort,
		Apps:           apps,
		Log:            logTail,
		CFPriority:     cfPriorityCached(),
		CFBalance:      cfBalanceCached(),
		CustomCFDomain: customCFDomainCached(),
		CustomCFWorker: customCFWorkerCached(),
		DCOverrides:    dcOverridesRawCached(),
		PoolSize:       poolSizeCached(),
		DoHEnabled:     doHEnabledCached(),
		ForceTestDC:    forceTestDCCached(),
		H2MediaEnabled: h2MediaEnabledCached(),
		MediaQueue:     mediaQueueEnabled(),
		MediaDirectDNS: mediaDirectDNSEnabled(),
		DC203DirectTCP: dc203DirectTCPCached(),
		ZoneSNI:        zoneSNICached(),
		TLSEvasion:     tlsEvasionModeCached(),
		Redirector:     localRedirectorHealthy(),
		IsAndroid:      isAndroidRuntime(),
		Stealth:        stealth,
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
	s.Media = mediaTotals.status(time.Now().Unix())
	fillGCStats(s)
}

// statusMetrics is the snapshot that gets persisted: the config flags and the
// live counters, without the app list and the log tail, which status() rebuilds
// from apps.json and the log file for the API answer.
func statusMetrics() Status {
	s := buildStatusBase(nil, false, true)
	liveMetrics(&s)
	return s
}

func status() Status {
	return statusWithOptions(false, false)
}

func statusWithOptions(omitApps, omitLog bool) Status {
	if b, e := os.ReadFile(path("tgws.pid")); e == nil {
		pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
		if pid == os.Getpid() {
			var apps []App
			if !omitApps {
				apps, _ = installedApps()
			}
			s := buildStatusBase(apps, !omitLog, true)
			liveMetrics(&s)
			return s
		}
	}
	var apps []App
	if !omitApps {
		apps, _ = installedAppsReadOnly()
	}
	running := pidAlive()
	if b, e := os.ReadFile(path("status.json")); e == nil {
		var file Status
		if json.Unmarshal(b, &file) == nil {
			// Reuse daemon's cached Stealth environment probe when fresh so
			// frequent CLI `tgws api status` polls avoid spawning ksu_susfs/ksud.
			s := buildStatusBase(apps, !omitLog, file.Stealth == nil || !running)
			if s.Stealth == nil && file.Stealth != nil {
				copied := *file.Stealth
				applyStealthOverrideToStatus(&copied)
				s.Stealth = &copied
			}
			s.Running = running
			// Live metrics come from the daemon's persisted snapshot: this
			// process may be a CLI invocation whose own counters are empty.
			if running {
				s.Uptime = file.Uptime
				s.Active = file.Active
				s.Media = file.Media
				s.WS = file.WS
				// The redirector state belongs to the live daemon, not this process.
				s.Redirector = file.Redirector
			} else {
				s.Redirector = false
			}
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
			if globalWsPool == nil && running {
				s.PoolHits, s.PoolMisses, s.PoolIdle = file.PoolHits, file.PoolMisses, file.PoolIdle
			}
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
	s := buildStatusBase(apps, !omitLog, true)
	s.Running = running
	if !running {
		s.Redirector = false
	}
	s.DC = map[string]int{}
	return s
}

func writeStatus() {
	s := statusMetrics()
	b, err := json.Marshal(s)
	if err != nil {
		return
	}
	_ = writeFileAtomicNoSync(path("status.json"), b, 0600)
}

var (
	statusWriteMu      sync.Mutex
	lastStatusPath     string
	lastStatusSnapshot []byte
	lastStatusWriteAt  time.Time
)

func writeStatusPeriodic(now time.Time, s Status) {
	// Compare stable metrics excluding Uptime so completely idle ticks reuse
	// the existing file and merely bump mtime for daemonHealthy().
	uptime := s.Uptime
	s.Uptime = 0
	fingerprint, err := json.Marshal(s)
	if err != nil {
		return
	}
	dst := path("status.json")
	statusWriteMu.Lock()
	sameTarget := lastStatusPath == dst
	unchanged := sameTarget && bytes.Equal(fingerprint, lastStatusSnapshot)
	stale := now.Sub(lastStatusWriteAt) >= 10*time.Second
	if unchanged && !stale && lastStatusSnapshot != nil {
		statusWriteMu.Unlock()
		if err := os.Chtimes(dst, now, now); err == nil {
			return
		}
		// File missing/unwritable -> fall through to rewrite
		statusWriteMu.Lock()
	}
	s.Uptime = uptime
	b, err := json.Marshal(s)
	if err != nil {
		statusWriteMu.Unlock()
		return
	}
	if err := writeFileAtomicNoSync(dst, b, 0600); err == nil {
		lastStatusPath = dst
		lastStatusSnapshot = fingerprint
		lastStatusWriteAt = now
	}
	statusWriteMu.Unlock()
}

func executeAPICommand(q apiRequest) (any, error) {
	switch q.Cmd {
	case "ruleHealth":
		return map[string]bool{"ipv4": rulesHealthy(), "ipv6": ip6RulesHealthy()}, nil
	case "status":
		omitApps := q.OmitApps != nil && *q.OmitApps
		omitLog := q.OmitLog != nil && *q.OmitLog
		return statusWithOptions(omitApps, omitLog), nil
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
		if err := withRuntimeLock(func() error {
			stopWatchdogUnlocked()
			stopServerUnlocked()
			if err := writeEnabled(true); err != nil {
				return err
			}
			return startRuntimeUnlocked(6*time.Second, 1)
		}); err != nil {
			return nil, err
		}
		logf("API restart: daemon restarted and redirection rules reapplied")
		return status(), nil
	case "set", "setConfig":
		// Pre-validate all constrained string parameters before mutating any files or
		// toggling the running daemon so invalid input never leaves partial config.
		if q.CustomCFDomain != nil {
			d := strings.ToLower(strings.TrimSpace(*q.CustomCFDomain))
			if d != "" && !isValidFrontingDomain(d) {
				return nil, fmt.Errorf("invalid domain: %s", d)
			}
		}
		if q.CustomCFWorker != nil {
			if _, err := validateWorkerAddress(*q.CustomCFWorker); err != nil {
				return nil, err
			}
		}
		if q.DCOverrides != nil {
			if _, err := validateDCOverrides(*q.DCOverrides); err != nil {
				return nil, err
			}
		}
		if q.TLSEvasion != nil {
			if _, ok := normalizeTLSEvasionMode(*q.TLSEvasion); !ok {
				return nil, fmt.Errorf("invalid tls_evasion mode: %q", *q.TLSEvasion)
			}
		}

		if q.CFPriority != nil {
			if err := writeCFPriority(*q.CFPriority); err != nil {
				return nil, err
			}
			if q.Enabled == nil {
				updateModuleDescription(currentStatusDesc())
			}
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
		if q.MediaQueue != nil {
			if err := writeFlag("media_queue", *q.MediaQueue); err != nil {
				return nil, err
			}
		}
		if q.MediaDirectDNS != nil {
			if err := writeFlag("media_direct_dns", *q.MediaDirectDNS); err != nil {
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
		if q.Enabled != nil {
			if err := withRuntimeLock(func() error {
				if err := writeEnabled(*q.Enabled); err != nil {
					return err
				}
				if *q.Enabled {
					if err := startRuntimeUnlocked(4*time.Second, 1); err != nil {
						_ = writeEnabled(false)
						updateModuleDescription("status: failed ⚠️")
						return err
					}
					updateModuleDescription(currentStatusDesc())
				} else {
					stopWatchdogUnlocked()
					stopServerUnlocked()
					updateModuleDescription("status: disabled ❌")
				}
				return nil
			}); err != nil {
				return nil, err
			}
		}
		return status(), nil
	case "clearlogs":
		flushLogDedupe()
		rotateMu.Lock()
		logMu.Lock()
		if logFile != nil {
			_ = logFile.Close()
			logFile = nil
		}
		for _, name := range []string{"tgws.log", "daemon.log", "supervisor.log", "watchdog.log"} {
			_ = os.Truncate(path(name), 0)
		}
		logMu.Unlock()
		rotateMu.Unlock()
		return map[string]any{"cleared": true}, nil
	case "exportDiagnostics", "export_diagnostics":
		st := status()
		st.CustomCFWorker = redactWorkerTarget(st.CustomCFWorker)
		diag := map[string]any{
			"status":   st,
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
		return runEndpointProbe(target, q.ProbeMTProto)
	default:
		return nil, fmt.Errorf("unknown command: %s", q.Cmd)
	}
}

// apiDispatch is the in-process entry point the native GUI uses instead of
// spawning a child for every click.
var apiDispatch = executeAPICommand

func executeAPIJSON(b []byte) ([]byte, error) {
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

func executeAPIPayload(arg string) ([]byte, error) {
	b, err := apiPayload([]byte(arg))
	if err != nil {
		return json.Marshal(map[string]any{"ok": false, "error": err.Error()})
	}
	return executeAPIJSON(b)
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

func shouldReleaseIdleHeap(minReleasable uint64) bool {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	if ms.HeapIdle <= ms.HeapReleased {
		return false
	}
	return ms.HeapIdle-ms.HeapReleased >= minReleasable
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
			if e := withRuntimeLock(func() error {
				// Clean up stale instances from prior boot or upgrade
				stopWatchdogUnlocked()
				stopServerUnlocked()
				if !readEnabled() {
					updateModuleDescription("status: disabled ❌")
					fmt.Println("TeleWEB disabled")
					return nil
				}
				// Start the listener before installing REDIRECT rules: rules that
				// point at a not-yet-listening port blackhole Telegram traffic.
				if e := startRuntimeUnlocked(4*time.Second, 5); e != nil {
					return e
				}
				updateActiveModuleDescription()
				fmt.Println("TeleWEB transport started")
				return nil
			}); e != nil {
				logf("boot: failed to start runtime: %v", e)
				fmt.Fprintln(os.Stderr, e)
				updateModuleDescription("status: failed ⚠️")
				os.Exit(1)
			}
			return
		case "stop":
			stopAllRuntime()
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
			updateActiveModuleDescription()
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
		flushLogDedupe()
		_ = ln.Close()
		if globalWsPool != nil {
			globalWsPool.Close()
		}
		workerStop()
		persistLearnedDCWG.Wait()
		persistLearnedDCs()
		if redirectorSupported() {
			stopRedirector()
		}
		cleanupRules()
		_ = os.Remove(path("tgws.pid"))
		flushLogDedupe()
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
		go acceptClients(ln6, "tcp6")
		logf("local proxy listening on %s:%d; IPv6 ready", listenHost6, port)
	}
	go selfDialJanitor(workerCtx)
	if redirectorSupported() {
		if err := startRedirector(); err != nil {
			logf("redirector: failed to start: %v", err)
		} else {
			defer stopRedirector()
		}
	}
	logf("local proxy listening on %s:%d; %s; go=%s", listenHost4, port, procSummary(os.Getpid()), runtimeVersion())
	writeStatus()
	sleepWake := newSleepWakeDetector()
	routeChanges := routeChangeDetector{active: defaultRouteSource()}
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-workerCtx.Done():
				return
			case <-t.C:
				source := defaultRouteSource()
				if workerCtx.Err() != nil {
					return
				}
				if drift, woke := sleepWake.observe(time.Now(), sleepWakeDriftThreshold); woke {
					routeChanges = routeChangeDetector{active: source}
					resetTransientStateOnWake(fmt.Sprintf("sleep/doze wake (+%s)", drift.Round(time.Second)))
				} else if routeChanges.observe(source, time.Now()) {
					resetTransientStateOnWake("default route changed or restored")
					if globalWsPool != nil && readEnabled() {
						globalWsPool.rotate()
					}
				}
				if redirectorSupported() && readEnabled() && !localRedirectorHealthy() {
					logf("redirector: local redirector stopped unexpectedly; attempting restart")
					_ = startRedirector()
				}
				writeStatusPeriodic(time.Now(), statusMetrics())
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
				// When there are no active flows, return unused heap pages to OS only
				// when releasable idle heap exceeds 8 MiB to avoid forced 60s STW GCs.
				if atomic.LoadInt64(&active) == 0 && shouldReleaseIdleHeap(8<<20) {
					debug.FreeOSMemory()
				}
			}
		}
	}()
	if isAndroidRuntime() {
		go serveWatchdogLoop(workerCtx)
	}
	acceptClients(ln, "tcp4")
}

func acceptClients(ln net.Listener, network string) {
	for {
		c, e := ln.Accept()
		if e != nil {
			if handleAcceptError(e, network) {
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

var (
	reIPv4          = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b`)
	reIPv6Candidate = regexp.MustCompile(`(?i)[0-9a-f]*:[0-9a-f:]*:[0-9a-f]*`)
	reSecretParam   = regexp.MustCompile(`(?i)([?&](?:token|key|secret|auth|password)=)[^&\s"'<>]+`)
)

func redactWorkerTarget(w string) string {
	w = strings.TrimSpace(w)
	if w == "" {
		return ""
	}
	if q := strings.IndexByte(w, '?'); q != -1 {
		w = w[:q] + "?[redacted]"
	}
	return w
}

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
	s = reIPv6Candidate.ReplaceAllStringFunc(s, func(cand string) string {
		addr, err := netip.ParseAddr(cand)
		if err != nil || !addr.Is6() {
			return cand
		}
		if addr == netip.IPv6Loopback() || addr.IsUnspecified() {
			return cand
		}
		return "[ipv6-redacted]"
	})
	s = reSecretParam.ReplaceAllString(s, `${1}[redacted]`)
	return s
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

	// 5. Check Direct Telegram WSS Frontends (WSS + MTProto resPQ across DC1..DC5)
	fmt.Println()
	fmt.Println("5. Direct Telegram WSS Frontends (WSS + MTProto resPQ):")
	type frontProbeOut struct {
		line string
		ok   bool
	}
	frontResults := make([]frontProbeOut, 5)
	var frontWG sync.WaitGroup
	for dc := 1; dc <= 5; dc++ {
		fronts := dcWSFronts[dc]
		if len(fronts) == 0 {
			continue
		}
		f := fronts[0]
		idx := dc - 1
		frontWG.Add(1)
		go func(dc int, f wsFrontSpec, idx int) {
			defer frontWG.Done()
			start := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			raw, err := hedgedTrackedDial(ctx, "tcp4", net.JoinHostPort(f.ip, "443"), 1500*time.Millisecond, 400*time.Millisecond, 2)
			var ws *wsConn
			if err == nil {
				setConnSockOpts(raw)
				ws, err = finishTelegramWSPath(ctx, raw, f.chatHost, "/apiws")
				if err != nil {
					_ = raw.Close()
				}
			}
			var mtErr error
			if err == nil && ws != nil {
				mtErr = probeWSRouteMTProto(ws, int16(dc), 2000*time.Millisecond)
				_ = ws.Close()
			}
			cancel()
			dur := time.Since(start).Round(time.Millisecond)
			label := fmt.Sprintf("DC%d (%s@%s)", dc, f.chatHost, f.ip)
			if isRedact {
				label = redactSensitive(label)
			}
			if err == nil && mtErr == nil {
				frontResults[idx] = frontProbeOut{
					line: fmt.Sprintf("  %-38s ... [OK ]  %v (resPQ OK)\n", label, dur),
					ok:   true,
				}
			} else if err == nil {
				frontResults[idx] = frontProbeOut{
					line: fmt.Sprintf("  %-38s ... [WARN] %v (WSS OK, resPQ: %v)\n", label, dur, mtErr),
				}
			} else {
				frontResults[idx] = frontProbeOut{
					line: fmt.Sprintf("  %-38s ... [FAIL] %v (%v)\n", label, dur, err),
				}
			}
		}(dc, f, idx)
	}
	frontWG.Wait()
	for _, r := range frontResults {
		if r.line != "" {
			fmt.Print(r.line)
		}
		if r.ok {
			anyOK = true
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
