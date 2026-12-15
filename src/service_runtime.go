package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	stdpath "path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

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
	return verifyTGWSProcessImage(p)
}

func ensureServerUnlocked() error {
	if pidAlive() {
		return nil
	}
	self, e := os.Executable()
	if e != nil {
		return e
	}
	trimLogFileIfLarge(path("daemon.log"), 128*1024)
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

func ensureServer() error {
	return withRuntimeLock(ensureServerUnlocked)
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
		if info, err := de.Info(); err == nil {
			if uid, ok := fileOwnerUID(info); ok && !uidSet[uid] {
				continue
			}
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
		// Platforms without procfs (Windows): verify image belongs to TeleWEB rather
		// than accepting any reused OS PID.
		return isPidAlive(pid) && verifyTGWSProcessImage(pid)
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

func ensureWatchdogUnlocked() error {
	if isAndroidRuntime() {
		// On Android, serveWatchdogLoop runs inside `tgws serve`, avoiding a
		// duplicate resident Go runtime process; remove any legacy watchdog pidfile.
		_ = os.Remove(path("watchdog.pid"))
		return nil
	}
	if watchdogAlive() {
		return nil
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	trimLogFileIfLarge(path("watchdog.log"), 128*1024)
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

func ensureWatchdog() error {
	return withRuntimeLock(ensureWatchdogUnlocked)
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

func stopWatchdogUnlocked() {
	pid := readPIDFile("watchdog.pid")
	if pid > 1 && pid != os.Getpid() && processHasArg(pid, "watchdog") {
		stopPID(pid)
	}
	_ = os.Remove(path("watchdog.pid"))
}

func stopWatchdog() {
	_ = withRuntimeLock(func() error {
		stopWatchdogUnlocked()
		return nil
	})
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
func startRuntimeUnlocked(timeout time.Duration, retries int) error {
	if err := ensureServerUnlocked(); err != nil {
		return err
	}
	if !waitForListener(timeout) {
		stopServerUnlocked()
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
		stopServerUnlocked()
		return lastErr
	}
	protectTargetAppProcesses()
	if err := ensureWatchdogUnlocked(); err != nil {
		logf("runtime: failed to start watchdog: %v", err)
	}
	return nil
}

func startRuntime(timeout time.Duration, retries int) error {
	return withRuntimeLock(func() error {
		return startRuntimeUnlocked(timeout, retries)
	})
}

// restoreDaemon replaces a dead or unresponsive daemon and reinstalls the
// redirect rules: stopServer drops stale rules before the listener is
// replaced, and rules return only once the new listener is up so traffic is
// never pointed at a port nobody listens on.
func restoreDaemonUnlocked() error {
	stopServerUnlocked()
	if err := startRuntimeUnlocked(4*time.Second, 1); err != nil {
		return fmt.Errorf("restore daemon: %w", err)
	}
	return nil
}

func restoreDaemon() error {
	return withRuntimeLock(restoreDaemonUnlocked)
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
			if daemonOK && rulesOK {
				updateActiveModuleDescription()
			} else if !readEnabled() {
				updateModuleDescription("status: disabled ❌")
			} else {
				updateModuleDescription("status: failed ⚠️")
			}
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
		if ip6Installed, ip6Failed := readIPv6RuleState(); ip6Installed && !ip6Failed && !ip6RulesHealthy() {
			logf("watchdog: ip6tables rules reset or corrupted, scheduling restore")
			recordIPv6RuleState(false, true)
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

// serveWatchdogLoop runs the Android rule-health, IPv6 retry, and Telegram cgroup
// protection checks inside the daemon process so Android does not host a second
// resident Go runtime (`tgws watchdog`) alongside `tgws serve`.
func serveWatchdogLoop(ctx context.Context) {
	logf("watchdog: in-process monitor started inside serve (30s interval)")
	tickCount := 0
	lastRulesOK := true
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tickCount++
			if !readEnabled() {
				continue
			}
			if tickCount%20 == 1 {
				protectProcess(os.Getpid())
			}
			discoverActiveTelegramClients()
			protectTargetAppProcesses()
			rulesOK := rulesHealthy()
			if tickCount%20 == 0 {
				logf("watchdog: heartbeat enabled=true rules_ok=%t; daemon{%s}", rulesOK, procSummary(os.Getpid()))
			}
			if rulesOK != lastRulesOK {
				logf("watchdog: rules %t->%t; %s", lastRulesOK, rulesOK, procSummary(os.Getpid()))
				if rulesOK {
					updateActiveModuleDescription()
				} else if !readEnabled() {
					updateModuleDescription("status: disabled ❌")
				} else {
					updateModuleDescription("status: failed ⚠️")
				}
				lastRulesOK = rulesOK
			}
			if ip6Installed, ip6Failed := readIPv6RuleState(); ip6Installed && !ip6Failed && !ip6RulesHealthy() {
				logf("watchdog: ip6tables rules reset or corrupted, scheduling restore")
				recordIPv6RuleState(false, true)
				ip6LastRetry.Store(0)
			}
			retryFailedIPv6Rules()
			if !rulesOK {
				logf("watchdog: iptables rules reset or corrupted, restoring; iptables=%q", findBin("iptables"))
				if err := withRuntimeLock(func() error {
					if readEnabled() && !rulesHealthy() {
						return setupRules()
					}
					return nil
				}); err != nil {
					logf("watchdog: failed to restore iptables: %v", err)
				}
				lastRulesOK = rulesHealthy()
				if lastRulesOK {
					updateActiveModuleDescription()
				}
			}
		}
	}
}

// ensureRuntime is intentionally idempotent so the Android service loop can
// recover from boot races (Telegram package/iptables not ready yet) without
// restarting a healthy transport on every pass.
func ensureRuntimeUnlocked() error {
	if !readEnabled() {
		stopWatchdogUnlocked()
		stopServerUnlocked()
		updateModuleDescription("status: disabled ❌")
		return nil
	}
	if !daemonHealthy() {
		logf("supervisor: daemon/listener missing, restoring")
		if err := restoreDaemonUnlocked(); err != nil {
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
	if err := ensureWatchdogUnlocked(); err != nil {
		return err
	}
	return nil
}

func ensureRuntime() error {
	return withRuntimeLock(ensureRuntimeUnlocked)
}

func stopServerUnlocked() {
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
	_ = os.Remove(path("status.json"))
	cleanupRules()
	if redirectorSupported() {
		stopRedirector()
	}
}

func stopServer() {
	_ = withRuntimeLock(func() error {
		stopServerUnlocked()
		return nil
	})
}

func stopAllRuntime() {
	_ = withRuntimeLock(func() error {
		stopWatchdogUnlocked()
		stopServerUnlocked()
		return nil
	})
}
