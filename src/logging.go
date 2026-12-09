package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"
)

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
	tail, ok := readLogTailBytes(path("tgws.log"), keepSize)
	if !ok || len(tail) == 0 {
		return
	}
	_ = f.Truncate(0)
	_, _ = f.Seek(0, io.SeekStart)
	_, _ = f.Write(tail)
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

// trimLogFileIfLarge bounds auxiliary log files (daemon.log, watchdog.log) before reopening.
func trimLogFileIfLarge(file string, keepSize int64) {
	fi, err := os.Stat(file)
	if err != nil || fi.Size() <= 2*keepSize {
		return
	}
	tail, ok := readLogTailBytes(file, int(keepSize))
	if !ok || len(tail) == 0 {
		return
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return
	}
	_, _ = f.Write(tail)
	_ = f.Close()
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
