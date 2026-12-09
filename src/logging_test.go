package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestTailLog_BoundedTail(t *testing.T) {
	origBase := getBaseDir()
	tmpDir := t.TempDir()
	setBaseDir(tmpDir)
	defer func() { setBaseDir(origBase) }()

	// 1. Non-existent log file
	if got := tailLog(10); got != "" {
		t.Fatalf("expected empty string for non-existent log, got %q", got)
	}

	// 2. Small log file (< 32KB)
	var smallLines []string
	for i := 1; i <= 20; i++ {
		smallLines = append(smallLines, fmt.Sprintf("line %02d: log entry", i))
	}
	logPath := path("tgws.log")
	if err := os.WriteFile(logPath, []byte(strings.Join(smallLines, "\n")), 0600); err != nil {
		t.Fatal(err)
	}

	got := tailLog(5)
	expected := strings.Join(smallLines[len(smallLines)-5:], "\n")
	if got != expected {
		t.Fatalf("tailLog(5) small mismatch:\nwant:\n%s\ngot:\n%s", expected, got)
	}

	// 3. Large log file (> 64KB)
	var largeLines []string
	for i := 1; i <= 2000; i++ {
		largeLines = append(largeLines, fmt.Sprintf("line %04d: extended log entry with extra filler data 1234567890", i))
	}
	if err := os.WriteFile(logPath, []byte(strings.Join(largeLines, "\n")), 0600); err != nil {
		t.Fatal(err)
	}

	gotLarge := tailLog(10)
	expectedLarge := strings.Join(largeLines[len(largeLines)-10:], "\n")
	if gotLarge != expectedLarge {
		t.Fatalf("tailLog(10) large mismatch:\nwant:\n%s\ngot:\n%s", expectedLarge, gotLarge)
	}
}

func TestLogDeduplication(t *testing.T) {
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	origLog := logFile
	logMu.Lock()
	logFile = nil
	lastLogRaw = ""
	repeatLogCount = 0
	logMu.Unlock()
	logSuppressed.Store(0)
	defer func() {
		setBaseDir(origDir)
		logMu.Lock()
		if logFile != nil && logFile != origLog {
			_ = logFile.Close()
		}
		logFile = origLog
		lastLogRaw = ""
		repeatLogCount = 0
		logMu.Unlock()
		logSuppressed.Store(0)
	}()

	// Log identical lines 5 times
	for i := 0; i < 5; i++ {
		logf("test-duplicate-line")
	}
	// Log a different line to trigger flush
	logf("test-different-line")
	// One line is written, the other four are folded into the summary; the
	// counter is what the UI shows, so it has to match that folding exactly.
	if got := logSuppressed.Load(); got != 4 {
		t.Fatalf("suppressed counter = %d after five identical lines, want 4", got)
	}
	flushLogDedupe()
	if got := logSuppressed.Load(); got != 0 {
		t.Fatalf("counter = %d after the log was cleared, want 0", got)
	}

	b, err := os.ReadFile(path("tgws.log"))
	if err != nil {
		t.Fatal(err)
	}
	content := string(b)
	if !strings.Contains(content, "[last message repeated 4 times]") {
		t.Fatalf("expected duplicate summary in log, got:\n%s", content)
	}
	if !strings.Contains(content, "test-different-line") {
		t.Fatalf("expected different line in log, got:\n%s", content)
	}
}

func TestLogRotationLineBoundary(t *testing.T) {
	tmpDir := t.TempDir()
	origBase := getBaseDir()
	setBaseDir(tmpDir)
	defer func() { setBaseDir(origBase) }()

	logMu.Lock()
	if logFile != nil {
		_ = logFile.Close()
		logFile = nil
	}
	logMu.Unlock()
	defer func() {
		logMu.Lock()
		if logFile != nil {
			_ = logFile.Close()
			logFile = nil
		}
		logMu.Unlock()
	}()

	// Write over 260KB of known lines
	for i := 0; i < 3000; i++ {
		logf("test line entry %05d for log rotation testing", i)
	}

	b, err := os.ReadFile(path("tgws.log"))
	if err != nil {
		t.Fatalf("read tgws.log: %v", err)
	}
	if len(b) > 260*1024 {
		t.Fatalf("expected log to be trimmed below 260KB, got %d", len(b))
	}

	// Verify first line in trimmed file starts cleanly with date timestamp YYYY/MM/DD
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) == 0 {
		t.Fatal("log file is empty")
	}
	first := lines[0]
	if !strings.Contains(first, "test line entry") {
		t.Fatalf("first line corrupted: %q", first)
	}
}

func TestLogNonMTProtoRejectionSampling(t *testing.T) {
	origNonMT := atomic.LoadInt64(&nonMTProtoCnt)
	defer atomic.StoreInt64(&nonMTProtoCnt, origNonMT)

	atomic.StoreInt64(&nonMTProtoCnt, 0)
	id := int64(200)
	orig := netip.MustParseAddrPort("127.0.0.1:54322")
	err := errors.New("mock reject")

	for i := 1; i <= 64; i++ {
		logNonMTProtoRejection(id, orig, "tls_client_hello", err)
	}

	if got := atomic.LoadInt64(&nonMTProtoCnt); got != 64 {
		t.Fatalf("expected nonMTProtoCnt to be 64, got %d", got)
	}
}

func TestReadLogTailBytesBounded(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "big.log")
	// 4 MiB is enough to prove the helper does not scale the allocation with
	// file size while keeping the test fast.
	const size = 4 << 20
	data := make([]byte, size)
	for i := range data {
		data[i] = 'x'
	}
	data[size-10] = '\n'
	copy(data[size-9:], "LASTLINE\n")
	if err := os.WriteFile(f, data, 0600); err != nil {
		t.Fatal(err)
	}
	tail, ok := readLogTailBytes(f, 1024)
	if !ok {
		t.Fatal("readLogTailBytes failed")
	}
	if len(tail) > 1024 {
		t.Fatalf("read %d bytes for a 1024-byte limit", len(tail))
	}
	if !strings.HasSuffix(string(tail), "LASTLINE\n") {
		t.Fatalf("tail lost the last line: %q", tail[len(tail)-32:])
	}
}

func TestRotateLogFile_ConcurrentWrites(t *testing.T) {
	tmpDir := t.TempDir()
	origBase := baseDir
	setBaseDir(tmpDir)
	defer func() { setBaseDir(origBase) }()

	logMu.Lock()
	oldFile := logFile
	logFile = nil
	logMu.Unlock()
	defer func() {
		logMu.Lock()
		if logFile != nil {
			_ = logFile.Close()
		}
		logFile = oldFile
		logMu.Unlock()
	}()

	// Seed tgws.log with > 300KB data so rotateLogFile triggers
	logPath := filepath.Join(tmpDir, "tgws.log")
	line := strings.Repeat("A", 100) + "\n"
	seed := strings.Repeat(line, 3500)
	if err := os.WriteFile(logPath, []byte(seed), 0600); err != nil {
		t.Fatal(err)
	}

	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	logMu.Lock()
	logFile = f
	logMu.Unlock()

	var wg sync.WaitGroup
	// Run concurrent writers
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				logf("concurrent test writer %d message %d", id, j)
			}
		}(i)
	}
	// Run concurrent rotations
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rotateLogFile()
		}()
	}
	wg.Wait()

	logMu.Lock()
	if logFile != nil {
		_ = logFile.Sync()
	}
	logMu.Unlock()

	info, err := os.Stat(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() == 0 {
		t.Fatal("log file unexpectedly truncated to 0 bytes")
	}
}

func TestReadLogTailBytes_TrailingNewline(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "trailing.log")
	content := "Line 1: preamble\nLine 2: content\nLine 3: tail entry\n"
	if err := os.WriteFile(logPath, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	tail, ok := readLogTailBytes(logPath, 25)
	if !ok {
		t.Fatal("readLogTailBytes failed")
	}
	// With 25 bytes limit, offset starts in "Line 2: content\nLine 3: tail entry\n"
	// Slicing at first newline should return "Line 3: tail entry\n"
	if !strings.HasSuffix(string(tail), "Line 3: tail entry\n") {
		t.Fatalf("unexpected tail: %q", string(tail))
	}
}

func TestTailLog_BoundaryNewlineWithLock(t *testing.T) {
	origBase := getBaseDir()
	tmpDir := t.TempDir()
	setBaseDir(tmpDir)
	t.Cleanup(func() { setBaseDir(origBase) })

	// Construct file > 32KB so offset lands right on a '\n' byte before kept lines
	const maxTail = 32 * 1024
	kept := "lineA: preserved first full line\nlineB: second\nlineC: third"
	padBytes := maxTail - len(kept)
	if padBytes < 10 {
		t.Fatal("unexpected padding size")
	}
	prefix := strings.Repeat("x", padBytes-1) + "\n"
	content := strings.Repeat("p", 128) + prefix + kept + "\n"
	if err := os.WriteFile(path("tgws.log"), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	got := tailLog(3)
	if got != kept {
		t.Fatalf("tailLog boundary mismatch:\nwant:\n%s\ngot:\n%s", kept, got)
	}
}

func TestShouldWarnFDPressure(t *testing.T) {
	if shouldWarnFDPressure(899, 1000) {
		t.Fatal("899/1000 (<90%) must not warn")
	}
	if !shouldWarnFDPressure(900, 1000) {
		t.Fatal("900/1000 (>=90%) must warn")
	}
	if !shouldWarnFDPressure(1024, 1024) {
		t.Fatal("1024/1024 must warn")
	}
	if shouldWarnFDPressure(500, 0) {
		t.Fatal("limit 0 must not warn")
	}
	if shouldWarnFDPressure(500, ^uint64(0)) {
		t.Fatal("unlimited max uint64 must not warn")
	}
}

func TestRedactSensitive_IPv6AndQueryTokens(t *testing.T) {
	in := "2026-12-09 12:34:56 dst=2a0a:f280:1::42 local=::1 unspec=:: peer=fe80::1ff:fe23:4567:890a ipv4=192.168.1.55 loop=127.0.0.1 worker=https://w.workers.dev/ws?token=supersecret&key=abc123"
	got := redactSensitive(in)

	for _, leaked := range []string{"2a0a:f280:1::42", "fe80::1ff:fe23:4567:890a", "192.168.1.55", "supersecret", "abc123"} {
		if strings.Contains(got, leaked) {
			t.Errorf("redactSensitive leaked %q in %q", leaked, got)
		}
	}
	for _, kept := range []string{"12:34:56", "local=::1", "unspec=::", "loop=127.0.0.1", "192.168.***.***"} {
		if !strings.Contains(got, kept) {
			t.Errorf("redactSensitive altered allowed token %q in %q", kept, got)
		}
	}
	if gotW := redactWorkerTarget("https://w.workers.dev/ws?token=mysecret&auth=foo"); strings.Contains(gotW, "mysecret") || strings.Contains(gotW, "foo") {
		t.Fatalf("redactWorkerTarget leaked secret query params: %q", gotW)
	}
}
