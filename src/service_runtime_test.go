package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestParseProcCgroups(t *testing.T) {
	input := "12:cpuset:/top-app\n0::/uid_10123/pid_456\n7:freezer:/apps\ninvalid\n"
	got := parseProcCgroups(input)
	if len(got) != 3 {
		t.Fatalf("expected 3 cgroup entries, got %d: %#v", len(got), got)
	}
	if got[0].hierarchy != "12" || got[0].controllers != "cpuset" || got[0].path != "/top-app" {
		t.Fatalf("unexpected cpuset entry: %#v", got[0])
	}
	if got[1].hierarchy != "0" || got[1].controllers != "" || got[1].path != "/uid_10123/pid_456" {
		t.Fatalf("unexpected unified entry: %#v", got[1])
	}
	if got[2].controllers != "freezer" || got[2].path != "/apps" {
		t.Fatalf("unexpected freezer entry: %#v", got[2])
	}
}

func TestParseProcCgroupsNormalizesRootAndPath(t *testing.T) {
	got := parseProcCgroups("0::/\n1:cpuset:////system/../top-app\n")
	if len(got) != 2 || got[0].path != "/" || got[1].path != "/top-app" {
		t.Fatalf("unexpected normalized entries: %#v", got)
	}
}

func TestRunCmdRetriesOnlyLockFailures(t *testing.T) {
	if marker := os.Getenv("TELEWEB_TEST_COMMAND_MARKER"); marker != "" {
		previous, _ := os.ReadFile(marker)
		if err := os.WriteFile(marker, append(previous, 'x'), 0600); err != nil {
			t.Fatal(err)
		}
		if len(previous) == 0 || os.Getenv("TELEWEB_TEST_COMMAND_ERROR") == "exit status 4" {
			fmt.Fprintln(os.Stderr, os.Getenv("TELEWEB_TEST_COMMAND_ERROR"))
			os.Exit(4)
		}
		return
	}
	for _, output := range []string{"exit status 4", "Can't lock xtables.lock"} {
		t.Run(output, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "attempts")
			t.Setenv("TELEWEB_TEST_COMMAND_MARKER", marker)
			t.Setenv("TELEWEB_TEST_COMMAND_ERROR", output)
			err := runCmd(os.Args[0], "-test.run=^TestRunCmdRetriesOnlyLockFailures$")
			attempts, readErr := os.ReadFile(marker)
			if readErr != nil {
				t.Fatal(readErr)
			}
			want := 2
			if output == "exit status 4" {
				want = 1
				if err == nil {
					t.Fatal("expected non-lock command failure")
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if len(attempts) != want {
				t.Fatalf("got %d attempts, want %d", len(attempts), want)
			}
		})
	}
}

func TestIsLocalAddrInUse(t *testing.T) {
	if !isLocalAddrInUse(errors.New("bind: address already in use")) {
		t.Error("expected true for standard bind address already in use")
	}
	if !isLocalAddrInUse(errors.New("bind: Only one usage of each socket address (protocol/network address/port) is normally permitted.")) {
		t.Error("expected true for Windows WSAEADDRINUSE text")
	}
	if !isLocalAddrInUse(errors.New("WSAEADDRINUSE 10048")) {
		t.Error("expected true for 10048 code")
	}
	if isLocalAddrInUse(errors.New("connection refused")) {
		t.Error("expected false for connection refused")
	}
	if isLocalAddrInUse(nil) {
		t.Error("expected false for nil error")
	}
}

func TestIsPidAlive(t *testing.T) {
	if !isPidAlive(os.Getpid()) {
		t.Fatal("own process must be reported alive")
	}
	// An impossible pid must be dead on every supported platform: on Windows
	// os.FindProcess alone reported every pid as alive.
	if isPidAlive(1 << 30) {
		t.Fatal("impossible pid reported alive")
	}
}

// TestSelfDialJanitorExitOnContext ensures selfDialJanitor gracefully terminates
// when the worker context is cancelled.
func TestSelfDialJanitorExitOnContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		selfDialJanitor(ctx)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("selfDialJanitor did not exit when context was cancelled")
	}
}

func TestWarnProtect_CeilingInvariant(t *testing.T) {
	origProtect := make(map[any]any)
	protectWarnings.Range(func(k, v any) bool {
		origProtect[k] = v
		protectWarnings.Delete(k)
		return true
	})
	defer func() {
		protectWarnings.Range(func(k, _ any) bool {
			protectWarnings.Delete(k)
			return true
		})
		for k, v := range origProtect {
			protectWarnings.Store(k, v)
		}
	}()

	for pid := 10000; pid < 11000; pid++ {
		warnProtect(pid, fmt.Sprintf("warning for pid %d", pid))
		var count int
		protectWarnings.Range(func(_, _ any) bool {
			count++
			return true
		})
		if count > 128 {
			t.Fatalf("protectWarnings exceeded hard cap: got %d, max allowed 128", count)
		}
	}
}

func TestServeOnPort_OccupiedPreservesPIDAndStatus(t *testing.T) {
	origDir := getBaseDir()
	tmpDir := t.TempDir()
	setBaseDir(tmpDir)
	shutdownMu.Lock()
	origHooksLen := len(shutdownHooks)
	shutdownMu.Unlock()
	t.Cleanup(func() {
		logMu.Lock()
		if logFile != nil {
			_ = logFile.Close()
			logFile = nil
		}
		logMu.Unlock()
		setBaseDir(origDir)
	})

	pidPath := filepath.Join(tmpDir, "tgws.pid")
	statusPath := filepath.Join(tmpDir, "status.json")
	if err := os.WriteFile(pidPath, []byte("99999\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statusPath, []byte(`{"running":true}`), 0600); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port := 0
	for _, c := range portStr {
		port = port*10 + int(c-'0')
	}

	serveOnPort(port)

	gotPID, err := os.ReadFile(pidPath)
	if err != nil || string(gotPID) != "99999\n" {
		t.Fatalf("tgws.pid modified on occupied port bind: %q err=%v", gotPID, err)
	}
	gotStatus, err := os.ReadFile(statusPath)
	if err != nil || string(gotStatus) != `{"running":true}` {
		t.Fatalf("status.json modified on occupied port bind: %q err=%v", gotStatus, err)
	}
	shutdownMu.Lock()
	afterHooksLen := len(shutdownHooks)
	shutdownMu.Unlock()
	if afterHooksLen != origHooksLen {
		t.Fatalf("shutdownHooks mutated (%d -> %d) when serveOnPort failed to bind", origHooksLen, afterHooksLen)
	}
}

func TestHedgedDialWith_RecoversWhenFirstStallsAndClosesLoser(t *testing.T) {
	var attempts atomic.Int32
	lateConnClosed := make(chan struct{}, 1)
	winA, winB := net.Pipe()
	defer winA.Close()
	defer winB.Close()

	closeChan := make(chan struct{})
	loseA, loseB := net.Pipe()
	defer loseB.Close()
	go func() {
		// Wait until pipe is closed cleanly.
		var buf [1]byte
		_, _ = loseB.Read(buf[:])
		close(closeChan)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	got, err := hedgedDialWith(ctx, func(c context.Context) (net.Conn, error) {
		n := attempts.Add(1)
		if n == 1 {
			<-c.Done()
			// Return a connection slightly after cancellation to ensure drain closes it.
			lateConnClosed <- struct{}{}
			return loseA, nil
		}
		return winA, nil
	}, 20*time.Millisecond, 3)
	if err != nil {
		t.Fatalf("hedgedDialWith failed: %v", err)
	}
	if got != winA {
		t.Fatalf("expected winning conn from second attempt, got %v", got)
	}
	if attempts.Load() < 2 {
		t.Fatalf("expected >= 2 attempts, got %d", attempts.Load())
	}
	select {
	case <-lateConnClosed:
	case <-time.After(1 * time.Second):
		t.Fatal("stalled attempt was not cancelled on winner arrival")
	}
	select {
	case <-closeChan:
	case <-time.After(1 * time.Second):
		t.Fatal("late connection from stalled attempt was not closed by drainer")
	}
}

func TestHedgedDialWith_StopsImmediatelyOnConnectionRefused(t *testing.T) {
	var attempts atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, err := hedgedDialWith(ctx, func(c context.Context) (net.Conn, error) {
		attempts.Add(1)
		return nil, syscall.ECONNREFUSED
	}, 15*time.Millisecond, 3)
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("expected ECONNREFUSED, got %v", err)
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("expected immediate stop on ECONNREFUSED without retries, got %d attempts", got)
	}
}

func TestHedgedTrackedDial_ConnectsLocalListener(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- c
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := hedgedTrackedDial(ctx, "tcp4", ln.Addr().String(), 1200*time.Millisecond, 300*time.Millisecond, 3)
	if err != nil {
		t.Fatalf("hedgedTrackedDial failed: %v", err)
	}
	_ = conn.Close()
	if peer := <-accepted; peer != nil {
		_ = peer.Close()
	}
}

func TestWave2_1_IptablesBatchScriptsAndSaveParser(t *testing.T) {
	cidrs := []string{"149.154.160.0/20", "91.108.4.0/22"}

	// Healthy universal nat table (with PREROUTING) passes in 1 parse.
	healthyNat := `*nat
:PREROUTING ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:TELEWEB - [0:0]
-A PREROUTING -p tcp -j TELEWEB
-A OUTPUT -m owner ! --uid-owner 0 -j TELEWEB
-A TELEWEB -d 149.154.160.0/20 -p tcp -j REDIRECT --to-ports 17841
-A TELEWEB -d 91.108.4.0/22 -p tcp -j REDIRECT --to-ports 17841
COMMIT
`
	if !parseNatSaveHealthy(healthyNat, cidrs, 17841, true) {
		t.Fatal("expected valid iptables-save dump to pass parseNatSaveHealthy")
	}
	if parseNatSaveHealthy(healthyNat, cidrs, 17842, true) {
		t.Fatal("wrong REDIRECT port must fail parseNatSaveHealthy")
	}

	// Legacy per-UID jump alone must NOT satisfy universal health check.
	perUIDOnly := `*nat
:TELEWEB - [0:0]
-A OUTPUT -m owner --uid-owner 10234 -j TELEWEB
-A TELEWEB -d 149.154.160.0/20 -p tcp -j REDIRECT --to-ports 17841
-A TELEWEB -d 91.108.4.0/22 -p tcp -j REDIRECT --to-ports 17841
COMMIT
`
	if parseNatSaveHealthy(perUIDOnly, cidrs, 17841, false) {
		t.Fatal("per-UID jump must not pass universal OUTPUT health check")
	}

	// TELEWEB_OUT helper chain fallback satisfies OUTPUT check when PREROUTING not required.
	outHelperNat := `*nat
:TELEWEB - [0:0]
:TELEWEB_OUT - [0:0]
-A OUTPUT -j TELEWEB_OUT
-A TELEWEB_OUT -j TELEWEB
-A TELEWEB -d 149.154.160.0/20 -p tcp -j REDIRECT --to-ports 17841
-A TELEWEB -d 91.108.4.0/22 -p tcp -j REDIRECT --to-ports 17841
COMMIT
`
	if !parseNatSaveHealthy(outHelperNat, cidrs, 17841, false) {
		t.Fatal("TELEWEB_OUT fallback chain should pass parseNatSaveHealthy")
	}
	if parseNatSaveHealthy(outHelperNat, cidrs, 17841, true) {
		t.Fatal("missing PREROUTING jump must fail when checkPrerouting=true")
	}

	// Cleanup restore skips empty clean table and emits deletes when stale rules exist.
	if _, needed := buildNatCleanupRestoreScript("*nat\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n", "TELEWEB"); needed {
		t.Fatal("clean nat dump must not emit restore cleanup script")
	}
	cleanupScript, needed := buildNatCleanupRestoreScript(outHelperNat, "TELEWEB")
	if !needed || !strings.Contains(cleanupScript, "-D OUTPUT -j TELEWEB_OUT") || !strings.Contains(cleanupScript, "-X TELEWEB_OUT") || !strings.Contains(cleanupScript, "-X TELEWEB") {
		t.Fatalf("unexpected cleanup restore script:\n%s", cleanupScript)
	}

	// Setup restore script cleans old jumps and writes atomic TELEWEB rules.
	mainScript, prScript := buildNatSetupRestoreScript(perUIDOnly, cidrs, "TELEWEB", 17841)
	if !strings.Contains(mainScript, "-D OUTPUT -m owner --uid-owner 10234 -j TELEWEB") ||
		!strings.Contains(mainScript, "-A TELEWEB -p tcp -d 149.154.160.0/20 -j REDIRECT --to-ports 17841") ||
		!strings.Contains(mainScript, "-I OUTPUT 1 -m owner ! --uid-owner 0 -j TELEWEB") {
		t.Fatalf("unexpected setup restore script:\n%s", mainScript)
	}
	if !strings.Contains(prScript, "-I PREROUTING 1 -p tcp -j TELEWEB") {
		t.Fatalf("unexpected PREROUTING script:\n%s", prScript)
	}

	filterDump := `*filter
-A OUTPUT -d 2001:b28:f23d::/48 -p tcp -m owner ! --uid-owner 0 -j REJECT --reject-with tcp-reset
-A FORWARD -d 2001:b28:f23d::/48 -p tcp -j DROP
-A OUTPUT -d 2001:4860:4860::8888/128 -p tcp -j DROP
COMMIT
`
	deletes := collectFilterDeleteLines(filterDump, []string{"2001:b28:f23d::/48"})
	if len(deletes) != 2 || strings.Contains(strings.Join(deletes, "\n"), "4860:4860") {
		t.Fatalf("collectFilterDeleteLines matched unexpected rules: %v", deletes)
	}
}
