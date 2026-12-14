package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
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
