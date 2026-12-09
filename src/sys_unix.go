//go:build !windows

package main

import (
	"errors"
	"os"
	"syscall"
)

func withRuntimeLock(fn func() error) error {
	ensureDir()
	f, err := os.OpenFile(path("runtime.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return fn()
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fn()
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()
	return fn()
}

func isPidAlive(pid int) bool {
	if pid <= 1 {
		return false
	}
	// os.FindProcess succeeds for any positive PID on Unix, so it cannot
	// tell a stale pid file from a live daemon. Signal 0 probes existence
	// without delivering anything; EPERM still means the process exists.
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}
