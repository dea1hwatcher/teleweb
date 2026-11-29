//go:build !windows

package main

import (
	"errors"
	"syscall"
)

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
