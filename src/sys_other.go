//go:build !linux && !windows

package main

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
)

func defaultBaseDir() string {
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "teleweb")
	}
	return "teleweb-data"
}

func isAndroidRuntime() bool { return false }

func setDaemonProcAttr(cmd *exec.Cmd) {
	// setsid is not supported on non-linux OS
}

func killProcess(pid int) error {
	if pid <= 1 {
		return nil
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Kill()
}

// killProcessForce mirrors killProcess on non-Linux platforms where p.Kill()
// is already unconditional.
func killProcessForce(pid int) error {
	return killProcess(pid)
}

func notifySignals(ch chan<- os.Signal) {
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
}

func originalDestination(c net.Conn) (netip.AddrPort, error) {
	return netip.AddrPort{}, errors.New("SO_ORIGINAL_DST is only supported on Linux")
}

func setReuseAddr(raw syscall.RawConn) error  { return nil }
func setDialSockOpts(c syscall.RawConn) error { return nil }
func clearDialLinger(net.Conn)                {}
func osProcessMemoryBytes() (int64, int64)    { return 0, 0 }
func fileOwnerUID(os.FileInfo) (int, bool)    { return 0, false }
func verifyTGWSProcessImage(pid int) bool     { return isPidAlive(pid) }

// startConsole has no work to do outside Windows: the CLI already has a
// terminal, or the process was started without one on purpose.
func startConsole() {}

func setCmdNoWindow(cmd *exec.Cmd) {}

func resetNetworkStack() error { return nil }

func checkFDLimit()   {}
func warnFDPressure() {}
