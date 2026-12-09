//go:build windows

package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func defaultBaseDir() string {
	if d := os.Getenv("ProgramData"); d != "" {
		dir := filepath.Join(d, "teleweb")
		// Portable single-file exe run without admin rights cannot write to
		// ProgramData; fall back to the per-user app data directory.
		if err := os.MkdirAll(dir, 0700); err == nil {
			return dir
		}
	}
	if d := os.Getenv("LocalAppData"); d != "" {
		return filepath.Join(d, "teleweb")
	}
	return "teleweb-data"
}

func isAndroidRuntime() bool { return false }

// kernel32 is shared with the GUI file, which also calls into it.
var kernel32 = windows.NewLazySystemDLL("kernel32.dll")

var procAttachConsole = kernel32.NewProc("AttachConsole")

// startConsole attaches standard I/O to the console tgws was launched from, so
// the CLI still prints when the binary is built with -H=windowsgui.
func startConsole() { attachParentConsole() }

// attachParentConsole attaches standard I/O to the parent console if tgws was
// executed from Command Prompt or PowerShell, so CLI commands print their
// output even when compiled with -H=windowsgui. If launched by double-clicking
// in Explorer, this is a silent no-op and never allocates a console window.
func attachParentConsole() {
	if len(os.Args) <= 1 {
		return
	}
	// If stdout/stderr was already redirected to a pipe or file by the caller,
	// preserve that stream so CLI piping and automation keep working.
	h, _ := windows.GetStdHandle(windows.STD_OUTPUT_HANDLE)
	if ft, _ := windows.GetFileType(h); ft == windows.FILE_TYPE_PIPE || ft == windows.FILE_TYPE_DISK {
		return
	}
	const attachParentProcess = ^uintptr(0) // DWORD -1
	if r, _, _ := procAttachConsole.Call(attachParentProcess); r != 0 {
		if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			os.Stdout = f
			os.Stderr = f
		}
	}
}

func setCmdNoWindow(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
}

func setDaemonProcAttr(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP,
		HideWindow:    true,
	}
}

func isPidAlive(pid int) bool {
	if pid <= 1 {
		return false
	}
	if pid == os.Getpid() {
		return true
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	const stillActive = 259 // STILL_ACTIVE
	return code == stillActive
}

type processMemoryCounters struct {
	cb                         uint32
	pageFaultCount             uint32
	peakWorkingSetSize         uintptr
	workingSetSize             uintptr
	quotaPeakPagedPoolUsage    uintptr
	quotaPagedPoolUsage        uintptr
	quotaPeakNonPagedPoolUsage uintptr
	quotaNonPagedPoolUsage     uintptr
	pagefileUsage              uintptr
	peakPagefileUsage          uintptr
}

var (
	psapiDLL                   = windows.NewLazySystemDLL("psapi.dll")
	procK32GetProcessMemInfo   = kernel32.NewProc("K32GetProcessMemoryInfo")
	procPsapiGetProcessMemInfo = psapiDLL.NewProc("GetProcessMemoryInfo")
)

func osProcessMemoryBytes() (current, peak int64) {
	var pmc processMemoryCounters
	pmc.cb = uint32(unsafe.Sizeof(pmc))
	proc := procK32GetProcessMemInfo
	if proc.Find() != nil {
		proc = procPsapiGetProcessMemInfo
	}
	if proc.Find() != nil {
		return 0, 0
	}
	h := uintptr(windows.CurrentProcess())
	r, _, _ := proc.Call(h, uintptr(unsafe.Pointer(&pmc)), uintptr(pmc.cb))
	if r == 0 {
		return 0, 0
	}
	return int64(pmc.workingSetSize), int64(pmc.peakWorkingSetSize)
}

func fileOwnerUID(os.FileInfo) (int, bool) { return 0, false }

func withRuntimeLock(fn func() error) error {
	ensureDir()
	f, err := os.OpenFile(path("runtime.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return fn()
	}
	defer f.Close()
	var ol windows.Overlapped
	if err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ol); err != nil {
		return fn()
	}
	defer func() { _ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &ol) }()
	return fn()
}

func verifyTGWSProcessPID(pid int) error {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)

	var buf [windows.MAX_PATH]uint16
	sz := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &sz); err != nil {
		return err
	}
	base := strings.ToLower(filepath.Base(windows.UTF16ToString(buf[:sz])))
	selfBase := ""
	if exe, err := os.Executable(); err == nil {
		selfBase = strings.ToLower(filepath.Base(exe))
	}
	if strings.HasPrefix(base, "tgws") || strings.HasPrefix(base, "teleweb") || (selfBase != "" && base == selfBase) {
		return nil
	}
	return fmt.Errorf("PID %d belongs to %q, refusing to terminate unrelated process", pid, base)
}

func verifyTGWSProcessImage(pid int) bool {
	return verifyTGWSProcessPID(pid) == nil
}

func stopEventNameForPID(pid int) string {
	return fmt.Sprintf("Local\\TeleWEB_Stop_%d", pid)
}

func killProcess(pid int) error {
	if pid <= 1 {
		return nil
	}
	if err := verifyTGWSProcessPID(pid); err != nil {
		return err
	}
	if evName, err := windows.UTF16PtrFromString(stopEventNameForPID(pid)); err == nil {
		if ev, openErr := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, evName); openErr == nil {
			_ = windows.SetEvent(ev)
			_ = windows.CloseHandle(ev)
			return nil
		}
	}
	return killProcessForce(pid)
}

func killProcessForce(pid int) error {
	if pid <= 1 {
		return nil
	}
	if err := verifyTGWSProcessPID(pid); err != nil {
		return err
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	defer func() { _ = p.Release() }()
	return p.Kill()
}

func notifySignals(ch chan<- os.Signal) {
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	evName, err := windows.UTF16PtrFromString(stopEventNameForPID(os.Getpid()))
	if err != nil {
		return
	}
	ev, err := windows.CreateEvent(nil, 1, 0, evName)
	if err != nil || ev == 0 {
		return
	}
	go func() {
		defer windows.CloseHandle(ev)
		_, _ = windows.WaitForSingleObject(ev, windows.INFINITE)
		select {
		case ch <- syscall.SIGTERM:
		default:
		}
	}()
}

// originalDestination is resolved through the NAT table published by the
// WinDivert redirector: clients are rewritten to 127.0.0.1:<natPort>, and the
// original Telegram endpoint is recovered from the accepted socket's port.
func originalDestination(c net.Conn) (netip.AddrPort, error) {
	if ta, ok := c.RemoteAddr().(*net.TCPAddr); ok && ta.Port > 0 {
		if ap, ok := natLookup(uint16(ta.Port)); ok {
			return ap, nil
		}
	}
	return netip.AddrPort{}, errNoOriginalDst
}

func setReuseAddr(raw syscall.RawConn) error {
	var err error
	controlErr := raw.Control(func(fd uintptr) {
		err = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_REUSEADDR, 1)
	})
	if controlErr != nil {
		return controlErr
	}
	return err
}

func clearDialLinger(c net.Conn) {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		l := windows.Linger{Onoff: 0, Linger: 0}
		_ = windows.SetsockoptLinger(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_LINGER, &l)
	})
}

var errAdminRequired = errors.New("administrator privileges are required for transparent interception on Windows (run from an elevated console)")

func setDialSockOpts(c syscall.RawConn) error {
	_ = setReuseAddr(c)
	return c.Control(func(fd uintptr) {
		// Set SO_LINGER with zero timeout so aborted/cancelled dials terminate
		// immediately with RST instead of having the Windows TCP stack retransmit
		// SYN packets for tens of seconds in the background. Clear it via
		// clearDialLinger once the handshake completes.
		l := windows.Linger{Onoff: 1, Linger: 0}
		_ = windows.SetsockoptLinger(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_LINGER, &l)
	})
}

// localProxyPointsAtOurPort reports whether the Windows Internet Settings
// proxy string points at this daemon's listener. Disabling "any localhost
// proxy" used to kill Fiddler, local dev servers and other VPN clients on
// the "Reset network" button.
func localProxyPointsAtOurPort(proxyServer string) bool {
	ourPort := strconv.Itoa(defaultPort)
	for _, part := range strings.Split(strings.ToLower(proxyServer), ";") {
		part = strings.TrimSpace(part)
		if eq := strings.IndexByte(part, '='); eq >= 0 {
			part = strings.TrimSpace(part[eq+1:])
		}
		part = strings.TrimPrefix(part, "http://")
		part = strings.TrimPrefix(part, "https://")
		part = strings.TrimPrefix(part, "socks5://")
		part = strings.TrimPrefix(part, "socks://")
		if part == "" || part == "direct://" {
			continue
		}
		host, port, err := net.SplitHostPort(part)
		if err != nil {
			// A bare "127.0.0.1" without a port is not our listener.
			continue
		}
		if port != ourPort {
			continue
		}
		if isLoopbackHost(host) {
			return true
		}
	}
	return false
}

func resetNetworkStack() error {
	var errs []string

	// 1. Flush DNS cache via DnsFlushResolverCache or ipconfig /flushdns
	dnsapi := windows.NewLazySystemDLL("dnsapi.dll")
	procDnsFlushResolverCache := dnsapi.NewProc("DnsFlushResolverCache")
	if r, _, _ := procDnsFlushResolverCache.Call(); r == 0 {
		cmd := exec.Command("ipconfig", "/flushdns")
		setCmdNoWindow(cmd)
		if err := cmd.Run(); err != nil {
			errs = append(errs, fmt.Sprintf("flushdns: %v", err))
		}
	}

	// 2. Clear dead 127.0.0.1 / localhost ProxyServer in registry
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE|registry.SET_VALUE)
	if err == nil {
		defer k.Close()
		proxyEnable, _, err := k.GetIntegerValue("ProxyEnable")
		if err == nil && proxyEnable != 0 {
			proxyServer, _, _ := k.GetStringValue("ProxyServer")
			if localProxyPointsAtOurPort(proxyServer) {
				_ = k.SetDWordValue("ProxyEnable", 0)
				// Notify WinINet that proxy settings changed
				wininet := windows.NewLazySystemDLL("wininet.dll")
				procInternetSetOption := wininet.NewProc("InternetSetOptionW")
				const internetOptionSettingsChanged = 39
				const internetOptionRefresh = 37
				_, _, _ = procInternetSetOption.Call(0, uintptr(internetOptionSettingsChanged), 0, 0)
				_, _, _ = procInternetSetOption.Call(0, uintptr(internetOptionRefresh), 0, 0)
				logf("net-reset: disabled orphaned local proxy (%s) in Windows Internet Settings", proxyServer)
			}
		}
	}

	// 3. Delete ARP cache
	cmd := exec.Command("netsh", "interface", "ip", "delete", "arpcache")
	setCmdNoWindow(cmd)
	_ = cmd.Run()

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func checkFDLimit()   {}
func warnFDPressure() {}
