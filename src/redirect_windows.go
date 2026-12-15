//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// ------------------------------ WinDivert FFI ------------------------------
// WinDivert bindings via LazyDLL (pure Go, no cgo). DLL and .sys driver
// are loaded from exe dir or extracted from embedded assets to state dir.

var (
	wdDLL      *syscall.LazyDLL
	wdOpen     *syscall.LazyProc
	wdRecv     *syscall.LazyProc
	wdRecvEx   *syscall.LazyProc
	wdSend     *syscall.LazyProc
	wdSendEx   *syscall.LazyProc
	wdClose    *syscall.LazyProc
	wdCalcSum  *syscall.LazyProc
	wdSetParam *syscall.LazyProc

	wdHasEx      bool
	wdSetParamOK bool
)

const (
	wdLayerNetwork    = 0
	wdInvalid         = ^uintptr(0)
	wdParamQueueLen   = 0 // WINDIVERT_PARAM_QUEUE_LENGTH
	wdParamQueueTime  = 1 // WINDIVERT_PARAM_QUEUE_TIME
	wdParamQueueSize  = 2 // WINDIVERT_PARAM_QUEUE_SIZE
	wdQueueLenTarget  = 8192
	wdQueueTimeTarget = 4000
	wdQueueSizeTarget = 16 * 1024 * 1024
	wdBatchMaxAddrs   = 64
	wdBatchBufSize    = 256 * 1024
)

func loadWinDivert(dir string) error {
	wdDLL = syscall.NewLazyDLL(filepath.Join(dir, "WinDivert.dll"))
	if err := wdDLL.Load(); err != nil {
		return fmt.Errorf("WinDivert.dll not loadable from %s: %w", dir, err)
	}
	wdOpen = wdDLL.NewProc("WinDivertOpen")
	wdRecv = wdDLL.NewProc("WinDivertRecv")
	wdRecvEx = wdDLL.NewProc("WinDivertRecvEx")
	wdSend = wdDLL.NewProc("WinDivertSend")
	wdSendEx = wdDLL.NewProc("WinDivertSendEx")
	wdClose = wdDLL.NewProc("WinDivertClose")
	wdCalcSum = wdDLL.NewProc("WinDivertHelperCalcChecksums")
	wdSetParam = wdDLL.NewProc("WinDivertSetParam")
	wdHasEx = wdRecvEx.Find() == nil && wdSendEx.Find() == nil
	wdSetParamOK = wdSetParam.Find() == nil
	return nil
}

// resolveDriverDir returns a directory containing WinDivert.dll and the
// matching .sys driver: the exe directory when the files ship alongside, or a
// per-user state directory populated from the embedded driver assets.
func resolveDriverDir() (string, error) {
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		if _, err := os.Stat(filepath.Join(dir, "WinDivert.dll")); err == nil {
			return dir, nil
		}
	}
	fsys := embeddedDriverFS()
	if fsys == nil {
		return "", fmt.Errorf("WinDivert.dll not found next to tgws.exe and no embedded driver for windows/%s", runtime.GOARCH)
	}
	dir := filepath.Join(getBaseDir(), "driver")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		want, err := fs.ReadFile(fsys, e.Name())
		if err != nil {
			continue
		}
		path := filepath.Join(dir, e.Name())
		if cur, err := os.ReadFile(path); err == nil && bytes.Equal(cur, want) {
			continue
		}
		if err := os.WriteFile(path, want, 0700); err != nil {
			return "", fmt.Errorf("extract %s: %w", e.Name(), err)
		}
	}
	return dir, nil
}

// wdAddr mirrors WINDIVERT_ADDRESS (64 bytes). Byte 10 holds the flag bits:
// 0 Sniffed, 1 Outbound, 2 Loopback, 3 Impostor, 4 IPv6, 5-7 checksum-valid.
type wdAddr [64]byte

func (a *wdAddr) clearLoopback() { a[10] &^= 0x04 }

func explainWinDivertError(err error) error {
	if err == nil {
		return nil
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch uint32(errno) {
		case 5:
			return fmt.Errorf("WinDivertOpen failed (ERROR_ACCESS_DENIED 5): administrator rights required or driver blocked by antivirus/security software: %w", err)
		case 433:
			return fmt.Errorf("WinDivertOpen failed (ERROR_NO_SUCH_DEVICE 433): driver is hung or held by another bypass tool (GoodbyeDPI, Zapret). Try closing them or rebooting: %w", err)
		case 577:
			return fmt.Errorf("WinDivertOpen failed (ERROR_INVALID_IMAGE_HASH 577): Windows blocked unsigned driver or digital signature check failed: %w", err)
		case 1058:
			return fmt.Errorf("WinDivertOpen failed (ERROR_SERVICE_DISABLED 1058): Base Filtering Engine (BFE) or WinDivert service is disabled in services.msc: %w", err)
		case 1068:
			return fmt.Errorf("WinDivertOpen failed (ERROR_SERVICE_DEPENDENCY_FAIL 1068): Base Filtering Engine (BFE) service failed to start: %w", err)
		case 1072:
			return fmt.Errorf("WinDivertOpen failed (ERROR_SERVICE_MARKED_FOR_DELETE 1072): WinDivert service is marked for deletion; please wait or restart TeleWEB: %w", err)
		case 1753:
			return fmt.Errorf("WinDivertOpen failed (ERROR_EPT_S_NOT_REGISTERED 1753): RPC endpoint mapper error (Base Filtering Engine not ready): %w", err)
		case uint32(fwpEAlreadyExists):
			return fmt.Errorf("WinDivertOpen failed (FWP_E_ALREADY_EXISTS 0x80320009): WFP filter conflict with another filtering software: %w", err)
		case uint32(fwpEInUse):
			return fmt.Errorf("WinDivertOpen failed (FWP_E_IN_USE 0x8032000A): WFP filter object is still in use by Windows. Wait a few seconds or reboot: %w", err)
		}
	}
	return fmt.Errorf("WinDivertOpen failed: %v (administrator rights and WinDivert.dll/.sys required)", err)
}

const (
	fwpEAlreadyExists = syscall.Errno(0x80320009)
	fwpEInUse         = syscall.Errno(0x8032000A)
)

func isThirdPartyWinDivertProcess(exeName string) bool {
	// Normalize both Windows and forward slashes cleanly regardless of build host.
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(strings.TrimSpace(exeName), "\\", "/")))
	switch base {
	case "winws.exe", "winws2.exe", "goodbyedpi.exe", "goodbyedpi64.exe":
		return true
	default:
		return false
	}
}

func hasOtherWinDivertBypassRunning() bool {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil || snap == windows.InvalidHandle {
		return false
	}
	defer windows.CloseHandle(snap)

	selfPID := uint32(os.Getpid())
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return false
	}
	for {
		if pe.ProcessID != selfPID && isThirdPartyWinDivertProcess(windows.UTF16ToString(pe.ExeFile[:])) {
			return true
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return false
}

func shouldRecoverWinDivertOpenError(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	return errno == fwpEAlreadyExists || errno == fwpEInUse
}

func canAttemptWinDivertUnload(err error, otherBypassRunning, alreadyTriedUnload bool) bool {
	return !alreadyTriedUnload && !otherBypassRunning && shouldRecoverWinDivertOpenError(err)
}

func wdOpenHandle(filter string) (uintptr, error) {
	f, err := syscall.BytePtrFromString(filter)
	if err != nil {
		return 0, err
	}
	// WinDivertOpen(filter, layer, INT16 priority, UINT64 flags): on 386 the
	// trailing UINT64 occupies two 32-bit stdcall slots; passing a single
	// uintptr leaves garbage in the high half and WinDivertOpen rejects it
	// with ERROR_INVALID_PARAMETER.
	const maxRetries = 4
	unloadedStale := false
	for attempt := 0; attempt < maxRetries; attempt++ {
		var h uintptr
		var callErr error
		if unsafe.Sizeof(uintptr(0)) == 4 {
			h, _, callErr = wdOpen.Call(uintptr(unsafe.Pointer(f)), wdLayerNetwork, 0, 0, 0)
		} else {
			h, _, callErr = wdOpen.Call(uintptr(unsafe.Pointer(f)), wdLayerNetwork, 0, 0)
		}
		if h != wdInvalid && h != 0 {
			wdConfigureQueue(h)
			return h, nil
		}
		var errno syscall.Errno
		if errors.As(callErr, &errno) {
			// 1072 = ERROR_SERVICE_MARKED_FOR_DELETE, 1753 = ERROR_EPT_S_NOT_REGISTERED
			if (errno == 1072 || errno == 1753) && attempt < maxRetries-1 {
				time.Sleep(500 * time.Millisecond)
				continue
			}
		}
		if attempt < maxRetries-1 && canAttemptWinDivertUnload(callErr, hasOtherWinDivertBypassRunning(), unloadedStale) {
			unloadedStale = true
			logf("redirector: WinDivertOpen hit %v with no other WinDivert bypass running; stopping stale WinDivert driver and retrying", callErr)
			tryUnloadWinDivertService()
			time.Sleep(600 * time.Millisecond)
			continue
		}
		return 0, explainWinDivertError(callErr)
	}
	return 0, explainWinDivertError(errors.New("WinDivertOpen timed out after retries"))
}

func wdConfigureQueue(h uintptr) {
	if !wdSetParamOK || wdSetParam == nil {
		return
	}
	setParam := func(param, val uint64) {
		if unsafe.Sizeof(uintptr(0)) == 4 {
			_, _, _ = wdSetParam.Call(h, uintptr(param), uintptr(uint32(val)), uintptr(uint32(val>>32)))
			return
		}
		_, _, _ = wdSetParam.Call(h, uintptr(param), uintptr(val))
	}
	setParam(wdParamQueueLen, wdQueueLenTarget)
	setParam(wdParamQueueTime, wdQueueTimeTarget)
	setParam(wdParamQueueSize, wdQueueSizeTarget)
}

func wdRecvPacketInto(h uintptr, pkt []byte, addr *wdAddr) (int, error) {
	var recvLen uint32
	ok, _, callErr := wdRecv.Call(h,
		uintptr(unsafe.Pointer(&pkt[0])), uintptr(len(pkt)),
		uintptr(unsafe.Pointer(&recvLen)), uintptr(unsafe.Pointer(addr)))
	if ok == 0 {
		return 0, callErr
	}
	return int(recvLen), nil
}

func wdSendPacket(h uintptr, pkt []byte, addr *wdAddr) error {
	var sendLen uint32
	ok, _, callErr := wdSend.Call(h,
		uintptr(unsafe.Pointer(&pkt[0])), uintptr(len(pkt)),
		uintptr(unsafe.Pointer(&sendLen)), uintptr(unsafe.Pointer(addr)))
	if ok == 0 {
		return callErr
	}
	return nil
}

func wdRecvBatch(h uintptr, pktBuf []byte, addrs []wdAddr) (recvBytes, addrCount int, err error) {
	var recvLen uint32
	addrLen := uint32(len(addrs) * int(unsafe.Sizeof(wdAddr{})))
	var ok uintptr
	var callErr error
	if unsafe.Sizeof(uintptr(0)) == 4 {
		ok, _, callErr = wdRecvEx.Call(h,
			uintptr(unsafe.Pointer(&pktBuf[0])), uintptr(len(pktBuf)),
			uintptr(unsafe.Pointer(&recvLen)), 0, 0,
			uintptr(unsafe.Pointer(&addrs[0])), uintptr(unsafe.Pointer(&addrLen)), 0)
	} else {
		ok, _, callErr = wdRecvEx.Call(h,
			uintptr(unsafe.Pointer(&pktBuf[0])), uintptr(len(pktBuf)),
			uintptr(unsafe.Pointer(&recvLen)), 0,
			uintptr(unsafe.Pointer(&addrs[0])), uintptr(unsafe.Pointer(&addrLen)), 0)
	}
	if ok == 0 {
		return 0, 0, callErr
	}
	return int(recvLen), int(addrLen) / int(unsafe.Sizeof(wdAddr{})), nil
}

func wdSendBatch(h uintptr, pktBuf []byte, addrs []wdAddr) error {
	if len(pktBuf) == 0 || len(addrs) == 0 {
		return nil
	}
	var sendLen uint32
	addrLen := uintptr(len(addrs) * int(unsafe.Sizeof(wdAddr{})))
	var ok uintptr
	var callErr error
	if unsafe.Sizeof(uintptr(0)) == 4 {
		ok, _, callErr = wdSendEx.Call(h,
			uintptr(unsafe.Pointer(&pktBuf[0])), uintptr(len(pktBuf)),
			uintptr(unsafe.Pointer(&sendLen)), 0, 0,
			uintptr(unsafe.Pointer(&addrs[0])), addrLen, 0)
	} else {
		ok, _, callErr = wdSendEx.Call(h,
			uintptr(unsafe.Pointer(&pktBuf[0])), uintptr(len(pktBuf)),
			uintptr(unsafe.Pointer(&sendLen)), 0,
			uintptr(unsafe.Pointer(&addrs[0])), addrLen, 0)
	}
	if ok == 0 {
		return callErr
	}
	return nil
}

type wdPktSpan struct {
	off, end int
}

// extractBatchPackets validates IPv4 TotalLength / IPv6 PayloadLength+40 boundaries
// across a contiguous WinDivertRecvEx buffer so packet slices stay strictly in bounds.
func extractBatchPackets(buf []byte, addrCount int, dst []wdPktSpan) []wdPktSpan {
	dst = dst[:0]
	off := 0
	for off < len(buf) && len(dst) < addrCount {
		rem := buf[off:]
		if len(rem) < 20 {
			break
		}
		var pktLen int
		switch rem[0] >> 4 {
		case 4:
			pktLen = int(binary.BigEndian.Uint16(rem[2:4]))
			if pktLen < 20 {
				return dst
			}
		case 6:
			if len(rem) < 40 {
				return dst
			}
			pktLen = 40 + int(binary.BigEndian.Uint16(rem[4:6]))
		default:
			return dst
		}
		if off+pktLen > len(buf) {
			return dst
		}
		dst = append(dst, wdPktSpan{off: off, end: off + pktLen})
		off += pktLen
	}
	return dst
}

func (a *wdAddr) hasValidV4Checksums() bool {
	return (a[10] & 0x68) == 0x60 // IPChecksum=1, TCPChecksum=1, Impostor=0
}

func (a *wdAddr) hasValidV6TCPChecksum() bool {
	return (a[10] & 0x48) == 0x40 // TCPChecksum=1, Impostor=0
}

func rfc1624AddDiff(acc uint32, oldWord, newWord uint16) uint32 {
	return acc + uint32(uint16(^oldWord)) + uint32(newWord)
}

func rfc1624Finish(sum uint32) uint16 {
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func rfc1624Diff4(acc uint32, oldB, newB [4]byte) uint32 {
	acc = rfc1624AddDiff(acc, binary.BigEndian.Uint16(oldB[0:2]), binary.BigEndian.Uint16(newB[0:2]))
	return rfc1624AddDiff(acc, binary.BigEndian.Uint16(oldB[2:4]), binary.BigEndian.Uint16(newB[2:4]))
}

func rfc1624Diff16(acc uint32, oldB, newB [16]byte) uint32 {
	for i := 0; i < 16; i += 2 {
		acc = rfc1624AddDiff(acc, binary.BigEndian.Uint16(oldB[i:i+2]), binary.BigEndian.Uint16(newB[i:i+2]))
	}
	return acc
}

// rfc1624UpdateNATv4 updates IPv4 header checksum and TCP checksum in O(1) after NAT IP/port rewrite.
func rfc1624UpdateNATv4(p []byte, ihl int, oldSrc, oldDst, newSrc, newDst [4]byte, oldSport, oldDport, newSport, newDport uint16) {
	ipDiff := rfc1624Diff4(0, oldSrc, newSrc)
	ipDiff = rfc1624Diff4(ipDiff, oldDst, newDst)

	oldIPSum := binary.BigEndian.Uint16(p[10:12])
	binary.BigEndian.PutUint16(p[10:12], rfc1624Finish(uint32(uint16(^oldIPSum))+ipDiff))

	tcpDiff := rfc1624AddDiff(ipDiff, oldSport, newSport)
	tcpDiff = rfc1624AddDiff(tcpDiff, oldDport, newDport)
	oldTCPSum := binary.BigEndian.Uint16(p[ihl+16 : ihl+18])
	binary.BigEndian.PutUint16(p[ihl+16:ihl+18], rfc1624Finish(uint32(uint16(^oldTCPSum))+tcpDiff))
}

// rfc1624UpdateNATv6 updates TCP checksum in O(1) after IPv6 NAT IP/port rewrite.
func rfc1624UpdateNATv6(p []byte, tcpOff int, oldSrc, oldDst, newSrc, newDst [16]byte, oldSport, oldDport, newSport, newDport uint16) {
	tcpDiff := rfc1624Diff16(0, oldSrc, newSrc)
	tcpDiff = rfc1624Diff16(tcpDiff, oldDst, newDst)
	tcpDiff = rfc1624AddDiff(tcpDiff, oldSport, newSport)
	tcpDiff = rfc1624AddDiff(tcpDiff, oldDport, newDport)
	oldTCPSum := binary.BigEndian.Uint16(p[tcpOff+16 : tcpOff+18])
	binary.BigEndian.PutUint16(p[tcpOff+16:tcpOff+18], rfc1624Finish(uint32(uint16(^oldTCPSum))+tcpDiff))
}

func wdCalcChecksums(pkt []byte, addr *wdAddr) {
	// WinDivertHelperCalcChecksums(packet, len, addr, UINT64 flags): same
	// two-slot UINT64 rule on 386 as WinDivertOpen.
	if unsafe.Sizeof(uintptr(0)) == 4 {
		_, _, _ = wdCalcSum.Call(uintptr(unsafe.Pointer(&pkt[0])), uintptr(len(pkt)), uintptr(unsafe.Pointer(addr)), 0, 0)
		return
	}
	_, _, _ = wdCalcSum.Call(uintptr(unsafe.Pointer(&pkt[0])), uintptr(len(pkt)), uintptr(unsafe.Pointer(addr)), 0)
}

// ------------------------------ NAT table ----------------------------------

type natEntry struct {
	orig       netip.AddrPort
	clientAddr netip.Addr
	clientPort uint16
	natPort    uint16
	lastSeen   atomic.Int64
	// established turns true once a packet carrying ACK but not SYN crosses the
	// flow, which is the handshake completing. Established flows are kept for
	// the RFC 5382 idle timeout instead of a couple of minutes: dropping a live
	// mapping leaves the replies forwarded to the client unrewritten.
	established atomic.Bool
	// closing turns true once a FIN or RST packet is observed, allowing the
	// mapping to be reclaimed after a short 2*MSL timeout instead of pinning
	// the NAT port for two hours.
	closing atomic.Bool
}

// TCP control bits, as they appear in the flags octet.
const (
	tcpFlagFIN = 0x01
	tcpFlagSYN = 0x02
	tcpFlagRST = 0x04
	tcpFlagACK = 0x10
)

// touch records traffic on the flow and upgrades it to established when the
// flags show a completed handshake, or marks it closing on FIN/RST.
func (e *natEntry) touch(flags byte, now int64) {
	e.lastSeen.Store(now)
	if flags&tcpFlagACK != 0 && flags&tcpFlagSYN == 0 && !e.established.Load() {
		e.established.Store(true)
	}
	if flags&(tcpFlagFIN|tcpFlagRST) != 0 && !e.closing.Load() {
		e.closing.Store(true)
	}
}

type natFlowKey struct {
	srcIP   [4]byte
	srcPort uint16
	dstIP   [4]byte
	dstPort uint16
}

// natFlowKeyV6 is the same tuple for a native IPv6 flow.
type natFlowKeyV6 struct {
	srcIP   [16]byte
	srcPort uint16
	dstIP   [16]byte
	dstPort uint16
}

const (
	natPortDefaultFirst = 20000
	natPortDefaultLast  = 32000
)

// natPortFirst/natPortLast are chosen at redirector start so the NAT pool
// never overlaps the OS ephemeral (dynamic client) port range. When a user
// widens that range -- a common tweak on hosts with port exhaustion -- the
// old fixed 20000-32000 pool intercepted replies to unrelated loopback
// clients: natReturnEntry matched on destination port alone and rewrote
// their packets as if they belonged to a Telegram flow.
var (
	natPortFirst = uint16(natPortDefaultFirst)
	natPortLast  = uint16(natPortDefaultLast)
)

var natTable = struct {
	mu        sync.RWMutex
	flows     map[natFlowKey]*natEntry
	flowsV6   map[natFlowKeyV6]*natEntry
	ports     map[uint16]*natEntry
	freePorts []uint16
	freeHead  int
	next      uint16
}{
	flows:   map[natFlowKey]*natEntry{},
	flowsV6: map[natFlowKeyV6]*natEntry{},
	ports:   map[uint16]*natEntry{},
	next:    natPortFirst,
}

// configureNATPortRange reads the Windows dynamic TCP port range and moves
// the NAT pool out of it. Registry values are the same source `netsh int ipv4
// show dynamicport tcp` reports; a missing value means the OS default, which
// on modern Windows starts at 49152 and never touches our default pool. If
// no 1024-port window is free we fail closed: the redirector must not run
// with a pool that can corrupt unrelated local connections.
// chooseNATPortRange picks a NAT pool disjoint from the OS dynamic range.
// Kept separate from the registry read so the decision is testable.
func chooseNATPortRange(dynStart, dynEnd uint32) (uint16, uint16, error) {
	const minPool = 1024
	if dynEnd < dynStart {
		dynEnd = dynStart
	}
	disjoint := func(first, last uint32) bool {
		return last < dynStart || first > dynEnd
	}
	first, last := uint32(natPortDefaultFirst), uint32(natPortDefaultLast)
	if !disjoint(first, last) {
		// Prefer the high window, then the low one; both must be large
		// enough to sustain a few thousand concurrent Telegram flows.
		switch {
		case uint32(dynEnd)+1+minPool <= 65535:
			first, last = dynEnd+1, 65535
		case dynStart >= 1024+minPool+1:
			first, last = 1024, dynStart-1
		default:
			return 0, 0, fmt.Errorf("no NAT port range disjoint from OS dynamic range %d-%d", dynStart, dynEnd)
		}
	}
	return uint16(first), uint16(last), nil
}

// parseNetshDynamicPortRange extracts start and inclusive end port from the output
// of `netsh int ipv4 show dynamicport tcp` in a locale-independent way.
func parseNetshDynamicPortRange(out string) (start, end uint32, ok bool) {
	var nums [2]uint32
	found := 0
	for _, line := range strings.Split(out, "\n") {
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		valStr := strings.TrimSpace(line[colon+1:])
		if fields := strings.Fields(valStr); len(fields) > 0 {
			if n, err := strconv.ParseUint(fields[0], 10, 32); err == nil {
				nums[found] = uint32(n)
				found++
				if found == 2 {
					break
				}
			}
		}
	}
	if found != 2 || nums[0] == 0 || nums[1] == 0 || nums[0] > 65535 {
		return 0, 0, false
	}
	last := nums[0] + nums[1] - 1
	if last > 65535 {
		last = 65535
	}
	return nums[0], last, true
}

func queryNetshDynamicPortRangeFamily(family string) (uint32, uint32, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "netsh", "int", family, "show", "dynamicport", "tcp")
	setCmdNoWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return 0, 0, false
	}
	return parseNetshDynamicPortRange(string(out))
}

func chooseNATPortRangeMulti(ranges [][2]uint32) (uint16, uint16, error) {
	const minPool = 1024
	if len(ranges) == 0 {
		return natPortDefaultFirst, natPortDefaultLast, nil
	}
	disjoint := func(first, last uint32) bool {
		for _, r := range ranges {
			s, e := r[0], r[1]
			if e < s {
				e = s
			}
			if !(last < s || first > e) {
				return false
			}
		}
		return true
	}
	if disjoint(natPortDefaultFirst, natPortDefaultLast) {
		return natPortDefaultFirst, natPortDefaultLast, nil
	}
	maxEnd := uint32(0)
	minStart := uint32(65535)
	for _, r := range ranges {
		s, e := r[0], r[1]
		if e < s {
			e = s
		}
		if e > maxEnd {
			maxEnd = e
		}
		if s < minStart {
			minStart = s
		}
	}
	if maxEnd+1+minPool <= 65535 && disjoint(maxEnd+1, 65535) {
		return uint16(maxEnd + 1), 65535, nil
	}
	if minStart >= 1024+minPool+1 && disjoint(1024, minStart-1) {
		return 1024, uint16(minStart - 1), nil
	}
	// Try standard gap between v4 and v6 dynamic ranges if separated
	for _, r := range ranges {
		if r[1]+1+minPool <= 65535 && disjoint(r[1]+1, r[1]+1+minPool) {
			return uint16(r[1] + 1), uint16(r[1] + 1 + minPool), nil
		}
	}
	return 0, 0, fmt.Errorf("no NAT port range disjoint from OS dynamic ranges %v", ranges)
}

func configureNATPortRange() error {
	const tcpipParams = `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`
	dynStart, dynEnd := uint32(49152), uint32(65535)
	fromNetsh := false
	if s, e, ok := queryNetshDynamicPortRangeFamily("ipv4"); ok {
		dynStart, dynEnd = s, e
		fromNetsh = true
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, tcpipParams, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetIntegerValue("MaxUserPortStarting"); err == nil && v > 0 && v <= 65535 {
			dynStart = uint32(v)
		}
		if v, _, err := k.GetIntegerValue("MaxUserPort"); err == nil && v > 0 && v <= 65535 {
			if !fromNetsh || uint32(v) > dynEnd {
				dynEnd = uint32(v)
			}
		}
		_ = k.Close()
	}
	ranges := [][2]uint32{{dynStart, dynEnd}}
	if s6, e6, ok6 := queryNetshDynamicPortRangeFamily("ipv6"); ok6 {
		ranges = append(ranges, [2]uint32{s6, e6})
	}
	first, last, err := chooseNATPortRangeMulti(ranges)
	if err != nil {
		return err
	}
	natTable.mu.Lock()
	natPortFirst, natPortLast = first, last
	natTable.freePorts = natTable.freePorts[:0]
	natTable.freeHead = 0
	natTable.next = first
	natTable.mu.Unlock()
	logf("redirector: NAT port pool %d-%d (OS dynamic ranges %v)", first, last, ranges)
	return nil
}

// allocNatEntry claims a free local port for a mapping and indexes it there.
// The caller holds natTable.mu and files the entry in its own flow map, so both
// address families share one port space and one lookup for accepted sockets.
func allocNatEntry(orig netip.AddrPort, clientAddr netip.Addr, clientPort uint16) *natEntry {
	total := int(natPortLast) - int(natPortFirst) + 1
	if total <= 0 {
		return nil
	}
	stepPort := func() uint16 {
		p := natTable.next
		if p >= natPortLast || p < natPortFirst {
			natTable.next = natPortFirst
			if p < natPortFirst || p > natPortLast {
				p = natPortFirst
			}
		} else {
			natTable.next = p + 1
		}
		return p
	}

	var chosen uint16
	p := stepPort()
	if _, busy := natTable.ports[p]; !busy {
		chosen = p
	} else {
		for natTable.freeHead < len(natTable.freePorts) {
			fp := natTable.freePorts[natTable.freeHead]
			natTable.freeHead++
			if fp >= natPortFirst && fp <= natPortLast {
				if _, busy := natTable.ports[fp]; !busy {
					chosen = fp
					break
				}
			}
		}
		if natTable.freeHead >= len(natTable.freePorts) {
			natTable.freePorts = natTable.freePorts[:0]
			natTable.freeHead = 0
		}
		if chosen == 0 {
			for i := 1; i < total; i++ {
				p = stepPort()
				if _, busy := natTable.ports[p]; !busy {
					chosen = p
					break
				}
			}
		}
	}
	if chosen == 0 {
		return nil
	}
	e := &natEntry{orig: orig, clientAddr: clientAddr, clientPort: clientPort, natPort: chosen}
	e.lastSeen.Store(time.Now().UnixNano())
	natTable.ports[chosen] = e
	return e
}

func natGetOrCreate(flow natFlowKey, orig netip.AddrPort, isSYN bool) *natEntry {
	natTable.mu.Lock()
	defer natTable.mu.Unlock()
	if !isSYN {
		return natTable.flows[flow]
	}
	if old := natTable.flows[flow]; old != nil {
		// New TCP connection initiated with SYN: purge the stale mapping so
		// this connection receives a fresh local port and does not collide
		// with a previous socket in TIME_WAIT.
		delete(natTable.ports, old.natPort)
		delete(natTable.flows, flow)
	}
	e := allocNatEntry(orig, netip.AddrFrom4(flow.srcIP), flow.srcPort)
	if e == nil {
		return nil
	}
	natTable.flows[flow] = e
	return e
}

// natGetOrCreateV6 mirrors natGetOrCreate for native IPv6 flows.
func natGetOrCreateV6(flow natFlowKeyV6, orig netip.AddrPort, isSYN bool) *natEntry {
	natTable.mu.Lock()
	defer natTable.mu.Unlock()
	if !isSYN {
		return natTable.flowsV6[flow]
	}
	if old := natTable.flowsV6[flow]; old != nil {
		delete(natTable.ports, old.natPort)
		delete(natTable.flowsV6, flow)
	}
	e := allocNatEntry(orig, netip.AddrFrom16(flow.srcIP), flow.srcPort)
	if e == nil {
		return nil
	}
	natTable.flowsV6[flow] = e
	return e
}

func clearNatTable() {
	natTable.mu.Lock()
	clear(natTable.flows)
	clear(natTable.flowsV6)
	clear(natTable.ports)
	natTable.freePorts = natTable.freePorts[:0]
	natTable.freeHead = 0
	natTable.next = natPortFirst
	natTable.mu.Unlock()
}

func natReturnEntry(port uint16) *natEntry {
	natTable.mu.RLock()
	defer natTable.mu.RUnlock()
	return natTable.ports[port]
}

// natLookup resolves the original Telegram endpoint for an accepted socket
// whose remote is 127.0.0.1:<natPort>. The port space is shared by both address
// families, so this answers for IPv6 flows as well.
func natLookup(port uint16) (netip.AddrPort, bool) {
	e := natReturnEntry(port)
	if e == nil {
		return netip.AddrPort{}, false
	}
	return e.orig, true
}

func natLookupFlow(flow natFlowKey) *natEntry {
	natTable.mu.RLock()
	defer natTable.mu.RUnlock()
	return natTable.flows[flow]
}

func natLookupFlowV6(flow natFlowKeyV6) *natEntry {
	natTable.mu.RLock()
	defer natTable.mu.RUnlock()
	return natTable.flowsV6[flow]
}

// Idle timeouts from RFC 5382: a connection that never finished its handshake
// goes stale after four minutes, an established one only after two hours and
// four minutes. A connection closed with FIN or RST transitions to a 2-minute
// 2*MSL timeout so NAT ports are promptly returned to the pool.
const (
	natClosingTimeout     = 2 * time.Minute
	natIdleTimeout        = 4 * time.Minute
	natEstablishedTimeout = 2*time.Hour + 4*time.Minute
)

// pruneFlowMap drops stale mappings from one family's flow map. The caller
// holds natTable.mu.
func pruneFlowMap[K comparable](flows map[K]*natEntry, now time.Time) {
	closingCutoff := now.Add(-natClosingTimeout).UnixNano()
	idleCutoff := now.Add(-natIdleTimeout).UnixNano()
	establishedCutoff := now.Add(-natEstablishedTimeout).UnixNano()
	for k, e := range flows {
		cutoff := idleCutoff
		if e.closing.Load() {
			cutoff = closingCutoff
		} else if e.established.Load() {
			cutoff = establishedCutoff
		}
		if e.lastSeen.Load() < cutoff {
			delete(flows, k)
			delete(natTable.ports, e.natPort)
			if len(natTable.freePorts)-natTable.freeHead < 16384 {
				if natTable.freeHead > 0 && natTable.freeHead*2 >= len(natTable.freePorts) {
					n := copy(natTable.freePorts, natTable.freePorts[natTable.freeHead:])
					natTable.freePorts = natTable.freePorts[:n]
					natTable.freeHead = 0
				}
				natTable.freePorts = append(natTable.freePorts, e.natPort)
			}
		}
	}
}

// pruneFlows drops stale mappings. now is a parameter so the rules can be
// exercised without waiting on a clock.
func pruneFlows(now time.Time) {
	natTable.mu.Lock()
	defer natTable.mu.Unlock()
	pruneFlowMap(natTable.flows, now)
	pruneFlowMap(natTable.flowsV6, now)
}

func natJanitor(stop <-chan struct{}) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			pruneFlows(time.Now())
		}
	}
}

// ------------------------------ Filters ------------------------------------

func prefixLast(p netip.Prefix) netip.Addr {
	if !p.Addr().Is4() {
		return p.Addr()
	}
	a := p.Masked().Addr().As4()
	bits := p.Bits()
	for i := 0; i < 4; i++ {
		b := bits - i*8
		if b >= 8 {
			continue
		}
		if b <= 0 {
			a[i] = 0xff
			continue
		}
		// b network bits remain in this octet, so the remaining (8 - b) host bits must be 1.
		a[i] |= byte(0xff >> b)
	}
	return netip.AddrFrom4(a)
}

func buildOutboundFilter() string {
	parts := make([]string, 0, len(telegramSubnets))
	for _, sub := range telegramSubnets {
		p, err := netip.ParsePrefix(sub.cidr)
		if err != nil {
			continue
		}
		parts = append(parts, fmt.Sprintf("(ip.DstAddr >= %s and ip.DstAddr <= %s)", p.Masked().Addr(), prefixLast(p)))
	}
	return "outbound and ip and tcp and not loopback and (" + strings.Join(parts, " or ") + ")"
}

func buildReturnFilter() string {
	return fmt.Sprintf("loopback and outbound and ip and tcp and ip.SrcAddr == 127.0.0.1 and tcp.SrcPort == %d and ip.DstAddr == 127.0.0.1", defaultPort)
}

// buildOutboundFilterV6 captures every outbound IPv6 TCP packet. A range test is
// not available for IPv6 fields in the WinDivert filter language - the
// documented workaround for IPv6 is to capture all of it - so the address is
// matched per packet instead, and everything that is not a Telegram aggregate
// leaves the loop untouched within one iteration.
func buildOutboundFilterV6() string {
	return "outbound and ipv6 and tcp and not loopback"
}

func buildReturnFilterV6() string {
	return fmt.Sprintf("loopback and outbound and ipv6 and tcp and ipv6.SrcAddr == ::1 and tcp.SrcPort == %d and ipv6.DstAddr == ::1", defaultPort)
}

// v6InterceptTarget reports whether an outbound IPv6 packet belongs to the
// tunnel: the daemon's own dials are excluded, and a destination outside
// Telegram's aggregates is handed straight back to the stack.
func v6InterceptTarget(dst [16]byte, sport, dport uint16) bool {
	ip := netip.AddrFrom16(dst)
	if !isTelegramEndpointV6(ip) {
		return false
	}
	return !isSelfDialPortTarget(sport, netip.AddrPortFrom(ip, dport))
}

// ------------------------------ Packet parsing -----------------------------

type tcpMeta struct {
	ihl          int
	srcIP, dstIP [4]byte
	sport, dport uint16
	flags        byte
}

func parseTCPv4(pkt []byte) (tcpMeta, bool) {
	var m tcpMeta
	if len(pkt) < 40 || pkt[0]>>4 != 4 {
		return m, false
	}
	// Reject non-first IPv4 fragments: only fragment offset 0 carries a TCP header.
	if pkt[6]&0x1f != 0 || pkt[7] != 0 {
		return m, false
	}
	m.ihl = int(pkt[0]&0x0f) * 4
	if m.ihl < 20 || len(pkt) < m.ihl+20 || pkt[9] != 6 {
		return m, false
	}
	copy(m.srcIP[:], pkt[12:16])
	copy(m.dstIP[:], pkt[16:20])
	m.sport = binary.BigEndian.Uint16(pkt[m.ihl:])
	m.dport = binary.BigEndian.Uint16(pkt[m.ihl+2:])
	m.flags = pkt[m.ihl+13]
	return m, true
}

// tcpMetaV6 mirrors tcpMeta for native IPv6 packets. A packet whose IPv6 Next
// Header is not TCP is rejected here and forwarded untouched: WinDivert's
// filter language cannot express a test for IPv6 extension headers, so they are
// sorted out per packet instead.
type tcpMetaV6 struct {
	tcpOff       int
	srcIP, dstIP [16]byte
	sport, dport uint16
	flags        byte
}

func parseTCPv6(pkt []byte) (tcpMetaV6, bool) {
	var m tcpMetaV6
	off := ipv6TCPHeaderOffset(pkt)
	if off < 0 {
		return m, false
	}
	m.tcpOff = off
	copy(m.srcIP[:], pkt[8:24])
	copy(m.dstIP[:], pkt[24:40])
	m.sport = binary.BigEndian.Uint16(pkt[m.tcpOff:])
	m.dport = binary.BigEndian.Uint16(pkt[m.tcpOff+2:])
	m.flags = pkt[m.tcpOff+13]
	return m, true
}

// ipv6TCPHeaderOffset walks the IPv6 extension-header chain and returns the
// offset of the TCP header, or -1 when the packet carries no TCP payload we
// can act on. Without the walk a single Hop-by-Hop or Destination-Options
// header made the old pkt[6] != 6 check reject the packet and let it escape
// the tunnel untouched.
func ipv6TCPHeaderOffset(pkt []byte) int {
	const ipv6HeaderLen = 40
	if len(pkt) < ipv6HeaderLen+20 || pkt[0]>>4 != 6 {
		return -1
	}
	next := int(pkt[6])
	off := ipv6HeaderLen
	for hops := 0; hops < 8; hops++ {
		switch next {
		case 6: // TCP
			if off+20 > len(pkt) {
				return -1
			}
			return off
		case 0, 60, 43: // Hop-by-Hop, Destination Options, Routing: 8*(len+1) bytes
			if off+2 > len(pkt) {
				return -1
			}
			extLen := 8 * (int(pkt[off+1]) + 1)
			if off+extLen > len(pkt) {
				return -1
			}
			next = int(pkt[off])
			off += extLen
		case 44: // Fragment: fixed 8 bytes, next header first
			if off+8 > len(pkt) {
				return -1
			}
			// Only the first fragment carries a TCP header. A non-zero
			// 13-bit offset means the bytes after this header are payload,
			// and parsing them as TCP would create bogus NAT mappings from
			// garbage ports.
			if binary.BigEndian.Uint16(pkt[off+2:off+4])>>3 != 0 {
				return -1
			}
			next = int(pkt[off])
			off += 8
		case 51: // Authentication Header: 4*(len+2) bytes, next header first
			if off+2 > len(pkt) {
				return -1
			}
			extLen := 4 * (int(pkt[off+1]) + 2)
			if off+extLen > len(pkt) {
				return -1
			}
			next = int(pkt[off])
			off += extLen
		default: // No-next-header, UDP, ICMPv6 and anything else: not our business.
			return -1
		}
	}
	// Non-first fragments for Telegram destinations cannot expose TCP ports without
	// statefully reassembling fragmented flows, so reject them rather than passing them direct.
	return -1
}

func isNonFirstIPv4FragmentForTelegram(pkt []byte) bool {
	if len(pkt) < 20 || pkt[0]>>4 != 4 || pkt[9] != 6 {
		return false
	}
	if pkt[6]&0x1f == 0 && pkt[7] == 0 {
		return false
	}
	var dst [4]byte
	copy(dst[:], pkt[16:20])
	return isTelegramAggregate(netip.AddrFrom4(dst))
}

func isNonFirstIPv6FragmentForTelegram(pkt []byte) bool {
	const ipv6HeaderLen = 40
	if len(pkt) < ipv6HeaderLen || pkt[0]>>4 != 6 {
		return false
	}
	var dst [16]byte
	copy(dst[:], pkt[24:40])
	if !isTelegramAggregate(netip.AddrFrom16(dst)) {
		return false
	}
	next := int(pkt[6])
	off := ipv6HeaderLen
	for hops := 0; hops < 8; hops++ {
		switch next {
		case 0, 60, 43:
			if off+2 > len(pkt) {
				return false
			}
			extLen := 8 * (int(pkt[off+1]) + 1)
			if off+extLen > len(pkt) {
				return false
			}
			next = int(pkt[off])
			off += extLen
		case 44:
			if off+8 > len(pkt) {
				return true
			}
			return binary.BigEndian.Uint16(pkt[off+2:off+4])>>3 != 0
		case 51:
			if off+2 > len(pkt) {
				return false
			}
			extLen := 4 * (int(pkt[off+1]) + 2)
			if off+extLen > len(pkt) {
				return false
			}
			next = int(pkt[off])
			off += extLen
		default:
			return false
		}
	}
	return false
}

// v6ToLoopback rewrites outbound IPv6 packet to [::1]:defaultPort from [::1]:natPort.
func v6ToLoopback(p []byte, meta tcpMetaV6, natPort uint16) {
	loop := netip.IPv6Loopback().As16()
	copy(p[8:24], loop[:])
	copy(p[24:40], loop[:])
	binary.BigEndian.PutUint16(p[meta.tcpOff:], natPort)
	binary.BigEndian.PutUint16(p[meta.tcpOff+2:], defaultPort)
}

// v6FromLoopback restores reply headers: source = Telegram endpoint, destination = client.
func v6FromLoopback(p []byte, meta tcpMetaV6, orig netip.AddrPort, client netip.Addr, clientPort uint16) {
	src := orig.Addr().As16()
	dst := client.As16()
	copy(p[8:24], src[:])
	copy(p[24:40], dst[:])
	binary.BigEndian.PutUint16(p[meta.tcpOff:], orig.Port())
	binary.BigEndian.PutUint16(p[meta.tcpOff+2:], clientPort)
}

// ------------------------------ Redirector ---------------------------------

type wdRedirector struct {
	mu           sync.Mutex
	wg           sync.WaitGroup
	hOut, hRet   uintptr
	hOut6, hRet6 uintptr
	running      atomic.Bool
	runningV6    atomic.Bool
	stopJanitor  chan struct{}
}

func (r *wdRedirector) closeV6Handles() {
	r.runningV6.Store(false)
	r.mu.Lock()
	hOut6, hRet6 := r.hOut6, r.hRet6
	r.hOut6, r.hRet6 = 0, 0
	r.mu.Unlock()
	if hOut6 != 0 {
		_, _, _ = wdClose.Call(hOut6)
	}
	if hRet6 != 0 {
		_, _, _ = wdClose.Call(hRet6)
	}
}

// signalStop closes all WinDivert handles and the janitor stop channel without
// waiting on worker goroutines, so failure callbacks inside outLoop/retLoop never
// deadlock waiting for themselves.
func (r *wdRedirector) signalStop() {
	r.running.Store(false)
	r.runningV6.Store(false)
	r.mu.Lock()
	hOut, hRet, hOut6, hRet6 := r.hOut, r.hRet, r.hOut6, r.hRet6
	r.hOut, r.hRet, r.hOut6, r.hRet6 = 0, 0, 0, 0
	stopCh := r.stopJanitor
	r.stopJanitor = nil
	r.mu.Unlock()
	if stopCh != nil {
		close(stopCh)
	}
	for _, h := range []uintptr{hOut, hRet, hOut6, hRet6} {
		if h != 0 {
			_, _, _ = wdClose.Call(h)
		}
	}
}

func (r *wdRedirector) stopAll() {
	r.signalStop()
	r.wg.Wait()
	clearNatTable()
}

var (
	redirectorMu     sync.Mutex
	activeRedirector *wdRedirector
)

func redirectorSupported() bool { return runtime.GOARCH == "amd64" || runtime.GOARCH == "386" }

const winDivertBufferSize = 67584 // 64*1024 + 2048, comfortably exceeds WINDIVERT_MTU_MAX (65575)

func isFatalWinDivertError(err error) bool {
	if err == nil {
		return false
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		// 6 = ERROR_INVALID_HANDLE, 995 = ERROR_OPERATION_ABORTED
		return errno == 6 || errno == 995
	}
	return false
}

// redirectorUnsupportedReason explains why transparent mode is unavailable on
// this architecture (ARM64 has no WinDivert driver build).
func redirectorUnsupportedReason() error {
	if runtime.GOARCH == "arm64" {
		return errors.New("WinDivert ships no ARM64 driver: transparent mode is unavailable on Windows ARM64")
	}
	return nil
}

func localRedirectorHealthy() bool {
	redirectorMu.Lock()
	defer redirectorMu.Unlock()
	return activeRedirector != nil && activeRedirector.running.Load()
}

// hostHasGlobalIPv6 reports whether this machine holds a routable IPv6 address,
// which is what decides whether the coverage gap below can actually be hit.
func hostHasGlobalIPv6() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if ip.Is6() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsPrivate() {
				return true
			}
		}
	}
	return false
}

// v6CoverageNotice explains the coverage gap on devices where IPv6 capture is
// unavailable or disabled: the filter language offers no range test for an
// IPv6 field (its documented escape hatch is to capture all IPv6 traffic,
// which is not something to impose on every machine), so without the IPv6
// handles those connections leave unproxied. Logged only on the failure and
// disabled paths -- when the handles are up, the ranges are intercepted.
func v6CoverageNotice(hasIPv6 bool) string {
	ranges := make([]string, 0, len(telegramV6Prefixes))
	for _, p := range telegramV6Prefixes {
		ranges = append(ranges, p.String())
	}
	detail := "this host has no global IPv6 address, so nothing can bypass it"
	if hasIPv6 {
		detail = "Telegram traffic to them leaves the machine unproxied"
	}
	return fmt.Sprintf("redirector: IPv4 only; %s is not intercepted (%s)", strings.Join(ranges, ", "), detail)
}

// ensureBFEService verifies that the Windows Base Filtering Engine (BFE) is
// enabled and running. WinDivert requires BFE to register WFP callouts.
func ensureBFEService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService("BFE")
	if err != nil {
		return err
	}
	defer s.Close()

	status, err := s.Query()
	if err != nil {
		return err
	}
	if status.State == svc.Running {
		return nil
	}

	cfg, err := s.Config()
	if err == nil && cfg.StartType == mgr.StartDisabled {
		cfg.StartType = mgr.StartAutomatic
		_ = s.UpdateConfig(cfg)
	}

	if err := s.Start(); err != nil {
		return fmt.Errorf("start BFE: %w", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
		st, err := s.Query()
		if err == nil && st.State == svc.Running {
			return nil
		}
	}
	return errors.New("BFE service did not enter running state within 3s")
}

func startRedirector() error {
	redirectorMu.Lock()
	defer redirectorMu.Unlock()
	if activeRedirector != nil {
		if activeRedirector.running.Load() {
			return nil
		}
		activeRedirector.stopAll()
		activeRedirector = nil
	}
	if !isElevated() {
		return errAdminRequired
	}
	if err := configureNATPortRange(); err != nil {
		return err
	}
	clearNatTable()
	if err := ensureBFEService(); err != nil {
		logf("redirector: Base Filtering Engine (BFE) check: %v", err)
	}
	driverDir, err := resolveDriverDir()
	if err != nil {
		return err
	}
	if err := loadWinDivert(driverDir); err != nil {
		return err
	}
	hOut, err := wdOpenHandle(buildOutboundFilter())
	if err != nil {
		return err
	}
	hRet, err := wdOpenHandle(buildReturnFilter())
	if err != nil {
		_, _, _ = wdClose.Call(hOut)
		return err
	}
	stopCh := make(chan struct{})
	r := &wdRedirector{hOut: hOut, hRet: hRet, stopJanitor: stopCh}
	r.running.Store(true)
	activeRedirector = r
	r.wg.Add(3)
	go func() {
		defer r.wg.Done()
		r.outLoop()
	}()
	go func() {
		defer r.wg.Done()
		r.retLoop()
	}()
	go func() {
		defer r.wg.Done()
		natJanitor(stopCh)
	}()
	logf("redirector: WinDivert active; Telegram TCP -> 127.0.0.1:%d", defaultPort)

	// IPv6 rides on its own pair of handles, so a failure here leaves the IPv4
	// path exactly as it was, and the coverage notice explains the gap.
	if readFlag("ipv6_capture", true) {
		switch hOut6, err6 := wdOpenHandle(buildOutboundFilterV6()); {
		case err6 != nil:
			logf("redirector: IPv6 capture unavailable: %v", err6)
			logf("%s", v6CoverageNotice(hostHasGlobalIPv6()))
		default:
			hRet6, err6b := wdOpenHandle(buildReturnFilterV6())
			if err6b != nil {
				_, _, _ = wdClose.Call(hOut6)
				logf("redirector: IPv6 capture unavailable: %v", err6b)
				logf("%s", v6CoverageNotice(hostHasGlobalIPv6()))
				break
			}
			r.mu.Lock()
			if !r.running.Load() {
				r.mu.Unlock()
				_, _, _ = wdClose.Call(hOut6)
				_, _, _ = wdClose.Call(hRet6)
				return nil
			}
			r.hOut6, r.hRet6 = hOut6, hRet6
			r.runningV6.Store(true)
			r.mu.Unlock()
			r.wg.Add(2)
			go func() {
				defer r.wg.Done()
				r.out6Loop()
			}()
			go func() {
				defer r.wg.Done()
				r.ret6Loop()
			}()
			logf("redirector: Telegram IPv6 -> [::1]:%d; other IPv6 TCP passes through", defaultPort)
		}
	} else {
		logf("redirector: IPv6 capture disabled by the ipv6_capture flag")
		logf("%s", v6CoverageNotice(hostHasGlobalIPv6()))
	}
	return nil
}

func tryUnloadWinDivertService() {
	if hasOtherWinDivertBypassRunning() {
		logf("redirector: keeping WinDivert kernel service loaded (another WinDivert bypass is active)")
		return
	}
	// Attempt to stop the WinDivert service gracefully so the Windows kernel
	// unloads the driver and unlocks the .sys file from disk.
	if m, err := mgr.Connect(); err == nil {
		defer m.Disconnect()
		for _, name := range []string{"WinDivert", "WinDivert14", "Monkey"} {
			if s, err := m.OpenService(name); err == nil {
				_, _ = s.Control(svc.Stop)
				s.Close()
			}
		}
		return
	}
	for _, name := range []string{"WinDivert", "WinDivert14", "Monkey"} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		cmd := exec.CommandContext(ctx, "sc.exe", "stop", name)
		setCmdNoWindow(cmd)
		_ = cmd.Run()
		cancel()
	}
}

func stopRedirector() {
	redirectorMu.Lock()
	if activeRedirector != nil {
		activeRedirector.stopAll()
		activeRedirector = nil
		logf("redirector: WinDivert stopped")
	}
	redirectorMu.Unlock()
	// Unloading the driver talks to the service control manager (or runs
	// sc.exe up to three times). Doing that while holding redirectorMu
	// stalled startRedirector and every status/watchdog probe for seconds on
	// every stop, even when no redirector was ever started.
	tryUnloadWinDivertService()
}

func (r *wdRedirector) runRecvLoop(label string, handle uintptr, active *atomic.Bool, onFailure func(), handlePkt func(p []byte, addr *wdAddr, now int64) bool) {
	defer func() {
		if rec := recover(); rec != nil {
			logStack(fmt.Sprintf("FATAL panic in WinDivert %s: %v", label, rec))
			if onFailure != nil {
				onFailure()
			}
		}
	}()

	handleRecvErr := func(err error, consecErr *int) bool {
		if !active.Load() {
			return false
		}
		if isFatalWinDivertError(err) {
			logf("redirector: %s fatal recv error: %v", label, err)
			if onFailure != nil {
				onFailure()
			}
			return false
		}
		*consecErr++
		if *consecErr <= 3 || *consecErr%50 == 0 {
			logf("redirector: %s recv: %v (consecutive errors: %d)", label, err, *consecErr)
		}
		if *consecErr > 100 {
			logf("redirector: too many consecutive %s recv errors (%d), terminating", label, *consecErr)
			if onFailure != nil {
				onFailure()
			}
			return false
		}
		time.Sleep(50 * time.Millisecond)
		return true
	}

	var addrs [wdBatchMaxAddrs]wdAddr
	var sendAddrs [wdBatchMaxAddrs]wdAddr
	var consecErr int

	if wdHasEx {
		pktBuf := make([]byte, wdBatchBufSize)
		sendBuf := make([]byte, wdBatchBufSize)
		spans := make([]wdPktSpan, 0, wdBatchMaxAddrs)
		for active.Load() {
			recvBytes, addrCount, err := wdRecvBatch(handle, pktBuf, addrs[:])
			if err != nil {
				if !handleRecvErr(err, &consecErr) {
					return
				}
				continue
			}
			consecErr = 0
			if recvBytes <= 0 || recvBytes > len(pktBuf) || addrCount <= 0 {
				continue
			}
			if addrCount > len(addrs) {
				addrCount = len(addrs)
			}
			spans = extractBatchPackets(pktBuf[:recvBytes], addrCount, spans)
			if len(spans) == 0 {
				continue
			}
			now := time.Now().UnixNano()
			allKept := true
			expectedContig := 0
			kept := 0
			sendPos := 0
			for i, sp := range spans {
				p := pktBuf[sp.off:sp.end]
				if handlePkt(p, &addrs[i], now) {
					if allKept && sp.off == expectedContig {
						expectedContig = sp.end
						kept++
					} else {
						if allKept {
							if kept > 0 {
								copy(sendBuf[:expectedContig], pktBuf[:expectedContig])
								copy(sendAddrs[:kept], addrs[:kept])
								sendPos = expectedContig
							}
							allKept = false
						}
						copy(sendBuf[sendPos:], p)
						sendPos += len(p)
						sendAddrs[kept] = addrs[i]
						kept++
					}
				} else {
					if allKept {
						if kept > 0 {
							copy(sendBuf[:expectedContig], pktBuf[:expectedContig])
							copy(sendAddrs[:kept], addrs[:kept])
							sendPos = expectedContig
						}
						allKept = false
					}
				}
			}
			if kept > 0 {
				if allKept {
					_ = wdSendBatch(handle, pktBuf[:expectedContig], addrs[:kept])
				} else {
					_ = wdSendBatch(handle, sendBuf[:sendPos], sendAddrs[:kept])
				}
			}
		}
		return
	}

	pkt := make([]byte, winDivertBufferSize)
	for active.Load() {
		n, err := wdRecvPacketInto(handle, pkt, &addrs[0])
		if err != nil {
			if !handleRecvErr(err, &consecErr) {
				return
			}
			continue
		}
		consecErr = 0
		if n <= 0 || n > len(pkt) {
			continue
		}
		p := pkt[:n]
		if handlePkt(p, &addrs[0], time.Now().UnixNano()) {
			_ = wdSendPacket(handle, p, &addrs[0])
		}
	}
}

func (r *wdRedirector) outLoop() {
	r.runRecvLoop("outLoop", r.hOut, &r.running, r.signalStop, func(p []byte, addr *wdAddr, now int64) bool {
		m, ok := parseTCPv4(p)
		if !ok {
			if isNonFirstIPv4FragmentForTelegram(p) {
				return false
			}
			return true
		}
		orig := netip.AddrPortFrom(netip.AddrFrom4(m.dstIP), m.dport)
		if isSelfDialPortTarget(m.sport, orig) {
			return true
		}
		isSYN := (m.flags & (tcpFlagSYN | tcpFlagACK)) == tcpFlagSYN
		flow := natFlowKey{srcIP: m.srcIP, srcPort: m.sport, dstIP: m.dstIP, dstPort: m.dport}
		e := natLookupFlow(flow)
		if e == nil || isSYN {
			e = natGetOrCreate(flow, orig, isSYN)
			if e == nil {
				if !isSYN {
					// Orphaned non-SYN segment without an active mapping: drop rather than leaking direct.
					return false
				}
				natTable.mu.RLock()
				flows := len(natTable.ports)
				natTable.mu.RUnlock()
				logf("redirector: NAT port range exhausted (%d flows); %s:%d -> %s:%d dropped instead of escaping the tunnel", flows, netip.AddrFrom4(m.srcIP), m.sport, netip.AddrFrom4(m.dstIP), m.dport)
				return false
			}
		}
		e.touch(m.flags, now)
		loop4 := [4]byte{127, 0, 0, 1}
		p[12], p[13], p[14], p[15] = 127, 0, 0, 1
		p[16], p[17], p[18], p[19] = 127, 0, 0, 1
		binary.BigEndian.PutUint16(p[m.ihl:], e.natPort)
		binary.BigEndian.PutUint16(p[m.ihl+2:], defaultPort)
		if addr.hasValidV4Checksums() {
			rfc1624UpdateNATv4(p, m.ihl, m.srcIP, m.dstIP, loop4, loop4, m.sport, m.dport, e.natPort, uint16(defaultPort))
		} else {
			wdCalcChecksums(p, addr)
		}
		return true
	})
}

func (r *wdRedirector) retLoop() {
	r.runRecvLoop("retLoop", r.hRet, &r.running, r.signalStop, func(p []byte, addr *wdAddr, now int64) bool {
		m, ok := parseTCPv4(p)
		if !ok {
			return true
		}
		loop4 := [4]byte{127, 0, 0, 1}
		if m.sport != uint16(defaultPort) || m.srcIP != loop4 || m.dstIP != loop4 {
			return true
		}
		e := natReturnEntry(m.dport)
		if e == nil || !e.orig.Addr().Is4() {
			return true
		}
		e.touch(m.flags, now)
		o := e.orig.Addr().As4()
		client := e.clientAddr.As4()
		copy(p[12:16], o[:])
		copy(p[16:20], client[:])
		binary.BigEndian.PutUint16(p[m.ihl:], e.orig.Port())
		binary.BigEndian.PutUint16(p[m.ihl+2:], e.clientPort)
		addr.clearLoopback()
		if addr.hasValidV4Checksums() {
			rfc1624UpdateNATv4(p, m.ihl, loop4, loop4, o, client, uint16(defaultPort), m.dport, e.orig.Port(), e.clientPort)
		} else {
			wdCalcChecksums(p, addr)
		}
		return true
	})
}

// v6Verdict classifies what processOut6 decided about a captured packet.
type v6Verdict int

const (
	// v6PassThrough: not tunnel material, reinject unchanged.
	v6PassThrough v6Verdict = iota
	// v6Rewritten: folded into the tunnel.
	v6Rewritten
	// v6Drop: tunnel material we cannot serve. Fail closed -- a Telegram
	// packet we cannot map must not silently leak direct, which on a filtered
	// network means the connection appears half-alive to the client. Dropping
	// a SYN is TCP-correct: the client retransmits and the flow succeeds once
	// a NAT port frees up.
	v6Drop
)

// processOut6 folds one captured outbound IPv6 packet into the tunnel in place
// and reports what it did with it. Pulled out of the loop so the whole decision
// chain - parse, range check, mapping, rewrite - can be exercised without
// WinDivert and without a routed IPv6 stack.
func processOut6(p []byte) v6Verdict {
	return processOut6At(p, nil, time.Now().UnixNano())
}

func processOut6At(p []byte, addr *wdAddr, now int64) v6Verdict {
	m, ok := parseTCPv6(p)
	if !ok {
		if isNonFirstIPv6FragmentForTelegram(p) {
			return v6Drop
		}
		return v6PassThrough
	}
	if !v6InterceptTarget(m.dstIP, m.sport, m.dport) {
		return v6PassThrough
	}
	isSYN := (m.flags & (tcpFlagSYN | tcpFlagACK)) == tcpFlagSYN
	flow := natFlowKeyV6{srcIP: m.srcIP, srcPort: m.sport, dstIP: m.dstIP, dstPort: m.dport}
	e := natLookupFlowV6(flow)
	if e == nil || isSYN {
		orig := netip.AddrPortFrom(netip.AddrFrom16(m.dstIP), m.dport)
		e = natGetOrCreateV6(flow, orig, isSYN)
		if e == nil {
			if !isSYN {
				return v6Drop
			}
			natTable.mu.RLock()
			flows := len(natTable.ports)
			natTable.mu.RUnlock()
			logf("redirector: NAT port range exhausted (%d flows); %s:%d -> %s:%d dropped instead of escaping the tunnel", flows, netip.AddrFrom16(m.srcIP), m.sport, orig.Addr(), m.dport)
			return v6Drop
		}
	}
	e.touch(m.flags, now)
	v6ToLoopback(p, m, e.natPort)
	if addr != nil {
		if addr.hasValidV6TCPChecksum() {
			loop := [16]byte{15: 1}
			rfc1624UpdateNATv6(p, m.tcpOff, m.srcIP, m.dstIP, loop, loop, m.sport, m.dport, e.natPort, uint16(defaultPort))
		} else {
			wdCalcChecksums(p, addr)
		}
	}
	return v6Rewritten
}

// processRet6 restores the client's view of one reply from the listener and
// reports whether it rewrote the packet.
func processRet6(p []byte) bool {
	return processRet6At(p, nil, time.Now().UnixNano())
}

func processRet6At(p []byte, addr *wdAddr, now int64) bool {
	m, ok := parseTCPv6(p)
	if !ok {
		return false
	}
	var v6Loop [16]byte
	v6Loop[15] = 1 // ::1
	if m.sport != uint16(defaultPort) || m.srcIP != v6Loop || m.dstIP != v6Loop {
		return false
	}
	e := natReturnEntry(m.dport)
	if e == nil || !e.orig.Addr().Is6() {
		// No mapping, or the shared port belongs to an IPv4 flow: hand it back.
		return false
	}
	e.touch(m.flags, now)
	v6FromLoopback(p, m, e.orig, e.clientAddr, e.clientPort)
	if addr != nil {
		addr.clearLoopback()
		if addr.hasValidV6TCPChecksum() {
			rfc1624UpdateNATv6(p, m.tcpOff, v6Loop, v6Loop, e.orig.Addr().As16(), e.clientAddr.As16(), uint16(defaultPort), m.dport, e.orig.Port(), e.clientPort)
		} else {
			wdCalcChecksums(p, addr)
		}
	}
	return true
}

// out6Loop is the IPv6 twin of outLoop. Every outbound IPv6 TCP packet passes
// through here because the filter cannot be narrowed to a range; a packet that
// is not tunnel material is injected back unchanged in the same iteration.
func (r *wdRedirector) out6Loop() {
	onV6Fail := func() {
		r.closeV6Handles()
		logf("%s", v6CoverageNotice(hostHasGlobalIPv6()))
	}
	r.runRecvLoop("out6Loop", r.hOut6, &r.runningV6, onV6Fail, func(p []byte, addr *wdAddr, now int64) bool {
		return processOut6At(p, addr, now) != v6Drop
	})
}

// ret6Loop rewrites the listener's replies back into the Telegram endpoint, the
// IPv6 counterpart of retLoop.
func (r *wdRedirector) ret6Loop() {
	onV6Fail := func() {
		r.closeV6Handles()
		logf("%s", v6CoverageNotice(hostHasGlobalIPv6()))
	}
	r.runRecvLoop("ret6Loop", r.hRet6, &r.runningV6, onV6Fail, func(p []byte, addr *wdAddr, now int64) bool {
		_ = processRet6At(p, addr, now)
		return true
	})
}

func redirectorHealthy() bool {
	if localRedirectorHealthy() {
		return true
	}
	// Cross-process view: consult the daemon's fresh status snapshot.
	st, err := os.Stat(path("status.json"))
	if err != nil || time.Since(st.ModTime()) > 30*time.Second {
		return false
	}
	b, err := os.ReadFile(path("status.json"))
	if err != nil {
		return false
	}
	var s Status
	if json.Unmarshal(b, &s) != nil {
		return false
	}
	return s.Redirector && pidAlive()
}

func ensureRedirector() error {
	if redirectorHealthy() {
		return nil
	}
	// If running in the daemon process with admin rights and local redirector is down,
	// attempt to start it immediately.
	if isElevated() && !localRedirectorHealthy() {
		if b, e := os.ReadFile(path("tgws.pid")); e == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid == os.Getpid() {
				_ = startRedirector()
				if localRedirectorHealthy() {
					return nil
				}
			}
		}
	}
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		if redirectorHealthy() {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("WinDivert redirector is not active (check WinDivert.dll/.sys next to tgws.exe and administrator rights)")
}

var (
	elevatedOnce sync.Once
	elevatedVal  bool
)

func isElevated() bool {
	elevatedOnce.Do(func() {
		sid, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
		if err != nil {
			return
		}
		t := windows.GetCurrentProcessToken()
		member, err := t.IsMember(sid)
		elevatedVal = err == nil && member
	})
	return elevatedVal
}

// ------------------------------ Windows service ----------------------------

const serviceName = "TeleWEB"

func svcInstall() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("open service manager: %w", err)
	}
	defer m.Disconnect()
	cfg := mgr.Config{
		DisplayName: "TeleWEB WSS transport",
		Description: "Transparent WSS transport for Telegram (DC1-DC5)",
		StartType:   mgr.StartAutomatic,
	}
	s, err := m.CreateService(serviceName, exe, cfg, "svc-run")
	if err != nil {
		if !errors.Is(err, windows.ERROR_SERVICE_EXISTS) {
			return err
		}
		s, err = m.OpenService(serviceName)
		if err != nil {
			return err
		}
		defer s.Close()
		updateCfg, cerr := s.Config()
		if cerr != nil {
			return fmt.Errorf("read existing service config: %w", cerr)
		}
		updateCfg.BinaryPathName = fmt.Sprintf(`"%s" svc-run`, exe)
		updateCfg.DisplayName = cfg.DisplayName
		updateCfg.Description = cfg.Description
		updateCfg.StartType = cfg.StartType
		if uerr := s.UpdateConfig(updateCfg); uerr != nil {
			return fmt.Errorf("update existing service config: %w", uerr)
		}
	} else {
		defer s.Close()
	}
	fmt.Printf("service %q installed: %s svc-run\n", serviceName, exe)
	return nil
}

func svcUninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.Delete(); err != nil {
		return err
	}
	fmt.Printf("service %q removed\n", serviceName)
	return nil
}

type telewebService struct{}

func (s *telewebService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}
	errCh := make(chan error, 1)
	go func() { errCh <- runDesktop() }()
	startupTimer := time.NewTimer(20 * time.Second)
	defer startupTimer.Stop()
	select {
	case err := <-errCh:
		if err != nil {
			logf("service: start failed: %v", err)
			return false, 1
		}
	case <-startupTimer.C:
		go func() {
			if err := <-errCh; err != nil {
				logf("service: runtime error: %v", err)
			}
		}()
	}
	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for req := range r {
		switch req.Cmd {
		case svc.Interrogate:
			changes <- req.CurrentStatus
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending}
			stopWatchdog()
			stopServer()
			runShutdownHooks()
			return false, 0
		}
	}
	return false, 0
}

func svcRun() error { return svc.Run(serviceName, &telewebService{}) }
