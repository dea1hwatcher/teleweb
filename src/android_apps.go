package main

import (
	"archive/zip"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"html"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

func runCmdOutputTimeout(timeout time.Duration, bin string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c := exec.CommandContext(ctx, bin, args...)
	c.Stdin = nil
	c.WaitDelay = 500 * time.Millisecond
	setCmdNoWindow(c)
	return c.CombinedOutput()
}

var packageNames = []struct{ Pkg, Name string }{
	{"com.exteragram.messenger", "exteraGram"},
	{"org.telegram.messenger", "Telegram"},
	{"org.telegram.messenger.beta", "Telegram Beta"},
	{"org.telegram.plus", "Plus Messenger"},
	{"org.telegram.plus.beta", "Plus Messenger Beta"},
	{"org.thunderdog.challegram", "Telegram X"},
	{"com.nicegram", "Nicegram"},
	{"nekox.messenger", "Nekogram X"},
	{"com.nekox.messenger", "Nekogram"},
	{"com.iMe.android", "iMe"},
	{"com.radolyn.ayugram", "Ayugram"},
	{"it.octogram.android", "Octogram"},
	{"com.octogram", "Octogram"},
	{"org.forkgram.messenger", "Forkgram"},
	{"com.telegram.messenger", "Telegram"},
	{"org.nemogram.messenger", "Nemogram"},
	{"org.nemogram", "Nemogram"},
	{"org.swiftgram.messenger", "Swiftgram"},
	{"org.telegram.messenger.cherry", "Cherrygram"},
	{"com.cherrygram.messenger", "Cherrygram"},
	{"org.telegram.messenger.mdgram", "MDGram"},
	{"com.turrit.chat", "Turrit"},
	{"org.telegram.bgram", "BGram"},
	{"ir.ilmili.telegraph", "Telegraph"},
	{"org.catogram.messenger", "Catogram"},
}

var curatedClientNames = func() map[string]string {
	m := make(map[string]string, len(packageNames))
	for _, p := range packageNames {
		m[p.Pkg] = p.Name
	}
	return m
}()

// telegramClientName decides whether a package belongs in the detected
// clients list. A curated name always qualifies; anything else has to prove
// itself with Telegram's native libraries inside its APK.
//
// The old substring keyword guess over package names is gone: "gram", "tele",
// "ime", "plus" and "tg" matched Instagram, the telecom and telephony
// services, the realme/OnePlus system packages and a large part of any
// Android install, and every match became a UI entry, a freezer target and an
// apps.json record with two base64 icons.
func telegramClientName(pkg, apkPath string) (string, bool) {
	if name, ok := curatedClientNames[pkg]; ok {
		return name, true
	}
	if isTelegramAPK(apkPath) {
		return humanizePackageName(pkg), true
	}
	return "", false
}

func humanizePackageName(pkg string) string {
	if name, ok := curatedClientNames[pkg]; ok {
		return name
	}
	parts := strings.Split(pkg, ".")
	last := parts[len(parts)-1]
	if (last == "messenger" || last == "android" || last == "chat" || last == "app" || last == "client") && len(parts) > 1 {
		last = parts[len(parts)-2]
	}
	if len(last) > 0 {
		return strings.ToUpper(last[:1]) + last[1:]
	}
	return pkg
}

func isTelegramAPK(apkPath string) bool {
	if apkPath == "" {
		return false
	}
	zr, err := zip.OpenReader(apkPath)
	if err != nil {
		return false
	}
	defer zr.Close()

	for _, f := range zr.File {
		name := strings.ToLower(f.Name)
		if strings.Contains(name, "libtmessages") ||
			strings.Contains(name, "libtgnet") ||
			strings.Contains(name, "libtdjson") ||
			strings.Contains(name, "libtdjni") ||
			strings.Contains(name, "libtelegram") {
			return true
		}
	}
	return false
}

func parseProcNetTCPIP(hexAddr string) (netip.Addr, uint16, bool) {
	parts := strings.Split(hexAddr, ":")
	if len(parts) != 2 || len(parts[1]) != 4 {
		return netip.Addr{}, 0, false
	}
	portNum, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	// /proc/net/tcp stores IPv4 as little-endian 32-bit uint (8 hex digits)
	if len(parts[0]) == 8 {
		ipNum, err := strconv.ParseUint(parts[0], 16, 32)
		if err != nil {
			return netip.Addr{}, 0, false
		}
		b0 := byte(ipNum & 0xff)
		b1 := byte((ipNum >> 8) & 0xff)
		b2 := byte((ipNum >> 16) & 0xff)
		b3 := byte((ipNum >> 24) & 0xff)
		addr := netip.AddrFrom4([4]byte{b0, b1, b2, b3})
		return addr, uint16(portNum), true
	}
	// /proc/net/tcp6 stores IPv6 as four 32-bit little-endian words (32 hex digits)
	if len(parts[0]) == 32 {
		var b [16]byte
		for i := 0; i < 4; i++ {
			wordHex := parts[0][i*8 : (i+1)*8]
			w, err := strconv.ParseUint(wordHex, 16, 32)
			if err != nil {
				return netip.Addr{}, 0, false
			}
			b[i*4] = byte(w & 0xff)
			b[i*4+1] = byte((w >> 8) & 0xff)
			b[i*4+2] = byte((w >> 16) & 0xff)
			b[i*4+3] = byte((w >> 24) & 0xff)
		}
		addr := netip.AddrFrom16(b).Unmap()
		return addr, uint16(portNum), true
	}
	return netip.Addr{}, 0, false
}

func parseProcNetTCPContent(content string) []int {
	seen := map[int]bool{}
	var uids []int
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		st := fields[3]
		// 01 = ESTABLISHED, 02 = SYN_SENT, 03 = SYN_RECV
		if st != "01" && st != "02" && st != "03" {
			continue
		}
		addr, _, ok := parseProcNetTCPIP(fields[2])
		if !ok || !isTelegramAggregate(addr) {
			continue
		}
		uid, err := strconv.Atoi(fields[7])
		if err == nil && uid > 0 && !seen[uid] {
			seen[uid] = true
			uids = append(uids, uid)
		}
	}
	return uids
}

func scanActiveTelegramSockets() []int {
	if !isAndroidRuntime() && runtime.GOOS != "linux" {
		return nil
	}
	seen := map[int]bool{}
	var out []int
	for _, procPath := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(procPath)
		if err != nil {
			continue
		}
		for _, uid := range parseProcNetTCPContent(string(data)) {
			if !seen[uid] {
				seen[uid] = true
				out = append(out, uid)
			}
		}
	}
	return out
}

func resolveUIDToPackage(uid int) string {
	// 1. Try reading /data/system/packages.list on rooted Android
	if b, err := os.ReadFile(packagesListPath); err == nil {
		target := strconv.Itoa(uid)
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[1] == target {
				return fields[0]
			}
		}
	}
	// 2. Try inspecting running processes in /proc
	entries, err := os.ReadDir("/proc")
	if err == nil {
		for _, de := range entries {
			if !de.IsDir() {
				continue
			}
			pid, e := strconv.Atoi(de.Name())
			if e != nil || pid <= 1 {
				continue
			}
			puid, ok := processUID(pid)
			if ok && puid == uid {
				if cmd, err := os.ReadFile(filepath.Join("/proc", de.Name(), "cmdline")); err == nil {
					cmdline := strings.SplitN(string(cmd), "\x00", 2)[0]
					cmdline = strings.TrimSpace(cmdline)
					if cmdline != "" && !strings.HasPrefix(cmdline, "/") {
						pkg := strings.Split(cmdline, ":")[0]
						return pkg
					}
				}
			}
		}
	}
	// 3. Fallback to pm / cmd
	for _, cmd := range [][]string{{"cmd", "package", "list", "packages", "-U"}, {"pm", "list", "packages", "-U"}} {
		out, err := runCmdOutputTimeout(2*time.Second, cmd[0], cmd[1:]...)
		if err == nil {
			if pkg := packageFromPMListing(string(out), uid); pkg != "" {
				return pkg
			}
		}
	}
	return ""
}

// packageFromPMListing returns the package that owns uid in
// `pm list packages -U` output. The uid is compared as a whole field: looking
// for it as a substring made "uid:10234" match the line of uid:102345 and
// report another app's package name as the detected client.
func packageFromPMListing(out string, uid int) string {
	target := "uid:" + strconv.Itoa(uid)
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "package:") {
			continue
		}
		fields := strings.Fields(line)
		for _, field := range fields[1:] {
			if field == target {
				return strings.TrimPrefix(fields[0], "package:")
			}
		}
	}
	return ""
}

// rejectedLiveUIDs remembers UIDs that a live-traffic probe showed not to be
// Telegram clients, so the watchdog's 30 second tick does not resolve and
// open the same APK over and over. Bounded to 256 entries to prevent unbounded growth.
var (
	rejectedLiveUIDsMu sync.RWMutex
	rejectedLiveUIDs   = map[int]bool{}
)

func isRejectedLiveUID(uid int) bool {
	rejectedLiveUIDsMu.RLock()
	defer rejectedLiveUIDsMu.RUnlock()
	return rejectedLiveUIDs[uid]
}

func markRejectedLiveUID(uid int) {
	rejectedLiveUIDsMu.Lock()
	defer rejectedLiveUIDsMu.Unlock()
	if len(rejectedLiveUIDs) >= 256 {
		rejectedLiveUIDs = make(map[int]bool, 256)
	}
	rejectedLiveUIDs[uid] = true
}

func discoverActiveTelegramClients() {
	activeUIDs := scanActiveTelegramSockets()
	if len(activeUIDs) == 0 {
		return
	}
	appCacheMu.Lock()
	known := map[int]bool{}
	for _, u := range uidCache {
		known[u] = true
	}
	appCacheMu.Unlock()

	var newApps []App
	var newUIDs []int
	for _, uid := range activeUIDs {
		if known[uid] || isRejectedLiveUID(uid) {
			continue
		}
		pkg := resolveUIDToPackage(uid)
		if pkg == "" {
			markRejectedLiveUID(uid)
			continue
		}
		apkPath := findPackageAPK(pkg)
		name, wanted := telegramClientName(pkg, apkPath)
		if !wanted {
			// Something else in this UID's traffic reached a Telegram address
			// — a browser on t.me, a mail checker. Not a client, and inventing
			// "unknown.telegram.uidN" for it only grew apps.json and the
			// base64 icons carried in every status write.
			markRejectedLiveUID(uid)
			continue
		}
		normalIco, monetIco := extractAPKIcons(apkPath)
		newApps = append(newApps, App{Name: name, Pkg: pkg, UID: uid, IconNormal: normalIco, IconMonet: monetIco})
		newUIDs = append(newUIDs, uid)
		known[uid] = true
		logf("detected Telegram client by live traffic: %s (uid=%d)", pkg, uid)
	}
	if len(newApps) > 0 {
		appCacheMu.Lock()
		existing := map[int]bool{}
		for _, u := range uidCache {
			existing[u] = true
		}
		for i, u := range newUIDs {
			if !existing[u] {
				appCache = append(appCache, newApps[i])
				uidCache = append(uidCache, u)
				existing[u] = true
			}
		}
		appsCopy := append([]App(nil), appCache...)
		appCacheMu.Unlock()
		saveCachedApps(appsCopy)
	}
}

// pmUIDRe parses the uid field of `pm list packages -U` output.
var (
	pmUIDRe         = regexp.MustCompile(`uid:(\d+)`)
	dumpsysUserIdRe = regexp.MustCompile(`userId=(\d+)`)
	dumpsysAppIdRe  = regexp.MustCompile(`appId=(\d+)`)
)

func packageUID(pkg string) int {
	if !isAndroidRuntime() {
		return 0
	}
	// 1. Fast direct resolution from /data/system/packages.list (0 subprocesses)
	if b, err := os.ReadFile(packagesListPath); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == pkg {
				if n, _ := strconv.Atoi(fields[1]); n > 0 {
					return n
				}
			}
		}
	}
	// 2. Subprocess fallback with bounded timeout and leak protection
	for _, cmd := range [][]string{{"cmd", "package", "list", "packages", "-U", pkg}, {"pm", "list", "packages", "-U", pkg}} {
		out, err := runCmdOutputTimeout(2*time.Second, cmd[0], cmd[1:]...)
		if err == nil {
			m := pmUIDRe.FindSubmatch(out)
			if len(m) > 1 {
				n, _ := strconv.Atoi(string(m[1]))
				if n > 0 {
					return n
				}
			}
		}
	}
	out, _ := runCmdOutputTimeout(2*time.Second, "dumpsys", "package", pkg)
	for _, re := range []*regexp.Regexp{dumpsysUserIdRe, dumpsysAppIdRe} {
		m := re.FindSubmatch(out)
		if len(m) > 1 {
			n, _ := strconv.Atoi(string(m[1]))
			if n > 0 {
				return n
			}
		}
	}
	return 0
}

func findPackageAPK(pkg string) string {
	if !isAndroidRuntime() {
		return ""
	}
	// 1. Fast direct filesystem probe on Android (0 subprocesses)
	for _, pattern := range []string{
		"/data/app/*/" + pkg + "*/base.apk",
		"/data/app/" + pkg + "*/base.apk",
		"/system/app/" + pkg + "*/base.apk",
		"/system/priv-app/" + pkg + "*/base.apk",
		"/product/app/" + pkg + "*/base.apk",
		"/product/priv-app/" + pkg + "*/base.apk",
	} {
		if matches, err := filepath.Glob(pattern); err == nil && len(matches) > 0 {
			return matches[0]
		}
	}
	// 2. Fallback to cmd/pm with bounded timeout and pipe leak guard
	for _, cmd := range [][]string{{"cmd", "package", "path", pkg}, {"pm", "path", pkg}} {
		out, err := runCmdOutputTimeout(2*time.Second, cmd[0], cmd[1:]...)
		if err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "package:") {
					p := strings.TrimPrefix(line, "package:")
					if strings.HasSuffix(p, "base.apk") || strings.HasSuffix(p, ".apk") {
						return p
					}
				}
			}
		}
	}
	return ""
}

func scoreDensity(name string) int {
	score := 1
	if strings.Contains(name, "xxxhdpi") {
		score = 6
	} else if strings.Contains(name, "xxhdpi") {
		score = 5
	} else if strings.Contains(name, "xhdpi") {
		score = 4
	} else if strings.Contains(name, "hdpi") {
		score = 3
	} else if strings.Contains(name, "mdpi") {
		score = 2
	}
	if strings.Contains(name, "mipmap") {
		score += 1
	}
	return score
}

func extractPathFromAXML(data []byte) string {
	if len(data) < 32 {
		return ""
	}
	xmlType := binary.LittleEndian.Uint16(data[0:2])
	if xmlType != 0x0003 {
		return ""
	}
	spType := binary.LittleEndian.Uint16(data[8:10])
	if spType != 0x0001 {
		return ""
	}
	spHeaderSize := binary.LittleEndian.Uint16(data[10:12])
	strCount := binary.LittleEndian.Uint32(data[16:20])
	flags := binary.LittleEndian.Uint32(data[24:28])
	strStart := binary.LittleEndian.Uint32(data[28:32])

	isUTF8 := (flags & 0x100) != 0
	poolBase := 8
	stringsBase := poolBase + int(strStart)
	offsetsStart := poolBase + int(spHeaderSize)

	if strCount > 2000 || int(offsetsStart)+int(strCount)*4 > len(data) {
		return ""
	}

	for i := 0; i < int(strCount); i++ {
		off := int(binary.LittleEndian.Uint32(data[offsetsStart+i*4 : offsetsStart+i*4+4]))
		if off < 0 || off > len(data)-stringsBase {
			continue
		}
		pos := stringsBase + off
		if pos < 0 || pos >= len(data) {
			continue
		}
		var str string
		if isUTF8 {
			u16len := int(data[pos])
			pos++
			if (u16len & 0x80) != 0 {
				pos++
			}
			if pos >= len(data) {
				continue
			}
			u8len := int(data[pos])
			pos++
			if (u8len & 0x80) != 0 {
				if pos >= len(data) {
					continue
				}
				u8len = ((u8len & 0x7f) << 8) | int(data[pos])
				pos++
			}
			if u8len >= 0 && u8len <= len(data)-pos {
				str = string(data[pos : pos+u8len])
			}
		} else {
			if pos+2 > len(data) {
				continue
			}
			u16len := int(binary.LittleEndian.Uint16(data[pos : pos+2]))
			pos += 2
			if (u16len & 0x8000) != 0 {
				if pos+2 > len(data) {
					continue
				}
				u16len = ((u16len & 0x7fff) << 16) | int(binary.LittleEndian.Uint16(data[pos:pos+2]))
				pos += 2
			}
			if u16len >= 0 && u16len <= (len(data)-pos)/2 {
				byteLen := u16len * 2
				runes := make([]rune, 0, u16len)
				for j := 0; j < byteLen; j += 2 {
					runes = append(runes, rune(binary.LittleEndian.Uint16(data[pos+j:pos+j+2])))
				}
				str = string(runes)
			}
		}

		strTrim := strings.TrimSpace(str)
		if (strings.HasPrefix(strTrim, "M") || strings.HasPrefix(strTrim, "m")) && len(strTrim) > 15 {
			if strings.ContainsAny(strTrim, "zZlLcChHvV") {
				return strTrim
			}
		}
	}
	return ""
}

func readAPKIconDataURI(f *zip.File) string {
	if f == nil || f.UncompressedSize64 >= 1<<20 {
		return ""
	}
	rc, err := f.Open()
	if err != nil {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(rc, 1<<20))
	_ = rc.Close()
	if err != nil || len(data) == 0 {
		return ""
	}
	mime := "image/png"
	if strings.HasSuffix(strings.ToLower(f.Name), ".webp") {
		mime = "image/webp"
	}
	return "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(data)
}

func extractAPKIcons(apkPath string) (normalB64 string, monetB64 string) {
	if apkPath == "" {
		return "", ""
	}
	zr, err := zip.OpenReader(apkPath)
	if err != nil {
		return "", ""
	}
	defer zr.Close()

	var bestNormalFile *zip.File
	var bestNormalScore int
	var bestMonetFile *zip.File
	var bestMonetScore int
	var monetXMLFile *zip.File

	for _, f := range zr.File {
		name := strings.ToLower(f.Name)
		isPNG := strings.HasSuffix(name, ".png")
		isWebP := strings.HasSuffix(name, ".webp")
		isXML := strings.HasSuffix(name, ".xml")

		if !isPNG && !isWebP && !isXML {
			continue
		}

		if strings.Contains(name, "monochrome") || strings.Contains(name, "themed") {
			if isXML && monetXMLFile == nil {
				monetXMLFile = f
			} else if isPNG || isWebP {
				score := scoreDensity(name)
				if score > bestMonetScore {
					bestMonetScore = score
					bestMonetFile = f
				}
			}
			continue
		}

		if (isPNG || isWebP) && (strings.Contains(name, "launcher") || strings.Contains(name, "icon")) {
			if strings.Contains(name, "foreground") || strings.Contains(name, "background") {
				continue
			}
			score := scoreDensity(name)
			if strings.Contains(name, "round") {
				score += 2
			}
			if strings.Contains(name, "ic_launcher") {
				score += 3
			}
			if score > bestNormalScore {
				bestNormalScore = score
				bestNormalFile = f
			}
		}
	}

	normalB64 = readAPKIconDataURI(bestNormalFile)
	monetB64 = readAPKIconDataURI(bestMonetFile)

	if monetB64 == "" && monetXMLFile != nil && monetXMLFile.UncompressedSize64 < 256*1024 {
		if rc, err := monetXMLFile.Open(); err == nil {
			data, err := io.ReadAll(io.LimitReader(rc, 256*1024))
			_ = rc.Close()
			if err == nil && len(data) > 8 {
				svgPath := extractPathFromAXML(data)
				if svgPath != "" {
					svgMarkup := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 108 108"><path fill="currentColor" d="` + html.EscapeString(svgPath) + `"/></svg>`
					monetB64 = "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(svgMarkup))
				}
			}
		}
	}

	return normalB64, monetB64
}

// pmPackage is one entry of a package manager listing.
type pmPackage struct {
	pkg     string
	uid     int
	apkPath string
}

// parsePMPackagesListing reads both shapes of `pm list packages`:
//
//	package:com.example.fork uid:10234
//	/data/app/~~abcd==/com.example.fork-EF12==/base.apk=com.example.fork uid:10234
//
// The -f form carries the APK path, which is what the scan needs to prove a
// package is a Telegram client. Installed paths contain '=' themselves, so
// the package name starts after the last one.
func parsePMPackagesListing(out string) []pmPackage {
	var res []pmPackage
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "package:") {
			line = strings.TrimPrefix(line, "package:")
		}
		var rest, apkPath string
		if sep := strings.LastIndex(line, "="); sep >= 0 {
			apkPath = line[:sep]
			rest = line[sep+1:]
		} else {
			rest = line
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 || fields[0] == "" {
			continue
		}
		uid := 0
		for _, field := range fields[1:] {
			if m := pmUIDRe.FindStringSubmatch(field); len(m) == 2 {
				uid, _ = strconv.Atoi(m[1])
			}
		}
		if uid <= 0 {
			continue
		}
		res = append(res, pmPackage{pkg: fields[0], uid: uid, apkPath: apkPath})
	}
	return res
}

var packagesListPath = "/data/system/packages.list"

func discoverAppsFromSystem() ([]App, []int) {
	listBytes, err := os.ReadFile(packagesListPath)
	if err != nil {
		return nil, nil
	}
	var apps []App
	var uids []int
	seen := map[int]bool{}

	for _, line := range strings.Split(string(listBytes), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pkg := fields[0]
		uid, err := strconv.Atoi(fields[1])
		if err != nil || uid <= 0 || seen[uid] {
			continue
		}
		name, wanted := telegramClientName(pkg, "")
		if !wanted {
			lower := strings.ToLower(pkg)
			if strings.Contains(lower, "telegram") || strings.Contains(lower, "nekogram") ||
				strings.Contains(lower, "nemogram") || strings.Contains(lower, "challegram") ||
				strings.Contains(lower, "ayugram") || strings.Contains(lower, "forkgram") {
				name = humanizePackageName(pkg)
				wanted = true
			}
		}
		if wanted {
			apkPath := findPackageAPK(pkg)
			normalIco, monetIco := extractAPKIcons(apkPath)
			apps = append(apps, App{Name: name, Pkg: pkg, UID: uid, IconNormal: normalIco, IconMonet: monetIco})
			uids = append(uids, uid)
			seen[uid] = true
		}
	}

	return apps, uids
}

func discoverApps() ([]App, []int) {
	if !isAndroidRuntime() {
		return nil, nil
	}
	// 1. Direct system DB read: instant, zero subprocesses, zero binder IPC
	if apps, uids := discoverAppsFromSystem(); len(apps) > 0 {
		return apps, uids
	}
	var apps []App
	var uids []int
	seen := map[int]bool{}
	// A single listing per form. With -f the APK path comes out of the listing
	// itself, so the scan stopped shelling out to `pm path` once for every
	// installed package - several hundred subprocesses on a phone.
	for _, cmd := range [][]string{
		{"cmd", "package", "list", "packages", "-f", "-U"},
		{"pm", "list", "packages", "-f", "-U"},
		{"cmd", "package", "list", "packages", "-U"},
		{"pm", "list", "packages", "-U"},
	} {
		out, err := runCmdOutputTimeout(2*time.Second, cmd[0], cmd[1:]...)
		if err != nil {
			continue
		}
		for _, entry := range parsePMPackagesListing(string(out)) {
			if seen[entry.uid] {
				continue
			}
			apkPath := entry.apkPath
			if apkPath == "" {
				// This pm build or listing form carried no paths: resolve the
				// path per package instead.
				apkPath = findPackageAPK(entry.pkg)
			}
			name, wanted := telegramClientName(entry.pkg, apkPath)
			if !wanted {
				continue
			}
			normalIco, monetIco := extractAPKIcons(apkPath)
			apps = append(apps, App{Name: name, Pkg: entry.pkg, UID: entry.uid, IconNormal: normalIco, IconMonet: monetIco})
			uids = append(uids, entry.uid)
			seen[entry.uid] = true
		}
		if len(apps) > 0 {
			return apps, uids
		}
	}
	// Fallback for Android builds that don't support the -U listing option.
	for _, p := range packageNames {
		uid := packageUID(p.Pkg)
		if uid > 0 && !seen[uid] {
			normalIco, monetIco := extractAPKIcons(findPackageAPK(p.Pkg))
			apps = append(apps, App{Name: p.Name, Pkg: p.Pkg, UID: uid, IconNormal: normalIco, IconMonet: monetIco})
			uids = append(uids, uid)
			seen[uid] = true
		}
	}
	return apps, uids
}

func loadCachedApps() ([]App, []int) {
	b, err := os.ReadFile(path("apps.json"))
	if err != nil {
		return nil, nil
	}
	var apps []App
	if err := json.Unmarshal(b, &apps); err != nil || len(apps) == 0 {
		return nil, nil
	}
	var uids []int
	seen := map[int]bool{}
	kept := apps[:0]
	for _, a := range apps {
		// Older builds invented a package name whenever a live-traffic UID
		// could not be resolved. Those are not clients.
		if strings.HasPrefix(a.Pkg, "unknown.telegram.uid") {
			continue
		}
		kept = append(kept, a)
		if a.UID > 0 && !seen[a.UID] {
			uids = append(uids, a.UID)
			seen[a.UID] = true
		}
	}
	return kept, uids
}

func saveCachedApps(apps []App) {
	if len(apps) == 0 {
		return
	}
	b, err := json.Marshal(apps)
	if err == nil {
		ensureDir()
		_ = writeFileAtomicNoSync(path("apps.json"), b, 0600)
	}
}

// discoverMu serializes full package scans: a cold-start scan takes seconds
// (hundreds of pm/cmd subprocesses and APK opens), and it must never run
// under appCacheMu — watchdog and writeStatus would otherwise block on every
// 5s tick while the scan holds the lock.
var discoverMu sync.Mutex

const appScanRetryCooldown = 10 * time.Minute

var (
	appScanAttemptedBase string
	appScanAttemptedAt   time.Time
)

func shouldSkipEmptyAppScan(curBase string, now time.Time) bool {
	return appScanAttemptedBase == curBase && !appScanAttemptedAt.IsZero() && now.Sub(appScanAttemptedAt) < appScanRetryCooldown
}

func appsCacheRecentOnDisk(now time.Time) bool {
	st, err := os.Stat(path("apps.json"))
	return err == nil && now.Sub(st.ModTime()) < appScanRetryCooldown
}

func installedAppsReadOnly() ([]App, []int) {
	return installedAppsWithOptions(false)
}

func installedApps() ([]App, []int) {
	return installedAppsWithOptions(true)
}

func installedAppsWithOptions(allowBgRefresh bool) ([]App, []int) {
	// Fast path: serve a copy of the warm cache without scanning.
	appCacheMu.Lock()
	if len(appCache) > 0 {
		apps, uids := append([]App(nil), appCache...), append([]int(nil), uidCache...)
		appCacheMu.Unlock()
		return apps, uids
	}
	appCacheMu.Unlock()

	if !isAndroidRuntime() {
		return nil, nil
	}

	curBase := getBaseDir()
	now := time.Now()

	discoverMu.Lock()
	defer discoverMu.Unlock()

	// Another caller may have completed the scan while we waited for it.
	appCacheMu.Lock()
	if len(appCache) > 0 {
		apps, uids := append([]App(nil), appCache...), append([]int(nil), uidCache...)
		appCacheMu.Unlock()
		return apps, uids
	}
	if shouldSkipEmptyAppScan(curBase, now) {
		appCacheMu.Unlock()
		return nil, nil
	}
	appCacheMu.Unlock()

	apps, uids := loadCachedApps()
	if len(apps) == 0 {
		apps, uids = discoverApps()
		if len(apps) > 0 {
			saveCachedApps(apps)
		} else {
			appCacheMu.Lock()
			appScanAttemptedBase = curBase
			appScanAttemptedAt = time.Now()
			appCacheMu.Unlock()
		}
	} else if allowBgRefresh && !appsCacheRecentOnDisk(now) {
		// Trigger asynchronous verification serialized by discoverMu, preserving any
		// live-discovered clients added concurrently before saving the cache.
		go func() {
			discoverMu.Lock()
			defer discoverMu.Unlock()
			freshApps, freshUIDs := discoverApps()
			if len(freshApps) == 0 {
				return
			}
			appCacheMu.Lock()
			existing := make(map[int]bool, len(freshUIDs))
			mergedApps := append([]App(nil), freshApps...)
			mergedUIDs := append([]int(nil), freshUIDs...)
			for _, u := range freshUIDs {
				existing[u] = true
			}
			for _, a := range appCache {
				if a.UID > 0 && !existing[a.UID] {
					mergedApps = append(mergedApps, a)
					mergedUIDs = append(mergedUIDs, a.UID)
					existing[a.UID] = true
				}
			}
			appCache, uidCache = mergedApps, mergedUIDs
			appCacheMu.Unlock()
			saveCachedApps(mergedApps)
		}()
	}

	appCacheMu.Lock()
	appCache, uidCache = apps, uids
	appCacheMu.Unlock()

	return append([]App(nil), apps...), append([]int(nil), uids...)
}
