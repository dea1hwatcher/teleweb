package main

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestPackageNamesValidity(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range packageNames {
		if p.Pkg == "" || p.Name == "" {
			t.Errorf("empty package or name: %#v", p)
		}
		if seen[p.Pkg] {
			t.Errorf("duplicate package in packageNames: %s", p.Pkg)
		}
		seen[p.Pkg] = true
		if strings.ContainsAny(p.Pkg, " ,;:/\\") {
			t.Errorf("invalid character in package name: %s", p.Pkg)
		}
	}
	if len(packageNames) < 15 {
		t.Errorf("expected at least 15 supported packages, got %d", len(packageNames))
	}
}

func TestAppsCachePersistence(t *testing.T) {
	tempDir := t.TempDir()
	origBaseDir := getBaseDir()
	setBaseDir(tempDir)
	defer func() { setBaseDir(origBaseDir) }()

	// Initially no cache
	apps, uids := loadCachedApps()
	if len(apps) != 0 || len(uids) != 0 {
		t.Fatalf("expected empty cache initially, got %#v, %#v", apps, uids)
	}

	testApps := []App{
		{Name: "Telegram", Pkg: "org.telegram.messenger", UID: 10123},
		{Name: "exteraGram", Pkg: "com.exteragram.messenger", UID: 10124},
	}
	saveCachedApps(testApps)

	loadedApps, loadedUIDs := loadCachedApps()
	if len(loadedApps) != 2 || len(loadedUIDs) != 2 {
		t.Fatalf("expected 2 apps and 2 UIDs, got %#v, %#v", loadedApps, loadedUIDs)
	}
	if loadedApps[0].UID != 10123 || loadedApps[1].UID != 10124 {
		t.Errorf("UID mismatch in loaded apps: %#v", loadedApps)
	}
	if loadedUIDs[0] != 10123 || loadedUIDs[1] != 10124 {
		t.Errorf("UID mismatch in loaded UIDs: %#v", loadedUIDs)
	}
}

func TestScoreDensity(t *testing.T) {
	if scoreDensity("res/mipmap-xxxhdpi/ic_launcher.png") <= scoreDensity("res/mipmap-mdpi/ic_launcher.png") {
		t.Error("xxxhdpi should score higher than mdpi")
	}
	if scoreDensity("res/mipmap-xxhdpi/ic_launcher.png") <= scoreDensity("res/drawable-xxhdpi/ic_launcher.png") {
		t.Error("mipmap should score higher than drawable")
	}
}

func TestExtractAPKIconsMock(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	// Add normal icon
	f1, err := zw.Create("res/mipmap-xxhdpi/ic_launcher.png")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f1.Write([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a})

	// Add monet icon
	f2, err := zw.Create("res/drawable/ic_launcher_monochrome.png")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f2.Write([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x01})

	_ = zw.Close()

	tmpFile := filepath.Join(t.TempDir(), "test_mock.apk")
	if err := os.WriteFile(tmpFile, buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}

	normal, monet := extractAPKIcons(tmpFile)
	if !strings.HasPrefix(normal, "data:image/png;base64,") {
		t.Errorf("expected normal icon, got %s", normal)
	}
	if !strings.HasPrefix(monet, "data:image/png;base64,") {
		t.Errorf("expected monet icon, got %s", monet)
	}
}

func writeSyntheticAPK(t *testing.T, path string, entries ...string) string {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, name := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte("fake ELF content")); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestParsePMPackagesListing(t *testing.T) {
	out := strings.Join([]string{
		// -f form: the installed path itself contains '=' characters.
		"/data/app/~~7rQzlA==/com.example.fork-Kf3mA==/base.apk=com.example.fork uid:10234",
		// -f form with package: prefix (standard Android output)
		"package:/data/app/~~abcd==/org.telegram.messenger-efgh==/base.apk=org.telegram.messenger uid:10123 hidden",
		// plain form
		"package:com.instagram.android uid:10456",
		// unusable lines
		"package:com.no.uid.here",
		"/data/app/x==/com.nouid-y==/base.apk=com.nouid",
		"Failure: something else on stdout",
	}, "\n")

	got := parsePMPackagesListing(out)
	want := []pmPackage{
		{pkg: "com.example.fork", uid: 10234, apkPath: "/data/app/~~7rQzlA==/com.example.fork-Kf3mA==/base.apk"},
		{pkg: "org.telegram.messenger", uid: 10123, apkPath: "/data/app/~~abcd==/org.telegram.messenger-efgh==/base.apk"},
		{pkg: "com.instagram.android", uid: 10456, apkPath: ""},
	}
	if len(got) != len(want) {
		t.Fatalf("parsed %d entries, want %d: %#v", len(got), len(want), got)
	}
	for i, w := range want {
		if got[i] != w {
			t.Errorf("entry %d = %#v, want %#v", i, got[i], w)
		}
	}
}

func TestDiscoverAppsFromSystem(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "packages.list")
	content := strings.Join([]string{
		"org.telegram.messenger 10510 0 /data/user/0/org.telegram.messenger default:targetSdkVersion=34 3003",
		"org.nemogram.messenger 10505 0 /data/user/0/org.nemogram.messenger default:targetSdkVersion=34 3003",
		"com.google.android.gms 10012 0 /data/user/0/com.google.android.gms default:targetSdkVersion=34",
	}, "\n")
	if err := os.WriteFile(tmp, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	oldPath := packagesListPath
	packagesListPath = tmp
	t.Cleanup(func() {
		packagesListPath = oldPath
	})

	apps, uids := discoverAppsFromSystem()
	if len(apps) != 2 || len(uids) != 2 {
		t.Fatalf("expected 2 apps/uids, got %d apps, %d uids", len(apps), len(uids))
	}
	if apps[0].Pkg != "org.telegram.messenger" || apps[0].UID != 10510 {
		t.Errorf("app[0] = %+v", apps[0])
	}
	if apps[1].Pkg != "org.nemogram.messenger" || apps[1].UID != 10505 {
		t.Errorf("app[1] = %+v", apps[1])
	}
}

func TestLoadCachedAppsDropsFabricatedEntries(t *testing.T) {
	oldDir := getBaseDir()
	setBaseDir(t.TempDir())
	t.Cleanup(func() { setBaseDir(oldDir) })
	apps := []App{
		{Name: "Telegram", Pkg: "org.telegram.messenger", UID: 10123},
		{Name: "Uid10999", Pkg: "unknown.telegram.uid10999", UID: 10999},
	}
	b, err := json.Marshal(apps)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path("apps.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	got, uids := loadCachedApps()
	if len(got) != 1 || got[0].Pkg != "org.telegram.messenger" || len(uids) != 1 || uids[0] != 10123 {
		t.Fatalf("fabricated entry survived: %#v uids=%v", got, uids)
	}
}

func TestTelegramClientName(t *testing.T) {
	dir := t.TempDir()
	tgAPK := writeSyntheticAPK(t, filepath.Join(dir, "fork.apk"), "lib/arm64-v8a/libtmessages.48.so")
	plainAPK := writeSyntheticAPK(t, filepath.Join(dir, "other.apk"), "lib/arm64-v8a/libsomeother.so")

	cases := []struct {
		pkg      string
		apk      string
		wantName string
		wantOK   bool
	}{
		{"org.telegram.messenger", "", "Telegram", true},
		{"com.turrit.chat", "", "Turrit", true},
		{"org.nemogram.messenger", "", "Nemogram", true},
		// An unlisted fork still qualifies, but only on the proof of its
		// native Telegram libraries.
		{"com.example.cherryfork", tgAPK, "Cherryfork", true},
		{"com.example.cherryfork", plainAPK, "", false},
		// These are what the old substring keywords matched: "gram" caught
		// Instagram, "tele" the telecom and telephony services, "ime" anything
		// with "time", "plus" every OnePlus package.
		{"com.instagram.android", plainAPK, "", false},
		{"com.android.server.telecom", plainAPK, "", false},
		{"com.oplus.telephonyservice", plainAPK, "", false},
		{"com.oneplus.time", plainAPK, "", false},
		{"net.oneplus.pay", plainAPK, "", false},
		{"com.google.android.youtube", plainAPK, "", false},
		{"com.whatsapp", plainAPK, "", false},
		{"org.mozilla.firefox", plainAPK, "", false},
		{"com.example.cherryfork", "", "", false},
	}
	for _, tc := range cases {
		name, ok := telegramClientName(tc.pkg, tc.apk)
		if ok != tc.wantOK || name != tc.wantName {
			t.Errorf("telegramClientName(%q, %q) = %q, %t; want %q, %t", tc.pkg, tc.apk, name, ok, tc.wantName, tc.wantOK)
		}
	}
}

func TestPackageFromPMListing(t *testing.T) {
	out := "package:com.android.server.telecom uid:102345\npackage:org.telegram.messenger uid:10234\npackage:com.oplus.nengine uid:1000 hidden\n"
	cases := []struct {
		uid  int
		want string
	}{
		{10234, "org.telegram.messenger"},
		{102345, "com.android.server.telecom"},
		{1000, "com.oplus.nengine"},
		{9999, ""},
	}
	for _, tc := range cases {
		if got := packageFromPMListing(out, tc.uid); got != tc.want {
			t.Errorf("packageFromPMListing(uid %d) = %q, want %q", tc.uid, got, tc.want)
		}
	}
}

func TestHumanizePackageName(t *testing.T) {
	cases := []struct {
		pkg  string
		want string
	}{
		{"org.telegram.messenger", "Telegram"},
		{"com.turrit.chat", "Turrit"},
		{"org.swiftgram.messenger", "Swiftgram"},
		{"org.catogram.messenger", "Catogram"},
		{"com.custom.client", "Custom"},
	}
	for _, tc := range cases {
		if got := humanizePackageName(tc.pkg); got != tc.want {
			t.Errorf("humanizePackageName(%q) = %q, want %q", tc.pkg, got, tc.want)
		}
	}
}

func TestParseProcNetTCPIP(t *testing.T) {
	// 149.154.167.51:443 -> 33A79A95:01BB
	addr, port, ok := parseProcNetTCPIP("33A79A95:01BB")
	if !ok {
		t.Fatal("expected ok = true for 33A79A95:01BB")
	}
	if addr.String() != "149.154.167.51" || port != 443 {
		t.Fatalf("unexpected parsed addr: %s:%d, want 149.154.167.51:443", addr, port)
	}

	// 91.108.56.100:443 -> 64386C5B:01BB
	addr2, port2, ok2 := parseProcNetTCPIP("64386C5B:01BB")
	if !ok2 {
		t.Fatal("expected ok = true for 64386C5B:01BB")
	}
	if addr2.String() != "91.108.56.100" || port2 != 443 {
		t.Fatalf("unexpected parsed addr: %s:%d, want 91.108.56.100:443", addr2, port2)
	}

	// IPv6 from /proc/net/tcp6: 2001:b28:f23d:f001::1:443 -> 280B012001F03DF20000000001000000:01BB
	addr6, port6, ok6 := parseProcNetTCPIP("280B012001F03DF20000000001000000:01BB")
	if !ok6 {
		t.Fatal("expected ok = true for IPv6 /proc/net/tcp6 entry")
	}
	if addr6.String() != "2001:b28:f23d:f001::1" || port6 != 443 {
		t.Fatalf("unexpected parsed addr6: %s:%d, want 2001:b28:f23d:f001::1:443", addr6, port6)
	}

	// Invalid
	if _, _, ok := parseProcNetTCPIP("invalid"); ok {
		t.Fatal("expected ok = false for invalid format")
	}
}

func TestParseProcNetTCPContent(t *testing.T) {
	fakeProcNetTCP := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:13AD 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0200A8C0:D431 33A79A95:01BB 01 00000000:00000000 00:00000000 00000000 10123        0 54321 1 0000000000000000 100 0 0 10 0
   2: 0200A8C0:D432 64386C5B:01BB 02 00000000:00000000 00:00000000 00000000 10456        0 54322 1 0000000000000000 100 0 0 10 0
   3: 0200A8C0:D433 2EBEC28E:01BB 01 00000000:00000000 00:00000000 00000000 10789        0 54323 1 0000000000000000 100 0 0 10 0
   4: 0000000000000000000000000100007F:13AD 280B012001F03DF20000000001000000:01BB 01 00000000:00000000 00:00000000 00000000 10999        0 54324 1 0000000000000000 100 0 0 10 0
`
	// Line 0: LISTEN (state 0A) -> ignored
	// Line 1: ESTABLISHED (state 01) to 149.154.167.51 (Telegram DC2) with UID 10123 -> matched!
	// Line 2: SYN_SENT (state 02) to 91.108.56.100 (Telegram DC5) with UID 10456 -> matched!
	// Line 3: ESTABLISHED (state 01) to 142.190.190.46 (Non-Telegram IP) with UID 10789 -> ignored!
	// Line 4: ESTABLISHED (state 01) to 2001:b28:f23d:f001::1 (Telegram IPv6) with UID 10999 -> matched!

	uids := parseProcNetTCPContent(fakeProcNetTCP)
	if len(uids) != 3 {
		t.Fatalf("expected 3 detected UIDs from Telegram sockets, got %d: %#v", len(uids), uids)
	}
	if uids[0] != 10123 || uids[1] != 10456 || uids[2] != 10999 {
		t.Fatalf("unexpected UIDs: %#v, want [10123, 10456, 10999]", uids)
	}
}

func TestIsTelegramAPK(t *testing.T) {
	// Create temporary synthetic APK with libtmessages
	tgAPKPath := filepath.Join(t.TempDir(), "test_tg.apk")
	tgFile, err := os.Create(tgAPKPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(tgFile)
	w, err := zw.Create("lib/arm64-v8a/libtmessages.48.so")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("fake ELF content"))
	zw.Close()
	tgFile.Close()

	if !isTelegramAPK(tgAPKPath) {
		t.Errorf("expected isTelegramAPK = true for APK with libtmessages.48.so")
	}

	// Create temporary synthetic APK without Telegram libraries
	otherAPKPath := filepath.Join(t.TempDir(), "test_other.apk")
	otherFile, err := os.Create(otherAPKPath)
	if err != nil {
		t.Fatal(err)
	}
	zw2 := zip.NewWriter(otherFile)
	w2, err := zw2.Create("lib/arm64-v8a/libsomeother.so")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w2.Write([]byte("fake ELF content"))
	zw2.Close()
	otherFile.Close()

	if isTelegramAPK(otherAPKPath) {
		t.Errorf("expected isTelegramAPK = false for APK without Telegram libraries")
	}
}

func TestRejectedLiveUIDs_BoundsAndConcurrency(t *testing.T) {
	rejectedLiveUIDsMu.Lock()
	origMap := rejectedLiveUIDs
	rejectedLiveUIDs = make(map[int]bool)
	rejectedLiveUIDsMu.Unlock()

	defer func() {
		rejectedLiveUIDsMu.Lock()
		rejectedLiveUIDs = origMap
		rejectedLiveUIDsMu.Unlock()
	}()

	var wg sync.WaitGroup
	for i := 0; i < 300; i++ {
		uid := 10000 + i
		wg.Add(1)
		go func(u int) {
			defer wg.Done()
			markRejectedLiveUID(u)
			_ = isRejectedLiveUID(u)
		}(uid)
	}
	wg.Wait()

	rejectedLiveUIDsMu.RLock()
	sz := len(rejectedLiveUIDs)
	rejectedLiveUIDsMu.RUnlock()

	if sz > 256 {
		t.Fatalf("expected rejectedLiveUIDs to be capped <= 256, got %d", sz)
	}
}

func buildTestAXML(stringsPool [][]byte, isUTF8 bool, corruptFirstOffset bool) []byte {
	strCount := uint32(len(stringsPool))
	const spHeaderSize = uint16(28)
	var dataBuf bytes.Buffer
	offsets := make([]uint32, strCount)
	for i, s := range stringsPool {
		if i == 0 && corruptFirstOffset {
			offsets[i] = 0xffffffff
			continue
		}
		offsets[i] = uint32(dataBuf.Len())
		if isUTF8 {
			// u16len
			if len(s) >= 0x80 {
				dataBuf.WriteByte(byte(0x80 | (len(s) >> 8)))
				dataBuf.WriteByte(byte(len(s) & 0xff))
				dataBuf.WriteByte(byte(0x80 | (len(s) >> 8)))
				dataBuf.WriteByte(byte(len(s) & 0xff))
			} else {
				dataBuf.WriteByte(byte(len(s)))
				dataBuf.WriteByte(byte(len(s)))
			}
			dataBuf.Write(s)
			dataBuf.WriteByte(0)
		}
	}
	for dataBuf.Len()%4 != 0 {
		dataBuf.WriteByte(0)
	}
	strStart := uint32(spHeaderSize) + strCount*4
	poolChunkSize := strStart + uint32(dataBuf.Len())
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0x0003)) // AXML type
	_ = binary.Write(&buf, binary.LittleEndian, uint16(8))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(8+poolChunkSize))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0x0001)) // StringPool type
	_ = binary.Write(&buf, binary.LittleEndian, spHeaderSize)
	_ = binary.Write(&buf, binary.LittleEndian, poolChunkSize)
	_ = binary.Write(&buf, binary.LittleEndian, strCount)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // styleCount
	var flags uint32
	if isUTF8 {
		flags = 0x100
	}
	_ = binary.Write(&buf, binary.LittleEndian, flags)
	_ = binary.Write(&buf, binary.LittleEndian, strStart)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // stylesStart
	for _, off := range offsets {
		_ = binary.Write(&buf, binary.LittleEndian, off)
	}
	buf.Write(dataBuf.Bytes())
	return buf.Bytes()
}

func TestExtractPathFromAXML_BoundsAndUTF8LongString(t *testing.T) {
	longPath := "M10,10" + strings.Repeat("L20,20", 40) + "z" // > 240 bytes
	axml := buildTestAXML([][]byte{[]byte("ignored"), []byte(longPath)}, true, true)
	got := extractPathFromAXML(axml)
	if got != longPath {
		t.Fatalf("extractPathFromAXML truncated or failed on 2-byte UTF-8 length + negative offset: got len=%d want len=%d (%q)", len(got), len(longPath), got)
	}
}

func TestExtractAPKIcons_EscapesSVGPathQuotes(t *testing.T) {
	payloadPath := `M0,0L10,10z" onload="alert(1)`
	axml := buildTestAXML([][]byte{[]byte(payloadPath)}, true, false)

	apkPath := filepath.Join(t.TempDir(), "test.apk")
	f, err := os.Create(apkPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("res/drawable/ic_launcher_monochrome.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(axml); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	_, monetB64 := extractAPKIcons(apkPath)
	const prefix = "data:image/svg+xml;base64,"
	if !strings.HasPrefix(monetB64, prefix) {
		t.Fatalf("expected svg data URI, got %q", monetB64)
	}
	rawSVG, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(monetB64, prefix))
	if err != nil {
		t.Fatalf("decode base64 svg: %v", err)
	}
	svg := string(rawSVG)
	if strings.Contains(svg, `" onload="`) {
		t.Fatalf("SVG path injection not escaped: %s", svg)
	}
	if !strings.Contains(svg, "&#34;") {
		t.Fatalf("expected HTML attribute escaping &#34; in SVG: %s", svg)
	}
}
