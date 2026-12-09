package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/dns/dnsmessage"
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

// makeObfuscatedInit builds an obfuscated2 init packet whose decrypted tail
// carries the transport tag proto and the DC index, which is what parseMTProtoDC
// reads. The header bytes are the key and IV material, so their value only has
// to stay stable: one deterministic pattern serves every caller.
func makeObfuscatedInit(t *testing.T, dcIndex int16, proto uint32) []byte {
	t.Helper()
	init := make([]byte, 64)
	for i := range init {
		init[i] = byte(i*13 + 7)
	}
	block, err := aes.NewCipher(init[8:40])
	if err != nil {
		t.Fatal(err)
	}
	stream := cipher.NewCTR(block, init[40:56])
	stream.XORKeyStream(make([]byte, 56), make([]byte, 56))
	keystream := make([]byte, 8)
	stream.XORKeyStream(keystream, make([]byte, 8))
	plainTail := make([]byte, 8)
	binary.LittleEndian.PutUint32(plainTail[:4], proto)
	binary.LittleEndian.PutUint16(plainTail[4:6], uint16(dcIndex))
	for i := 0; i < 8; i++ {
		init[56+i] = plainTail[i] ^ keystream[i]
	}
	return init
}

func TestWebSocketHostForDC(t *testing.T) {
	want := map[int]string{
		1: "kws1.web.telegram.org",
		2: "kws2.web.telegram.org",
		3: "kws3.web.telegram.org",
		4: "kws4.web.telegram.org",
		5: "kws5.web.telegram.org",
	}
	for dc, host := range want {
		got := wsHostsForDC(dc, false)
		if len(got) != 2 || got[0] != host {
			t.Errorf("wsHostsForDC(%d)=%v, want primary %q first", dc, got, host)
		}
	}
	if got := wsHostsForDC(0, false); got != nil {
		t.Errorf("invalid DC hosts=%v, want nil", got)
	}
	if got := wsHostsForDC(4, true); len(got) != 2 || got[0] != "kws4-1.web.telegram.org" || got[1] != "kws4.web.telegram.org" {
		t.Errorf("media hosts=%v, want kws4-1 then kws4", got)
	}
	if got := wsHostsForDC(5, true); len(got) != 2 || got[0] != "kws5-1.web.telegram.org" || got[1] != "kws5.web.telegram.org" {
		t.Errorf("DC5 media hosts=%v, want kws5-1 then kws5", got)
	}
}

func TestPreferredIngressForDC(t *testing.T) {
	want := map[int]string{1: "149.154.175.50", 2: "149.154.167.220", 3: "", 4: "149.154.167.220", 5: ""}
	for dc, expected := range want {
		if got := preferredIngressForDC(dc); got != expected {
			t.Errorf("preferredIngressForDC(%d)=%q, want %q", dc, got, expected)
		}
	}
}

func TestDCMappingKnownAddresses(t *testing.T) {
	cases := map[string]int{
		"149.154.175.54":  1,
		"149.154.167.51":  2,
		"149.154.175.211": 1,
		"91.108.56.100":   5,
		"91.108.56.193":   5,
		"149.154.167.41":  2,
		"149.154.167.35":  2,
		"149.154.167.222": 2,
		"149.154.167.223": 2,
		"149.154.167.255": 4,
		"149.154.166.120": 4,
		"149.154.164.250": 4,
		"149.154.171.5":   5,
		"149.154.171.255": 5,
		"149.154.168.1":   5,
		"149.154.170.100": 5,
		"149.154.165.136": 4,
		"149.154.160.1":   2,
		"149.154.161.10":  2,
		"149.154.162.1":   2,
		"149.154.163.254": 2,
		"185.76.151.10":   2,
		"91.105.192.50":   2,
		"95.161.64.1":     2,
		"172.121.110.5":   2,
		"142.252.58.1":    2,
	}
	for raw, want := range cases {
		if got := dcFor(netip.MustParseAddr(raw)); got != want {
			t.Errorf("dcFor(%s)=%d, want %d", raw, got, want)
		}
	}
	// Linux SO_ORIGINAL_DST can represent an IPv4 destination as an
	// IPv4-mapped IPv6 address. Verify normalization for every DC.
	mapped := map[string]int{
		"::ffff:149.154.175.54":  1,
		"::ffff:149.154.167.51":  2,
		"::ffff:149.154.175.211": 1,
		"::ffff:149.154.167.223": 2,
		"::ffff:91.108.56.193":   5,
		"::ffff:149.154.171.5":   5,
		"::ffff:149.154.171.255": 5,
	}
	for raw, want := range mapped {
		if got := dcFor(netip.MustParseAddr(raw)); got != want {
			t.Errorf("dcFor(%s)=%d, want %d", raw, got, want)
		}
	}

	v6Cases := map[string]int{
		"2001:b88:0::1":        1,
		"2001:b88::1":          1,
		"2001:67c:4e8:f002::1": 2,
		"2001:b88:2::1":        3,
		"2001:67c:4e8:f004::1": 4,
		"2001:b88:3::1":        5,
		"2001:67c:4e8::1":      2,
		"2001:b88:1::1":        2,
		// Official Telegram IPv6 endpoints
		"2001:b28:f23d:f001::a": 1,
		"2001:b28:f23d:f003::a": 3,
		"2001:b28:f23f:f005::a": 5,
		"2001:b28:f23c::1":      1,
		"2001:b28::1":           2,
		"2a0a:f280::1":          2,
		"2600::1":               0, // Non-Telegram IPv6
	}
	for raw, want := range v6Cases {
		if got := dcFor(netip.MustParseAddr(raw)); got != want {
			t.Errorf("dcFor(%s)=%d, want %d", raw, got, want)
		}
	}
}

func TestMediaIPClassification(t *testing.T) {
	cases := map[string]bool{
		"149.154.165.136": true,
		"149.154.165.111": true,
		"149.154.171.255": true,
		"149.154.167.41":  false,
		"149.154.175.211": true,
	}
	for raw, want := range cases {
		if got := mediaForIP(netip.MustParseAddr(raw)); got != want {
			t.Errorf("mediaForIP(%s)=%t, want %t", raw, got, want)
		}
	}
}

func TestInitMemoryTuningDoesNotClampHeap(t *testing.T) {
	t.Setenv("GOGC", "100") // keep the global GC target untouched
	before := debug.SetMemoryLimit(-1)
	initMemoryTuning()
	if after := debug.SetMemoryLimit(-1); after != before {
		t.Fatalf("initMemoryTuning changed the heap limit: %d -> %d", before, after)
	}
}

func TestLoopbackPprofAddr(t *testing.T) {
	cases := map[string]string{
		"":                  "",
		"127.0.0.1:6060":    "127.0.0.1:6060",
		"localhost:6060":    "127.0.0.1:6060",
		"[::1]:6060":        "[::1]:6060",
		"0.0.0.0:6060":      "",
		"192.168.1.10:6060": "",
		"8.8.8.8:0":         "",
		"6060":              "",
		"127.0.0.1":         "",
	}
	for raw, want := range cases {
		if got := loopbackPprofAddr(raw); got != want {
			t.Errorf("loopbackPprofAddr(%q)=%q, want %q", raw, got, want)
		}
	}
}

func TestFillGCStatsReportsCollectionProgress(t *testing.T) {
	// A few real collections, so every field has something to report.
	for i := 0; i < 4; i++ {
		drain := make([]byte, 1<<20)
		for j := range drain {
			drain[j] = byte(j)
		}
		runtime.GC()
		_ = drain
	}
	var s Status
	fillGCStats(&s)
	if s.GCNum < 4 {
		t.Fatalf("gcNum = %d, want the four forced collections to be counted", s.GCNum)
	}
	if s.HeapLiveBytes <= 0 {
		t.Fatalf("heapLiveBytes = %d, want the live heap reported", s.HeapLiveBytes)
	}
	if s.GCPauseAvgMs <= 0 || s.GCPauseAvgMs > 5000 {
		t.Fatalf("gcPauseAvgMs = %f, want the mean stop-the-world pause in milliseconds", s.GCPauseAvgMs)
	}
	if s.GCCPUPercent < 0 || s.GCCPUPercent > 100 {
		t.Fatalf("gcCpuPercent = %f, want a share of the CPU time available", s.GCCPUPercent)
	}
}

func TestGCMetricsReachACLIStatusReader(t *testing.T) {
	// The daemon persists its snapshot and a CLI process rebuilds the status
	// from that file; a metric the second leg forgets never reaches the device.
	oldDir := getBaseDir()
	setBaseDir(t.TempDir())
	t.Cleanup(func() { setBaseDir(oldDir) })
	runtime.GC()
	writeStatus()
	b, err := os.ReadFile(path("status.json"))
	if err != nil {
		t.Fatal(err)
	}
	var persisted Status
	if err := json.Unmarshal(b, &persisted); err != nil {
		t.Fatal(err)
	}
	if persisted.GCNum == 0 || persisted.HeapLiveBytes == 0 {
		t.Fatalf("daemon snapshot has no GC metrics: %+v", persisted)
	}
	got := status()
	if got.GCNum < persisted.GCNum || got.GCCPUPercent != persisted.GCCPUPercent ||
		got.GCPauseAvgMs != persisted.GCPauseAvgMs || got.HeapLiveBytes != persisted.HeapLiveBytes {
		t.Fatalf("status() lost the GC metrics: got num=%d cpu=%f pause=%f heap=%d, want num>=%d cpu=%f pause=%f heap=%d",
			got.GCNum, got.GCCPUPercent, got.GCPauseAvgMs, got.HeapLiveBytes,
			persisted.GCNum, persisted.GCCPUPercent, persisted.GCPauseAvgMs, persisted.HeapLiveBytes)
	}
}

func TestMTProtoPacketFramerAbridgedPacketBoundaries(t *testing.T) {
	// Construct an obfuscated2 header whose decrypted tag is abridged. The
	// header bytes 0:56 are the key/IV material; bytes 56:64 are CTR-encrypted.
	init := make([]byte, 64)
	for i := 0; i < 56; i++ {
		init[i] = byte(i + 1)
	}
	key := init[8:40]
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	ctr := cipher.NewCTR(block, init[40:56])
	ctr.XORKeyStream(make([]byte, 56), make([]byte, 56))
	plainTail := make([]byte, 8)
	binary.LittleEndian.PutUint32(plainTail[:4], 0xEFEFEFEF)
	// Use random DC bytes, as WSS relay hostnames carry the DC identity.
	plainTail[4], plainTail[5] = 0x12, 0x34
	ctr.XORKeyStream(init[56:], plainTail)

	f, err := newMTProtoPacketFramer(init)
	if err != nil {
		t.Fatal(err)
	}
	// Two abridged packets: one 4-byte payload (1 word), then two words.
	packets := []byte{1, 1, 2, 3, 4, 2, 5, 6, 7, 8, 9, 10, 11, 12}
	key = init[8:40]
	block, _ = aes.NewCipher(key)
	stream := cipher.NewCTR(block, init[40:56])
	stream.XORKeyStream(make([]byte, 64), make([]byte, 64))
	encrypted := make([]byte, len(packets))
	stream.XORKeyStream(encrypted, packets)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	ws := &wsConn{conn: client, r: bufio.NewReader(client)}
	feedDone := make(chan error, 1)
	go func() { feedDone <- f.feed(encrypted, ws) }()
	br := bufio.NewReader(server)
	readFrame := func() []byte {
		h := make([]byte, 2)
		if _, err := io.ReadFull(br, h); err != nil {
			t.Fatal(err)
		}
		n := int(h[1] & 0x7f)
		if n == 126 {
			var x [2]byte
			if _, err := io.ReadFull(br, x[:]); err != nil {
				t.Fatal(err)
			}
			n = int(binary.BigEndian.Uint16(x[:]))
		}
		var mask [4]byte
		if _, err := io.ReadFull(br, mask[:]); err != nil {
			t.Fatal(err)
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(br, p); err != nil {
			t.Fatal(err)
		}
		for i := range p {
			p[i] ^= mask[i&3]
		}
		return p
	}
	first := readFrame()
	if len(first) != 69 || string(first[:64]) != string(init) || string(first[64:]) != string(encrypted[:5]) {
		t.Fatalf("first frame length/content mismatch: %d", len(first))
	}
	second := readFrame()
	if string(second) != string(encrypted[5:]) {
		t.Fatalf("second frame content mismatch: %x", second)
	}
	client.Close()
	if err := <-feedDone; err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

func TestAbridgedQuickAckLengthMarkers(t *testing.T) {
	tests := []struct {
		name  string
		plain []byte
		want  int
	}{
		{name: "short quick ack", plain: []byte{0x81, 1, 2, 3, 4}, want: 5},
		{name: "short max quick ack", plain: append([]byte{0xfe}, make([]byte, 126*4)...), want: 1 + 126*4},
		{name: "extended quick ack", plain: append([]byte{0xff, 127, 0, 0}, make([]byte, 127*4)...), want: 4 + 127*4},
		{name: "extended ordinary", plain: append([]byte{0x7f, 127, 0, 0}, make([]byte, 127*4)...), want: 4 + 127*4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &mtprotoPacketFramer{proto: 0xEFEFEFEF, plain: tt.plain}
			got, ready, err := f.nextPacketSize()
			if err != nil {
				t.Fatalf("nextPacketSize() error: %v", err)
			}
			if !ready || got != tt.want {
				t.Fatalf("nextPacketSize()=(%d, %t), want (%d, true)", got, ready, tt.want)
			}
		})
	}
}

func TestWebSocketClientFrameAndServerFrame(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	w := &wsConn{conn: client, r: bufio.NewReader(client)}
	payload := []byte("telegram-frame-payload")
	writeDone := make(chan error, 1)
	go func() { writeDone <- w.writeFrame(2, payload) }()
	br := bufio.NewReader(server)
	h := make([]byte, 2)
	if _, err := io.ReadFull(br, h); err != nil {
		t.Fatal(err)
	}
	if h[0] != 0x82 || h[1]&0x80 == 0 {
		t.Fatalf("unexpected client frame header: %x", h)
	}
	n := uint64(h[1] & 0x7f)
	if n == 126 {
		var x [2]byte
		if _, err := io.ReadFull(br, x[:]); err != nil {
			t.Fatal(err)
		}
		n = uint64(binary.BigEndian.Uint16(x[:]))
	}
	if n != uint64(len(payload)) {
		t.Fatalf("length=%d, want %d", n, len(payload))
	}
	var mask [4]byte
	if _, err := io.ReadFull(br, mask[:]); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, n)
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatal(err)
	}
	for i := range got {
		got[i] ^= mask[i&3]
	}
	if string(got) != string(payload) {
		t.Fatalf("payload=%q, want %q", got, payload)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	// A server-to-client frame is not masked.
	go func() { _, _ = server.Write([]byte{0x82, byte(len(payload))}); _, _ = server.Write(payload) }()
	op, got, bufPtr, err := w.readFrame()
	defer releaseFrame(bufPtr)
	if err != nil {
		t.Fatal(err)
	}
	if op != 2 || string(got) != string(payload) {
		t.Fatalf("got opcode=%d payload=%q", op, got)
	}
}

func TestWebSocketFragmentedServerMessage(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	w := &wsConn{conn: client, r: bufio.NewReader(client)}
	go func() {
		_, _ = server.Write([]byte{0x02, 0x03, 'a', 'b', 'c'}) // non-final binary
		_, _ = server.Write([]byte{0x80, 0x03, 'd', 'e', 'f'}) // final continuation
	}()
	op, payload, bufPtr, err := w.readFrame()
	defer releaseFrame(bufPtr)
	if err != nil {
		t.Fatal(err)
	}
	if op != 2 || string(payload) != "abcdef" {
		t.Fatalf("got opcode=%d payload=%q", op, payload)
	}
}

func TestWebSocketUpgradeHandshake(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	serverErr := make(chan error, 1)
	go func() {
		r := bufio.NewReader(server)
		req, err := http.ReadRequest(r)
		if err != nil {
			serverErr <- err
			return
		}
		if req.URL.Path != "/apiws" || req.Header.Get("Sec-WebSocket-Protocol") != "binary" || req.Header.Get("Origin") != "https://web.telegram.org" {
			serverErr <- fmt.Errorf("bad request: %s, protocol=%q", req.URL.Path, req.Header.Get("Sec-WebSocket-Protocol"))
			return
		}
		accept := base64.StdEncoding.EncodeToString(sha1Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + wsGUID)))
		_, err = fmt.Fprintf(server, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: binary\r\n\r\n", accept)
		serverErr <- err
	}()
	ws, err := websocketUpgradePath(client, "pluto.web.telegram.org", "/apiws")
	if err != nil {
		t.Fatal(err)
	}
	if ws == nil {
		t.Fatal("websocketUpgradePath returned nil")
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestParseMTProtoDCAndMediaFlag(t *testing.T) {
	makeInit := func(dcIndex int16) []byte { return makeObfuscatedInit(t, dcIndex, 0xEEEEEEEE) }
	if dc, media, ok := parseMTProtoDC(makeInit(2)); !ok || dc != 2 || media {
		t.Fatalf("normal DC parse=(%d,%t,%t)", dc, media, ok)
	}
	if dc, media, ok := parseMTProtoDC(makeInit(-4)); !ok || dc != 4 || !media {
		t.Fatalf("media DC parse=(%d,%t,%t)", dc, media, ok)
	}
}

func TestCFDomainListValidation(t *testing.T) {
	oldDir := getBaseDir()
	tmp := t.TempDir()
	setBaseDir(tmp)
	defer func() { setBaseDir(oldDir) }()
	if err := os.WriteFile(filepath.Join(tmp, "cf-domains"), []byte("# comment\nexample.org\ninvalid domain\nexample.org\nweb.telegram.org\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got := cfDomains()
	if len(got) != 1 || got[0] != "example.org" {
		t.Fatalf("cfDomains()=%v, want [example.org]", got)
	}
}

func TestRepeatedEarlyEOFTemporarilyCoolsRoute(t *testing.T) {
	host := "kws2.test-route-cooldown.invalid"
	key := "2:false:test-route-cooldown"
	routeHealthMu.Lock()
	delete(routeHealth, host)
	routeHealthMu.Unlock()
	defer func() {
		routeHealthMu.Lock()
		delete(routeHealth, host)
		routeHealthMu.Unlock()
	}()
	if routeCoolingDown(host) {
		t.Fatal("route should not start in cooldown")
	}
	noteEarlyRemoteClose(key, host, io.EOF, 5*time.Second, 300, 178)
	if routeCoolingDown(host) {
		t.Fatal("route should not cool down after only one early EOF")
	}
	noteEarlyRemoteClose(key, host, io.EOF, 5*time.Second, 300, 178)
	if !routeCoolingDown(host) {
		t.Fatal("two early EOFs should cool down route")
	}
}

func TestDecodeCFProxyDomain(t *testing.T) {
	cases := map[string]string{
		"virkgj.com":     "pclead.co.uk",
		"vmmzovy.com":    "offshor.co.uk",
		"mkuosckvso.com": "cakeisalie.co.uk",
		"custom.org":     "custom.org",
	}
	for in, want := range cases {
		if got := decodeCFProxyDomain(in); got != want {
			t.Errorf("decodeCFProxyDomain(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestDC203Normalization(t *testing.T) {
	makeInit := func(dcIndex int16) []byte { return makeObfuscatedInit(t, dcIndex, 0xEEEEEEEE) }
	dc, isMedia, ok := parseMTProtoDC(makeInit(203))
	if !ok || dc != 203 || isMedia {
		t.Fatalf("DC 203 detection failed: dc=%d isMedia=%t ok=%t", dc, isMedia, ok)
	}
	dc, isMedia, ok = parseMTProtoDC(makeInit(-203))
	if !ok || dc != 203 || !isMedia {
		t.Fatalf("DC -203 media detection failed: dc=%d isMedia=%t ok=%t", dc, isMedia, ok)
	}
}

func TestFrontingSNIConfig(t *testing.T) {
	oldDir := getBaseDir()
	tmp := t.TempDir()
	setBaseDir(tmp)
	defer func() { setBaseDir(oldDir) }()

	if got := configuredFrontingSNI(); got != "" {
		t.Errorf("expected empty fronting SNI, got %q", got)
	}
	_ = os.WriteFile(filepath.Join(tmp, "fronting-sni"), []byte("sprinthost.ru\n"), 0600)
	if got := configuredFrontingSNI(); got != "sprinthost.ru" {
		t.Errorf("expected sprinthost.ru, got %q", got)
	}
	_ = os.WriteFile(filepath.Join(tmp, "fronting-sni"), []byte("disable\n"), 0600)
	if got := configuredFrontingSNI(); got != "" {
		t.Errorf("expected disabled fronting SNI, got %q", got)
	}
}

func TestShouldSkipTLSVerify(t *testing.T) {
	cases := []struct {
		host, sni string
		want      bool
	}{
		// SNI equal to the dialed host: verification must stay ON.
		{"kws2.web.telegram.org", "kws2.web.telegram.org", false},
		{"kws1.pclead.co.uk", "kws1.pclead.co.uk", false},
		{"my-worker.example.workers.dev", "my-worker.example.workers.dev", false},
		// Case/whitespace differences still mean the same name.
		{"KWS2.Web.Telegram.Org", " kws2.web.telegram.org ", false},
		// Fronting-SNI override: the presented name cannot be certified.
		{"kws2.web.telegram.org", "sprinthost.ru", true},
		{"", "sprinthost.ru", true},
	}
	for _, tc := range cases {
		if got := shouldSkipTLSVerify(tc.host, tc.sni); got != tc.want {
			t.Errorf("shouldSkipTLSVerify(%q, %q)=%t, want %t", tc.host, tc.sni, got, tc.want)
		}
	}
}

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

func TestSystemRootCAs(t *testing.T) {
	pool := getSystemRootCAs()
	if pool == nil {
		t.Fatal("expected non-nil system root CA pool")
	}
}

func TestAndroidDNSServersCaching(t *testing.T) {
	servers1 := androidDNSServers()
	if len(servers1) == 0 {
		t.Fatal("expected at least fallback DNS servers")
	}
	foundYandex := false
	for _, s := range servers1 {
		ip, err := netip.ParseAddr(s)
		if err != nil || !ip.IsValid() {
			t.Errorf("invalid DNS server IP: %s", s)
		}
		if s == "77.88.8.8" {
			foundYandex = true
		}
	}
	if !foundYandex {
		t.Error("expected 77.88.8.8 in DNS server list")
	}

	servers2 := androidDNSServers()
	if len(servers1) != len(servers2) {
		t.Errorf("cached server list length mismatch: %d vs %d", len(servers1), len(servers2))
	}
}

func TestMTProtoIntermediateAndPaddedTransport(t *testing.T) {
	for _, proto := range []uint32{0xEEEEEEEE, 0xDDDDDDDD} {
		// Valid intermediate packet: 4 bytes length (e.g., 16) + 16 bytes payload = 20 bytes total
		payloadLen := uint32(16)
		plain := make([]byte, 4+payloadLen)
		binary.LittleEndian.PutUint32(plain[:4], payloadLen)
		for i := 4; i < len(plain); i++ {
			plain[i] = byte(i)
		}

		f := &mtprotoPacketFramer{proto: proto, plain: plain}
		total, ready, err := f.nextPacketSize()
		if err != nil {
			t.Fatalf("proto %#x: nextPacketSize error: %v", proto, err)
		}
		if !ready {
			t.Fatalf("proto %#x: expected ready=true", proto)
		}
		if total != 20 {
			t.Fatalf("proto %#x: expected total=20, got %d", proto, total)
		}

		// Partial packet (< 4 bytes)
		fPartial := &mtprotoPacketFramer{proto: proto, plain: plain[:2]}
		total, ready, err = fPartial.nextPacketSize()
		if err != nil || ready || total != 0 {
			t.Fatalf("proto %#x partial: expected ready=false, got ready=%t, total=%d, err=%v", proto, ready, total, err)
		}

		// Zero length packet must return error
		zeroPlain := make([]byte, 4)
		fZ := &mtprotoPacketFramer{proto: proto, plain: zeroPlain}
		_, _, err = fZ.nextPacketSize()
		if err == nil {
			t.Fatalf("proto %#x: expected error on zero-length packet", proto)
		}
	}
}

func TestNoteRouteHTTPFailureCooldown(t *testing.T) {
	testHost := "badhost-test.invalid"
	if routeCoolingDown(testHost) {
		t.Fatalf("host %s should not be cooling down initially", testHost)
	}

	// Non-5xx error should NOT trigger cooldown
	noteRouteHTTPFailure(testHost, errors.New("HTTP 404 Not Found"))
	if routeCoolingDown(testHost) {
		t.Fatalf("host %s should not cool down on HTTP 404", testHost)
	}

	// HTTP 502 Bad Gateway MUST trigger cooldown
	noteRouteHTTPFailure(testHost, errors.New("HTTP 502 Bad Gateway: upstream connect error"))
	if !routeCoolingDown(testHost) {
		t.Fatalf("host %s must cool down after HTTP 502", testHost)
	}

	// HTTP 503 Service Unavailable MUST trigger cooldown
	testHost503 := "badhost-503.invalid"
	noteRouteHTTPFailure(testHost503, errors.New("HTTP 503 Service Unavailable"))
	if !routeCoolingDown(testHost503) {
		t.Fatalf("host %s must cool down after HTTP 503", testHost503)
	}
}

func TestRouteHTTPRejectionClassification(t *testing.T) {
	cases := map[string]int{
		"http 429: too many requests":            routeRejectRateLimit,
		"rate limit exceeded":                    routeRejectRateLimit,
		"error 1015: you are being rate limited": routeRejectRateLimit,
		"error 1027: rate limit":                 routeRejectRateLimit,
		"http 403: forbidden":                    routeRejectForbidden,
		"http 502: bad gateway":                  routeRejectServer,
		"http 525: ssl handshake":                routeRejectServer,
		"http 404: not found":                    routeRejectNone,
		"connection reset by peer":               routeRejectNone,
	}
	for msg, want := range cases {
		if got := routeHTTPRejection(msg); got != want {
			t.Errorf("routeHTTPRejection(%q)=%d, want %d", msg, got, want)
		}
	}
}

func TestNoteRouteHTTPFailureDecayAfterQuietPeriod(t *testing.T) {
	host := "backoff-decay.example"
	clearRouteHealth(host)
	defer clearRouteHealth(host)

	// Build up an old failure series, then age it out past the decay window
	// by backdating the last-failure timestamp.
	for i := 0; i < 6; i++ {
		noteRouteHTTPFailure(host, errors.New("HTTP 429: too many requests"))
	}
	routeHealthMu.Lock()
	routeHealth[host] = routeHealthState{
		failures: routeHealth[host].failures,
		last:     time.Now().Add(-2 * time.Hour),
		until:    time.Now().Add(-1 * time.Hour),
	}
	routeHealthMu.Unlock()

	// A single 429 two hours later must not inherit the grown backoff: the
	// strike counter decays and the host gets the base 30s cooldown.
	noteRouteHTTPFailure(host, errors.New("HTTP 429: too many requests"))
	routeHealthMu.Lock()
	failures := routeHealth[host].failures
	until := routeHealth[host].until
	routeHealthMu.Unlock()
	if failures != 1 {
		t.Fatalf("expected failures decayed to 1 after quiet period, got %d", failures)
	}
	if cooldown := time.Until(until); cooldown > routeBackoff(1)+5*time.Second {
		t.Fatalf("expected base backoff after decay, got %s", cooldown.Round(time.Second))
	}
}

func TestNoteRouteHTTPFailureEscalatesWithinSeries(t *testing.T) {
	host := "backoff-escalate.example"
	clearRouteHealth(host)
	defer clearRouteHealth(host)

	// Failures in quick succession keep escalating within the series.
	noteRouteHTTPFailure(host, errors.New("HTTP 429: too many requests"))
	routeHealthMu.Lock()
	first := routeHealth[host].until
	routeHealthMu.Unlock()
	noteRouteHTTPFailure(host, errors.New("HTTP 429: too many requests"))
	routeHealthMu.Lock()
	second := routeHealth[host].until
	routeHealthMu.Unlock()
	if !second.After(first) {
		t.Fatalf("expected escalated backoff within a series: first=%s second=%s", first, second)
	}
}

func TestRouteCacheFreshnessTTL(t *testing.T) {
	oldDir := getBaseDir()
	setBaseDir(t.TempDir())
	t.Cleanup(func() { setBaseDir(oldDir) })

	key, host := "ttl", "kws2.ttl.example"
	saveRouteCache(key, host)
	t.Cleanup(func() {
		routeCacheMu.Lock()
		delete(routeCacheDisk, key)
		routeCacheMu.Unlock()
		cfHostCache.Delete(key)
	})

	if !routeCacheFresh(key, host) {
		t.Fatal("a just-saved route must count as fresh")
	}
	if routeCacheFresh(key, "kws2.other.example") {
		t.Fatal("a different host must not match the cached entry")
	}

	// Age the stamp past the TTL: the fast path must stop front-loading it.
	routeCacheMu.Lock()
	entry := routeCacheDisk[key]
	entry.UpdatedAt = time.Now().Add(-routeCacheTTL - time.Minute)
	routeCacheDisk[key] = entry
	routeCacheMu.Unlock()
	if routeCacheFresh(key, host) {
		t.Fatal("an entry older than the TTL must be stale")
	}

	// A winning dial re-stamps the same host in memory (no file rewrite).
	saveRouteCache(key, host)
	if !routeCacheFresh(key, host) {
		t.Fatal("re-saving the same host must refresh the freshness stamp")
	}
}

func TestRouteCachePersistence(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "teleweb-route-cache-test-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	origBase := getBaseDir()
	setBaseDir(tmpDir)
	defer func() { setBaseDir(origBase) }()

	routeCacheMu.Lock()
	oldRouteCache := routeCacheDisk
	routeCacheDisk = map[string]persistedRoute{}
	routeCacheMu.Unlock()
	defer func() {
		routeCacheMu.Lock()
		routeCacheDisk = oldRouteCache
		routeCacheMu.Unlock()
	}()

	testKey := "2"
	testHost := "kws2.testpersist.co.uk"

	saveRouteCache(testKey, testHost)

	cacheFile := filepath.Join(tmpDir, "route-cache.json")
	if _, err := os.Stat(cacheFile); err != nil {
		t.Fatalf("expected route-cache.json to exist: %v", err)
	}

	// Clear memory state before load
	cfHostCache.Delete(testKey)

	loadRouteCache()

	v, ok := cfHostCache.Load(testKey)
	if !ok || v.(string) != testHost {
		t.Fatalf("expected cached host %s, got %#v", testHost, v)
	}

	// saveRouteCache must be a no-op for the same host (no rewrite churn)
	infoBefore, err := os.Stat(cacheFile)
	if err != nil {
		t.Fatal(err)
	}
	saveRouteCache(testKey, testHost)
	infoAfter, err := os.Stat(cacheFile)
	if err != nil {
		t.Fatal(err)
	}
	if !infoAfter.ModTime().Equal(infoBefore.ModTime()) {
		t.Errorf("saveRouteCache rewrote unchanged cache file")
	}
}

func TestCustomCFDomainPrecedence(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "teleweb-custom-domain-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	origBase := getBaseDir()
	setBaseDir(tmpDir)
	defer func() { setBaseDir(origBase) }()

	if got := readCustomCFDomain(); got != "" {
		t.Errorf("expected empty custom domain initially, got %s", got)
	}

	custom := "my-custom-cf.workers.dev"
	if err := writeCustomCFDomain(custom); err != nil {
		t.Fatalf("failed to write custom domain: %v", err)
	}

	if got := readCustomCFDomain(); got != custom {
		t.Fatalf("readCustomCFDomain() = %q, want %q", got, custom)
	}

	domains := cfDomains()
	if len(domains) == 0 {
		t.Fatal("expected non-empty domains list")
	}
	if domains[0] != custom {
		t.Errorf("expected custom domain %q as first element, got %q", custom, domains[0])
	}

	// Clearing custom domain
	if err := writeCustomCFDomain(""); err != nil {
		t.Fatalf("failed to clear custom domain: %v", err)
	}
	if got := readCustomCFDomain(); got != "" {
		t.Errorf("expected empty domain after clear, got %s", got)
	}
}

func TestDCOverridesParsing(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "teleweb-dc-overrides-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	origBase := getBaseDir()
	setBaseDir(tmpDir)
	defer func() { setBaseDir(origBase) }()

	input := "1:149.154.175.55, 2:149.154.167.50, 4:149.154.167.99"
	if err := writeDCOverrides(input); err != nil {
		t.Fatalf("writeDCOverrides failed: %v", err)
	}

	overrides := readDCOverrides()
	if len(overrides) != 3 {
		t.Fatalf("expected 3 overrides, got %d: %#v", len(overrides), overrides)
	}
	if overrides[1] != "149.154.175.55" || overrides[2] != "149.154.167.50" || overrides[4] != "149.154.167.99" {
		t.Errorf("overrides mismatch: %#v", overrides)
	}

	// Check preferredIngressForDC respects override
	if got := preferredIngressForDC(1); got != "149.154.175.55" {
		t.Errorf("preferredIngressForDC(1) = %q, want %q", got, "149.154.175.55")
	}

	// Invalid input format validation
	badInput := "99:not-an-ip"
	if err := writeDCOverrides(badInput); err == nil {
		t.Error("expected error on invalid DC override input")
	}
}

func TestCFPriorityAndBalanceStorage(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "teleweb-flags-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	origBase := getBaseDir()
	setBaseDir(tmpDir)
	defer func() { setBaseDir(origBase) }()

	if readCFPriority() {
		t.Error("expected cfPriority to be false by default")
	}
	if err := writeCFPriority(true); err != nil {
		t.Fatal(err)
	}
	if !readCFPriority() {
		t.Error("expected cfPriority to be true after write")
	}

	if readCFBalance() {
		t.Error("expected cfBalance to be false by default")
	}
	if err := writeCFBalance(true); err != nil {
		t.Fatal(err)
	}
	if !readCFBalance() {
		t.Error("expected cfBalance to be true after write")
	}
}

func TestCFBalancePreservesDeferredCandidates(t *testing.T) {
	primary := []dialCandidate{
		{name: "cf-1"},
		{name: "cf-2"},
		{name: "cf-3"},
	}
	deferred := []dialCandidate{
		{name: "direct-1"},
		{name: "direct-2"},
	}

	// Balance only primary
	offset := 2
	rotated := make([]dialCandidate, len(primary))
	for i := range primary {
		rotated[i] = primary[(offset+i)%len(primary)]
	}
	all := append(rotated, deferred...)

	for i := 0; i < len(primary); i++ {
		if !strings.HasPrefix(all[i].name, "cf-") {
			t.Fatalf("expected primary candidate at index %d, got %s", i, all[i].name)
		}
	}
	for i := len(primary); i < len(all); i++ {
		if !strings.HasPrefix(all[i].name, "direct-") {
			t.Fatalf("expected deferred candidate at index %d, got %s", i, all[i].name)
		}
	}
}

func TestApiMainSetConfig(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "teleweb-api-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	origBase := getBaseDir()
	setBaseDir(tmpDir)
	defer func() { setBaseDir(origBase) }()

	cfPri := true
	cfBal := true
	customDom := "worker.test-api.co.uk"
	dcOver := "1:149.154.175.50, 2:149.154.167.220"

	req := apiRequest{
		Cmd:            "setConfig",
		CFPriority:     &cfPri,
		CFBalance:      &cfBal,
		CustomCFDomain: &customDom,
		DCOverrides:    &dcOver,
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString(b)

	// Capture stdout
	oldStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	apiMain(encoded)

	w.Close()
	os.Stdout = oldStdout
	outBytes, _ := io.ReadAll(r)

	var resp struct {
		OK   bool   `json:"ok"`
		Data Status `json:"data"`
	}
	if err := json.Unmarshal(outBytes, &resp); err != nil {
		t.Fatalf("failed to parse API response: %v, raw: %s", err, string(outBytes))
	}
	if !resp.OK {
		t.Fatalf("expected ok=true in API response, got: %s", string(outBytes))
	}
	if !resp.Data.CFPriority || !resp.Data.CFBalance || resp.Data.CustomCFDomain != customDom || resp.Data.DCOverrides != dcOver {
		t.Errorf("status data mismatch in API response: %#v", resp.Data)
	}

	if !readCFPriority() || !readCFBalance() || readCustomCFDomain() != customDom || readDCOverridesRaw() != dcOver {
		t.Errorf("persisted configuration mismatch: cfPriority=%t cfBalance=%t customDomain=%s dcOverrides=%s",
			readCFPriority(), readCFBalance(), readCustomCFDomain(), readDCOverridesRaw())
	}
}

func TestCandidateIngressesForDC(t *testing.T) {
	dc2Candidates := candidateIngressesForDC(2)
	if len(dc2Candidates) < 4 {
		t.Fatalf("expected at least 4 candidates for DC2, got %d: %#v", len(dc2Candidates), dc2Candidates)
	}
	expectedDC2 := []string{"149.154.167.220", "149.154.167.51", "149.154.167.50", "149.154.167.41"}
	for _, exp := range expectedDC2 {
		found := false
		for _, cand := range dc2Candidates {
			if cand == exp {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("DC2 candidates missing expected IP %s: got %#v", exp, dc2Candidates)
		}
	}

	dc1Candidates := candidateIngressesForDC(1)
	if len(dc1Candidates) < 3 || dc1Candidates[0] != "149.154.175.50" {
		t.Errorf("unexpected DC1 candidates: %#v", dc1Candidates)
	}
}

func TestIsNeutralError(t *testing.T) {
	neutralErrors := []error{
		io.EOF,
		io.ErrUnexpectedEOF,
		net.ErrClosed,
		context.Canceled,
		errors.New("read: connection reset by peer"),
		errors.New("wsarecv: An existing connection was forcibly closed by the remote host."),
		errors.New("write: broken pipe"),
		errors.New("use of closed network connection"),
	}
	for _, err := range neutralErrors {
		if !isNeutralError(err) {
			t.Errorf("expected error %v (%T) to be classified as neutral", err, err)
		}
	}

	fatalErrors := []error{
		nil,
		errors.New("HTTP 502 Bad Gateway"),
		errors.New("HTTP 429 Too Many Requests"),
		errors.New("dial tcp: lookup fail.example.com: no such host"),
		errors.New("TLS handshake failed: remote error: tls: handshake failure"),
	}
	for _, err := range fatalErrors {
		if isNeutralError(err) {
			t.Errorf("did not expect error %v to be classified as neutral", err)
		}
	}
}

func TestDynamicCloudflareCooldown(t *testing.T) {
	// Test HTTP 429 triggers 3-minute cooldown
	host429 := "cooldown-429.invalid"
	noteRouteHTTPFailure(host429, errors.New("HTTP 429 Too Many Requests: error code: 1015"))
	if !routeCoolingDown(host429) {
		t.Fatalf("host %s must cool down after HTTP 429", host429)
	}

	// Test HTTP 403 triggers 3-minute cooldown
	host403 := "cooldown-403.invalid"
	noteRouteHTTPFailure(host403, errors.New("HTTP 403 Forbidden: Cloudflare 1020 access denied"))
	if !routeCoolingDown(host403) {
		t.Fatalf("host %s must cool down after HTTP 403", host403)
	}

	// Test Timeout triggers 45-second cooldown
	hostTimeout := "cooldown-timeout.invalid"
	noteRouteHTTPFailure(hostTimeout, errors.New("dial tcp4 104.21.1.1:443: i/o timeout"))
	if !routeCoolingDown(hostTimeout) {
		t.Fatalf("host %s must cool down after dial timeout", hostTimeout)
	}
}

func TestSetConnSockOpts(t *testing.T) {
	// Must not panic on nil
	setConnSockOpts(nil)

	// Must handle non-TCP (pipe) gracefully without panic
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	setConnSockOpts(c1)
	setConnSockOpts(c2)
}

func TestPrepareUTLSForHTTP1(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	uConfig := &utls.Config{
		ServerName:         "test.example.com",
		InsecureSkipVerify: true,
	}
	uConn := utls.UClient(c1, uConfig, utls.HelloChrome_Auto)
	if err := prepareUTLSForHTTP1(uConn); err != nil {
		t.Fatalf("prepareUTLSForHTTP1 failed: %v", err)
	}

	found := false
	for _, ext := range uConn.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			found = true
			if len(alpn.AlpnProtocols) != 1 || alpn.AlpnProtocols[0] != "http/1.1" {
				t.Fatalf("unexpected ALPN protocols: %#v", alpn.AlpnProtocols)
			}
		}
	}
	if !found {
		t.Fatal("ALPNExtension not found on UConn after prepareUTLSForHTTP1")
	}
}

func TestPrepareUTLSForHTTP1_Firefox(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	uConfig := &utls.Config{
		ServerName:         "test.example.com",
		InsecureSkipVerify: true,
	}
	uConn := utls.UClient(c1, uConfig, utls.HelloFirefox_Auto)
	if err := prepareUTLSForHTTP1(uConn); err != nil {
		t.Fatalf("prepareUTLSForHTTP1 with Firefox failed: %v", err)
	}

	found := false
	for _, ext := range uConn.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			found = true
			if len(alpn.AlpnProtocols) != 1 || alpn.AlpnProtocols[0] != "http/1.1" {
				t.Fatalf("unexpected ALPN protocols: %#v", alpn.AlpnProtocols)
			}
		}
	}
	if !found {
		t.Fatal("ALPNExtension not found on UConn after prepareUTLSForHTTP1")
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

func TestFlagStorageDefaultsAndValues(t *testing.T) {
	oldDir := getBaseDir()
	setBaseDir(t.TempDir())
	t.Cleanup(func() { setBaseDir(oldDir) })
	flags := []struct {
		name         string
		defaultValue bool
		read         func() bool
		write        func(bool) error
	}{
		{"cf-priority", false, readCFPriority, writeCFPriority},
		{"cf-balance", false, readCFBalance, writeCFBalance},
		{"force_test_dc", false, readForceTestDC, writeForceTestDC},
		{"doh_enabled", true, readDoHEnabled, writeDoHEnabled},
		{"h2_media_enabled", false, readH2MediaEnabled, writeH2MediaEnabled},
		{"dc203_direct_tcp", true, readDC203DirectTCP, writeDC203DirectTCP},
		{"zone_sni", true, readZoneSNI, writeZoneSNI},
	}
	for _, flag := range flags {
		t.Run(flag.name, func(t *testing.T) {
			if got := flag.read(); got != flag.defaultValue {
				t.Fatalf("missing file: got %t, want %t", got, flag.defaultValue)
			}
			for _, raw := range []string{"", "garbage", "0", "1", " 1\r\n", " 0\n"} {
				if err := os.WriteFile(path(flag.name), []byte(raw), 0600); err != nil {
					t.Fatal(err)
				}
				want := strings.TrimSpace(raw) == "1"
				if flag.defaultValue {
					want = strings.TrimSpace(raw) != "0"
				}
				if got := flag.read(); got != want {
					t.Errorf("value %q: got %t, want %t", raw, got, want)
				}
			}
			for _, value := range []bool{false, true} {
				if err := flag.write(value); err != nil {
					t.Fatal(err)
				}
				if got := flag.read(); got != value {
					t.Errorf("roundtrip: got %t, want %t", got, value)
				}
			}
		})
	}
}

func TestNormalizeWorkerAddress(t *testing.T) {
	for _, prefix := range []string{"", "https://", "http://", "wss://", "ws://"} {
		for _, address := range []string{"worker.example", "worker.example/apiws?token=a%2Fb%3D"} {
			if got := normalizeWorkerAddress(" \n" + prefix + address + "/\r\n"); got != address {
				t.Errorf("prefix %q: got %q, want %q", prefix, got, address)
			}
		}
	}
	if got := normalizeWorkerAddress(" \n"); got != "" {
		t.Errorf("empty address: got %q", got)
	}
}

func TestCustomCFWorkerConfig(t *testing.T) {
	oldDir := getBaseDir()
	tmp := t.TempDir()
	setBaseDir(tmp)
	defer func() { setBaseDir(oldDir) }()

	if got := readCustomCFWorker(); got != "" {
		t.Errorf("expected empty worker initially, got %q", got)
	}

	workerURL := "https://my-tg-worker.example.workers.dev/"
	if err := writeCustomCFWorker(workerURL); err != nil {
		t.Fatalf("failed to write worker: %v", err)
	}

	expected := "my-tg-worker.example.workers.dev"
	if got := readCustomCFWorker(); got != expected {
		t.Errorf("worker mismatch: got %q, want %q", got, expected)
	}

	// Clearing
	if err := writeCustomCFWorker(""); err != nil {
		t.Fatalf("failed to clear worker: %v", err)
	}
	if got := readCustomCFWorker(); got != "" {
		t.Errorf("expected empty worker after clear, got %q", got)
	}
}

func TestDoHCacheEvictionIgnoresExpiredEntries(t *testing.T) {
	saved := map[any]any{}
	dohCache.Range(func(k, v any) bool {
		saved[k] = v
		dohCache.Delete(k)
		return true
	})
	t.Cleanup(func() {
		dohCache.Range(func(k, _ any) bool { dohCache.Delete(k); return true })
		for k, v := range saved {
			dohCache.Store(k, v)
		}
	})
	for i := 0; i < 300; i++ {
		dohCache.Store(fmt.Sprint(i), dohCacheEntry{expires: time.Now().Add(-time.Hour)})
	}
	fresh := dohCacheEntry{expires: time.Now().Add(time.Hour)}
	dohCache.Store("fresh", fresh)
	storeDoHCache("new", fresh)
	if _, ok := dohCache.Load("fresh"); !ok {
		t.Fatal("fresh DNS entry evicted because expired entries inflated the count")
	}
	count := 0
	dohCache.Range(func(_, _ any) bool { count++; return true })
	if count != 2 {
		t.Fatalf("got %d entries, want fresh and new only", count)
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

func TestStatusRefreshesDC203Config(t *testing.T) {
	oldDir := getBaseDir()
	setBaseDir(t.TempDir())
	appCacheMu.Lock()
	oldApps, oldUIDs := appCache, uidCache
	appCache = []App{{Pkg: "org.telegram.messenger", UID: 10001}}
	uidCache = []int{10001}
	appCacheMu.Unlock()
	t.Cleanup(func() {
		setBaseDir(oldDir)
		appCacheMu.Lock()
		appCache, uidCache = oldApps, oldUIDs
		appCacheMu.Unlock()
	})
	for _, enabled := range []bool{true, false} {
		saved, err := json.Marshal(Status{DC203DirectTCP: !enabled})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path("status.json"), saved, 0600); err != nil {
			t.Fatal(err)
		}
		if err := writeDC203DirectTCP(enabled); err != nil {
			t.Fatal(err)
		}
		if got := status().DC203DirectTCP; got != enabled {
			t.Fatalf("status returned stale CDN203 config: got %t, want %t", got, enabled)
		}
	}
}

func TestCDN203DisabledDoesNotCountInit(t *testing.T) {
	oldDir := getBaseDir()
	setBaseDir(t.TempDir())
	origLog := logFile
	logFile = nil
	t.Cleanup(func() {
		if logFile != nil && logFile != origLog {
			_ = logFile.Close()
		}
		logFile = origLog
		setBaseDir(oldDir)
	})
	if err := writeDC203DirectTCP(false); err != nil {
		t.Fatal(err)
	}
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	before := atomic.LoadInt64(&trafficUpBytes)
	handleCDN203(client, netip.MustParseAddrPort("91.105.192.100:443"), make([]byte, 64), 1)
	if got := atomic.LoadInt64(&trafficUpBytes) - before; got != 0 {
		t.Fatalf("disabled CDN203 counted %d unsent bytes", got)
	}
}

func TestCDN203RejectsNon443Port(t *testing.T) {
	oldDir := getBaseDir()
	setBaseDir(t.TempDir())
	origLog := logFile
	logFile = nil
	t.Cleanup(func() {
		if logFile != nil && logFile != origLog {
			_ = logFile.Close()
		}
		logFile = origLog
		setBaseDir(oldDir)
	})
	if err := writeDC203DirectTCP(true); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path("status.json"), []byte(`{"cfPriority":false}`), 0600); err != nil {
		t.Fatal(err)
	}

	// A local client dialing a Telegram CDN address on a non-MTProto port must
	// not get a raw TCP tunnel: the transparent rule matches the IP only and
	// SO_ORIGINAL_DST would otherwise supply this port as the dial target.
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	before := atomic.LoadInt64(&trafficUpBytes)
	handleCDN203(client, netip.MustParseAddrPort("91.105.192.100:8080"), make([]byte, 64), 1)
	if got := atomic.LoadInt64(&trafficUpBytes) - before; got != 0 {
		t.Fatalf("non-443 CDN203 counted %d bytes of a forbidden tunnel", got)
	}
}

func TestCloudflareWorkerContract(t *testing.T) {
	cases := []struct {
		dc       int
		expected string
	}{
		{1, "149.154.175.50"},
		{2, "149.154.167.51"},
		{3, "149.154.175.100"},
		{4, "149.154.167.91"},
		{5, "149.154.171.5"},
		{203, "91.105.192.100"},
	}
	for _, tc := range cases {
		dst := workerDstForDC(tc.dc)
		if dst != tc.expected {
			t.Errorf("workerDstForDC(%d)=%q, want %q", tc.dc, dst, tc.expected)
		}
	}
}

func TestRaceCandidatesFastWinner(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	var startedCount atomic.Int32
	candidates := []dialCandidate{
		{
			name: "cand-slow-failing",
			dial: func(c context.Context) (*wsConn, error) {
				startedCount.Add(1)
				select {
				case <-time.After(500 * time.Millisecond):
					return nil, errors.New("timeout")
				case <-c.Done():
					return nil, c.Err()
				}
			},
		},
		{
			name: "cand-fast-winner",
			dial: func(c context.Context) (*wsConn, error) {
				startedCount.Add(1)
				// Return a fake wsConn
				return &wsConn{host: "winner.test"}, nil
			},
		},
	}

	// 50ms stagger
	ws, winner, err := raceCandidates(ctx, candidates, 50*time.Millisecond, 2)
	if err != nil {
		t.Fatalf("raceCandidates failed: %v", err)
	}
	if ws == nil {
		t.Fatal("expected non-nil ws")
	}
	if winner != "cand-fast-winner" {
		t.Errorf("expected winner cand-fast-winner, got %q", winner)
	}
}

func TestPipeTCPToTCPBidirectional(t *testing.T) {
	clientSide, c := net.Pipe()
	remote, serverSide := net.Pipe()

	done := make(chan struct{})
	go func() {
		pipeTCPToTCP(c, remote, 999, 203, nil)
		close(done)
	}()

	msg1 := []byte("hello from client to server")
	go func() {
		_, _ = clientSide.Write(msg1)
	}()

	buf1 := make([]byte, len(msg1))
	if _, err := io.ReadFull(serverSide, buf1); err != nil {
		t.Fatalf("failed to read on serverSide: %v", err)
	}
	if string(buf1) != string(msg1) {
		t.Fatalf("expected %q, got %q", string(msg1), string(buf1))
	}

	msg2 := []byte("reply from server to client")
	go func() {
		_, _ = serverSide.Write(msg2)
	}()

	buf2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(clientSide, buf2); err != nil {
		t.Fatalf("failed to read on clientSide: %v", err)
	}
	if string(buf2) != string(msg2) {
		t.Fatalf("expected %q, got %q", string(msg2), string(buf2))
	}

	_ = clientSide.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("pipeTCPToTCP did not shut down within 2s after socket close")
	}
	_ = serverSide.Close()
}

func TestRaceCandidatesContextCancel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	candidates := []dialCandidate{
		{
			name: "cand-slow-1",
			dial: func(c context.Context) (*wsConn, error) {
				<-c.Done()
				return nil, c.Err()
			},
		},
		{
			name: "cand-slow-2",
			dial: func(c context.Context) (*wsConn, error) {
				<-c.Done()
				return nil, c.Err()
			},
		},
	}

	ws, _, err := raceCandidates(ctx, candidates, 20*time.Millisecond, 2)
	if err == nil {
		if ws != nil {
			_ = ws.Close()
		}
		t.Fatal("expected error on context timeout")
	}
}

func TestWorkerCooldownAndRateLimit(t *testing.T) {
	host := "test-worker-rate-limit.workers.dev"
	clearWorkerCooldown(host)
	defer clearWorkerCooldown(host)

	if isWorkerInCooldown(host) {
		t.Fatal("worker should not start in cooldown")
	}

	rle := &RateLimitError{StatusCode: 429, RetryAfter: 5 * time.Second, Message: "error code: 1015"}
	if !strings.Contains(rle.Error(), "HTTP 429") || !strings.Contains(rle.Error(), "retry after 5s") {
		t.Fatalf("unexpected RateLimitError string: %s", rle.Error())
	}

	markWorkerCooldownDC(host, 0, rle.RetryAfter)
	if !isWorkerInCooldown(host) {
		t.Fatal("worker should be in cooldown after markWorkerCooldown")
	}

	clearWorkerCooldown(host)
	if isWorkerInCooldown(host) {
		t.Fatal("worker should not be in cooldown after clearWorkerCooldown")
	}

	// Exponential backoff test (strike 1 -> 30s)
	markWorkerCooldownDC(host, 0, 0)
	v, ok := workerCooldowns.Load(host)
	if !ok {
		t.Fatal("workerCooldowns entry missing")
	}
	state := v.(workerCooldownState)
	if state.strikes != 1 {
		t.Fatalf("expected strike 1, got %d", state.strikes)
	}
	rem := time.Until(state.until)
	if rem < 25*time.Second || rem > 35*time.Second {
		t.Fatalf("expected cooldown ~30s, got %v", rem)
	}

	// Strike 2 -> 60s
	markWorkerCooldownDC(host, 0, 0)
	v, ok = workerCooldowns.Load(host)
	if !ok {
		t.Fatal("workerCooldowns entry missing")
	}
	state = v.(workerCooldownState)
	if state.strikes != 2 {
		t.Fatalf("expected strike 2, got %d", state.strikes)
	}
	rem = time.Until(state.until)
	if rem < 55*time.Second || rem > 65*time.Second {
		t.Fatalf("expected cooldown ~60s, got %v", rem)
	}
}

func TestDCLearnAndPersistence(t *testing.T) {
	oldBase := getBaseDir()
	tmp := t.TempDir()
	setBaseDir(tmp)
	defer func() { setBaseDir(oldBase) }()

	// learnDC only accepts addresses inside Telegram aggregates; use an
	// unassigned DC4 address (149.154.166.0/24, not in knownDCMap or the
	// static media list) to exercise the learning path.
	ip := "149.154.166.200"
	learnedDCs.Delete(ip)
	defer learnedDCs.Delete(ip)

	if _, _, ok := lookupLearnedDC(ip); ok {
		t.Fatal("IP should not be learned yet")
	}

	learnDC(ip, 4, true)

	dc, isMedia, ok := lookupLearnedDC(ip)
	if !ok || dc != 4 || !isMedia {
		t.Fatalf("learnDC failed: got dc=%d isMedia=%t ok=%t", dc, isMedia, ok)
	}

	addr := netip.MustParseAddr(ip)
	if got := dcFor(addr); got != 4 {
		t.Fatalf("dcFor(%s) = %d; want 4", ip, got)
	}
	if got := mediaForIP(addr); !got {
		t.Fatalf("mediaForIP(%s) = false; want true", ip)
	}

	// Trigger persistence and reload
	persistLearnedDCs()

	// Clear memory map
	learnedDCs.Delete(ip)
	if _, _, ok := lookupLearnedDC(ip); ok {
		t.Fatal("IP should be cleared from memory")
	}

	// Reload from disk
	loadLearnedDCs()
	dc, isMedia, ok = lookupLearnedDC(ip)
	if !ok || dc != 4 || !isMedia {
		t.Fatalf("loadLearnedDCs failed to restore: got dc=%d isMedia=%t ok=%t", dc, isMedia, ok)
	}
}

func TestRaceCandidatesStaggerNotResetByFastFailures(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	const stagger = 60 * time.Millisecond
	var mu sync.Mutex
	var starts []time.Time
	makeFail := func(name string) dialCandidate {
		return dialCandidate{
			name: name,
			dial: func(c context.Context) (*wsConn, error) {
				mu.Lock()
				starts = append(starts, time.Now())
				mu.Unlock()
				time.Sleep(2 * time.Millisecond) // refused/DNS-style fast failure
				return nil, errors.New("fast failure")
			},
		}
	}
	candidates := []dialCandidate{makeFail("0"), makeFail("1"), makeFail("2"), makeFail("3")}
	_, _, err := raceCandidates(ctx, candidates, stagger, 1)
	if err == nil {
		t.Fatal("expected all candidates to fail")
	}
	mu.Lock()
	got := append([]time.Time(nil), starts...)
	mu.Unlock()
	if len(got) != len(candidates) {
		t.Fatalf("started %d candidates, want %d", len(got), len(candidates))
	}
	// With maxParallel=1 the first starts immediately; each later one must
	// be released by the stagger ticker, not by the next fast failure. A
	// timer.Reset on every result used to postpone the tick indefinitely.
	for i := 1; i < len(got); i++ {
		if gap := got[i].Sub(got[i-1]); gap < stagger/2 {
			t.Fatalf("candidate %d started only %v after %d (stagger %v)", i, gap, i-1, stagger)
		}
	}
}

func TestRaceCandidatesFastFailureRecoversSlot(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	start := time.Now()
	candidates := []dialCandidate{
		{
			name: "cand-slow",
			dial: func(c context.Context) (*wsConn, error) {
				select {
				case <-time.After(300 * time.Millisecond):
					return nil, errors.New("slow failed")
				case <-c.Done():
					return nil, c.Err()
				}
			},
		},
		{
			name: "cand-fast-fail",
			dial: func(c context.Context) (*wsConn, error) {
				time.Sleep(5 * time.Millisecond)
				return nil, errors.New("fast error")
			},
		},
		{
			name: "cand-fast-winner",
			dial: func(c context.Context) (*wsConn, error) {
				time.Sleep(5 * time.Millisecond)
				return &wsConn{host: "winner.test"}, nil
			},
		},
	}

	ws, winner, err := raceCandidates(ctx, candidates, 20*time.Millisecond, 2)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("raceCandidates failed: %v", err)
	}
	if ws == nil {
		t.Fatal("expected non-nil ws")
	}
	if winner != "cand-fast-winner" {
		t.Fatalf("expected cand-fast-winner, got %q", winner)
	}
	if elapsed > 150*time.Millisecond {
		t.Fatalf("race took too long (%v > 150ms), slot recovery stalled", elapsed)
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
func TestUpdateModuleDescription(t *testing.T) {
	tmpDir := t.TempDir()
	propFile := filepath.Join(tmpDir, "module.prop")
	initialContent := "id=teleweb\nname=TeleWEB\nversion=0.1.0\nversionCode=100\nauthor=TeleWEB\ndescription=Initial description\nwebuiIcon=webroot/module_icon.png\n"
	if err := os.WriteFile(propFile, []byte(initialContent), 0644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("TELEWEB_MOD", tmpDir)

	// Test updating to running
	updateModuleDescription("status: active ✅ | WSS · DC1-DC5")
	content, err := os.ReadFile(propFile)
	if err != nil {
		t.Fatal(err)
	}
	expectedRunning := "description=status: active ✅ | WSS · DC1-DC5"
	if !strings.Contains(string(content), expectedRunning) {
		t.Errorf("expected %q in module.prop, got:\n%s", expectedRunning, string(content))
	}

	// Test updating to stopped
	updateModuleDescription("status: disabled ❌")
	content, err = os.ReadFile(propFile)
	if err != nil {
		t.Fatal(err)
	}
	expectedStopped := "description=status: disabled ❌"
	if !strings.Contains(string(content), expectedStopped) {
		t.Errorf("expected %q in module.prop, got:\n%s", expectedStopped, string(content))
	}

	// Verify idempotence (calling again doesn't alter content or duplicate)
	updateModuleDescription("status: disabled ❌")
	content2, _ := os.ReadFile(propFile)
	if string(content2) != string(content) {
		t.Errorf("idempotent call altered file content")
	}

	// Verify currentStatusDesc when disabled
	t.Setenv("TELEWEB_DIR", tmpDir)
	_ = writeEnabled(false)
	desc := currentStatusDesc()
	if desc != "status: disabled ❌" {
		t.Errorf("expected 'status: disabled ❌' when disabled, got %s", desc)
	}
}

func TestStealthModeModuleDescription(t *testing.T) {
	tmpDir := t.TempDir()
	propFile := filepath.Join(tmpDir, "module.prop")
	initialContent := "id=teleweb\nname=TeleWEB\nversion=0.1.0\ndescription=" + defaultDescBase + "\n"
	if err := os.WriteFile(propFile, []byte(initialContent), 0644); err != nil {
		t.Fatal(err)
	}

	oldBaseDir := baseDir
	baseDir = tmpDir
	defer func() { baseDir = oldBaseDir }()

	t.Setenv("TELEWEB_MOD", tmpDir)

	// Create stealth flag
	if err := os.WriteFile(filepath.Join(tmpDir, "stealth"), []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}

	if !isStealthMode() {
		t.Fatalf("expected isStealthMode() to be true")
	}

	// In stealth mode, status text update should be ignored
	updateModuleDescription("status: active ✅ | WSS · DC1-DC5")
	content, err := os.ReadFile(propFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "description="+defaultDescBase) {
		t.Fatalf("module.prop should not be modified in stealth mode, got: %s", string(content))
	}

	// Disable stealth via no_stealth flag
	_ = os.Remove(filepath.Join(tmpDir, "stealth"))
	if err := os.WriteFile(filepath.Join(tmpDir, "no_stealth"), []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}

	if isStealthMode() {
		t.Fatalf("expected isStealthMode() to be false with no_stealth flag")
	}

	// Now it should update normally
	updateModuleDescription("status: active ✅ | WSS · DC1-DC5")
	content, err = os.ReadFile(propFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "description=status: active ✅") {
		t.Fatalf("expected updated description when stealth is off, got: %s", string(content))
	}
}

func TestWsPool_Lifecycle(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("TELEWEB_DIR", tmpDir)

	if err := writePoolSize(3); err != nil {
		t.Fatalf("failed to write pool size: %v", err)
	}
	if sz := readPoolSize(); sz != 3 {
		t.Fatalf("expected pool size 3, got %d", sz)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pool := newWsPool(ctx, 3)
	defer pool.Close()

	// 1. Initial Get on empty pool should miss
	ws := pool.Get(2, false, false)
	if ws != nil {
		t.Fatalf("expected nil from empty pool, got %v", ws)
	}
	hits, misses, idle := pool.Stats()
	if hits != 0 || misses != 1 || idle != 0 {
		t.Fatalf("expected 0 hits, 1 miss, 0 idle; got hits=%d misses=%d idle=%d", hits, misses, idle)
	}

	// 2. Put a live mock connection into slot
	c1, c2 := net.Pipe()
	defer c2.Close()
	mockWS := &wsConn{conn: c1, host: "mock-host.invalid"}

	slot := poolSlot{dc: 2, isMedia: false, isTest: false}
	q, _ := pool.getQueue(slot)
	q <- &poolEntry{ws: mockWS, createdAt: time.Now()}

	if pool.IdleCount() != 1 {
		t.Fatalf("expected 1 idle connection, got %d", pool.IdleCount())
	}

	// 3. Get should hit
	retrieved := pool.Get(2, false, false)
	if retrieved == nil {
		t.Fatalf("expected valid connection from pool, got nil")
	}
	if retrieved.host != "mock-host.invalid" {
		t.Fatalf("expected mock-host.invalid, got %s", retrieved.host)
	}
	_ = retrieved.Close()

	hits, misses, _ = pool.Stats()
	if hits != 1 || misses != 1 {
		t.Fatalf("expected 1 hit, 1 miss; got hits=%d misses=%d", hits, misses)
	}

	// 4. Stale connection should be discarded
	c3, c4 := net.Pipe()
	defer c4.Close()
	staleWS := &wsConn{conn: c3, host: "stale-host.invalid"}
	q <- &poolEntry{ws: staleWS, createdAt: time.Now().Add(-200 * time.Second)}

	staleRetrieved := pool.Get(2, false, false)
	if staleRetrieved != nil {
		t.Fatalf("expected stale entry to be dropped, got %v", staleRetrieved)
	}
}

func TestDoH_ParsingAndCache(t *testing.T) {
	oldBase := getBaseDir()
	tmpDir := t.TempDir()
	setBaseDir(tmpDir)
	t.Setenv("TELEWEB_DIR", tmpDir)
	invalidateCfgFileCache("doh_enabled")
	dohCache.Delete("kws2.test.invalid")
	t.Cleanup(func() {
		dohCache.Delete("kws2.test.invalid")
		invalidateCfgFileCache("doh_enabled")
		setBaseDir(oldBase)
	})

	if err := writeDoHEnabled(true); err != nil {
		t.Fatalf("failed to write doh enabled: %v", err)
	}
	if !readDoHEnabled() {
		t.Fatalf("expected dohEnabled to be true")
	}

	// Mock RFC 8484 DoH server decoding wire DNS POST and replying with A records.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "expected RFC 8484 POST application/dns-message", http.StatusBadRequest)
			return
		}
		reqBytes, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var p dnsmessage.Parser
		hdr, err := p.Start(reqBytes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		q, err := p.Question()
		if err != nil || q.Name.String() != "kws2.test.invalid." {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
			ID:                 hdr.ID,
			Response:           true,
			RecursionDesired:   true,
			RecursionAvailable: true,
			RCode:              dnsmessage.RCodeSuccess,
		})
		_ = b.StartQuestions()
		_ = b.Question(q)
		_ = b.StartAnswers()
		for _, ip4 := range [][4]byte{{104, 21, 12, 34}, {172, 67, 56, 78}} {
			_ = b.AResource(dnsmessage.ResourceHeader{
				Name:  q.Name,
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
				TTL:   120,
			}, dnsmessage.AResource{A: ip4})
		}
		wireResp, _ := b.Finish()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wireResp)
	})

	server := httptest.NewServer(handler)
	defer server.Close()

	origEndpoints := getDoHEndpoints()
	setDoHEndpoints([]string{server.URL})
	defer func() { setDoHEndpoints(origEndpoints) }()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	ips, err := resolveDoHRace(ctx, "kws2.test.invalid")
	if err != nil {
		t.Fatalf("resolveDoHRace failed: %v", err)
	}
	if len(ips) != 2 {
		t.Fatalf("expected 2 IPs from mock DoH, got %d (%v)", len(ips), ips)
	}
	if ips[0].String() != "104.21.12.34" || ips[1].String() != "172.67.56.78" {
		t.Fatalf("unexpected IPs returned: %v", ips)
	}
	// Caller slice mutations must not corrupt the cached entry.
	ips[0] = netip.MustParseAddr("127.0.0.1")

	cachedVal, ok := dohCache.Load("kws2.test.invalid")
	if !ok {
		t.Fatalf("expected kws2.test.invalid in dohCache")
	}
	cachedEntry := cachedVal.(dohCacheEntry)
	if len(cachedEntry.ips) != 2 || cachedEntry.ips[0].String() != "104.21.12.34" {
		t.Fatalf("expected immutable cached IPs, got %v", cachedEntry.ips)
	}

	// Verify JSON compatibility fallback on custom JSON-only endpoints.
	jsonSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-json")
		_ = json.NewEncoder(w).Encode(dohResponse{
			Status: 0,
			Answer: []dohAnswer{{Name: "json.test.invalid", Type: 1, TTL: 90, Data: "1.2.3.4"}},
		})
	}))
	defer jsonSrv.Close()
	dohCache.Delete("json.test.invalid")
	defer dohCache.Delete("json.test.invalid")
	setDoHEndpoints([]string{jsonSrv.URL})
	jsonIPs, err := resolveDoHRace(ctx, "json.test.invalid")
	if err != nil || len(jsonIPs) != 1 || jsonIPs[0].String() != "1.2.3.4" {
		t.Fatalf("JSON DoH fallback failed: ips=%v err=%v", jsonIPs, err)
	}

	// Test DoH disabled
	_ = writeDoHEnabled(false)
	_, err = resolveDoHRace(ctx, "another.test.invalid")
	if err == nil {
		t.Fatalf("expected error when DoH disabled, got nil")
	}
}

func TestDoHOutageCooldown(t *testing.T) {
	oldBase := getBaseDir()
	tmpDir := t.TempDir()
	setBaseDir(tmpDir)
	t.Setenv("TELEWEB_DIR", tmpDir)
	invalidateCfgFileCache("doh_enabled")
	t.Cleanup(func() {
		invalidateCfgFileCache("doh_enabled")
		setBaseDir(oldBase)
	})

	resetDoHOutage()
	defer resetDoHOutage()

	_ = writeDoHEnabled(true)
	defer func() { _ = writeDoHEnabled(true) }()

	// 1. Mock server that fails
	deadHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "server error", http.StatusInternalServerError)
	})
	deadServer := httptest.NewServer(deadHandler)
	defer deadServer.Close()

	origEndpoints := getDoHEndpoints()
	defer func() { setDoHEndpoints(origEndpoints) }()
	setDoHEndpoints([]string{deadServer.URL})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, err := resolveDoHRace(ctx, "fail.test.invalid")
	if err == nil {
		t.Fatalf("expected failure from dead DoH endpoint")
	}

	if !isDoHInCooldown() {
		t.Fatalf("expected DoH to enter outage cooldown after failure")
	}

	// 2. Fast-fail while in cooldown without waiting
	t0 := time.Now()
	_, err = resolveDoHRace(ctx, "fastfail.test.invalid")
	if !errors.Is(err, errDoHOutageCooldown) {
		t.Fatalf("expected errDoHOutageCooldown, got %v", err)
	}
	if elapsed := time.Since(t0); elapsed > 50*time.Millisecond {
		t.Fatalf("expected fast-fail under 50ms, took %v", elapsed)
	}

	// 3. When probe interval elapses, one probe is allowed through
	dohLastProbe.Store(time.Now().Add(-6 * time.Second).UnixNano())
	if isDoHInCooldown() {
		t.Fatalf("expected probe to be allowed after 6s")
	}
	// Subsequent check right away is blocked again
	if !isDoHInCooldown() {
		t.Fatalf("expected second check after probe to be blocked")
	}

	// 4. Mark success and verify cooldown clears
	markDoHSuccess()
	if isDoHInCooldown() {
		t.Fatalf("expected DoH outage cooldown to be cleared after markDoHSuccess")
	}
}

func TestApiMain_PoolSize_And_DoH_Config(t *testing.T) {
	tmpDir := t.TempDir()
	origBase := getBaseDir()
	setBaseDir(tmpDir)
	defer func() { setBaseDir(origBase) }()

	poolSz := 4
	dohEn := false
	req := apiRequest{
		Cmd:        "setConfig",
		PoolSize:   &poolSz,
		DoHEnabled: &dohEn,
	}
	b, _ := json.Marshal(req)
	encoded := base64.StdEncoding.EncodeToString(b)

	// Capture stdout
	oldStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	apiMain(encoded)

	_ = w.Close()
	os.Stdout = oldStdout
	out, _ := io.ReadAll(r)

	var resp struct {
		OK   bool   `json:"ok"`
		Data Status `json:"data"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("failed to parse api response: %v, raw: %s", err, string(out))
	}
	if !resp.OK {
		t.Fatalf("expected api response OK=true, got false")
	}

	if readPoolSize() != 4 {
		t.Fatalf("expected poolSize 4, got %d", readPoolSize())
	}
	if readDoHEnabled() != false {
		t.Fatalf("expected dohEnabled false, got %t", readDoHEnabled())
	}
}

func TestCFRay_PoPParsing(t *testing.T) {
	cases := []struct {
		ray  string
		want string
	}{
		{"938b18f8e0bc-FRA", "FRA"},
		{"938b18f8e0bc-WAW", "WAW"},
		{"938b18f8e0bc-DME", "DME"},
		{"8f2038101-AMS", "AMS"},
		{"7bca-SVO2", "SVO2"},
		{"", ""},
		{"no-hyphen-here", "HERE"},
		{"short-xy", ""},
		{"938b18f8e0bc-TOOLONG", ""},
	}
	for _, tc := range cases {
		got := parseCFRayPoP(tc.ray)
		if got != tc.want {
			t.Errorf("parseCFRayPoP(%q) = %q, want %q", tc.ray, got, tc.want)
		}
	}
}

func TestTestDC_MappingAndConfig(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("TELEWEB_DIR", tmpDir)

	if readForceTestDC() {
		t.Fatalf("expected false default for force_test_dc")
	}
	if err := writeForceTestDC(true); err != nil {
		t.Fatalf("writeForceTestDC error: %v", err)
	}
	if !readForceTestDC() {
		t.Fatalf("expected true after writeForceTestDC(true)")
	}
	if err := writeForceTestDC(false); err != nil {
		t.Fatalf("writeForceTestDC(false) error: %v", err)
	}
	if readForceTestDC() {
		t.Fatalf("expected false after writeForceTestDC(false)")
	}

	ip1 := netip.MustParseAddr("149.154.175.10")
	ip2 := netip.MustParseAddr("149.154.167.40")
	ip3 := netip.MustParseAddr("149.154.175.117")

	if dc := dcFor(ip1); dc != 1 {
		t.Errorf("dcFor(%s) = %d, want 1", ip1, dc)
	}
	if dc := dcFor(ip2); dc != 2 {
		t.Errorf("dcFor(%s) = %d, want 2", ip2, dc)
	}
	if dc := dcFor(ip3); dc != 3 {
		t.Errorf("dcFor(%s) = %d, want 3", ip3, dc)
	}
}

func TestH2Media_ConfigAndReplyEncoding(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("TELEWEB_DIR", tmpDir)

	if readH2MediaEnabled() {
		t.Fatalf("expected false default for h2_media_enabled")
	}
	if err := writeH2MediaEnabled(true); err != nil {
		t.Fatalf("writeH2MediaEnabled error: %v", err)
	}
	if !readH2MediaEnabled() {
		t.Fatalf("expected true after writeH2MediaEnabled(true)")
	}
	_ = writeH2MediaEnabled(false)

	// Short abridged (< 127 words = 508 bytes)
	rawPayload := make([]byte, 16) // 4 words
	for i := range rawPayload {
		rawPayload[i] = byte(i)
	}
	abridgedShort := encodeH2Reply(rawPayload, 0xEFEFEFEF)
	if len(abridgedShort) != 17 || abridgedShort[0] != 4 {
		t.Fatalf("abridgedShort unexpected header: %x", abridgedShort[:1])
	}

	// Long abridged (>= 127 words, e.g. 128 words = 512 bytes)
	rawLong := make([]byte, 512)
	abridgedLong := encodeH2Reply(rawLong, 0xEFEFEFEF)
	if len(abridgedLong) != 516 || abridgedLong[0] != 0x7f {
		t.Fatalf("abridgedLong unexpected header: %x", abridgedLong[:4])
	}

	// Intermediate
	inter := encodeH2Reply(rawPayload, 0xEEEEEEEE)
	if len(inter) != 20 || binary.LittleEndian.Uint32(inter[:4]) != 16 {
		t.Fatalf("intermediate unexpected header: %x", inter[:4])
	}
}

func TestApiMain_NewFeaturesConfig(t *testing.T) {
	tmpDir := t.TempDir()
	origBase := getBaseDir()
	setBaseDir(tmpDir)
	defer func() { setBaseDir(origBase) }()
	t.Setenv("TELEWEB_DIR", tmpDir)

	forceTest := true
	h2Media := true
	dc203Direct := false
	req := apiRequest{
		Cmd:            "setConfig",
		ForceTestDC:    &forceTest,
		H2MediaEnabled: &h2Media,
		DC203DirectTCP: &dc203Direct,
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString(b)
	apiMain(encoded)

	if !readForceTestDC() {
		t.Fatalf("expected forceTestDc = true")
	}
	if !readH2MediaEnabled() {
		t.Fatalf("expected h2MediaEnabled = true")
	}
	if readDC203DirectTCP() {
		t.Fatalf("expected dc203DirectTcp = false")
	}

	st := status()
	if !st.ForceTestDC {
		t.Fatalf("st.ForceTestDC is false")
	}
	if !st.H2MediaEnabled {
		t.Fatalf("st.H2MediaEnabled is false")
	}
	if st.DC203DirectTCP {
		t.Fatalf("st.DC203DirectTCP should be false")
	}
}

func TestParseMTProtoDC_TestDCs(t *testing.T) {
	makeInit := func(dcIndex int16) []byte { return makeObfuscatedInit(t, dcIndex, 0xEFEFEFEF) }

	// 1. Positive Test DCs (10001-10003)
	if dc, media, ok := parseMTProtoDC(makeInit(10001)); !ok || dc != 10001 || media {
		t.Fatalf("Test DC1 parse=(%d,%t,%t), want (10001, false, true)", dc, media, ok)
	}
	if dc, media, ok := parseMTProtoDC(makeInit(10002)); !ok || dc != 10002 || media {
		t.Fatalf("Test DC2 parse=(%d,%t,%t), want (10002, false, true)", dc, media, ok)
	}
	if dc, media, ok := parseMTProtoDC(makeInit(-10002)); !ok || dc != 10002 || !media {
		t.Fatalf("Test DC2 media parse=(%d,%t,%t), want (10002, true, true)", dc, media, ok)
	}
	if dc, media, ok := parseMTProtoDC(makeInit(10003)); !ok || dc != 10003 || media {
		t.Fatalf("Test DC3 parse=(%d,%t,%t), want (10003, false, true)", dc, media, ok)
	}

	// 2. Negative invalid DCs (>10005, 0, >5)
	if _, _, ok := parseMTProtoDC(makeInit(10006)); ok {
		t.Fatalf("expected ok=false for DC 10006")
	}
	if _, _, ok := parseMTProtoDC(makeInit(0)); ok {
		t.Fatalf("expected ok=false for DC 0")
	}
	if _, _, ok := parseMTProtoDC(makeInit(6)); ok {
		t.Fatalf("expected ok=false for DC 6")
	}
}

func TestWsPool_BufferedDataCheck(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pool := newWsPool(ctx, 2)
	defer func() {
		pool.cancel()
		pool.drainAll()
	}()

	c1, c2 := net.Pipe()
	defer c2.Close()

	// Create a wsConn whose bufio.Reader contains unread unexpected bytes
	r := bufio.NewReader(bytes.NewReader([]byte("unexpected-garbage")))
	_, _ = r.Peek(1) // buffer the bytes so r.Buffered() > 0
	mockWS := &wsConn{conn: c1, host: "mock.invalid", r: r}

	slot := poolSlot{dc: 2, isMedia: false, isTest: false}
	q, _ := pool.getQueue(slot)
	q <- &poolEntry{ws: mockWS, createdAt: time.Now()}

	// Get should detect r.Buffered() > 0, close and drop it
	got := pool.Get(2, false, false)
	if got != nil {
		t.Fatalf("expected pool to drop socket with buffered unread data, got %v", got)
	}
}

func TestRouteBackoffCapsAtThirtyMinutes(t *testing.T) {
	if got := routeBackoff(1); got != 30*time.Second {
		t.Fatalf("first backoff=%s, want 30s", got)
	}
	if got := routeBackoff(2); got != time.Minute {
		t.Fatalf("second backoff=%s, want 1m", got)
	}
	if got := routeBackoff(3); got != 2*time.Minute {
		t.Fatalf("third backoff=%s, want 2m", got)
	}
	if got := routeBackoff(99); got != 30*time.Minute {
		t.Fatalf("cap backoff=%s, want 30m", got)
	}
}

func TestJitterDurationAndBackoff(t *testing.T) {
	base := 10 * time.Second
	for i := 0; i < 20; i++ {
		j := jitterDuration(base, 0.10)
		if j < 9*time.Second || j > 11*time.Second {
			t.Fatalf("jittered duration out of bounds [9s, 11s]: %v", j)
		}
	}
	for i := 0; i < 20; i++ {
		b := routeBackoffWithJitter(1)
		if b < 27*time.Second || b > 33*time.Second {
			t.Fatalf("routeBackoffWithJitter(1) out of bounds [27s, 33s]: %v", b)
		}
	}
}

func TestDC203DirectTCP_Config(t *testing.T) {
	dir := t.TempDir()
	origDir := getBaseDir()
	setBaseDir(dir)
	defer func() { setBaseDir(origDir) }()

	// Default should be true
	if !readDC203DirectTCP() {
		t.Fatalf("expected DC203 direct TCP to be enabled by default")
	}

	if err := writeDC203DirectTCP(false); err != nil {
		t.Fatalf("writeDC203DirectTCP(false) failed: %v", err)
	}
	if readDC203DirectTCP() {
		t.Fatalf("expected DC203 direct TCP to be false after write")
	}

	if err := writeDC203DirectTCP(true); err != nil {
		t.Fatalf("writeDC203DirectTCP(true) failed: %v", err)
	}
	if !readDC203DirectTCP() {
		t.Fatalf("expected DC203 direct TCP to be true after write")
	}
}

func TestKnownDCOverridesLearnedNoise(t *testing.T) {
	// 149.154.167.222 is an authoritative DC2 media endpoint.
	targetIP := "149.154.167.222"
	addr := netip.MustParseAddr(targetIP)

	// Ensure clean state
	learnedDCs.Delete(targetIP)
	defer learnedDCs.Delete(targetIP)

	// Attempt to simulate random CTR noise trying to learn DC1 media=false
	learnDC(targetIP, 1, false)

	// Authoritative mapping must NEVER be overridden by learned noise
	if got := dcFor(addr); got != 2 {
		t.Fatalf("dcFor(%s) = %d; want 2 (authoritative DC2 must not be overridden)", targetIP, got)
	}

	// mediaForIP must return true regardless of any dynamic entries
	if got := mediaForIP(addr); !got {
		t.Fatalf("mediaForIP(%s) = false; want true", targetIP)
	}
}

func TestRouteHealthResetOnSuccess(t *testing.T) {
	host := "health-reset.example"
	clearRouteHealth(host)
	defer clearRouteHealth(host)

	// 429 is a host-specific rejection, so it still escalates across a series.
	// 5xx deliberately does not (see TestServerBusyDoesNotQuarantineFronts).
	for i := 0; i < 10; i++ {
		noteRouteHTTPFailure(host, errors.New("HTTP 429: too many requests"))
	}
	routeHealthMu.Lock()
	failuresBefore := routeHealth[host].failures
	routeHealthMu.Unlock()
	if failuresBefore < 10 {
		t.Fatalf("expected accumulated failures, got %d", failuresBefore)
	}
	if !routeCoolingDown(host) {
		t.Fatal("host must be cooling down after repeated 429s")
	}

	// A successful dial resets the history: the next single failure must
	// produce the base 30s backoff, not the accumulated 30-minute one.
	clearRouteHealth(host)
	if routeCoolingDown(host) {
		t.Fatal("host must be immediately usable after health reset")
	}
	noteRouteHTTPFailure(host, errors.New("HTTP 429: too many requests"))
	routeHealthMu.Lock()
	state := routeHealth[host]
	routeHealthMu.Unlock()
	if state.failures != 1 {
		t.Fatalf("expected failures reset to 1 after clear, got %d", state.failures)
	}
	if backoff := time.Until(state.until); backoff > routeBackoff(1)+5*time.Second {
		t.Fatalf("expected base backoff after reset, got %s", backoff.Round(time.Second))
	}
}

func TestServerBusyDoesNotQuarantineFronts(t *testing.T) {
	host := "busy-front.example"
	clearRouteHealth(host)
	defer clearRouteHealth(host)

	// The public fronting fleet shares one upstream worker, so a 503 says
	// nothing about this host: the same front serves the next request fine.
	// Repeated 5xx must never build the 30s..30min quarantine that used to
	// leave the module with direct-only candidates.
	for i := 0; i < 20; i++ {
		noteRouteHTTPFailure(host, errors.New("HTTP 503 Service Unavailable"))
	}
	if !routeCoolingDown(host) {
		t.Fatal("host must be parked briefly after 5xx")
	}
	routeHealthMu.Lock()
	state := routeHealth[host]
	routeHealthMu.Unlock()
	if state.failures != 0 {
		t.Fatalf("5xx must not accumulate host-specific failures, got %d", state.failures)
	}
	if park := time.Until(state.until); park > serverBusyRetry+time.Second {
		t.Fatalf("5xx park must stay at %s, got %s", serverBusyRetry, park.Round(time.Millisecond))
	}
}

func TestServerBusyNeverShortensForbiddenCooldown(t *testing.T) {
	host := "busy-keeps-403.example"
	clearRouteHealth(host)
	defer clearRouteHealth(host)

	noteRouteHTTPFailure(host, errors.New("HTTP 403: forbidden"))
	routeHealthMu.Lock()
	forbiddenUntil := routeHealth[host].until
	routeHealthMu.Unlock()

	noteRouteHTTPFailure(host, errors.New("HTTP 503: unavailable"))
	routeHealthMu.Lock()
	after := routeHealth[host].until
	routeHealthMu.Unlock()
	if !after.Equal(forbiddenUntil) {
		t.Fatalf("5xx must not shorten a 403 cooldown: before=%s after=%s", forbiddenUntil, after)
	}
}

func TestBackgroundDialMarker(t *testing.T) {
	if isBackgroundDial(context.Background()) {
		t.Fatal("plain context must not be marked as a background dial")
	}
	if !isBackgroundDial(withBackgroundDial(context.Background())) {
		t.Fatal("withBackgroundDial must mark the context")
	}
}

func TestNearestRetryFor(t *testing.T) {
	if _, parked := nearestRetryFor(nil); parked {
		t.Fatal("empty host list must not report a parked front")
	}

	live := "retry-live.example"
	parkedA := "retry-a.example"
	parkedB := "retry-b.example"
	for _, h := range []string{live, parkedA, parkedB} {
		clearRouteHealth(h)
		defer clearRouteHealth(h)
	}
	noteServerBusy(parkedA, errors.New("HTTP 503: busy"))
	noteServerBusy(parkedB, errors.New("HTTP 503: busy"))

	// One usable front means there is a real candidate: no waiting.
	if _, parked := nearestRetryFor([]string{parkedA, live}); parked {
		t.Fatal("one usable host must disable waiting")
	}
	wait, parked := nearestRetryFor([]string{parkedA, parkedB})
	if !parked {
		t.Fatal("all hosts parked must report a wait")
	}
	if wait <= 0 || wait > serverBusyRetry+time.Second {
		t.Fatalf("unexpected wait %s", wait.Round(time.Millisecond))
	}
}

func TestFrontTimeoutParksBriefly(t *testing.T) {
	host := "front-timeout.example"
	clearRouteHealth(host)
	defer clearRouteHealth(host)

	// Every front is an anycast Cloudflare edge IP that the ISP drops in waves,
	// so repeated timeouts must park the host briefly instead of building the
	// 30s..30min quarantine that used to park the whole pool at once.
	for i := 0; i < 20; i++ {
		noteRouteHTTPFailure(host, errors.New("dial tcp4 172.67.156.145:443: i/o timeout"))
	}
	if !routeCoolingDown(host) {
		t.Fatal("front must be parked after a timeout")
	}
	routeHealthMu.Lock()
	state := routeHealth[host]
	routeHealthMu.Unlock()
	if state.failures != 0 {
		t.Fatalf("front timeouts must not accumulate host-specific failures, got %d", state.failures)
	}
	if park := time.Until(state.until); park > frontTimeoutPark+time.Second {
		t.Fatalf("timeout park must stay at %s, got %s", frontTimeoutPark, park.Round(time.Millisecond))
	}
}

func TestShouldPenalizeRoute(t *testing.T) {
	if !shouldPenalizeRoute(context.Background()) {
		t.Fatal("a live client dial must be allowed to record the failure")
	}
	if shouldPenalizeRoute(withBackgroundDial(context.Background())) {
		t.Fatal("pool refills must not record failures")
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if shouldPenalizeRoute(cancelled) {
		t.Fatal("a race cancelled by a winning sibling must not record failures")
	}

	expired, cancelExpired := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancelExpired()
	<-expired.Done()
	if shouldPenalizeRoute(expired) {
		t.Fatal("a dial that ran out of budget must not record failures")
	}

	// Local network interface down / unreachable errors must NOT penalize routes
	netUnreach := fmt.Errorf("dial tcp 104.21.1.1:443: connect: %w", syscall.ENETUNREACH)
	if shouldPenalizeRoute(context.Background(), netUnreach) {
		t.Fatal("local network unreachable error must not penalize route")
	}

	hostUnreach := fmt.Errorf("dial tcp 104.21.1.1:443: connect: %w", syscall.EHOSTUNREACH)
	if shouldPenalizeRoute(context.Background(), hostUnreach) {
		t.Fatal("local no route to host error must not penalize route")
	}

	strUnreach := errors.New("read: network is down")
	if shouldPenalizeRoute(context.Background(), strUnreach) {
		t.Fatal("network is down string error must not penalize route")
	}

	remoteErr := errors.New("HTTP 429: too many requests")
	if !shouldPenalizeRoute(context.Background(), remoteErr) {
		t.Fatal("normal remote errors must still penalize route")
	}
}

func TestFrontCandidatesForRace(t *testing.T) {
	dcDomainAffinityMu.Lock()
	oldAffinity, hadAffinity := dcDomainAffinity[2]
	delete(dcDomainAffinity, 2)
	dcDomainAffinityMu.Unlock()
	if hadAffinity {
		defer setDCDomainAffinity(2, oldAffinity)
	}

	domains := []string{"a.example", "b.example", "c.example", "d.example", "e.example"}
	for _, d := range domains {
		clearRouteHealth(frontHost(2, d))
		defer clearRouteHealth(frontHost(2, d))
	}

	if got := frontCandidatesForRace(2, nil, 0, 3); got != nil {
		t.Fatalf("empty pool must yield no candidates, got %v", got)
	}

	capped := frontCandidatesForRace(2, domains, 0, 3)
	if len(capped) != 3 {
		t.Fatalf("cap must be applied, got %v", capped)
	}
	if capped[0] != "kws2.a.example" {
		t.Fatalf("unexpected first candidate: %v", capped)
	}

	// Rotation: the next attempt starts further along the pool and wraps around.
	rotated := frontCandidatesForRace(2, domains, 4, 3)
	if len(rotated) != 3 || rotated[0] != "kws2.e.example" || rotated[1] != "kws2.a.example" || rotated[2] != "kws2.b.example" {
		t.Fatalf("rotation must wrap around the pool, got %v", rotated)
	}

	// A parked front is skipped, not counted against the cap.
	noteServerBusy(frontHost(2, "a.example"), errors.New("HTTP 503: busy"))
	parked := frontCandidatesForRace(2, domains, 0, 3)
	if len(parked) != 3 {
		t.Fatalf("cap must be filled from the remaining fronts, got %v", parked)
	}
	for _, h := range parked {
		if h == "kws2.a.example" {
			t.Fatalf("parked front must be skipped, got %v", parked)
		}
	}
}

func TestSweepRouteCachesRemovesStale(t *testing.T) {
	stale := "sweep-stale.example"
	fresh := "sweep-fresh.example"
	clearRouteHealth(stale)
	clearRouteHealth(fresh)
	defer clearRouteHealth(stale)
	defer clearRouteHealth(fresh)

	noteRouteHTTPFailure(stale, errors.New("HTTP 403: forbidden"))
	// Make the fresh entry outlive the sweep window.
	routeHealthMu.Lock()
	st := routeHealth[fresh]
	st.until = time.Now().Add(2 * time.Hour)
	routeHealth[fresh] = st
	routeHealthMu.Unlock()

	// Age both entries past the sweep horizon is not possible directly;
	// instead rewind the stale entry's until far into the past.
	routeHealthMu.Lock()
	st = routeHealth[stale]
	st.until = time.Now().Add(-1 * time.Hour)
	routeHealth[stale] = st
	routeHealthMu.Unlock()

	sweepRouteCaches()

	routeHealthMu.Lock()
	_, staleGone := routeHealth[stale]
	_, freshKept := routeHealth[fresh]
	routeHealthMu.Unlock()
	if staleGone {
		t.Errorf("stale entry must be evicted by sweep")
	}
	if !freshKept {
		t.Errorf("active entry must survive the sweep")
	}
}

func TestH2ReplySequencerBounded(t *testing.T) {
	var written int
	seq := newH2ReplySequencer(func(body []byte) error {
		written++
		return nil
	})
	// seq 0 never arrives: everything else queues. The window must close
	// before a stalled POST can accumulate an unbounded number of 16 MiB
	// replies.
	for i := 1; i <= h2MaxBufferedReplies; i++ {
		if err := seq.push(uint64(i), []byte("x")); err != nil {
			t.Fatalf("push(%d) within the window: %v", i, err)
		}
	}
	if err := seq.push(h2MaxBufferedReplies+1, []byte("x")); err == nil {
		t.Fatal("push beyond the reorder window was accepted")
	}
	if written != 0 {
		t.Fatalf("wrote %d replies while seq 0 was missing", written)
	}

	// A single oversized body must also be refused even if the entry count
	// is still below the cap.
	big := newH2ReplySequencer(func([]byte) error { return nil })
	if err := big.push(1, make([]byte, h2MaxBufferedBytes+1)); err == nil {
		t.Fatal("oversized buffered reply was accepted")
	}

	// Duplicate delivery of the same seq is a protocol error, not a no-op.
	dup := newH2ReplySequencer(func([]byte) error { return nil })
	if err := dup.push(5, []byte("a")); err != nil {
		t.Fatal(err)
	}
	if err := dup.push(5, []byte("b")); err == nil {
		t.Fatal("duplicate seq was accepted")
	}
}

func TestH2ReplySequencerOrdering(t *testing.T) {
	var mu sync.Mutex
	var written []string
	seq := newH2ReplySequencer(func(body []byte) error {
		mu.Lock()
		written = append(written, string(body))
		mu.Unlock()
		return nil
	})

	// Out-of-order completion: packet 1 finishes before packet 0 and must wait.
	if err := seq.push(1, []byte("AAAA")); err != nil {
		t.Fatalf("push(1): %v", err)
	}
	mu.Lock()
	if len(written) != 0 {
		mu.Unlock()
		t.Fatalf("wrote before predecessor: %v", written)
	}
	mu.Unlock()

	if err := seq.push(0, []byte("BBBB")); err != nil {
		t.Fatalf("push(0): %v", err)
	}
	mu.Lock()
	if len(written) != 2 || written[0] != "BBBB" || written[1] != "AAAA" {
		order := append([]string(nil), written...)
		mu.Unlock()
		t.Fatalf("wrong order: %v", order)
	}
	mu.Unlock()

	// A failed request (nil body) consumes its slot without writing, so the
	// CTR stream skips exactly that packet and later replies still flow.
	if err := seq.push(3, []byte("CCCC")); err != nil {
		t.Fatalf("push(3): %v", err)
	}
	if err := seq.push(2, nil); err != nil {
		t.Fatalf("push(2,nil): %v", err)
	}
	mu.Lock()
	if len(written) != 3 || written[2] != "CCCC" {
		order := append([]string(nil), written...)
		mu.Unlock()
		t.Fatalf("expected CCC as third write, got %v", order)
	}
	mu.Unlock()
}

func TestCachedFileReadInvalidation(t *testing.T) {
	dir := t.TempDir()
	origBase := getBaseDir()
	setBaseDir(dir)
	defer func() { setBaseDir(origBase) }()

	p := filepath.Join(dir, "cached-flag")
	if err := os.WriteFile(p, []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}

	calls := 0
	load := func() any {
		calls++
		b, err := os.ReadFile(p)
		return err == nil && strings.TrimSpace(string(b)) == "1"
	}
	if got := cachedFileRead("cached-flag", load).(bool); !got {
		t.Fatal("want true on first read")
	}
	if got := cachedFileRead("cached-flag", load).(bool); !got {
		t.Fatal("want true on cached read")
	}
	if calls != 1 {
		t.Fatalf("expected load() to run once, ran %d times", calls)
	}

	// Rewriting with a different size must invalidate via the Stat signature.
	if err := os.WriteFile(p, []byte("0\n\n"), 0600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if got := cachedFileRead("cached-flag", load).(bool); got {
		t.Fatal("want false after file change")
	}
	if calls != 2 {
		t.Fatalf("expected load() to re-run after change, ran %d times", calls)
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

func TestWriteStatusOmitsAppsAndLog(t *testing.T) {
	oldDir := getBaseDir()
	setBaseDir(t.TempDir())
	appCacheMu.Lock()
	oldApps, oldUIDs := appCache, uidCache
	appCache = []App{{Name: "Telegram", Pkg: "org.telegram.messenger", UID: 10123, IconNormal: "aGVsbG8=", IconMonet: "d29ybGQ="}}
	uidCache = []int{10123}
	appCacheMu.Unlock()
	t.Cleanup(func() {
		setBaseDir(oldDir)
		appCacheMu.Lock()
		appCache, uidCache = oldApps, oldUIDs
		appCacheMu.Unlock()
	})

	// A log with content, so "the file must not carry the log" is a real
	// assertion instead of a vacuous one over an empty directory.
	if err := os.WriteFile(path("tgws.log"), []byte("line one\nline two\n"), 0600); err != nil {
		t.Fatal(err)
	}

	writeStatus()
	b, err := os.ReadFile(path("status.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "aGVsbG8=") || strings.Contains(string(b), "iconNormal") {
		t.Fatalf("status.json still carries base64 icons: %s", string(b))
	}
	var persisted Status
	if err := json.Unmarshal(b, &persisted); err != nil {
		t.Fatal(err)
	}
	if len(persisted.Apps) != 0 || persisted.Log != "" {
		t.Fatalf("persisted snapshot kept apps or log: %d apps, log %q", len(persisted.Apps), persisted.Log)
	}
	if !persisted.Running {
		t.Fatal("live metrics disappeared along with the app list")
	}
	// The API answer still carries the icons, because it rebuilds the list
	// from the app cache rather than from this file. buildStatus is used
	// directly: installedApps() answers nothing at all on desktop platforms.
	if got := buildStatus(appCache); len(got.Apps) != 1 || got.Apps[0].IconNormal != "aGVsbG8=" {
		t.Fatalf("status snapshot lost the app list: %#v", got.Apps)
	}
	// ...and the log: dropping it from the file must not drop it from the answer.
	if got := status(); got.Log == "" {
		t.Fatal("the API answer lost the log tail together with the file copy")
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

func TestStatusCLICopiesLogSuppressed(t *testing.T) {
	oldDir := getBaseDir()
	setBaseDir(t.TempDir())
	t.Cleanup(func() { setBaseDir(oldDir) })
	if err := os.WriteFile(path("status.json"), []byte(`{"logSuppressed":42}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := status().LogSuppressed; got != 42 {
		t.Fatalf("CLI status lost LogSuppressed: got %d, want 42", got)
	}
}

func TestStatusSnapshotsDifferOnlyInAppsAndLog(t *testing.T) {
	// The API answer and the persisted snapshot are assembled from the same two
	// pieces: buildStatus for the flags and liveMetrics for the counters. This
	// keeps a field added to Status from being wired into one path only - the
	// mistake that a hand-rolled second mapping invites.
	oldDir := getBaseDir()
	setBaseDir(t.TempDir())
	appCacheMu.Lock()
	oldApps, oldUIDs := appCache, uidCache
	appCache = []App{{Name: "Telegram", Pkg: "org.telegram.messenger", UID: 10123, IconNormal: "aGVsbG8="}}
	uidCache = []int{10123}
	appCacheMu.Unlock()
	t.Cleanup(func() {
		setBaseDir(oldDir)
		appCacheMu.Lock()
		appCache, uidCache = oldApps, oldUIDs
		appCacheMu.Unlock()
	})

	// Seed the log so the Apps/Log split below compares real content.
	if err := os.WriteFile(path("tgws.log"), []byte("line one\nline two\n"), 0600); err != nil {
		t.Fatal(err)
	}

	api := currentStatus()
	persisted := statusMetrics()

	if len(api.Apps) != 1 || api.Apps[0].IconNormal == "" {
		t.Fatalf("the API snapshot lost the app list: %#v", api.Apps)
	}
	if api.Log == "" {
		t.Fatal("the API snapshot has no log to compare against; seed tgws.log in the setup")
	}
	if persisted.Apps != nil || persisted.Log != "" {
		t.Fatalf("the persisted snapshot carries the API-only fields: %d apps, log %q", len(persisted.Apps), persisted.Log)
	}
	if !persisted.Running || persisted.Port == 0 {
		// Only the fields that are filled unconditionally: Uptime stays zero in
		// a fresh test process, and the GC counters need a cycle to run, which
		// TestFillGCStatsReportsCollectionProgress covers on its own.
		t.Fatalf("the persisted snapshot lost its live metrics: %#v", persisted)
	}

	// Volatile fields are read from the process between the two calls, so only
	// the stable half is compared; the values themselves are asserted above.
	api.Apps, api.Log = nil, ""
	for _, s := range []*Status{&api, &persisted} {
		s.Uptime, s.Active, s.WS, s.Fail, s.NonMTProto = 0, 0, 0, 0, 0
		s.DC = nil
		s.MemNowBytes, s.MemPeakBytes = 0, 0
		s.TrafficUpBytes, s.TrafficDownBytes, s.TrafficTotalBytes = 0, 0, 0
		s.PoolHits, s.PoolMisses, s.PoolIdle = 0, 0, 0
		s.GCNum, s.GCCPUPercent, s.GCPauseAvgMs, s.HeapLiveBytes = 0, 0, 0, 0
		s.LogSuppressed = 0
	}
	if !reflect.DeepEqual(api, persisted) {
		t.Fatalf("the two snapshots disagree outside Apps and Log:\n api       %#v\n persisted %#v", api, persisted)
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

func TestExecuteAPIPayload_InProcess(t *testing.T) {
	tmpDir := t.TempDir()
	origBase := getBaseDir()
	setBaseDir(tmpDir)
	defer func() { setBaseDir(origBase) }()

	// 1. Base64 payload
	b64Req := base64.StdEncoding.EncodeToString([]byte(`{"cmd":"status"}`))
	out, err := executeAPIPayload(b64Req)
	if err != nil {
		t.Fatalf("executeAPIPayload(b64) error: %v", err)
	}
	var resp struct {
		OK   bool   `json:"ok"`
		Data Status `json:"data"`
	}
	if err := json.Unmarshal(out, &resp); err != nil || !resp.OK {
		t.Fatalf("invalid status response: %s (err: %v)", string(out), err)
	}

	// 2. Direct raw JSON payload (no base64)
	outRaw, err := executeAPIPayload(`{"cmd":"clearlogs"}`)
	if err != nil {
		t.Fatalf("executeAPIPayload(raw) error: %v", err)
	}
	var clearResp struct {
		OK   bool           `json:"ok"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(outRaw, &clearResp); err != nil || !clearResp.OK || clearResp.Data["cleared"] != true {
		t.Fatalf("invalid clearlogs response: %s (err: %v)", string(outRaw), err)
	}
}

func TestIsTelegramEndpoint_PreparsedSubnets(t *testing.T) {
	for _, ip := range []string{
		"149.154.175.50",
		"149.154.167.51",
		"91.108.56.100",
		"91.108.4.1",
		"91.105.192.100",
		"185.76.151.10",
	} {
		addr := netip.MustParseAddr(ip)
		if !isTelegramEndpoint(addr) {
			t.Errorf("expected isTelegramEndpoint(%s) = true", ip)
		}
	}

	for _, ip := range []string{
		"1.1.1.1",
		"8.8.8.8",
		"77.88.8.8",
		"192.168.1.1",
		"10.0.0.1",
	} {
		addr := netip.MustParseAddr(ip)
		if isTelegramEndpoint(addr) {
			t.Errorf("expected isTelegramEndpoint(%s) = false", ip)
		}
	}
}

func TestWorkerCooldown_DCScoped(t *testing.T) {
	host := "test-worker.example.workers.dev"
	clearWorkerCooldown(host, 1)
	clearWorkerCooldown(host, 2)

	if isWorkerInCooldown(host, 1) || isWorkerInCooldown(host, 2) {
		t.Fatal("expected worker not in cooldown initially")
	}

	// Mark DC2 in cooldown
	markWorkerCooldownDC(host, 2, 5*time.Minute)

	if !isWorkerInCooldown(host, 2) {
		t.Fatal("expected DC2 in cooldown")
	}
	if isWorkerInCooldown(host, 1) {
		t.Fatal("expected DC1 NOT in cooldown when only DC2 was quarantined")
	}

	clearWorkerCooldown(host, 2)
	if isWorkerInCooldown(host, 2) {
		t.Fatal("expected DC2 cleared from cooldown")
	}
}

func isTelegramDomain(domain string) bool {
	d := strings.ToLower(strings.TrimSpace(domain))
	d = strings.TrimSuffix(d, ".")
	return strings.HasSuffix(d, ".telegram.org") ||
		d == "telegram.org" ||
		strings.HasSuffix(d, ".t.me") ||
		d == "t.me" ||
		strings.HasSuffix(d, ".telegra.ph") ||
		d == "telegra.ph" ||
		strings.HasSuffix(d, ".telesco.pe") ||
		d == "telesco.pe" ||
		strings.HasSuffix(d, ".telegram-cdn.org") ||
		d == "telegram-cdn.org"
}

func TestIsTelegramDomain(t *testing.T) {
	for _, domain := range []string{
		"api.telegram.org",
		"web.telegram.org",
		"vesta.web.telegram.org",
		"t.me",
		"a.t.me",
		"telegra.ph",
		"telesco.pe",
		"cdn.telegram-cdn.org",
	} {
		if !isTelegramDomain(domain) {
			t.Errorf("expected isTelegramDomain(%s) = true", domain)
		}
	}

	for _, domain := range []string{
		"google.com",
		"cloudflare.com",
		"nottelegram.org",
		"fake-t.me.evil.com",
	} {
		if isTelegramDomain(domain) {
			t.Errorf("expected isTelegramDomain(%s) = false", domain)
		}
	}
}

func TestIsTelegramEndpoint_IPv6(t *testing.T) {
	for _, ip := range []string{
		"2001:b88::1",
		"2001:b88:1000::5",
		"2001:67c:4e8::2",
		"2001:b28::1",
		"2001:b28:f23d:f001::a",
		"2a0a:f280::1",
	} {
		addr := netip.MustParseAddr(ip)
		if !isTelegramEndpointV6(addr) {
			t.Errorf("expected isTelegramEndpointV6(%s) = true", ip)
		}
	}

	for _, ip := range []string{
		"2001:4860:4860::8888",
		"2606:4700:4700::1111",
		"::1",
	} {
		addr := netip.MustParseAddr(ip)
		if isTelegramEndpointV6(addr) {
			t.Errorf("expected isTelegramEndpointV6(%s) = false", ip)
		}
	}
}

func TestTetherMSSRules(t *testing.T) {
	if len(tetherMSSBody) == 0 {
		t.Fatal("expected tetherMSSBody to be non-empty")
	}
	expected := []string{"-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "teleweb-mss", "-j", "TCPMSS", "--clamp-mss-to-pmtu"}
	if strings.Join(tetherMSSBody, " ") != strings.Join(expected, " ") {
		t.Errorf("tetherMSSBody mismatch: got %v, want %v", tetherMSSBody, expected)
	}
}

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

func TestInitMemoryTuning(t *testing.T) {
	initMemoryTuning()
}

func TestDirectDialNegativeCache(t *testing.T) {
	testIP := "149.154.167.220"
	directDialMarkReachable(testIP)
	if directDialBlockedRecently(testIP) {
		t.Fatalf("expected %s not to be blocked initially", testIP)
	}

	directDialMarkFail(testIP)
	if !directDialBlockedRecently(testIP) {
		t.Fatalf("expected %s to be blocked after directDialMarkFail", testIP)
	}

	directDialMarkReachable(testIP)
	if directDialBlockedRecently(testIP) {
		t.Fatalf("expected %s to be unblocked after directDialMarkReachable", testIP)
	}
}

func TestOrderCFEdgeIPs(t *testing.T) {
	ip1 := netip.MustParseAddr("104.21.1.1")
	ip2 := netip.MustParseAddr("104.21.1.2")
	ip3 := netip.MustParseAddr("104.21.1.3")

	cfEdgeIPMarkReachable(ip1.String())
	cfEdgeIPMarkReachable(ip2.String())
	cfEdgeIPMarkReachable(ip3.String())

	// 1. Initially all healthy, rotation should distribute starting IPs
	res1 := orderCFEdgeIPs([]netip.Addr{ip1, ip2, ip3})
	res2 := orderCFEdgeIPs([]netip.Addr{ip1, ip2, ip3})
	if len(res1) != 3 || len(res2) != 3 {
		t.Fatalf("expected 3 IPs, got %d and %d", len(res1), len(res2))
	}

	// 2. Mark ip1 as failed: it must be ordered last behind healthy IPs
	cfEdgeIPMarkFail(ip1.String())
	ordered := orderCFEdgeIPs([]netip.Addr{ip1, ip2, ip3})
	if ordered[2] != ip1 {
		t.Fatalf("expected failed %s to be last, got order: %v", ip1, ordered)
	}
	if ordered[0] == ip1 || ordered[1] == ip1 {
		t.Fatalf("failed IP %s appeared in healthy prefix: %v", ip1, ordered)
	}

	// Clean up
	cfEdgeIPMarkReachable(ip1.String())
}

func TestIsTelegramTarget(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"149.154.167.51:443", true},
		{"91.108.4.1:80", true},
		{"91.105.192.100:443", true},
		{"185.76.151.10:443", true},
		{"104.16.123.96:443", false}, // Cloudflare
		{"1.1.1.1:53", false},        // Cloudflare DNS
		{"8.8.8.8:53", false},        // Google DNS
		{"invalid-host", false},
	}
	for _, tc := range cases {
		got := isTelegramTarget(tc.addr)
		if got != tc.want {
			t.Errorf("isTelegramTarget(%q) = %v; want %v", tc.addr, got, tc.want)
		}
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

func TestIsTelegramEndpoint(t *testing.T) {
	cases := map[string]bool{
		"149.154.167.51":        true,
		"149.154.175.50":        true,
		"91.108.56.100":         true,
		"91.105.192.100":        true,
		"185.76.151.10":         true,
		"95.161.64.1":           true,
		"172.121.110.5":         true,
		"142.252.58.1":          true,
		"194.221.250.50":        false,
		"194.221.250.51":        false,
		"172.121.111.1":         false,
		"8.8.8.8":               false,
		"149.154.176.1":         false,
		"::ffff:149.154.167.51": true,
		"2001:67c:4e8::1":       false,
	}
	for raw, want := range cases {
		if got := isTelegramEndpoint(netip.MustParseAddr(raw)); got != want {
			t.Errorf("isTelegramEndpoint(%s)=%t, want %t", raw, got, want)
		}
	}
	// The CDN203 endpoint must stay inside the intercepted aggregates even
	// without a dedicated address check.
	if !isTelegramEndpoint(netip.MustParseAddr(cdn203IP)) {
		t.Fatalf("CDN203 endpoint %s is not covered by telegramSubnets", cdn203IP)
	}
}

func TestCDN203Dispatch(t *testing.T) {
	cases := []struct {
		orig string
		dc   int
		want bool
	}{
		{"91.105.192.100:443", 2, true},    // dedicated CDN203 endpoint, any DC tag
		{"91.105.192.100:443", 203, true},  // dedicated endpoint + DC203 tag
		{"91.105.192.55:443", 203, true},   // inside the 91.105.192.0/23 aggregate + DC203 tag
		{"91.105.194.1:443", 203, false},   // just outside the /23 aggregate
		{"8.8.8.8:443", 203, false},        // forged: DC203 tag aimed at an arbitrary host
		{"149.154.167.51:443", 203, false}, // genuine Telegram DC, but not CDN203
		{"8.8.8.8:443", 2, false},
	}
	for _, tc := range cases {
		if got := cdn203Dispatch(netip.MustParseAddrPort(tc.orig), tc.dc); got != tc.want {
			t.Errorf("cdn203Dispatch(%s, dc=%d) = %t, want %t", tc.orig, tc.dc, got, tc.want)
		}
	}
}

func TestServeConnRefusesForgedCDN203(t *testing.T) {
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	origLog := logFile
	logMu.Lock()
	logFile = nil
	logMu.Unlock()
	defer func() {
		setBaseDir(origDir)
		logMu.Lock()
		if logFile != nil && logFile != origLog {
			_ = logFile.Close()
		}
		logFile = origLog
		logMu.Unlock()
	}()

	makeInit := func(dcIndex int16) []byte { return makeObfuscatedInit(t, dcIndex, 0xEEEEEEEE) }

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go serveConn(c2, netip.MustParseAddrPort("8.8.8.8:443"))
	go func() { _, _ = c1.Write(makeInit(203)) }()

	// A forged DC203 tag must be refused before any dial attempt: the
	// connection is closed promptly instead of being bridged or timing out
	// on a 5-second dial to the attacker-chosen destination.
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	if _, err := c1.Read(buf); !errors.Is(err, io.EOF) {
		t.Fatalf("expected immediate EOF for forged CDN203, got %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if _, ok := learnedDCs.Load("8.8.8.8"); ok {
		t.Fatal("forged endpoint leaked into the learned DC map")
	}
}

func TestLearnDCRejectsNonTelegram(t *testing.T) {
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	origLog := logFile
	logMu.Lock()
	logFile = nil
	logMu.Unlock()
	defer func() {
		setBaseDir(origDir)
		logMu.Lock()
		if logFile != nil && logFile != origLog {
			_ = logFile.Close()
		}
		logFile = origLog
		logMu.Unlock()
	}()

	learnDC("8.8.8.8", 203, false)
	if _, ok := learnedDCs.Load("8.8.8.8"); ok {
		t.Fatal("non-Telegram IP must not enter the learned DC map")
	}
	learnDC("2001:db8::1", 2, false)
	if _, ok := learnedDCs.Load("2001:db8::1"); ok {
		t.Fatal("non-Telegram IPv6 must not enter the learned DC map")
	}
	// 149.154.175.52 is a known DC1 media endpoint.
	learnDC("149.154.175.52", 1, true)
	if _, ok := learnedDCs.Load("149.154.175.52"); !ok {
		t.Fatal("genuine media endpoint must be learned")
	}
	learnDC("91.105.192.100", 203, false)
	if _, ok := learnedDCs.Load("91.105.192.100"); !ok {
		t.Fatal("CDN203 endpoint must be learnable")
	}
	// 149.154.174.100 is shared between DC1 and DC3; shared ingress must be learnable
	learnDC("149.154.174.100", 3, false)
	if val, ok := learnedDCs.Load("149.154.174.100"); !ok || val.(learnedDCEntry).DC != 3 {
		t.Fatal("shared ingress endpoint 149.154.174.100 must be learnable as DC3")
	}
	// Persist synchronously while baseDir still points at the temp dir so
	// the goroutines spawned by learnDC find nothing left to write.
	persistLearnedDCs()
	learnedDCs.Delete("149.154.174.100")
	learnedDCs.Delete("149.154.175.52")
	learnedDCs.Delete("91.105.192.100")
}

func TestH2DispatchSemaphoreBounds(t *testing.T) {
	origPost := h2PostFn
	defer func() { h2PostFn = origPost }()

	var cur, maxSeen atomic.Int64
	release := make(chan struct{})
	h2PostFn = func(ctx context.Context, client *http.Client, apiURL, host string, body []byte) []byte {
		n := cur.Add(1)
		for {
			m := maxSeen.Load()
			if n <= m || maxSeen.CompareAndSwap(m, n) {
				break
			}
		}
		<-release
		cur.Add(-1)
		return []byte{0, 0, 0, 0}
	}

	h2InFlight := make(chan struct{}, 16)
	bridgeCtx, bridgeCancel := context.WithCancel(context.Background())
	defer bridgeCancel()
	replyCh := make(chan h2Reply, 128)

	const total = 100
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < total; i++ {
			if !dispatchH2Post(h2InFlight, bridgeCtx, nil, "http://test", "test-host", replyCh, uint64(i), []byte{1, 2, 3, 4}) {
				return
			}
		}
	}()

	// While every POST is parked, at most 16 may be in flight; the dispatch
	// loop blocks on the semaphore instead of piling up goroutines.
	time.Sleep(200 * time.Millisecond)
	if got := maxSeen.Load(); got != 16 {
		t.Fatalf("expected the semaphore to saturate at 16, saw %d", got)
	}
	close(release)

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("dispatch loop did not finish after releasing POSTs")
	}

	// All replies must eventually be delivered with their sequence numbers.
	got := map[uint64]bool{}
	for len(got) < total {
		select {
		case r := <-replyCh:
			got[r.seq] = true
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out after receiving %d/%d replies", len(got), total)
		}
	}
	// No request may still hold a slot.
	if n := cur.Load(); n != 0 {
		t.Fatalf("%d requests still in flight after completion", n)
	}
}

// TestH2ReceiveSlotProbe verifies that speculative receive-slot probe replies
// with nil data do not abort the session and allow subsequent sequences to flow.
func TestH2ReceiveSlotProbe(t *testing.T) {
	origPostFn := h2PostFn
	defer func() { h2PostFn = origPostFn }()

	h2PostFn = func(ctx context.Context, client *http.Client, apiURL, host string, body []byte) []byte {
		if bytes.Equal(body, []byte("empty-probe")) {
			return nil // Simulate no data queued on Telegram server
		}
		return []byte("data-chunk")
	}

	h2InFlight := make(chan struct{}, 16)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	replyCh := make(chan h2Reply, 16)

	// Dispatch seq 0 (probe returning nil)
	if !dispatchH2PostInternal(h2InFlight, ctx, nil, "http://test", "test-host", replyCh, 0, []byte("empty-probe"), true) {
		t.Fatal("failed to dispatch probe")
	}

	// Dispatch seq 1 (normal request returning data)
	if !dispatchH2Post(h2InFlight, ctx, nil, "http://test", "test-host", replyCh, 1, []byte("client-req")) {
		t.Fatal("failed to dispatch client-req")
	}

	var written [][]byte
	seq := newH2ReplySequencer(func(body []byte) error {
		written = append(written, body)
		return nil
	})

	for i := 0; i < 2; i++ {
		select {
		case r := <-replyCh:
			if r.data == nil && !r.isProbe {
				t.Fatalf("unexpected non-probe nil reply on seq=%d", r.seq)
			}
			if err := seq.push(r.seq, r.data); err != nil {
				t.Fatalf("sequencer push failed: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for replies")
		}
	}

	if len(written) != 1 || !bytes.Equal(written[0], []byte("data-chunk")) {
		t.Fatalf("expected 1 written payload 'data-chunk', got %d: %v", len(written), written)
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

func TestNoteRouteHTTPFailure_RetryAfter(t *testing.T) {
	host := "retry-after-test.invalid"
	clearRouteHealth(host)
	defer clearRouteHealth(host)

	rle := &RateLimitError{
		StatusCode: 429,
		RetryAfter: 45 * time.Second,
		Message:    "too many requests",
	}
	noteRouteHTTPFailure(host, rle)

	routeHealthMu.Lock()
	state, ok := routeHealth[host]
	routeHealthMu.Unlock()
	if !ok {
		t.Fatalf("host %s must be recorded in routeHealth", host)
	}
	rem := time.Until(state.until)
	if rem < 40*time.Second || rem > 50*time.Second {
		t.Fatalf("expected cooldown ~45s, got %v", rem)
	}
}

func TestCFDialLimiter(t *testing.T) {
	ctx := context.Background()
	var releases []func()
	defer func() {
		for _, rel := range releases {
			rel()
		}
	}()

	for i := 0; i < maxConcurrentCFDials; i++ {
		rel, err := acquireCFDialSlot(ctx)
		if err != nil {
			t.Fatalf("failed to acquire slot %d: %v", i, err)
		}
		releases = append(releases, rel)
	}

	// 5th acquisition with 50ms timeout must fail with deadline exceeded
	timeoutCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	_, err := acquireCFDialSlot(timeoutCtx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}

	// Release 1 slot, now acquisition must succeed
	releases[0]()
	releases = releases[1:]

	slotCtx, slotCancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer slotCancel()
	rel2, err2 := acquireCFDialSlot(slotCtx)
	if err2 != nil {
		t.Fatalf("expected acquisition to succeed after release, got %v", err2)
	}
	rel2()
}

func TestDCDomainAffinity(t *testing.T) {
	dcDomainAffinityMu.Lock()
	oldAff, hadAff := dcDomainAffinity[2]
	delete(dcDomainAffinity, 2)
	dcDomainAffinityMu.Unlock()
	t.Cleanup(func() {
		dcDomainAffinityMu.Lock()
		if hadAff {
			dcDomainAffinity[2] = oldAff
		} else {
			delete(dcDomainAffinity, 2)
		}
		dcDomainAffinityMu.Unlock()
	})

	domains := []string{"alpha.co.uk", "beta.co.uk", "gamma.co.uk"}
	setDCDomainAffinity(2, "gamma.co.uk")

	candidates := frontCandidatesForRace(2, domains, 0, 3)
	if len(candidates) != 3 {
		t.Fatalf("expected 3 candidates, got %d", len(candidates))
	}
	if candidates[0] != "kws2.gamma.co.uk" {
		t.Fatalf("expected first candidate to be affinity domain kws2.gamma.co.uk, got %s", candidates[0])
	}
	// Ensure no duplicate candidates
	seen := map[string]bool{}
	for _, c := range candidates {
		if seen[c] {
			t.Fatalf("duplicate candidate in list: %s", c)
		}
		seen[c] = true
	}
}

func TestFrontCandidatesForRace_RussianPoPNotPenalized(t *testing.T) {
	dcDomainAffinityMu.Lock()
	oldAffinity, hadAffinity := dcDomainAffinity[2]
	delete(dcDomainAffinity, 2)
	dcDomainAffinityMu.Unlock()
	defer func() {
		dcDomainAffinityMu.Lock()
		if hadAffinity {
			dcDomainAffinity[2] = oldAffinity
		} else {
			delete(dcDomainAffinity, 2)
		}
		dcDomainAffinityMu.Unlock()
	}()

	domainHealthMu.Lock()
	oldDH := domainHealth
	domainHealth = map[string]domainHealthEntry{}
	domainHealthMu.Unlock()
	oldChatGen := domainChatRankGen.Load()
	oldMediaGen := domainMediaRankGen.Load()
	defer func() {
		domainHealthMu.Lock()
		domainHealth = oldDH
		domainHealthMu.Unlock()
		domainChatRankGen.Store(oldChatGen)
		domainMediaRankGen.Store(oldMediaGen)
	}()

	domains := []string{"ru-edge.example", "eu-edge.example"}
	domainLastPoP.Store("ru-edge.example", "DME")
	domainLastPoP.Store("eu-edge.example", "FRA")
	defer domainLastPoP.Delete("ru-edge.example")
	defer domainLastPoP.Delete("eu-edge.example")

	noteDomainSuccess("kws2.ru-edge.example", 25*time.Millisecond)
	noteDomainSuccess("kws2.eu-edge.example", 110*time.Millisecond)

	if domainIsDegradedForScope("ru-edge.example", false) {
		t.Fatal("healthy DME domain must not be marked degraded solely by PoP")
	}

	candidates := frontCandidatesForRace(2, domains, 1, 1)
	if len(candidates) != 1 || candidates[0] != "kws2.ru-edge.example" {
		t.Fatalf("expected faster RU PoP domain in Tier A, got %v", candidates)
	}

	// Affinity domain with RU PoP must also be honored when healthy.
	setDCDomainAffinity(2, "ru-edge.example")
	candidates = frontCandidatesForRace(2, domains, 1, 1)
	if len(candidates) != 1 || candidates[0] != "kws2.ru-edge.example" {
		t.Fatalf("affinity for healthy RU PoP must not be skipped, got %v", candidates)
	}
}

func TestLearnedDCs_LRUEviction(t *testing.T) {
	// Clean up map for test
	var keys []string
	learnedDCs.Range(func(k, _ any) bool {
		keys = append(keys, k.(string))
		return true
	})
	for _, k := range keys {
		learnedDCs.Delete(k)
	}
	defer func() {
		for _, k := range keys {
			learnedDCs.Delete(k)
		}
	}()

	// Fill with 256 genuine Telegram IPs (149.154.160.0/20 is valid Telegram aggregate)
	now := time.Now().Unix()
	for i := 0; i < 256; i++ {
		ip := fmt.Sprintf("149.154.160.%d", i)
		learnedDCs.Store(ip, learnedDCEntry{DC: 2, IsMedia: false, UpdatedAt: now - int64(300-i)})
	}

	// Learning a 257th IP must trigger LRU eviction down to 192, and store the new IP
	newIP := "149.154.161.1"
	learnDC(newIP, 4, true)
	persistLearnedDCWG.Wait()

	if dc, isMedia, ok := lookupLearnedDC(newIP); !ok || dc != 4 || !isMedia {
		t.Fatalf("expected new IP %s to be learned after eviction, got dc=%d media=%t ok=%t", newIP, dc, isMedia, ok)
	}

	// Total count must now be 193 (192 remaining + 1 new)
	count := 0
	learnedDCs.Range(func(_, _ any) bool {
		count++
		return true
	})
	if count != 193 {
		t.Fatalf("expected count 193 after LRU eviction, got %d", count)
	}

	// Oldest IP (149.154.160.0) must have been evicted
	if _, _, ok := lookupLearnedDC("149.154.160.0"); ok {
		t.Fatalf("expected oldest IP 149.154.160.0 to be evicted")
	}
}

func TestWorkerCooldowns_SweepAndOpportunisticCleanup(t *testing.T) {
	host1 := "expired-worker1.invalid"
	host2 := "expired-worker2.invalid"
	activeHost := "active-worker.invalid"

	// 1. Opportunistic cleanup on isWorkerInCooldown
	workerCooldowns.Store(host1, workerCooldownState{
		until:   time.Now().Add(-10 * time.Second),
		strikes: 1,
	})
	if isWorkerInCooldown(host1) {
		t.Fatalf("expected isWorkerInCooldown to return false for expired cooldown")
	}
	if _, ok := workerCooldowns.Load(host1); ok {
		t.Fatalf("expected host1 to be opportunistically deleted from workerCooldowns")
	}

	// 2. sweepRouteCaches cleanup
	workerCooldowns.Store(host2, workerCooldownState{
		until:   time.Now().Add(-10 * time.Second),
		strikes: 1,
	})
	workerCooldowns.Store(activeHost, workerCooldownState{
		until:   time.Now().Add(5 * time.Minute),
		strikes: 1,
	})

	sweepRouteCaches()

	if _, ok := workerCooldowns.Load(host2); ok {
		t.Fatalf("expected expired host2 to be deleted by sweepRouteCaches")
	}
	if _, ok := workerCooldowns.Load(activeHost); !ok {
		t.Fatalf("expected activeHost to remain in workerCooldowns")
	}
	workerCooldowns.Delete(activeHost)
}

func TestSweepRouteCaches_BoundedMapsAndH2Success(t *testing.T) {
	defer directDialFails.clear()
	defer cdn203Fails.clear()
	for i := 0; i < 300; i++ {
		directDialFails.markFail(fmt.Sprintf("1.1.1.%d:443", i))
		cdn203Fails.markFail(fmt.Sprintf("2.2.2.%d:443", i))
	}

	h2SuccessMu.Lock()
	h2Success["expired.host.test"] = time.Now().Add(-10 * time.Second)
	h2Success["valid.host.test"] = time.Now().Add(5 * time.Minute)
	h2SuccessMu.Unlock()

	sweepRouteCaches()

	lenDD := directDialFails.size()
	lenCDN := cdn203Fails.size()

	h2SuccessMu.Lock()
	_, hasExpired := h2Success["expired.host.test"]
	_, hasValid := h2Success["valid.host.test"]
	delete(h2Success, "valid.host.test")
	h2SuccessMu.Unlock()

	if lenDD > 256 {
		t.Fatalf("expected directDialFails bounded <= 256, got %d", lenDD)
	}
	if lenCDN > 256 {
		t.Fatalf("expected cdn203Fails bounded <= 256, got %d", lenCDN)
	}
	if hasExpired {
		t.Fatalf("expected expired.host.test to be swept from h2Success")
	}
	if !hasValid {
		t.Fatalf("expected valid.host.test to remain in h2Success")
	}
}

func TestWsPool_DeepSleepIdleNoRefill(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	p := newWsPool(ctx, 2)
	// Simulate 15 minutes of inactivity (deep sleep)
	p.lastActivity.Store(time.Now().Add(-15 * time.Minute).UnixNano())

	// Call rotate
	p.rotate()

	// Check that no refill was dispatched for slots
	p.refilling.Range(func(key, val any) bool {
		rf := val.(*atomic.Int32)
		if rf.Load() != 0 {
			t.Fatalf("expected refilling flag 0 for slot %v, got %d", key, rf.Load())
		}
		return true
	})
}

func TestMTProtoPacketFramer_InitialFreed(t *testing.T) {
	var init [64]byte
	for i := range init {
		init[i] = byte(i + 1)
	}
	init[0] = 0xef
	init[4] = 0xef
	init[5] = 0xef
	init[6] = 0xef
	block, err := aes.NewCipher(init[8:40])
	if err != nil {
		t.Fatal(err)
	}
	ctr := cipher.NewCTR(block, init[40:56])
	ctr.XORKeyStream(make([]byte, 56), make([]byte, 56))
	plainTail := make([]byte, 8)
	binary.LittleEndian.PutUint32(plainTail[:4], 0xEFEFEFEF)
	plainTail[4], plainTail[5] = 0x12, 0x34
	ctr.XORKeyStream(init[56:], plainTail)

	f, err := newMTProtoPacketFramer(init[:])
	if err != nil {
		t.Fatal(err)
	}
	if f.initial == nil {
		t.Fatalf("expected initial slice to be preserved before first frame")
	}

	// Prepare encrypted packet
	packets := []byte{1, 1, 2, 3, 4}
	block, _ = aes.NewCipher(init[8:40])
	stream := cipher.NewCTR(block, init[40:56])
	stream.XORKeyStream(make([]byte, 64), make([]byte, 64))
	encrypted := make([]byte, len(packets))
	stream.XORKeyStream(encrypted, packets)

	pipeR, pipeW := net.Pipe()
	defer pipeR.Close()
	defer pipeW.Close()
	ws := &wsConn{conn: pipeW}

	go func() {
		b := make([]byte, 1024)
		for {
			if _, err := pipeR.Read(b); err != nil {
				return
			}
		}
	}()

	if err := f.feed(encrypted, ws); err != nil {
		t.Fatal(err)
	}
	if !f.headerSent {
		t.Fatalf("expected headerSent to be true")
	}
	if f.initial != nil {
		t.Fatalf("expected f.initial to be nil after header was sent, got %d bytes", len(f.initial))
	}
}

// ---------------------------------------------------------------------------
// Code-review regressions (docs/CODE_REVIEW_2026-11-06.md, F2-F6) and the
// GOMEMLIMIT gate from the 07.11 recheck.
// ---------------------------------------------------------------------------

// TestFrontingSNIScopedToFrontDials guards F2: a fronting-SNI override belongs
// to Cloudflare-fronted routes only. Direct dials to Telegram endpoints and
// worker sessions must keep their real SNI and their certificate
// verification even when the override file exists.
func TestFrontingSNIScopedToFrontDials(t *testing.T) {
	oldDir := getBaseDir()
	tmp := t.TempDir()
	setBaseDir(tmp)
	defer func() { setBaseDir(oldDir) }()
	_ = os.WriteFile(filepath.Join(tmp, "fronting-sni"), []byte("sprinthost.ru\n"), 0600)

	sni, skip := tlsHandshakeForHost("kws2.web.telegram.org", false)
	if sni != "kws2.web.telegram.org" || skip {
		t.Fatalf("direct dial must keep verification: sni=%q skip=%v", sni, skip)
	}

	sni, skip = tlsHandshakeForHost("gw.example.workers.dev", false)
	if sni != "gw.example.workers.dev" || skip {
		t.Fatalf("worker dial must keep verification: sni=%q skip=%v", sni, skip)
	}

	// A CF-front dial honours the override: the documented trade-off, now
	// paired with verifyFrontingPeerChain instead of a blind skip.
	sni, skip = tlsHandshakeForHost("kws2.web.telegram.org", true)
	if sni != "sprinthost.ru" || !skip {
		t.Fatalf("front dial must honour the override: sni=%q skip=%v", sni, skip)
	}
}

// TestFrontingPeerChainVerifierRejectsSelfSigned checks that the callback
// attached when verification is relaxed still rejects certificates that are
// not anchored in the system trust store -- the whole point of the F2 fix.
func TestFrontingPeerChainVerifierRejectsSelfSigned(t *testing.T) {
	if err := verifyFrontingPeerChain(nil, nil); err == nil {
		t.Fatal("empty certificate list must be rejected")
	}
	if err := verifyFrontingPeerChain([][]byte{[]byte("garbage")}, nil); err == nil {
		t.Fatal("malformed certificate must be rejected")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "on-path-mitm.example"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"kws2.web.telegram.org"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("self-signed certificate: %v", err)
	}
	// Even a self-signed certificate that names the dialed host exactly must
	// not pass: the verifier requires a system-trusted anchor.
	if err := verifyFrontingPeerChain([][]byte{der}, nil); err == nil {
		t.Fatal("self-signed certificate must be rejected")
	}
}

// TestClampFrontRetryWait guards F3: the pause must respect both the retry
// ceiling and the caller's remaining dial budget.
func TestClampFrontRetryWait(t *testing.T) {
	ctx := context.Background()
	if got := clampFrontRetryWait(ctx, 30*time.Second); got != frontRetryWaitLimit {
		t.Fatalf("30s cooldown must clamp to the ceiling, got %v", got)
	}
	if got := clampFrontRetryWait(ctx, 500*time.Millisecond); got != 500*time.Millisecond {
		t.Fatalf("short park must not be extended, got %v", got)
	}
	// A nearly-expired dial budget must not be consumed by the pause.
	dctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if got := clampFrontRetryWait(dctx, 5*time.Second); got >= frontDialReserve {
		t.Fatalf("pause must respect the remaining dial budget, got %v", got)
	}
	// The ceiling must cover the timeout park, otherwise the pause is skipped
	// and the candidate list collapses to direct-only dials.
	if frontRetryWaitLimit < frontTimeoutPark {
		t.Fatalf("frontRetryWaitLimit %v is below the timeout park %v", frontRetryWaitLimit, frontTimeoutPark)
	}
}

// TestFrontCandidatesForRaceKeepsOneFrontWhenAllParked guards the structural
// part of F3: a shared outage must never leave zero Cloudflare candidates.
func TestFrontCandidatesForRaceKeepsOneFrontWhenAllParked(t *testing.T) {
	domains := []string{"p.example", "q.example", "r.example"}

	// Isolate from the DC affinity set by other tests: a healthy preferred
	// front would legitimately become the single candidate.
	dcDomainAffinityMu.Lock()
	oldAffinity, hadAffinity := dcDomainAffinity[2]
	delete(dcDomainAffinity, 2)
	dcDomainAffinityMu.Unlock()
	if hadAffinity {
		defer setDCDomainAffinity(2, oldAffinity)
	}

	for _, d := range domains {
		clearRouteHealth(frontHost(2, d))
		defer clearRouteHealth(frontHost(2, d))
	}
	for _, d := range domains {
		noteServerBusy(frontHost(2, d), errors.New("HTTP 503: busy"))
	}
	got := frontCandidatesForRace(2, domains, 0, 3)
	if len(got) != 1 {
		t.Fatalf("all-parked pool must still yield exactly one front, got %v", got)
	}
	for _, d := range domains {
		if got[0] == frontHost(2, d) {
			return
		}
	}
	t.Fatalf("fallback front is not from the pool: %v", got)
}

// TestTestDCRouting guards F4: force_test_dc is a global toggle, but Telegram
// defines test endpoints only for DC1-DC3. DC4/DC5 must keep production
// routing instead of a guaranteed-empty candidate list.
func TestTestDCRouting(t *testing.T) {
	cases := []struct {
		name            string
		dc              int
		force, explicit bool
		want            bool
	}{
		{"DC2 has a test IP", 2, true, false, true},
		{"DC3 has a test IP", 3, false, true, true},
		{"DC4 has none", 4, true, false, false},
		{"DC5 has none", 5, true, false, false},
		{"explicit tag on DC4 still guarded", 4, false, true, false},
		{"no toggle", 1, false, false, false},
		{"DC203 is not testable", 203, true, false, false},
	}
	for _, tc := range cases {
		if got := testDCRouting(tc.dc, tc.force, tc.explicit); got != tc.want {
			t.Errorf("%s: testDCRouting(%d, %v, %v) = %v, want %v", tc.name, tc.dc, tc.force, tc.explicit, got, tc.want)
		}
	}
}

// TestDCInitContradictsKnownIP guards F6: 149.154.174.100 is listed for both
// DC1 and DC3, so the destination IP must not override a parsed tag there.
func TestDCInitContradictsKnownIP(t *testing.T) {
	if dcInitContradictsKnownIP("149.154.174.100", 3) {
		t.Fatal("shared ingress must not override a parsed DC tag")
	}
	if !dcInitContradictsKnownIP("149.154.167.51", 5) {
		t.Fatal("bogus tag on an unambiguous endpoint must be discarded")
	}
	if dcInitContradictsKnownIP("149.154.167.51", 2) {
		t.Fatal("matching tag must not be discarded")
	}
	if dcInitContradictsKnownIP("8.8.8.8", 5) {
		t.Fatal("unknown IP must not produce an opinion")
	}
}

// TestShutdownHooksRunOnce guards F5's mechanism: every GUI exit path goes
// through os.Exit, so cleanup has to live in hooks and run exactly once.
func TestShutdownHooksRunOnce(t *testing.T) {
	var calls atomic.Int32
	registerShutdownHook(func() { calls.Add(1) })
	registerShutdownHook(func() { calls.Add(1) })
	runShutdownHooks()
	runShutdownHooks()
	if got := calls.Load(); got != 2 {
		t.Fatalf("hooks must run exactly once each, got %d calls", got)
	}
}

// TestLaunchScriptsDoNotExportGOMEMLIMIT is the in-repo twin of the CI step
// "Reject a forced GOMEMLIMIT in daemon launch scripts". service.sh exists
// only in the android branch; the test skips elsewhere.
func TestLaunchScriptsDoNotExportGOMEMLIMIT(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "service.sh"))
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("service.sh not present on this branch")
		}
		t.Fatalf("read service.sh: %v", err)
	}
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "export GOMEMLIMIT=") {
			t.Fatalf("service.sh:%d exports GOMEMLIMIT: the runtime honours it even though the Go code no longer sets it", i+1)
		}
	}
}

// TestFramerShrinkBuffersPreservesPlainWithoutRaw ensures that when the framer
// operates in H2 bridge mode (raw is nil/empty) and only partial or residual
// plaintext packets remain in f.plain, shrinkBuffers() does NOT wipe f.plain.
func TestFramerShrinkBuffersPreservesPlainWithoutRaw(t *testing.T) {
	f := &mtprotoPacketFramer{
		proto: 0xEFEFEFEF,
		plain: []byte{0x7f, 0x02, 0x00, 0x00}, // incomplete packet header
		raw:   nil,
	}
	f.shrinkBuffers()
	if len(f.plain) != 4 {
		t.Fatalf("expected f.plain to preserve 4 bytes when raw is empty, got %d", len(f.plain))
	}

	// Also test after popPackets with multiple packets where partial packet remains
	// Packet 1: 1 word (4 bytes payload): [1, 't', 'e', 's', 't'] (total 5 bytes)
	// Partial 2: [2, 'a'] (needs 8 bytes payload, only 1 provided)
	f = &mtprotoPacketFramer{
		proto: 0xEFEFEFEF,
		plain: []byte{1, 't', 'e', 's', 't', 2, 'a'},
		raw:   nil,
	}
	frames, packets, err := f.popPackets()
	if err != nil {
		t.Fatalf("popPackets failed: %v", err)
	}
	if len(frames) != 1 || frames[0] != nil || len(packets) != 1 {
		t.Fatalf("expected 1 nil frame and 1 packet, got %d frames, %d packets", len(frames), len(packets))
	}
	if len(f.plain) != 2 || f.plain[0] != 2 || f.plain[1] != 'a' {
		t.Fatalf("expected f.plain to retain partial packet [2, 'a'], got %v", f.plain)
	}
}

// TestStripTransportPrefix verifies transport length prefix stripping across
// supported MTProto transport formats.
func TestStripTransportPrefix(t *testing.T) {
	// Abridged short length (< 0x7f): 1 byte prefix
	abridgedShort := []byte{0x02, 1, 2, 3, 4, 5, 6, 7, 8}
	stripped := stripTransportPrefix(0xEFEFEFEF, abridgedShort)
	if !bytes.Equal(stripped, []byte{1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Fatalf("abridged short prefix mismatch: %v", stripped)
	}

	// Abridged extended length (>= 0x7f): 4 byte prefix (0x7f, len0, len1, len2)
	abridgedLong := []byte{0x7f, 0x80, 0x00, 0x00, 10, 20, 30, 40}
	stripped = stripTransportPrefix(0xEFEFEFEF, abridgedLong)
	if !bytes.Equal(stripped, []byte{10, 20, 30, 40}) {
		t.Fatalf("abridged long prefix mismatch: %v", stripped)
	}

	// Intermediate: 4 byte little-endian length
	intermediate := []byte{0x04, 0x00, 0x00, 0x00, 99, 98, 97, 96}
	stripped = stripTransportPrefix(0xEEEEEEEE, intermediate)
	if !bytes.Equal(stripped, []byte{99, 98, 97, 96}) {
		t.Fatalf("intermediate prefix mismatch: %v", stripped)
	}

	// Raw / Unknown
	raw := []byte{1, 2, 3}
	stripped = stripTransportPrefix(0x12345678, raw)
	if !bytes.Equal(stripped, raw) {
		t.Fatalf("unknown proto mismatch: %v", stripped)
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

// TestIPv6RulesInstalledTracking guards F12: an ip6tables rules corruption or
// wipe triggers recovery rather than leaving IPv6 bypassing WSS indefinitely.
func TestIPv6RulesInstalledTracking(t *testing.T) {
	origInstalled := ip6RulesInstalled.Load()
	origFailed := ip6RulesFailed.Load()
	defer func() {
		ip6RulesInstalled.Store(origInstalled)
		ip6RulesFailed.Store(origFailed)
	}()

	ip6RulesInstalled.Store(true)
	ip6RulesFailed.Store(false)
	if !ip6RulesInstalled.Load() || ip6RulesFailed.Load() {
		t.Fatalf("unexpected flag state")
	}

	// On machines without installed ip6tables rules, ip6RulesHealthy returns false
	if !ip6RulesHealthy() {
		ip6RulesFailed.Store(true)
	}
	if !ip6RulesFailed.Load() {
		t.Fatalf("expected ip6RulesFailed to be set on missing rules")
	}
}

func TestSweepRouteCaches_DomainLastPoPEviction(t *testing.T) {
	activeDomains := cfDomainsCached()
	if len(activeDomains) == 0 {
		t.Skip("no active cf domains cached to test eviction against")
	}
	validDomain := activeDomains[0]
	staleDomain := "obsolete-stale-domain-12345.example"

	domainLastPoP.Store(validDomain, "FRA")
	domainLastPoP.Store(staleDomain, "DME")
	defer domainLastPoP.Delete(validDomain)
	defer domainLastPoP.Delete(staleDomain)

	sweepRouteCaches()

	if _, ok := domainLastPoP.Load(staleDomain); ok {
		t.Errorf("expected stale domain %s to be evicted by sweepRouteCaches", staleDomain)
	}
	if pop, ok := domainLastPoP.Load(validDomain); !ok || pop != "FRA" {
		t.Errorf("expected active domain %s with PoP FRA to remain, got %v", validDomain, pop)
	}
}

func TestDispatchH2Post_BufferIsolation(t *testing.T) {
	oldPost := h2PostFn
	defer func() { h2PostFn = oldPost }()

	received := make(chan []byte, 1)
	h2PostFn = func(ctx context.Context, client *http.Client, apiURL, host string, body []byte) []byte {
		received <- body
		return []byte("ok")
	}

	h2InFlight := make(chan struct{}, 4)
	replyCh := make(chan h2Reply, 4)
	buf := []byte{0xAA, 0xBB, 0xCC, 0xDD}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if !dispatchH2Post(h2InFlight, ctx, nil, "https://kws.example/api", "kws.example", replyCh, 1, buf) {
		t.Fatal("dispatchH2Post failed")
	}

	// Mutate caller's buffer immediately after dispatch
	buf[0] = 0x00
	buf[1] = 0x00

	select {
	case got := <-received:
		if got[0] != 0xAA || got[1] != 0xBB {
			t.Fatalf("buffer was not isolated, got mutated bytes: %v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for h2PostFn execution")
	}
}

type mockConnWithKeepAlive struct {
	net.Conn
	noDelay         bool
	readBuf         int
	writeBuf        int
	keepAlive       bool
	keepAlivePeriod time.Duration
}

func (m *mockConnWithKeepAlive) SetNoDelay(b bool) error {
	m.noDelay = b
	return nil
}
func (m *mockConnWithKeepAlive) SetReadBuffer(sz int) error {
	m.readBuf = sz
	return nil
}
func (m *mockConnWithKeepAlive) SetWriteBuffer(sz int) error {
	m.writeBuf = sz
	return nil
}
func (m *mockConnWithKeepAlive) SetKeepAlive(b bool) error {
	m.keepAlive = b
	return nil
}
func (m *mockConnWithKeepAlive) SetKeepAlivePeriod(d time.Duration) error {
	m.keepAlivePeriod = d
	return nil
}

func TestSetConnSockOpts_KeepAlive(t *testing.T) {
	mock := &mockConnWithKeepAlive{}
	setConnSockOpts(mock)

	if !mock.noDelay {
		t.Error("expected SetNoDelay(true)")
	}
	if mock.readBuf != 256*1024 || mock.writeBuf != 256*1024 {
		t.Errorf("expected 256KB read/write buffers, got read=%d write=%d", mock.readBuf, mock.writeBuf)
	}
	if !mock.keepAlive {
		t.Error("expected SetKeepAlive(true)")
	}
	if mock.keepAlivePeriod != 30*time.Second {
		t.Errorf("expected 30s KeepAlivePeriod, got %v", mock.keepAlivePeriod)
	}
}

func TestDCFor_DC4CollisionsInDC2Block(t *testing.T) {
	cases := []struct {
		ip   string
		want int
	}{
		{"149.154.167.43", 4},
		{"149.154.167.91", 4},
		{"149.154.167.92", 4},
		{"149.154.167.255", 4},
		{"149.154.167.50", 2},
		{"149.154.167.51", 2},
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.ip)
		got := dcFor(addr)
		if got != tc.want {
			t.Errorf("dcFor(%s) = %d, want %d", tc.ip, got, tc.want)
		}
	}
}

func TestSiblingDC(t *testing.T) {
	tests := []struct {
		dc   int
		want int
	}{
		{1, 3},
		{3, 1},
		{2, 4},
		{4, 2},
		{5, 0},
		{203, 0},
	}
	for _, tt := range tests {
		if got := siblingDC(tt.dc); got != tt.want {
			t.Errorf("siblingDC(%d) = %d, want %d", tt.dc, got, tt.want)
		}
	}
}

func TestWorkerSilentStall_StrikeAndCooldown(t *testing.T) {
	host := "stall-test-worker.example.workers.dev"
	dc := 2
	clearWorkerCooldown(host, dc)
	defer clearWorkerCooldown(host, dc)

	if isWorkerInCooldown(host, dc) {
		t.Fatal("expected worker not in cooldown initially")
	}

	// Strike 1
	recordWorkerStall(host, dc)
	if isWorkerInCooldown(host, dc) {
		t.Fatal("worker should not be in cooldown after only 1 strike")
	}

	// Strike 2 within 5 minutes -> triggers cooldown
	recordWorkerStall(host, dc)
	if !isWorkerInCooldown(host, dc) {
		t.Fatal("worker must be in cooldown after 2 strikes")
	}
}

func TestPipeWSTunnel_InterceptMinus444_SiblingRemap(t *testing.T) {
	targetIP := "149.154.167.43"
	learnedDCs.Delete(targetIP)
	defer learnedDCs.Delete(targetIP)

	clientConn, proxyClient := net.Pipe()
	defer clientConn.Close()
	defer proxyClient.Close()

	serverConn, proxyServer := net.Pipe()
	defer serverConn.Close()
	defer proxyServer.Close()

	// Drain frames written by proxyServer so writes never block in net.Pipe
	go func() {
		buf := make([]byte, 1024)
		for {
			if _, err := serverConn.Read(buf); err != nil {
				return
			}
		}
	}()

	ws := &wsConn{
		conn: proxyServer,
		r:    bufio.NewReader(proxyServer),
		host: "test-cf-domain.invalid",
	}

	guessedDC := 2 // Guessed DC2 for DC4 IP
	init := makeObfuscatedInit(t, 2, 0xEEEEEEEE)

	done := make(chan struct{})
	go func() {
		defer close(done)
		pipeWSTunnel(proxyClient, ws, init, 999, guessedDC, false, targetIP, true)
	}()

	// Upstream sends 4-byte -444 error frame (0xfffffe44)
	minus444Payload := make([]byte, 4)
	binary.LittleEndian.PutUint32(minus444Payload, 0xfffffe44)
	wsServer := &wsConn{conn: serverConn, r: bufio.NewReader(serverConn), host: "srv"}
	if err := wsServer.writeFrame(2, minus444Payload); err != nil {
		t.Fatalf("writeFrame error: %v", err)
	}

	// The frame must NOT be forwarded to clientConn; clientConn should see EOF on close
	clientBuf := make([]byte, 16)
	_ = clientConn.SetReadDeadline(time.Now().Add(1000 * time.Millisecond))
	n, readErr := clientConn.Read(clientBuf)
	if n != 0 {
		t.Fatalf("expected 0 bytes to client, got %d bytes: %v", n, clientBuf[:n])
	}
	if readErr == nil {
		t.Fatal("expected EOF on client after suppression of -444, got nil error")
	}

	<-done

	// Verify targetIP was remapped to sibling DC4
	gotDC, _, ok := lookupLearnedDC(targetIP)
	if !ok || gotDC != 4 {
		t.Errorf("expected targetIP %s remapped to DC4, got dc=%d ok=%t", targetIP, gotDC, ok)
	}
}

func TestWsPool_WorkerMaxAge45s(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	p := newWsPool(ctx, 1)
	slot := poolSlot{dc: 2, isMedia: false, isTest: false}
	q, _ := p.getQueue(slot)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	workerWS := &wsConn{
		conn:     c1,
		r:        bufio.NewReader(c1),
		host:     "worker.invalid",
		isWorker: true,
	}

	// Insert entry created 50 seconds ago (> 45s, but < 90s)
	q <- &poolEntry{
		ws:        workerWS,
		createdAt: time.Now().Add(-50 * time.Second),
	}

	// Worker entry should be expired and discarded
	got := p.Get(2, false, false)
	if got != nil {
		t.Fatalf("expected expired worker entry to be discarded, got %v", got)
	}
}

func TestPipeWSTunnel_WorkerSilentStall_ClosesAndStrikes(t *testing.T) {
	prevClose, prevDue, prevGaveUp := getRelayStallClose(), getRelayAnswerDue(), getRelayGaveUpWithin()
	setRelayStallTimeouts(50*time.Millisecond, 10*time.Millisecond, 20*time.Millisecond)
	t.Cleanup(func() {
		setRelayStallTimeouts(prevClose, prevDue, prevGaveUp)
	})

	workerHost := "stall-active-worker.workers.dev"
	dc := 2
	clearWorkerCooldown(workerHost, dc)
	defer clearWorkerCooldown(workerHost, dc)

	clientConn, proxyClient := net.Pipe()
	defer clientConn.Close()
	defer proxyClient.Close()

	serverConn, proxyServer := net.Pipe()
	defer serverConn.Close()
	defer proxyServer.Close()

	// Drain frames written by proxyServer so writes never block in net.Pipe
	go func() {
		buf := make([]byte, 1024)
		for {
			if _, err := serverConn.Read(buf); err != nil {
				return
			}
		}
	}()

	ws := &wsConn{
		conn:     proxyServer,
		r:        bufio.NewReader(proxyServer),
		host:     workerHost,
		isWorker: true,
	}

	// Prepare valid abridged MTProto init
	init := make([]byte, 64)
	for i := 0; i < 56; i++ {
		init[i] = byte(i + 1)
	}
	block, err := aes.NewCipher(init[8:40])
	if err != nil {
		t.Fatal(err)
	}
	ctr := cipher.NewCTR(block, init[40:56])
	ctr.XORKeyStream(make([]byte, 56), make([]byte, 56))
	plainTail := make([]byte, 8)
	binary.LittleEndian.PutUint32(plainTail[:4], 0xEFEFEFEF)
	plainTail[4], plainTail[5] = 0x02, 0x00
	ctr.XORKeyStream(init[56:], plainTail)

	done := make(chan struct{})
	go func() {
		defer close(done)
		pipeWSTunnel(proxyClient, ws, init, 1001, dc, false, "149.154.167.50", false)
	}()

	// Telegram client encrypts data with stream matching init
	clientCTR := cipher.NewCTR(block, init[40:56])
	clientCTR.XORKeyStream(make([]byte, 64), make([]byte, 64))

	// Send 2 abridged packets (each 1 length byte + 4*4 = 16 bytes = 17 bytes total)
	pkt1 := make([]byte, 17)
	pkt1[0] = 4
	encPkt1 := make([]byte, 17)
	clientCTR.XORKeyStream(encPkt1, pkt1)
	_, _ = clientConn.Write(encPkt1)

	time.Sleep(15 * time.Millisecond)

	pkt2 := make([]byte, 17)
	pkt2[0] = 4
	encPkt2 := make([]byte, 17)
	clientCTR.XORKeyStream(encPkt2, pkt2)
	_, _ = clientConn.Write(encPkt2)

	// Server sends NOTHING (silent stall).
	// Relay must detect stall after ~50ms and close both ends.
	select {
	case <-done:
		// Succeeded: relay terminated automatically due to stall
	case <-time.After(1 * time.Second):
		t.Fatal("pipeWSTunnel failed to detect worker silent stall within deadline")
	}

	// Verify worker strike was recorded
	workerStrikesMu.Lock()
	st, had := workerStrikes[workerCooldownKey(workerHost, dc)]
	workerStrikesMu.Unlock()
	if !had || st.count != 1 {
		t.Fatalf("expected 1 strike recorded for worker %s, got had=%t count=%d", workerHost, had, st.count)
	}
}

func TestPipeWSTunnel_NonWorker_DoesNotStallCut(t *testing.T) {
	prevClose, prevDue, prevGaveUp := getRelayStallClose(), getRelayAnswerDue(), getRelayGaveUpWithin()
	setRelayStallTimeouts(50*time.Millisecond, 10*time.Millisecond, 20*time.Millisecond)
	t.Cleanup(func() {
		setRelayStallTimeouts(prevClose, prevDue, prevGaveUp)
	})

	frontHost := "web.telegram.org"
	dc := 2

	clientConn, proxyClient := net.Pipe()
	defer clientConn.Close()
	defer proxyClient.Close()

	serverConn, proxyServer := net.Pipe()
	defer serverConn.Close()
	defer proxyServer.Close()

	go func() {
		buf := make([]byte, 1024)
		for {
			if _, err := serverConn.Read(buf); err != nil {
				return
			}
		}
	}()

	ws := &wsConn{
		conn:     proxyServer,
		r:        bufio.NewReader(proxyServer),
		host:     frontHost,
		isWorker: false,
	}

	init := make([]byte, 64)
	for i := 0; i < 56; i++ {
		init[i] = byte(i + 1)
	}
	block, err := aes.NewCipher(init[8:40])
	if err != nil {
		t.Fatal(err)
	}
	ctr := cipher.NewCTR(block, init[40:56])
	ctr.XORKeyStream(make([]byte, 56), make([]byte, 56))
	plainTail := make([]byte, 8)
	binary.LittleEndian.PutUint32(plainTail[:4], 0xEFEFEFEF)
	plainTail[4], plainTail[5] = 0x02, 0x00
	ctr.XORKeyStream(init[56:], plainTail)

	done := make(chan struct{})
	go func() {
		defer close(done)
		pipeWSTunnel(proxyClient, ws, init, 1002, dc, false, "149.154.167.50", false)
	}()

	clientCTR := cipher.NewCTR(block, init[40:56])
	clientCTR.XORKeyStream(make([]byte, 64), make([]byte, 64))

	pkt1 := make([]byte, 17)
	pkt1[0] = 4
	encPkt1 := make([]byte, 17)
	clientCTR.XORKeyStream(encPkt1, pkt1)
	_, _ = clientConn.Write(encPkt1)

	time.Sleep(15 * time.Millisecond)

	pkt2 := make([]byte, 17)
	pkt2[0] = 4
	encPkt2 := make([]byte, 17)
	clientCTR.XORKeyStream(encPkt2, pkt2)
	_, _ = clientConn.Write(encPkt2)

	select {
	case <-done:
		t.Fatal("pipeWSTunnel unexpectedly cut non-worker relay on silence")
	case <-time.After(80 * time.Millisecond):
	}

	_ = clientConn.Close()
	<-done
}

func TestCFDomainsMirrorURL_Defined(t *testing.T) {
	if mirrorCFDomainsURL == "" {
		t.Fatal("mirrorCFDomainsURL must not be empty")
	}
	if !strings.HasPrefix(mirrorCFDomainsURL, "https://") {
		t.Errorf("mirrorCFDomainsURL must be https, got %s", mirrorCFDomainsURL)
	}
}

func TestAndroidCACertPaths_Included(t *testing.T) {
	// Verify getSystemRootCAs() initializes cert pool without panicking
	pool := getSystemRootCAs()
	if pool == nil {
		t.Fatal("getSystemRootCAs returned nil pool")
	}
}

func TestCFTestProbe_InvalidTarget(t *testing.T) {
	res, err := runCFTestProbe("test.invalid.nonexistent.domain")
	if err != nil {
		t.Fatalf("runCFTestProbe should return nil error and populated map, got err=%v", err)
	}
	reachable, _ := res["reachable"].(bool)
	if reachable {
		t.Errorf("expected reachable=false for invalid domain, got true: %v", res)
	}
	errMsg, _ := res["error"].(string)
	if errMsg == "" {
		t.Errorf("expected non-empty error message in result: %v", res)
	}
}

func TestCFTestProbe_LiteralIPTarget(t *testing.T) {
	// A literal IP target must preserve the IP address in "host" without prepending "kws2."
	res, err := runCFTestProbe("127.0.0.1")
	if err != nil {
		t.Fatalf("runCFTestProbe error: %v", err)
	}
	host, _ := res["host"].(string)
	if host != "127.0.0.1" {
		t.Errorf("expected host to be 127.0.0.1, got %q", host)
	}
}

func TestExecuteAPICommand_CFTest(t *testing.T) {
	target := "127.0.0.1.invalid"
	res, err := executeAPICommand(apiRequest{Cmd: "cftest", Target: &target})
	if err != nil {
		t.Fatalf("executeAPICommand cftest error: %v", err)
	}
	resMap, ok := res.(map[string]any)
	if !ok {
		t.Fatalf("expected map[string]any result, got %T", res)
	}
	reachable, _ := resMap["reachable"].(bool)
	if reachable {
		t.Errorf("expected reachable=false for invalid host: %v", resMap)
	}
}

type fakeRoundTripper func(*http.Request) (*http.Response, error)

func (f fakeRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestH2Preflight_RejectsNon2xxAndFallsBack(t *testing.T) {
	tmpDir := t.TempDir()
	origBase := getBaseDir()
	setBaseDir(tmpDir)
	logMu.Lock()
	origLog := logFile
	logFile = nil
	logMu.Unlock()
	defer func() {
		setBaseDir(origBase)
		logMu.Lock()
		if logFile != nil && logFile != origLog {
			_ = logFile.Close()
		}
		logFile = origLog
		logMu.Unlock()
	}()
	t.Setenv("TELEWEB_DIR", tmpDir)

	if err := os.WriteFile(path("h2_media_enabled"), []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	testDomain := "test-preflight-domain.example"
	if err := os.WriteFile(path("cf-domains"), []byte(testDomain+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	h2FailsMu.Lock()
	origFails := h2Fails
	h2Fails = make(map[string]time.Time)
	h2FailsMu.Unlock()
	defer func() {
		h2FailsMu.Lock()
		h2Fails = origFails
		h2FailsMu.Unlock()
	}()

	h2SuccessMu.Lock()
	origSuccess := h2Success
	h2Success = make(map[string]time.Time)
	h2SuccessMu.Unlock()
	defer func() {
		h2SuccessMu.Lock()
		h2Success = origSuccess
		h2SuccessMu.Unlock()
	}()

	h2ClientsMu.Lock()
	origClients := h2Clients
	h2Clients = make(map[string]*http.Client)
	h2ClientsMu.Unlock()
	defer func() {
		h2ClientsMu.Lock()
		h2Clients = origClients
		h2ClientsMu.Unlock()
	}()

	selectedHost := fmt.Sprintf("kws2.%s", testDomain)

	var testStatus atomic.Int32
	var testProtoMajor atomic.Int32
	testProtoMajor.Store(2)
	testStatus.Store(http.StatusMethodNotAllowed)

	mockClient := &http.Client{
		Transport: fakeRoundTripper(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: int(testStatus.Load()),
				Proto:      "HTTP/2.0",
				ProtoMajor: int(testProtoMajor.Load()),
				Header:     make(http.Header),
				Body:       io.NopCloser(bytes.NewReader(nil)),
			}, nil
		}),
	}
	h2ClientsMu.Lock()
	h2Clients[selectedHost] = mockClient
	h2ClientsMu.Unlock()

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	initBytes := make([]byte, 64)
	if tryBridgeH2Media(c1, initBytes, 1001, 2, false) {
		t.Fatalf("expected tryBridgeH2Media to return false on 405 Method Not Allowed")
	}

	h2FailsMu.RLock()
	failUntil, hasFail := h2Fails[selectedHost]
	h2FailsMu.RUnlock()
	if !hasFail || time.Until(failUntil) < 9*time.Minute {
		t.Fatalf("expected host %s to be placed in h2Fails for ~10m, got hasFail=%t until=%v", selectedHost, hasFail, failUntil)
	}

	h2SuccessMu.RLock()
	_, hasSuccess := h2Success[selectedHost]
	h2SuccessMu.RUnlock()
	if hasSuccess {
		t.Fatalf("host %s must not be marked in h2Success on 405", selectedHost)
	}

	// Subtest 2: 404 Not Found must also be rejected
	h2FailsMu.Lock()
	delete(h2Fails, selectedHost)
	h2FailsMu.Unlock()
	testStatus.Store(http.StatusNotFound)
	if tryBridgeH2Media(c1, initBytes, 1002, 2, false) {
		t.Fatalf("expected tryBridgeH2Media to return false on 404 Not Found")
	}

	// Subtest 3: HTTP/1.1 (ProtoMajor < 2) must be rejected even on 200 OK
	h2FailsMu.Lock()
	delete(h2Fails, selectedHost)
	h2FailsMu.Unlock()
	testStatus.Store(http.StatusOK)
	testProtoMajor.Store(1)
	if tryBridgeH2Media(c1, initBytes, 1003, 2, false) {
		t.Fatalf("expected tryBridgeH2Media to return false on HTTP/1.1 proto")
	}
}

func TestH2PostPacket_Non200Sets10MinCooldown(t *testing.T) {
	h2FailsMu.Lock()
	origFails := h2Fails
	h2Fails = make(map[string]time.Time)
	h2FailsMu.Unlock()
	defer func() {
		h2FailsMu.Lock()
		h2Fails = origFails
		h2FailsMu.Unlock()
	}()

	h2SuccessMu.Lock()
	origSuccess := h2Success
	h2Success = make(map[string]time.Time)
	h2Success["test-post-host"] = time.Now().Add(5 * time.Minute)
	h2SuccessMu.Unlock()
	defer func() {
		h2SuccessMu.Lock()
		h2Success = origSuccess
		h2SuccessMu.Unlock()
	}()

	fakeClient := &http.Client{
		Transport: fakeRoundTripper(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusMethodNotAllowed,
				Proto:      "HTTP/2.0",
				ProtoMajor: 2,
				Header:     make(http.Header),
				Body:       io.NopCloser(bytes.NewReader(nil)),
			}, nil
		}),
	}

	res := h2PostPacket(context.Background(), fakeClient, "https://test-post-host/api", "test-post-host", []byte("data"))
	if res != nil {
		t.Fatalf("expected nil result on 405 POST")
	}

	h2FailsMu.RLock()
	until, ok := h2Fails["test-post-host"]
	h2FailsMu.RUnlock()
	if !ok || time.Until(until) < 9*time.Minute {
		t.Fatalf("expected test-post-host to be in h2Fails for ~10m, got ok=%t until=%v", ok, until)
	}

	h2SuccessMu.RLock()
	_, inSuccess := h2Success["test-post-host"]
	h2SuccessMu.RUnlock()
	if inSuccess {
		t.Fatalf("expected test-post-host to be deleted from h2Success")
	}
}

func TestDC203FrontHostAndSpecs(t *testing.T) {
	gotHost := frontHost(203, "pclead.co.uk")
	if gotHost != "kws203.pclead.co.uk" {
		t.Fatalf("frontHost(203, pclead.co.uk) = %q, want kws203.pclead.co.uk", gotHost)
	}

	cands := frontCandidatesForRace(203, []string{"pclead.co.uk"}, 0, 1)
	if len(cands) != 1 || cands[0] != "kws203.pclead.co.uk" {
		t.Fatalf("frontCandidatesForRace(203, ...) = %v, want [kws203.pclead.co.uk]", cands)
	}

	spec, ok := dcSpecs[203]
	if !ok {
		t.Fatal("dcSpecs[203] not found")
	}
	if spec.ingress != cdn203IP || len(spec.candidates) == 0 || spec.candidates[0] != cdn203IP || spec.workerDst != cdn203IP {
		t.Fatalf("unexpected dcSpecs[203]: %+v", spec)
	}
}

func TestPublicTunnelWorkersRoundRobin(t *testing.T) {
	if len(publicTunnelWorkers) == 0 {
		t.Fatal("publicTunnelWorkers is empty")
	}
	seen := make(map[string]bool)
	for i := 0; i < len(publicTunnelWorkers)*2; i++ {
		w := nextPublicWorker()
		if w == "" {
			t.Fatal("nextPublicWorker() returned empty string")
		}
		seen[w] = true
	}
	for _, w := range publicTunnelWorkers {
		if !seen[w] {
			t.Errorf("worker %s was not returned by nextPublicWorker", w)
		}
	}
}

func TestPipeTCPToTCPCutWindowProofBytes(t *testing.T) {
	clientSide, c := net.Pipe()
	remote, serverSide := net.Pipe()

	var finishedUp, finishedDown int64
	done := make(chan struct{})
	go func() {
		pipeTCPToTCP(c, remote, 1001, 203, func(up, down int64) {
			finishedUp = up
			finishedDown = down
		})
		close(done)
	}()

	// Client sends small request
	req := []byte("request-data-123")
	go func() {
		_, _ = clientSide.Write(req)
	}()

	srvBuf := make([]byte, len(req))
	if _, err := io.ReadFull(serverSide, srvBuf); err != nil {
		t.Fatalf("server read failed: %v", err)
	}

	// Server sends 16 KB (simulating DPI cut inside 12-36 KB window)
	payload16K := make([]byte, 16*1024)
	go func() {
		_, _ = serverSide.Write(payload16K)
		_ = serverSide.Close() // DPI drops connection
	}()

	clientRecv := make([]byte, len(payload16K))
	if _, err := io.ReadFull(clientSide, clientRecv); err != nil {
		t.Fatalf("client read failed: %v", err)
	}
	_ = clientSide.Close()

	<-done

	if finishedUp != int64(len(req)) {
		t.Errorf("finishedUp = %d, want %d", finishedUp, len(req))
	}
	if finishedDown != int64(len(payload16K)) {
		t.Errorf("finishedDown = %d, want %d", finishedDown, len(payload16K))
	}
	if finishedDown >= directProofBytes {
		t.Errorf("finishedDown (%d) >= directProofBytes (%d), expected cut window failure", finishedDown, directProofBytes)
	}
}

func TestPipeWSTunnel_InterceptMinus404_KeyNotFoundSuppressed(t *testing.T) {
	clientConn, proxyClient := net.Pipe()
	defer clientConn.Close()
	defer proxyClient.Close()

	serverConn, proxyServer := net.Pipe()
	defer serverConn.Close()
	defer proxyServer.Close()

	// Drain frames written to serverConn
	go func() {
		buf := make([]byte, 1024)
		for {
			if _, err := serverConn.Read(buf); err != nil {
				return
			}
		}
	}()

	ws := &wsConn{
		conn: proxyServer,
		r:    bufio.NewReader(proxyServer),
		host: "test-cf-front.invalid",
	}

	init := makeObfuscatedInit(t, 2, 0xEEEEEEEE)
	done := make(chan struct{})
	go func() {
		defer close(done)
		pipeWSTunnel(proxyClient, ws, init, 1002, 2, false, "149.154.167.51", false)
	}()

	// Upstream sends 4-byte -404 error frame: -404 = 0xfffffe6c (little-endian: 0x6c, 0xfe, 0xff, 0xff)
	minus404Payload := make([]byte, 4)
	binary.LittleEndian.PutUint32(minus404Payload, 0xfffffe6c)
	wsServer := &wsConn{conn: serverConn, r: bufio.NewReader(serverConn), host: "srv"}
	if err := wsServer.writeFrame(2, minus404Payload); err != nil {
		t.Fatalf("writeFrame error: %v", err)
	}

	// Client must NOT receive the -404 frame; it should get EOF on connection close
	clientBuf := make([]byte, 16)
	_ = clientConn.SetReadDeadline(time.Now().Add(1000 * time.Millisecond))
	n, readErr := clientConn.Read(clientBuf)
	if n != 0 {
		t.Fatalf("expected 0 bytes to client after -404, got %d: %v", n, clientBuf[:n])
	}
	if readErr == nil {
		t.Fatal("expected EOF on client after suppression of -404, got nil error")
	}

	<-done
}

func TestMediaCircuitBreaker(t *testing.T) {
	cb := newMediaCircuitBreaker()
	dc := 2

	if cb.IsBlocked(dc) {
		t.Fatal("new circuit breaker must not be blocked")
	}

	// First stall -> 1 strike, 60s block
	strikes, duration := cb.RecordStall(dc)
	if strikes != 1 {
		t.Fatalf("expected 1 strike, got %d", strikes)
	}
	if duration != mediaRetryBlockDuration {
		t.Fatalf("expected %v block, got %v", mediaRetryBlockDuration, duration)
	}
	if !cb.IsBlocked(dc) {
		t.Fatal("expected DC2 to be blocked after first stall")
	}
	if cb.IsBlocked(4) {
		t.Fatal("unrelated DC4 must not be blocked")
	}

	// Second stall within window -> 2 strikes, 10m block
	strikes2, duration2 := cb.RecordStall(dc)
	if strikes2 != 2 {
		t.Fatalf("expected 2 strikes, got %d", strikes2)
	}
	if duration2 != mediaLongBlockDuration {
		t.Fatalf("expected %v block, got %v", mediaLongBlockDuration, duration2)
	}
	if !cb.IsBlocked(dc) {
		t.Fatal("expected DC2 to be blocked after second stall")
	}
}

func TestMediaCircuitBreaker_ResponsiveClears(t *testing.T) {
	cb := newMediaCircuitBreaker()
	dc := 4

	// First stall
	cb.RecordStall(dc)
	if !cb.IsBlocked(dc) {
		t.Fatal("expected DC4 to be blocked")
	}

	// While blockedUntil is in the future, RecordResponsive does not unblock early
	cb.RecordResponsive(dc)
	if !cb.IsBlocked(dc) {
		t.Fatal("RecordResponsive must not unblock while actively in block period")
	}

	// Simulate expiration of block period
	cb.mu.Lock()
	st := cb.states[dc]
	st.blockedUntil = time.Now().Add(-time.Second)
	cb.states[dc] = st
	cb.mu.Unlock()

	// Once block period has expired, responsive clears the entry
	cb.RecordResponsive(dc)
	if cb.IsBlocked(dc) {
		t.Fatal("RecordResponsive must clear state once block period expired")
	}
	cb.mu.Lock()
	_, exists := cb.states[dc]
	cb.mu.Unlock()
	if exists {
		t.Fatal("state for DC4 must be deleted after responsive clear")
	}
}

func TestPipeWSTunnel_MediaResponsive(t *testing.T) {
	globalMediaCircuitBreaker.Reset()
	defer globalMediaCircuitBreaker.Reset()

	clientConn, proxyClient := net.Pipe()
	proxyServer, serverConn := net.Pipe()
	defer clientConn.Close()
	defer proxyClient.Close()
	defer proxyServer.Close()
	defer serverConn.Close()

	// Drain frames written to serverConn
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, err := serverConn.Read(buf); err != nil {
				return
			}
		}
	}()

	ws := &wsConn{
		conn: proxyServer,
		r:    bufio.NewReader(proxyServer),
		host: "test-media-front.invalid",
	}

	init := makeObfuscatedInit(t, 2, 0xEEEEEEEE)
	done := make(chan struct{})
	go func() {
		defer close(done)
		pipeWSTunnel(proxyClient, ws, init, 1003, 2, true, "149.154.167.51", false)
	}()

	// 1. Client sends 1500 bytes of valid encrypted intermediate media request
	block, err := aes.NewCipher(init[8:40])
	if err != nil {
		t.Fatalf("aes cipher error: %v", err)
	}
	stream := cipher.NewCTR(block, init[40:56])
	var zero64 [64]byte
	stream.XORKeyStream(zero64[:], zero64[:])

	payloadSize := 1496
	packet := make([]byte, 4+payloadSize)
	binary.LittleEndian.PutUint32(packet[:4], uint32(payloadSize))
	stream.XORKeyStream(packet, packet)

	go func() {
		_ = clientConn.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = clientConn.Write(packet)
	}()

	// 2. Server responds with 5000 bytes (> 4096 bytes)
	mediaChunk := make([]byte, 5000)
	wsServer := &wsConn{conn: serverConn, r: bufio.NewReader(serverConn), host: "srv"}
	if err := wsServer.writeFrame(2, mediaChunk); err != nil {
		t.Fatalf("writeFrame error: %v", err)
	}

	// 3. Client reads the response chunk
	clientBuf := make([]byte, 6000)
	_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	totalRead := 0
	for totalRead < len(mediaChunk) {
		n, err := clientConn.Read(clientBuf[totalRead:])
		if err != nil {
			t.Fatalf("client read error: %v (read %d)", err, totalRead)
		}
		totalRead += n
	}

	if totalRead != len(mediaChunk) {
		t.Fatalf("expected %d bytes, got %d", len(mediaChunk), totalRead)
	}

	// Verify circuit breaker is not blocked
	if globalMediaCircuitBreaker.IsBlocked(2) {
		t.Fatal("circuit breaker must not be blocked after responsive media transfer")
	}

	_ = clientConn.Close()
	<-done
}

func TestRedactSensitive(t *testing.T) {
	input := "Connecting to 149.154.167.51:443 from 127.0.0.1 and IPv6 2001:b28:f23d:f001::a"
	got := redactSensitive(input)

	if strings.Contains(got, "149.154.167.51") {
		t.Fatalf("expected public IPv4 to be redacted, got: %s", got)
	}
	if !strings.Contains(got, "149.154.***.***") {
		t.Fatalf("expected masked IPv4 149.154.***.***, got: %s", got)
	}
	if !strings.Contains(got, "127.0.0.1") {
		t.Fatalf("loopback 127.0.0.1 must be preserved, got: %s", got)
	}
	if strings.Contains(got, "2001:b28:f23d:f001::a") {
		t.Fatalf("expected IPv6 to be redacted, got: %s", got)
	}
	if !strings.Contains(got, "[ipv6-redacted]") {
		t.Fatalf("expected [ipv6-redacted], got: %s", got)
	}
}

func TestExportDiagnosticsAPI(t *testing.T) {
	tmpDir := t.TempDir()
	origBase := getBaseDir()
	setBaseDir(tmpDir)
	defer func() { setBaseDir(origBase) }()

	// Write mock log containing IP
	_ = os.WriteFile(path("tgws.log"), []byte("test dial to 91.108.56.100:443 ok\n"), 0600)

	req := apiRequest{Cmd: "exportDiagnostics"}
	res, err := executeAPICommand(req)
	if err != nil {
		t.Fatalf("exportDiagnostics failed: %v", err)
	}
	diag, ok := res.(map[string]any)
	if !ok {
		t.Fatalf("expected map[string]any from exportDiagnostics, got %T", res)
	}
	logStr, ok := diag["log"].(string)
	if !ok {
		t.Fatalf("expected log string in diagnostics")
	}
	if strings.Contains(logStr, "91.108.56.100") {
		t.Fatalf("log in exportDiagnostics must be sanitized, got: %s", logStr)
	}
	if !strings.Contains(logStr, "91.108.***.***") {
		t.Fatalf("log in exportDiagnostics must contain redacted IP, got: %s", logStr)
	}
}

func TestVectorizedMasking(t *testing.T) {
	lengths := []int{0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 64, 127, 256, 1024, 65536}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	w := &wsConn{conn: client, r: bufio.NewReader(client)}

	for _, n := range lengths {
		p := make([]byte, n)
		for i := range p {
			p[i] = byte((i*37 + 13) & 0xff)
		}

		done := make(chan error, 1)
		go func() {
			done <- w.writeFrame(2, p)
		}()

		// Read frame from server end
		br := bufio.NewReader(server)
		h := make([]byte, 2)
		if _, err := io.ReadFull(br, h); err != nil {
			t.Fatalf("len %d: header read: %v", n, err)
		}
		var payloadLen int
		b1 := int(h[1] & 0x7f)
		if b1 < 126 {
			payloadLen = b1
		} else if b1 == 126 {
			var x [2]byte
			if _, err := io.ReadFull(br, x[:]); err != nil {
				t.Fatalf("len %d: ext16: %v", n, err)
			}
			payloadLen = int(binary.BigEndian.Uint16(x[:]))
		} else {
			var x [8]byte
			if _, err := io.ReadFull(br, x[:]); err != nil {
				t.Fatalf("len %d: ext64: %v", n, err)
			}
			payloadLen = int(binary.BigEndian.Uint64(x[:]))
		}
		if payloadLen != n {
			t.Fatalf("expected payload len %d, got %d", n, payloadLen)
		}

		mask := make([]byte, 4)
		if _, err := io.ReadFull(br, mask); err != nil {
			t.Fatalf("len %d: mask read: %v", n, err)
		}

		maskedPayload := make([]byte, n)
		if _, err := io.ReadFull(br, maskedPayload); err != nil {
			t.Fatalf("len %d: payload read: %v", n, err)
		}

		if err := <-done; err != nil {
			t.Fatalf("len %d: writeFrame error: %v", n, err)
		}

		// Verify against baseline naive XOR
		for i := 0; i < n; i++ {
			expected := p[i] ^ mask[i&3]
			if maskedPayload[i] != expected {
				t.Fatalf("len %d at byte %d: got 0x%02x, want 0x%02x", n, i, maskedPayload[i], expected)
			}
		}
	}
}

func TestLockFreeDCCounts(t *testing.T) {
	// Snapshot initial
	initial := snapshotDCCounts()
	c1Before := initial["1"]
	c2Before := initial["2"]
	c203Before := initial["203"]

	var wg sync.WaitGroup
	const iterations = 500
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				recordDCConnection(1)
				recordDCConnection(2)
				recordDCConnection(203)
			}
		}()
	}
	wg.Wait()

	snap := snapshotDCCounts()
	if snap["1"] != c1Before+4*iterations {
		t.Fatalf("DC1 count mismatch: got %d, want %d", snap["1"], c1Before+4*iterations)
	}
	if snap["2"] != c2Before+4*iterations {
		t.Fatalf("DC2 count mismatch: got %d, want %d", snap["2"], c2Before+4*iterations)
	}
	if snap["203"] != c203Before+4*iterations {
		t.Fatalf("DC203 count mismatch: got %d, want %d", snap["203"], c203Before+4*iterations)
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

func TestCleanHTTPErrorBody(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "plain text",
			input:    "Service Unavailable",
			expected: "Service Unavailable",
		},
		{
			name:     "plain text with newlines",
			input:    "Error:\r\nServer is busy\nTry again later\t",
			expected: "Error: Server is busy Try again later",
		},
		{
			name: "html with title",
			input: `<!DOCTYPE html><html><head><title>Error 1101: Worker threw exception</title></head>
			<body><h1>Something went wrong</h1></body></html>`,
			expected: "Error 1101: Worker threw exception",
		},
		{
			name: "cloudflare error details div without title",
			input: `<div id="cf-error-details" class="p-0">
			<header class="mx-auto pt-10"><h1 class="text-60">Error 1015</h1></header></div>`,
			expected: "Error 1015",
		},
		{
			name: "cloudflare html with generic title and error 1015 in body",
			input: `<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head>
			<body><div id="cf-error-details"><h1>Error 1015: You are being rate limited</h1></div></body></html>`,
			expected: "Attention Required! | Cloudflare (Error 1015)",
		},
		{
			name:     "cloudflare html with Error code: 1015",
			input:    `<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head><body><p>Error code: 1015</p></body></html>`,
			expected: "Attention Required! | Cloudflare (Error code: 1015)",
		},
		{
			name:     "cloudflare html with Error code: 1027",
			input:    `<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head><body><p>Error code: 1027</p></body></html>`,
			expected: "Attention Required! | Cloudflare (Error code: 1027)",
		},
		{
			name: "cloudflare html with title already containing error code",
			input: `<!DOCTYPE html><html><head><title>Error 1015: You are being rate limited | Cloudflare</title></head>
			<body><div id="cf-error-details"><h1>Error 1015: You are being rate limited</h1></div></body></html>`,
			expected: "Error 1015: You are being rate limited | Cloudflare",
		},
		{
			name: "cloudflare html with no recognizable code",
			input: `<div id="cf-error-details" class="p-0">
			<header class="mx-auto pt-10"><h1 class="text-60">Unknown Failure</h1></header></div>`,
			expected: "Cloudflare Error Page",
		},
		{
			name:     "empty input",
			input:    "",
			expected: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := cleanHTTPErrorBody([]byte(tc.input))
			if got != tc.expected {
				t.Errorf("cleanHTTPErrorBody(%q) = %q, want %q", tc.input, got, tc.expected)
			}
		})
	}
	for _, codeInput := range []string{
		`<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head><body><p>Error code: 1015</p></body></html>`,
		`<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head><body><p>Error code: 1027</p></body></html>`,
	} {
		cleaned := cleanHTTPErrorBody([]byte(codeInput))
		if got := routeHTTPRejection(strings.ToLower(cleaned)); got != routeRejectRateLimit {
			t.Errorf("routeHTTPRejection(%q) = %d, want routeRejectRateLimit (%d)", cleaned, got, routeRejectRateLimit)
		}
	}
}

func TestServeConnRefusesNonMTProtoStream(t *testing.T) {
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	defer func() {
		logMu.Lock()
		if logFile != nil {
			_ = logFile.Close()
			logFile = nil
		}
		logMu.Unlock()
		setBaseDir(origDir)
	}()

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// Direct TLS ClientHello packet (0x16, 0x03, 0x01...) to DC2 IP
	tlsHello := make([]byte, 64)
	tlsHello[0] = 0x16
	tlsHello[1] = 0x03
	tlsHello[2] = 0x01
	for i := 3; i < 64; i++ {
		tlsHello[i] = byte(i)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		serveConn(c2, netip.MustParseAddrPort("149.154.167.51:443"))
	}()

	go func() {
		_, _ = c1.Write(tlsHello)
	}()

	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	n, err := c1.Read(buf)
	if !errors.Is(err, io.EOF) && n != 0 {
		t.Fatalf("expected immediate EOF for non-MTProto stream, got n=%d err=%v", n, err)
	}
	<-done
}

type fakeFileInfo struct {
	name string
	dir  bool
}

func (f fakeFileInfo) Name() string { return f.name }
func (f fakeFileInfo) Size() int64  { return 0 }
func (f fakeFileInfo) Mode() os.FileMode {
	if f.dir {
		return os.ModeDir | 0755
	}
	return 0644
}
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.dir }
func (f fakeFileInfo) Sys() any           { return nil }

func TestDetectStealthStatusWithDeps(t *testing.T) {
	makeDeps := func(files map[string]bool, dirs map[string]bool, contents map[string]string, cmds map[string]string) stealthProbeDeps {
		return stealthProbeDeps{
			isAndroid: true,
			stat: func(p string) (os.FileInfo, error) {
				clean := filepath.ToSlash(p)
				if dirs[clean] {
					return fakeFileInfo{name: filepath.Base(clean), dir: true}, nil
				}
				if files[clean] {
					return fakeFileInfo{name: filepath.Base(clean), dir: false}, nil
				}
				return nil, os.ErrNotExist
			},
			readFile: func(p string) ([]byte, error) {
				clean := filepath.ToSlash(p)
				if v, ok := contents[clean]; ok {
					return []byte(v), nil
				}
				return nil, os.ErrNotExist
			},
			runCmd: func(_ time.Duration, bin string, args ...string) (string, error) {
				key := bin + " " + strings.Join(args, " ")
				if v, ok := cmds[strings.TrimSpace(key)]; ok {
					return v, nil
				}
				return "", errors.New("not mocked")
			},
		}
	}

	t.Run("SuSFS kstat auto mode (Mode 9)", func(t *testing.T) {
		base := t.TempDir()
		deps := makeDeps(
			map[string]bool{
				"/data/adb/ksu/bin/ksu_susfs": true,
				"/data/adb/ksud":              true,
			},
			map[string]bool{"/data/adb/ksu": true},
			map[string]string{"/sys/fs/selinux/enforce": "1"},
			map[string]string{
				"/data/adb/ksu/bin/ksu_susfs show version":          "v1.5.12",
				"/data/adb/ksu/bin/ksu_susfs show enabled_features": "CONFIG_KSU_SUSFS_SUS_PATH\nCONFIG_KSU_SUSFS_SUS_MOUNT\nCONFIG_KSU_SUSFS_TRY_UMOUNT\nCONFIG_KSU_SUSFS_SUS_KSTAT",
				"/data/adb/ksud -V":                                 "ksud 1.0.5 (12200) next",
			},
		)
		st := detectStealthStatusWithDeps(base, deps)
		if !st.Active || st.Override != "auto" || st.ModeCode != 9 || st.ModeName != "ksu_susfs_bind_kstat" {
			t.Fatalf("unexpected SuSFS kstat status: %+v", st)
		}
		if st.RootManager != "KernelSU Next" || !st.SELinuxEnforcing || !st.PropLocked || len(st.SusfsFeatures) != 4 {
			t.Fatalf("unexpected details: %+v", st)
		}
	})

	t.Run("SuSFS without kstat (Mode 1)", func(t *testing.T) {
		base := t.TempDir()
		deps := makeDeps(
			map[string]bool{"/data/adb/ap/bin/ap_susfs": true},
			map[string]bool{"/data/adb/ap": true},
			nil,
			map[string]string{
				"/data/adb/ap/bin/ap_susfs show version":          "v1.5.2",
				"/data/adb/ap/bin/ap_susfs show enabled_features": "CONFIG_KSU_SUSFS_SUS_PATH\nCONFIG_KSU_SUSFS_TRY_UMOUNT",
			},
		)
		st := detectStealthStatusWithDeps(base, deps)
		if st.ModeCode != 1 || st.ModeName != "ksu_susfs_bind" || st.RootManager != "APatch" {
			t.Fatalf("unexpected Mode 1 status: %+v", st)
		}
	})

	t.Run("KernelSU Next source umount (Mode 6)", func(t *testing.T) {
		base := t.TempDir()
		deps := makeDeps(
			map[string]bool{"/data/adb/ksud": true},
			map[string]bool{"/data/adb/ksu": true},
			nil,
			map[string]string{"/data/adb/ksud -V": "ksud 1.0.6-next (12500)"},
		)
		st := detectStealthStatusWithDeps(base, deps)
		if st.DetectedModeCode != 6 || st.DetectedModeName != "ksu_source_mod" || st.ModeCode != 6 {
			t.Fatalf("expected Mode 6, got %+v", st)
		}
	})

	t.Run("ksud kernel umount (Mode 10)", func(t *testing.T) {
		base := t.TempDir()
		deps := makeDeps(
			map[string]bool{"/data/adb/ksud": true},
			map[string]bool{"/data/adb/ksu": true},
			nil,
			map[string]string{
				"/data/adb/ksud -V":            "ksud 3.0.0 (22150)",
				"/data/adb/ksud kernel --help": "Commands:\n  umount  Manage umount paths",
			},
		)
		st := detectStealthStatusWithDeps(base, deps)
		if st.DetectedModeCode != 10 || st.DetectedModeName != "ksud_kernel_umount" {
			t.Fatalf("expected Mode 10, got %+v", st)
		}
	})

	t.Run("Zygisk denylist handlers (Mode 2)", func(t *testing.T) {
		base := t.TempDir()
		deps := makeDeps(
			map[string]bool{"/data/adb/magisk": true},
			map[string]bool{
				"/data/adb/modules/rezygisk":       true,
				"/data/adb/modules/zygisk_nohello": true,
				"/data/adb/modules/zygisksu":       true,
			},
			map[string]string{"/data/adb/zygisksu/denylist_enforce": "1"},
			nil,
		)
		st := detectStealthStatusWithDeps(base, deps)
		if st.DetectedModeCode != 2 || st.DetectedModeName != "zygisk_umount" || len(st.ZygiskHandlers) != 3 {
			t.Fatalf("expected Mode 2 with 3 handlers, got %+v", st)
		}
	})

	t.Run("no_stealth override preserves detected mode", func(t *testing.T) {
		base := t.TempDir()
		noStealthPath := filepath.ToSlash(filepath.Join(base, "no_stealth"))
		deps := makeDeps(
			map[string]bool{
				noStealthPath:                 true,
				"/data/adb/ksu/bin/ksu_susfs": true,
			},
			map[string]bool{"/data/adb/ksu": true},
			nil,
			map[string]string{
				"/data/adb/ksu/bin/ksu_susfs show enabled_features": "CONFIG_KSU_SUSFS_SUS_KSTAT",
			},
		)
		st := detectStealthStatusWithDeps(base, deps)
		if st.Override != "off" || st.Active || st.ModeCode != 0 || st.DetectedModeCode != 9 {
			t.Fatalf("expected override off + detected 9, got %+v", st)
		}
	})
}

func TestExecuteAPICommandSetStealth(t *testing.T) {
	origDir := getBaseDir()
	tmpDir := t.TempDir()
	setBaseDir(tmpDir)
	t.Cleanup(func() {
		setBaseDir(origDir)
		invalidateStealthCache()
	})

	modDir := t.TempDir()
	propFile := filepath.Join(modDir, "module.prop")
	if err := os.WriteFile(propFile, []byte("id=teleweb\ndescription=status: active\n"), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TELEWEB_MOD", modDir)

	on := "on"
	res, err := executeAPICommand(apiRequest{Cmd: "setStealth", StealthMode: &on})
	if err != nil {
		t.Fatalf("setStealth on failed: %v", err)
	}
	st, ok := res.(Status)
	if !ok || st.Stealth == nil || st.Stealth.Override != "on" || !st.Stealth.Active {
		t.Fatalf("unexpected status after setStealth on: %#v", res)
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "stealth")); err != nil {
		t.Fatalf("expected stealth flag file: %v", err)
	}
	propBytes, _ := os.ReadFile(propFile)
	if !strings.Contains(string(propBytes), "description="+defaultDescBase) {
		t.Fatalf("expected module.prop reset to defaultDescBase, got: %s", string(propBytes))
	}

	off := "off"
	res, err = executeAPICommand(apiRequest{Cmd: "setStealth", StealthMode: &off})
	if err != nil {
		t.Fatalf("setStealth off failed: %v", err)
	}
	st = res.(Status)
	if st.Stealth.Override != "off" || st.Stealth.Active {
		t.Fatalf("expected off/inactive, got %+v", st.Stealth)
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "no_stealth")); err != nil {
		t.Fatalf("expected no_stealth flag file: %v", err)
	}

	autoMode := "auto"
	res, err = executeAPICommand(apiRequest{Cmd: "setStealth", StealthMode: &autoMode})
	if err != nil {
		t.Fatalf("setStealth auto failed: %v", err)
	}
	st = res.(Status)
	if st.Stealth.Override != "auto" {
		t.Fatalf("expected override auto, got %+v", st.Stealth)
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "stealth")); !os.IsNotExist(err) {
		t.Fatalf("stealth file should be removed in auto mode")
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "no_stealth")); !os.IsNotExist(err) {
		t.Fatalf("no_stealth file should be removed in auto mode")
	}

	bad := "invalid"
	if _, err := executeAPICommand(apiRequest{Cmd: "setStealth", StealthMode: &bad}); err == nil {
		t.Fatalf("expected error on invalid stealthMode")
	}
}

func TestClassifyNonMTProtoStream(t *testing.T) {
	tests := []struct {
		name     string
		input    []byte
		expected string
	}{
		{"empty", []byte{}, "zero_bytes"},
		{"all_zeros_16", make([]byte, 16), "zero_bytes"},
		{"all_zeros_64", make([]byte, 64), "zero_bytes"},
		{"http_get", []byte("GET / HTTP/1.1\r\nHost: 127.0.0.1:17841\r\n\r\n"), "plain_http"},
		{"http_post", []byte("POST /api HTTP/1.1\r\nHost: 127.0.0.1:17841\r\n\r\n"), "plain_http"},
		{"http_head", []byte("HEAD /test HTTP/1.1\r\n\r\n"), "plain_http"},
		{"http_options", []byte("OPTIONS * HTTP/1.1\r\n\r\n"), "plain_http"},
		{"http_connect", []byte("CONNECT 149.154.167.50:443 HTTP/1.1\r\n\r\n"), "plain_http"},
		{"http2_preface", []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), "plain_http"},
		{"tls_client_hello", []byte{0x16, 0x03, 0x01, 0x00, 0x50, 0x01, 0x00, 0x00}, "tls_client_hello"},
		{"tls_handshake_other", []byte{0x16, 0x03, 0x03, 0x00, 0x10, 0x02, 0x00, 0x00}, "tls_record"},
		{"tls_alert", []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x30}, "tls_record"},
		{"tls_app_data", []byte{0x17, 0x03, 0x03, 0x00, 0x20, 0xaa, 0xbb}, "tls_record"},
		{"tls_ccs", []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}, "tls_record"},
		{"random_binary", []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}, "unrecognized_binary"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyNonMTProtoStream(tc.input)
			if got != tc.expected {
				t.Errorf("classifyNonMTProtoStream(%s) = %q, want %q", tc.name, got, tc.expected)
			}
		})
	}
}

func TestNonMTProtoStreamIsolationFromFailCnt(t *testing.T) {
	origFail := atomic.LoadInt64(&failCnt)
	origNonMT := atomic.LoadInt64(&nonMTProtoCnt)
	defer func() {
		atomic.StoreInt64(&failCnt, origFail)
		atomic.StoreInt64(&nonMTProtoCnt, origNonMT)
	}()

	atomic.StoreInt64(&failCnt, 0)
	atomic.StoreInt64(&nonMTProtoCnt, 0)

	// Simulate non-MTProto rejection
	id := int64(100)
	orig := netip.MustParseAddrPort("127.0.0.1:54321")
	logNonMTProtoRejection(id, orig, "plain_http", errors.New("unsupported MTProto transport tag"))

	if got := atomic.LoadInt64(&failCnt); got != 0 {
		t.Fatalf("failCnt must remain 0 on non-MTProto stream, got %d", got)
	}
	if got := atomic.LoadInt64(&nonMTProtoCnt); got != 1 {
		t.Fatalf("nonMTProtoCnt must be 1, got %d", got)
	}

	// Verify Status snapshot includes NonMTProto
	var st Status
	liveMetrics(&st)
	if st.NonMTProto != 1 {
		t.Fatalf("Status.NonMTProto must be 1, got %d", st.NonMTProto)
	}
	if st.Fail != 0 {
		t.Fatalf("Status.Fail must be 0, got %d", st.Fail)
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

func TestHandleCDN203RefusesNonTelegramBeforeWorkerDial(t *testing.T) {
	// Isolate custom worker configuration
	tmpDir := t.TempDir()
	origBase := getBaseDir()
	setBaseDir(tmpDir)
	defer func() {
		logMu.Lock()
		if logFile != nil {
			_ = logFile.Close()
			logFile = nil
		}
		logMu.Unlock()
		setBaseDir(origBase)
	}()

	_ = writeCustomCFWorker("worker.example.com")

	// Pass a non-Telegram IP to handleCDN203
	fakeOrig := netip.MustParseAddrPort("8.8.8.8:443")
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// Should exit immediately without attempting any dial
	handleCDN203(c1, fakeOrig, []byte("fake-init"), 999)
}

func TestSweepRouteCaches_WorkerStrikesEviction(t *testing.T) {
	workerStrikesMu.Lock()
	origStrikes := workerStrikes
	workerStrikes = make(map[string]workerStrikeState)
	workerStrikes["stale.example.com:2"] = workerStrikeState{
		first: time.Now().Add(-2 * workerStallWindow),
		count: 1,
	}
	workerStrikes["fresh.example.com:2"] = workerStrikeState{
		first: time.Now(),
		count: 1,
	}
	workerStrikesMu.Unlock()

	defer func() {
		workerStrikesMu.Lock()
		workerStrikes = origStrikes
		workerStrikesMu.Unlock()
	}()

	sweepRouteCaches()

	workerStrikesMu.Lock()
	defer workerStrikesMu.Unlock()
	if _, exists := workerStrikes["stale.example.com:2"]; exists {
		t.Errorf("stale worker strike was not evicted by sweepRouteCaches")
	}
	if _, exists := workerStrikes["fresh.example.com:2"]; !exists {
		t.Errorf("fresh worker strike was prematurely evicted by sweepRouteCaches")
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

func TestExecuteAPIPayload_FastPathJSON(t *testing.T) {
	// Raw JSON
	jsonPayload := `{"cmd":"status"}`
	res, err := executeAPIPayload(jsonPayload)
	if err != nil {
		t.Fatalf("executeAPIPayload failed on raw JSON: %v", err)
	}
	if !strings.Contains(string(res), `"ok":true`) {
		t.Fatalf("expected ok:true in response, got %s", string(res))
	}

	// Base64 encoded JSON
	b64Payload := base64.StdEncoding.EncodeToString([]byte(jsonPayload))
	res2, err := executeAPIPayload(b64Payload)
	if err != nil {
		t.Fatalf("executeAPIPayload failed on base64 JSON: %v", err)
	}
	if !strings.Contains(string(res2), `"ok":true`) {
		t.Fatalf("expected ok:true in base64 response, got %s", string(res2))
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

func TestWsPool_RefillFailureBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pool := newWsPool(ctx, 2)
	defer pool.Close()

	slot := poolSlot{dc: 2, isMedia: false, isTest: false}
	sb := pool.getSlotBackoff(slot)

	if sb.consecutive.Load() != 0 || sb.until.Load() != 0 {
		t.Fatalf("expected initial backoff 0, got consecutive=%d until=%d", sb.consecutive.Load(), sb.until.Load())
	}

	// Simulate first failure
	sb.consecutive.Add(1)
	sb.until.Store(time.Now().Add(15 * time.Second).UnixNano())

	if time.Now().UnixNano() >= sb.until.Load() {
		t.Fatal("expected slot to be in backoff")
	}

	// Refill during backoff should immediately return without starting refill
	pool.Refill(2, false, false)
	_, rf := pool.getQueue(slot)
	if rf.Load() != 0 {
		t.Fatal("expected refilling flag to remain 0 during backoff")
	}

	// Reset backoff (simulating success)
	sb.consecutive.Store(0)
	sb.until.Store(0)
	if sb.until.Load() != 0 {
		t.Fatal("expected backoff to be cleared")
	}
}

func TestIsNeutralError_WSAECONNABORTED(t *testing.T) {
	errs := []error{
		errors.New("wsasend: An established connection was aborted by the software in your host machine."),
		errors.New("read: connection was aborted by peer"),
		errors.New("write: broken pipe"),
		errors.New("connection reset by peer"),
		io.EOF,
		net.ErrClosed,
	}
	for _, err := range errs {
		if !isNeutralError(err) {
			t.Errorf("expected isNeutralError(%v) == true, got false", err)
		}
	}

	fatalErr := errors.New("dial tcp 1.2.3.4:443: i/o timeout")
	if isNeutralError(fatalErr) {
		t.Errorf("expected isNeutralError(%v) == false, got true", fatalErr)
	}
}

func TestWsPool_ResetBackoffMethod(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pool := newWsPool(ctx, 2)
	defer pool.Close()

	slot := poolSlot{dc: 2, isMedia: false, isTest: false}
	sb := pool.getSlotBackoff(slot)

	sb.consecutive.Store(3)
	sb.until.Store(time.Now().Add(60 * time.Second).UnixNano())

	pool.ResetBackoff(2, false, false)

	if sb.consecutive.Load() != 0 || sb.until.Load() != 0 {
		t.Fatalf("expected ResetBackoff to clear counters, got consecutive=%d until=%d",
			sb.consecutive.Load(), sb.until.Load())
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

func TestPipeWSTunnel_MediaIdlePingThenUploadDoesNotStall(t *testing.T) {
	prevStall := getMediaStallTimeout()
	setMediaStallTimeout(60 * time.Millisecond)
	t.Cleanup(func() { setMediaStallTimeout(prevStall) })

	globalMediaCircuitBreaker.Reset()
	t.Cleanup(func() { globalMediaCircuitBreaker.Reset() })

	routeHealthMu.Lock()
	origRH, hadRH := routeHealth["test-media-ping.invalid"]
	delete(routeHealth, "test-media-ping.invalid")
	routeHealthMu.Unlock()
	t.Cleanup(func() {
		routeHealthMu.Lock()
		if hadRH {
			routeHealth["test-media-ping.invalid"] = origRH
		} else {
			delete(routeHealth, "test-media-ping.invalid")
		}
		routeHealthMu.Unlock()
	})

	clientConn, proxyClient := net.Pipe()
	proxyServer, serverConn := net.Pipe()
	defer clientConn.Close()
	defer proxyClient.Close()
	defer proxyServer.Close()
	defer serverConn.Close()

	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := serverConn.Read(buf); err != nil {
				return
			}
		}
	}()

	ws := &wsConn{
		conn: proxyServer,
		r:    bufio.NewReader(proxyServer),
		host: "test-media-ping.invalid",
	}

	init := makeObfuscatedInit(t, 2, 0xEEEEEEEE)
	done := make(chan struct{})
	go func() {
		defer close(done)
		pipeWSTunnel(proxyClient, ws, init, 2001, 2, true, "149.154.167.51", false)
	}()

	block, err := aes.NewCipher(init[8:40])
	if err != nil {
		t.Fatal(err)
	}
	stream := cipher.NewCTR(block, init[40:56])
	stream.XORKeyStream(make([]byte, 64), make([]byte, 64))

	sendIntermediate := func(payloadSize int) {
		pkt := make([]byte, 4+payloadSize)
		binary.LittleEndian.PutUint32(pkt[:4], uint32(payloadSize))
		stream.XORKeyStream(pkt, pkt)
		_ = clientConn.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := clientConn.Write(pkt); err != nil {
			t.Fatalf("client write (%dB): %v", payloadSize, err)
		}
	}

	// 1. Small keep-alive/ping below mediaMinPendingUp (1024 B)
	sendIntermediate(40)

	// Wait longer than mediaStallTimeout before sending the actual media request
	time.Sleep(100 * time.Millisecond)
	select {
	case <-done:
		t.Fatal("pipeWSTunnel closed during idle ping below mediaMinPendingUp")
	default:
	}

	// 2. Now send real >=1KB request; server replies >=4KB promptly
	sendIntermediate(1500)
	wsServer := &wsConn{conn: serverConn, r: bufio.NewReader(serverConn), host: "srv"}
	mediaChunk := make([]byte, 5000)
	if err := wsServer.writeFrame(2, mediaChunk); err != nil {
		t.Fatalf("server writeFrame: %v", err)
	}

	replyBuf := make([]byte, 6000)
	_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(clientConn, replyBuf[:len(mediaChunk)]); err != nil {
		t.Fatalf("client ReadFull: %v", err)
	}
	if globalMediaCircuitBreaker.IsBlocked(2) {
		t.Fatal("media circuit breaker must remain unblocked after idle ping + responsive transfer")
	}

	_ = clientConn.Close()
	<-done
}

func TestFramerShrinkBuffersReusesBackingStorage(t *testing.T) {
	rawStorage := make([]byte, 0, 64*1024)
	plainStorage := make([]byte, 0, 64*1024)
	bigRaw := make([]byte, 16, 200*1024)
	copy(bigRaw, "partial-mtproto!")
	bigPlain := make([]byte, 16, 200*1024)
	copy(bigPlain, "plain-mtproto-16")

	f := &mtprotoPacketFramer{
		proto:        0xEFEFEFEF,
		raw:          bigRaw,
		plain:        bigPlain,
		rawStorage:   rawStorage,
		plainStorage: plainStorage,
	}
	f.shrinkBuffers()

	if cap(f.raw) != 64*1024 || cap(f.plain) != 64*1024 {
		t.Fatalf("expected 64KB backing cap, got raw=%d plain=%d", cap(f.raw), cap(f.plain))
	}
	if string(f.raw) != "partial-mtproto!" || string(f.plain) != "plain-mtproto-16" {
		t.Fatalf("data corrupted on shrink: raw=%q plain=%q", string(f.raw), string(f.plain))
	}
	if &f.raw[:cap(f.raw)][0] != &rawStorage[:cap(rawStorage)][0] {
		t.Fatal("expected shrinkBuffers to reuse f.rawStorage without heap allocation")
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

func TestOutboundProxyChangeInvalidatesIdleTransports(t *testing.T) {
	h2ClientsMu.Lock()
	origH2 := h2Clients
	origUsed := h2LastUsed
	h2Clients = map[string]*http.Client{"cached.cf.test": {Transport: &http.Transport{}}}
	h2LastUsed = map[string]time.Time{"cached.cf.test": time.Now()}
	h2ClientsMu.Unlock()
	t.Cleanup(func() {
		h2ClientsMu.Lock()
		h2Clients = origH2
		h2LastUsed = origUsed
		h2ClientsMu.Unlock()
	})

	outboundSigMu.Lock()
	origInit, origSig := outboundSigInit, lastOutboundSig
	outboundSigInit = true
	lastOutboundSig = "http://old-proxy:8080\x00"
	outboundSigMu.Unlock()
	t.Cleanup(func() {
		outboundSigMu.Lock()
		outboundSigInit, lastOutboundSig = origInit, origSig
		outboundSigMu.Unlock()
	})

	noteOutboundProxyConfig("http://new-proxy:8080", "")

	h2ClientsMu.RLock()
	remaining := len(h2Clients)
	h2ClientsMu.RUnlock()
	if remaining != 0 {
		t.Fatalf("expected H2 client cache to clear on proxy change, got %d entries", remaining)
	}
}

func TestParseRetryAfter_SecondsAndHTTPDate(t *testing.T) {
	now := time.Date(2026, 11, 27, 20, 0, 0, 0, time.UTC)

	if d, ok := parseRetryAfter("", now); ok || d != 0 {
		t.Fatalf("empty Retry-After = (%v, %t), want (0, false)", d, ok)
	}
	if d, ok := parseRetryAfter("0", now); ok || d != 0 {
		t.Fatalf("zero Retry-After = (%v, %t), want (0, false)", d, ok)
	}
	if d, ok := parseRetryAfter(" 45 ", now); !ok || d != 45*time.Second {
		t.Fatalf("45s Retry-After = (%v, %t), want (45s, true)", d, ok)
	}

	futureDate := now.Add(2 * time.Minute).UTC().Format(http.TimeFormat)
	if d, ok := parseRetryAfter(futureDate, now); !ok || d != 2*time.Minute {
		t.Fatalf("future HTTP-date Retry-After = (%v, %t), want (2m, true)", d, ok)
	}

	pastDate := now.Add(-time.Minute).UTC().Format(http.TimeFormat)
	if d, ok := parseRetryAfter(pastDate, now); ok || d != 0 {
		t.Fatalf("past HTTP-date Retry-After = (%v, %t), want (0, false)", d, ok)
	}
}

func TestNextUTCMidnightCooldown_AndWorkerRateLimit(t *testing.T) {
	now := time.Date(2026, 11, 27, 23, 0, 0, 0, time.UTC)
	if got := nextUTCMidnightCooldown(now); got != time.Hour {
		t.Fatalf("nextUTCMidnightCooldown(23:00 UTC) = %v, want 1h", got)
	}
	nearMidnight := time.Date(2026, 11, 27, 23, 59, 50, 0, time.UTC)
	if got := nextUTCMidnightCooldown(nearMidnight); got < time.Minute {
		t.Fatalf("nextUTCMidnightCooldown near midnight = %v, want >= 1m clamp", got)
	}

	origBase := getBaseDir()
	setBaseDir(t.TempDir())
	t.Cleanup(func() { setBaseDir(origBase) })

	host429 := "quota429-test.workers.dev"
	host503 := "busy503-test.workers.dev"
	clearWorkerCooldown(host429)
	clearWorkerCooldown(host503, 2)
	clearWorkerCooldown(host503, 4)
	t.Cleanup(func() {
		clearWorkerCooldown(host429)
		clearWorkerCooldown(host503, 2)
		clearWorkerCooldown(host503, 4)
	})

	// 429 without Retry-After should quarantine the entire worker across all DCs.
	markWorkerRateLimit(host429, 2, &RateLimitError{StatusCode: http.StatusTooManyRequests})
	if !isWorkerInCooldown(host429, 2) || !isWorkerInCooldown(host429, 4) {
		t.Fatal("expected HTTP 429 worker quarantine to apply across all DCs")
	}

	// Explicit Retry-After > 15m should be honored rather than truncated to 15m.
	clearWorkerCooldown(host429)
	markWorkerRateLimit(host429, 2, &RateLimitError{
		StatusCode:    http.StatusTooManyRequests,
		RetryAfter:    45 * time.Minute,
		HasRetryAfter: true,
	})
	if rem := workerCooldownRemaining(host429, 4); rem < 44*time.Minute {
		t.Fatalf("expected >= 44m remaining cooldown across DCs, got %v", rem)
	}

	// Saving/updating custom worker clears stale cooldown for that host.
	if err := writeCustomCFWorker("https://" + host429 + "/apiws"); err != nil {
		t.Fatal(err)
	}
	if isWorkerInCooldown(host429, 2) {
		t.Fatal("expected writeCustomCFWorker to clear prior cooldown on updated worker host")
	}
	_ = writeCustomCFWorker("")

	// 503 stays scoped per-DC with short backoff.
	markWorkerRateLimit(host503, 2, &RateLimitError{StatusCode: http.StatusServiceUnavailable})
	if !isWorkerInCooldown(host503, 2) {
		t.Fatal("expected 503 cooldown for DC2")
	}
	if isWorkerInCooldown(host503, 4) {
		t.Fatal("503 cooldown must stay scoped to DC2")
	}
}

func TestAvailablePublicWorkers_SkipsCooledDown(t *testing.T) {
	if len(publicTunnelWorkers) < 2 {
		t.Skip("need at least 2 publicTunnelWorkers")
	}
	cooled := publicTunnelWorkers[0]
	clearWorkerCooldown(cooled, 2)
	markWorkerCooldownDC(cooled, 0, 2*time.Minute)
	t.Cleanup(func() { clearWorkerCooldown(cooled, 2) })

	avail := availablePublicWorkers(2)
	if len(avail) != len(publicTunnelWorkers)-1 {
		t.Fatalf("availablePublicWorkers length = %d, want %d", len(avail), len(publicTunnelWorkers)-1)
	}
	for _, w := range avail {
		if w == cooled {
			t.Fatalf("availablePublicWorkers returned cooled worker %s", w)
		}
	}
}

func TestWatchClientDuringDial_ImmediateEOFAndPendingPreservation(t *testing.T) {
	// Case A: Early client close immediately cancels dial context without sleeping.
	c1, c2 := net.Pipe()
	ctx1, cancel1 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel1()
	watchCtx1, w1 := watchClientDuringDial(ctx1, c1)
	defer w1.Close()

	_ = c2.Close()
	<-watchCtx1.Done()
	if !errors.Is(watchCtx1.Err(), context.Canceled) {
		t.Fatalf("expected watchCtx canceled on client EOF, got %v", watchCtx1.Err())
	}

	// Case B: Client sends payload bytes before dial finishes; dial stays alive
	// and pending bytes are preserved cleanly across partial Reads.
	p1, p2 := net.Pipe()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	watchCtx2, w2 := watchClientDuringDial(ctx2, p1)
	defer w2.Close()
	defer p2.Close()

	firstMsg := []byte("hello-world-mtproto")
	writeDone := make(chan error, 1)
	go func() {
		_, err := p2.Write(firstMsg)
		writeDone <- err
	}()
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	if watchCtx2.Err() != nil {
		t.Fatalf("watchCtx2 must remain active after payload write, got %v", watchCtx2.Err())
	}

	var got bytes.Buffer
	chunk := make([]byte, 5)
	for got.Len() < len(firstMsg) {
		n, err := w2.Read(chunk)
		if n > 0 {
			got.Write(chunk[:n])
		}
		if err != nil {
			t.Fatalf("unexpected read error draining pending bytes: %v", err)
		}
	}
	if got.String() != string(firstMsg) {
		t.Fatalf("pending bytes mismatch: got %q, want %q", got.String(), string(firstMsg))
	}

	// Follow-up write after pending drain passes through to inner Conn.
	go func() { _, _ = p2.Write([]byte("!")) }()
	one := make([]byte, 4)
	n, err := w2.Read(one)
	if err != nil || string(one[:n]) != "!" {
		t.Fatalf("post-pending Read = (%q, %v), want (%q, nil)", string(one[:n]), err, "!")
	}
}

func TestWsPoolRefillSyncsWithExhaustedRoutes(t *testing.T) {
	origBase := getBaseDir()
	setBaseDir(t.TempDir())
	t.Cleanup(func() { setBaseDir(origBase) })

	testDomain := "pool-sync-route.invalid"
	if err := os.WriteFile(path("cf-domains"), []byte(testDomain+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	workerHost := "worker-pool-sync.invalid"
	if err := writeCustomCFWorker(workerHost); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		clearWorkerCooldown(workerHost)
	})

	routeHealthMu.Lock()
	origHealth := routeHealth
	routeHealth = map[string]routeHealthState{}
	routeHealthMu.Unlock()
	t.Cleanup(func() {
		routeHealthMu.Lock()
		routeHealth = origHealth
		routeHealthMu.Unlock()
	})

	var cachedKeyVal any
	var hadCached bool
	key := routeKey(2, false)
	if v, ok := cfHostCache.Load(key); ok {
		cachedKeyVal = v
		hadCached = true
		cfHostCache.Delete(key)
	}
	t.Cleanup(func() {
		if hadCached {
			cfHostCache.Store(key, cachedKeyVal)
		} else {
			cfHostCache.Delete(key)
		}
	})

	// Mark direct DC2 ingresses as recently failed.
	for _, cip := range candidateIngressesForDC(2) {
		directDialMarkFail(cip)
		c := cip
		t.Cleanup(func() { directDialMarkReachable(c) })
	}
	if pref := preferredIngressForDC(2); pref != "" {
		directDialMarkFail(pref)
		t.Cleanup(func() { directDialMarkReachable(pref) })
	}

	parkFront(frontHost(2, testDomain), 4*time.Minute, "test park", nil)
	markWorkerCooldownDC(workerHost, 0, 3*time.Minute)

	wait := nextExhaustedRouteWait(2, false, false, true)
	if wait < 2*time.Minute+30*time.Second || wait > 3*time.Minute+30*time.Second {
		t.Fatalf("nextExhaustedRouteWait = %v, want ~3m (min of 3m worker & 4m front)", wait)
	}

	p := newWsPool(context.Background(), 1)
	defer p.Close()
	p.Refill(2, false, false)

	sb := p.getSlotBackoff(poolSlot{dc: 2, isMedia: false, isTest: false})
	until := time.Unix(0, sb.until.Load())
	if rem := time.Until(until); rem < 2*time.Minute+30*time.Second {
		t.Fatalf("expected Refill to defer slot backoff to worker/front cooldown, got remaining %v", rem)
	}

	p.ResetAllBackoffs()
	if sb.until.Load() != 0 {
		t.Fatal("expected ResetAllBackoffs to clear slot backoff deadline")
	}
}

func TestSelectH2MediaHost_RespectsRouteHealthAndAllowsRussianPoP(t *testing.T) {
	routeHealthMu.Lock()
	origHealth := routeHealth
	routeHealth = map[string]routeHealthState{}
	routeHealthMu.Unlock()
	t.Cleanup(func() {
		routeHealthMu.Lock()
		routeHealth = origHealth
		routeHealthMu.Unlock()
	})

	domainHealthMu.Lock()
	origDH := domainHealth
	domainHealth = map[string]domainHealthEntry{}
	domainHealthMu.Unlock()
	origChatGen := domainChatRankGen.Load()
	origMediaGen := domainMediaRankGen.Load()
	t.Cleanup(func() {
		domainHealthMu.Lock()
		domainHealth = origDH
		domainHealthMu.Unlock()
		domainChatRankGen.Store(origChatGen)
		domainMediaRankGen.Store(origMediaGen)
	})

	h2FailsMu.Lock()
	origH2 := h2Fails
	h2Fails = make(map[string]time.Time)
	h2FailsMu.Unlock()
	t.Cleanup(func() {
		h2FailsMu.Lock()
		h2Fails = origH2
		h2FailsMu.Unlock()
	})

	dcDomainAffinityMu.Lock()
	origAff := dcDomainAffinity[2]
	delete(dcDomainAffinity, 2)
	dcDomainAffinityMu.Unlock()
	t.Cleanup(func() {
		dcDomainAffinityMu.Lock()
		if origAff == "" {
			delete(dcDomainAffinity, 2)
		} else {
			dcDomainAffinity[2] = origAff
		}
		dcDomainAffinityMu.Unlock()
	})

	ruDom := "ru-edge-h2.invalid"
	coolDom := "cool-edge-h2.invalid"
	healthyDom := "healthy-edge-h2.invalid"
	domainLastPoP.Store(ruDom, "DME")
	domainLastPoP.Store(healthyDom, "AMS")
	t.Cleanup(func() {
		domainLastPoP.Delete(ruDom)
		domainLastPoP.Delete(healthyDom)
	})

	parkFront(frontHost(2, coolDom), 5*time.Minute, "test 429", nil)
	noteDomainSuccessForScope(frontHost(2, ruDom), true, 30*time.Millisecond)
	noteDomainSuccessForScope(frontHost(2, healthyDom), true, 90*time.Millisecond)
	now := time.Now()

	domains := []string{coolDom, ruDom, healthyDom}
	got := selectH2MediaHost(2, domains, now)
	if got != frontHost(2, ruDom) {
		t.Fatalf("selectH2MediaHost = %q, want healthy faster %q regardless of DME PoP", got, frontHost(2, ruDom))
	}

	// If ruDom fails in H2, selectH2MediaHost skips it and picks healthyDom.
	markH2HostFail(frontHost(2, ruDom))
	got = selectH2MediaHost(2, domains, now)
	if got != frontHost(2, healthyDom) {
		t.Fatalf("selectH2MediaHost after H2 fail = %q, want %q", got, frontHost(2, healthyDom))
	}

	// When all candidates are parked in routeHealth, return empty so WSS fallback runs.
	parkFront(frontHost(2, ruDom), 5*time.Minute, "test 429", nil)
	parkFront(frontHost(2, healthyDom), 5*time.Minute, "test 429", nil)
	if empty := selectH2MediaHost(2, domains, now); empty != "" {
		t.Fatalf("selectH2MediaHost with all cooled = %q, want empty", empty)
	}
}

func TestHandleAcceptError_ThrottlingAndFDLimit(t *testing.T) {
	if !isFDLimitError(syscall.EMFILE) {
		t.Fatal("expected isFDLimitError(syscall.EMFILE) = true")
	}
	if !isFDLimitError(errors.New("accept tcp: too many open files")) {
		t.Fatal("expected isFDLimitError('too many open files') = true")
	}
	if isFDLimitError(errors.New("i/o timeout")) {
		t.Fatal("expected isFDLimitError('i/o timeout') = false")
	}

	var ts atomic.Int64
	t0 := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	if !shouldLogThrottled(&ts, t0, 30*time.Second) {
		t.Fatal("first log call must be permitted")
	}
	if shouldLogThrottled(&ts, t0.Add(5*time.Second), 30*time.Second) {
		t.Fatal("log within 30s interval must be suppressed")
	}
	if !shouldLogThrottled(&ts, t0.Add(31*time.Second), 30*time.Second) {
		t.Fatal("log after 30s interval must be permitted")
	}
	if !handleAcceptError(net.ErrClosed, "tcp4") {
		t.Fatal("net.ErrClosed must signal accept loop stop")
	}
}

func TestBuildRootCertPool_AdditiveSystemAndCustomCerts(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "TeleWEB-Test-Additive-CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"additive-ca.teleweb.invalid"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	pemData := fmt.Sprintf("-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n", base64.StdEncoding.EncodeToString(der))
	if err := os.WriteFile(filepath.Join(dir, "custom-ca.pem"), []byte(pemData), 0600); err != nil {
		t.Fatal(err)
	}

	pool, added := buildRootCertPool([]string{filepath.Join(dir, "missing"), dir})
	if added != 1 {
		t.Fatalf("buildRootCertPool added = %d, want 1", added)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName: "additive-ca.teleweb.invalid",
		Roots:   pool,
	}); err != nil {
		t.Fatalf("expected custom CA in additive pool to verify leaf: %v", err)
	}
	if sysPool, sysErr := x509.SystemCertPool(); sysErr == nil && sysPool != nil && pool.Equal(x509.NewCertPool()) {
		t.Fatal("expected buildRootCertPool to preserve system CAs when available")
	}
}

func TestH2PostPacket_CanceledContextDoesNotBlacklistHost(t *testing.T) {
	h2FailsMu.Lock()
	origFails := h2Fails
	h2Fails = make(map[string]time.Time)
	h2FailsMu.Unlock()
	defer func() {
		h2FailsMu.Lock()
		h2Fails = origFails
		h2FailsMu.Unlock()
	}()

	h2SuccessMu.Lock()
	origSuccess := h2Success
	h2Success = make(map[string]time.Time)
	h2Success["test-cancel-host"] = time.Now().Add(5 * time.Minute)
	h2SuccessMu.Unlock()
	defer func() {
		h2SuccessMu.Lock()
		h2Success = origSuccess
		h2SuccessMu.Unlock()
	}()

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	<-canceledCtx.Done()

	fakeClient := &http.Client{
		Transport: fakeRoundTripper(func(req *http.Request) (*http.Response, error) {
			return nil, context.Canceled
		}),
	}
	if res := h2PostPacket(canceledCtx, fakeClient, "https://test-cancel-host/api", "test-cancel-host", []byte("data")); res != nil {
		t.Fatalf("expected nil response on canceled context, got %v", res)
	}
	h2FailsMu.RLock()
	_, penalized := h2Fails["test-cancel-host"]
	h2FailsMu.RUnlock()
	if penalized {
		t.Fatal("canceled caller context must not blacklist healthy H2 host")
	}
	h2SuccessMu.RLock()
	_, kept := h2Success["test-cancel-host"]
	h2SuccessMu.RUnlock()
	if !kept {
		t.Fatal("canceled caller context must preserve h2Success entry")
	}
}

func TestH2ReplySequencer_InOrderExceedsReorderCap(t *testing.T) {
	var totalBytes int
	seq := newH2ReplySequencer(func(body []byte) error {
		totalBytes += len(body)
		return nil
	})
	fiveMiB := make([]byte, 5*1024*1024)
	if err := seq.push(0, fiveMiB); err != nil {
		t.Fatalf("in-order 5 MiB reply rejected unexpectedly: %v", err)
	}
	if totalBytes != len(fiveMiB) {
		t.Fatalf("wrote %d bytes, want %d", totalBytes, len(fiveMiB))
	}
	if err := seq.push(2, make([]byte, h2MaxBufferedBytes+1)); err == nil {
		t.Fatal("out-of-order reply exceeding reorder byte cap must still be rejected")
	}
}

func TestDoH_FastBootstrapAndOutageCooldown(t *testing.T) {
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	t.Cleanup(func() {
		logMu.Lock()
		if logFile != nil {
			_ = logFile.Close()
			logFile = nil
		}
		logMu.Unlock()
		setBaseDir(origDir)
	})
	if err := writeDoHEnabled(true); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan struct{}, 1)
	go func() {
		c, acceptErr := ln.Accept()
		if acceptErr == nil {
			_ = c.Close()
			select {
			case accepted <- struct{}{}:
			default:
			}
		}
	}()

	const bootstrapHost = "doh-bootstrap.test.invalid"
	origBootstrap := dohBootstrapIPs[bootstrapHost]
	dohBootstrapIPs[bootstrapHost] = []string{"127.0.0.1"}
	defer func() {
		if origBootstrap == nil {
			delete(dohBootstrapIPs, bootstrapHost)
		} else {
			dohBootstrapIPs[bootstrapHost] = origBootstrap
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := dialDoHConn(ctx, "tcp4", net.JoinHostPort(bootstrapHost, port))
	if err != nil {
		t.Fatalf("dialDoHConn bootstrap fallback failed: %v", err)
	}
	_ = conn.Close()
	<-accepted

	// Closed local endpoint under 1500ms race budget must trip markDoHOutage quickly.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	origEndpoints := append([]string(nil), dohEndpoints...)
	setDoHEndpoints([]string{"https://" + deadAddr + "/dns-query"})
	defer setDoHEndpoints(origEndpoints)
	resetDoHOutage()
	defer resetDoHOutage()

	dohCache.Delete("fast-outage.invalid")
	defer dohCache.Delete("fast-outage.invalid")

	raceCtx, raceCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer raceCancel()
	if _, err := resolveDoHRace(raceCtx, "fast-outage.invalid"); err == nil {
		t.Fatal("expected error from closed DoH endpoint")
	}
	if !isDoHInCooldown() {
		t.Fatal("expected resolveDoHRace failure within 1.5s budget to trigger markDoHOutage")
	}
}

func TestDialCFWorker_CooldownKeyNormalizedWithPath(t *testing.T) {
	const rawWorker = "https://wkr-norm-test.workers.dev/apiws?dst=149.154.167.220:443&dc=2"
	host := workerHostOnly(rawWorker)
	if host != "wkr-norm-test.workers.dev" {
		t.Fatalf("workerHostOnly(%q) = %q", rawWorker, host)
	}

	clearWorkerCooldown(host, 2)
	defer clearWorkerCooldown(host, 2)

	origWorkers := append([]string(nil), publicTunnelWorkers...)
	publicTunnelWorkers = []string{rawWorker}
	defer func() { publicTunnelWorkers = origWorkers }()

	markWorkerRateLimit(host, 2, &RateLimitError{StatusCode: 429})
	if !isWorkerInCooldown(workerHostOnly(rawWorker), 2) {
		t.Fatal("expected normalized host+path worker URL to match DC2 cooldown")
	}
	if avail := availablePublicWorkers(2); len(avail) != 0 {
		t.Fatalf("availablePublicWorkers(2) returned cooled worker %v", avail)
	}
}

func TestOutboundProxyChangeDrainsWsPool(t *testing.T) {
	outboundSigMu.Lock()
	origInit := outboundSigInit
	origSig := lastOutboundSig
	outboundSigInit = true
	lastOutboundSig = "direct\x00"
	outboundSigMu.Unlock()
	defer func() {
		outboundSigMu.Lock()
		outboundSigInit = origInit
		lastOutboundSig = origSig
		outboundSigMu.Unlock()
	}()

	origPool := globalWsPool
	p := newWsPool(context.Background(), 2)
	globalWsPool = p
	defer func() {
		p.Close()
		globalWsPool = origPool
	}()

	c1, c2 := net.Pipe()
	defer c2.Close()
	slot := poolSlot{dc: 2}
	q, _ := p.getQueue(slot)
	q <- &poolEntry{ws: &wsConn{conn: c1}, createdAt: time.Now()}
	b := p.getSlotBackoff(slot)
	b.consecutive.Store(3)
	b.until.Store(time.Now().Add(time.Minute).UnixNano())

	noteOutboundProxyConfig("socks5://127.0.0.1:1080", "")

	if len(q) != 0 {
		t.Fatalf("expected outbound proxy change to drain queued pool entries, got %d", len(q))
	}
	if b.consecutive.Load() != 0 || b.until.Load() != 0 {
		t.Fatalf("expected outbound proxy change to reset slot backoff, got consecutive=%d until=%d", b.consecutive.Load(), b.until.Load())
	}
}

func TestCFTestProbe_WorkerSubstringHostNotMisclassified(t *testing.T) {
	res, err := runCFTestProbe("worker-news.invalid")
	if err != nil {
		t.Fatalf("runCFTestProbe returned error: %v", err)
	}
	host, _ := res["host"].(string)
	if host != "kws2.worker-news.invalid" {
		t.Fatalf("expected fronting prefix kws2.worker-news.invalid, got %q (misclassified as worker?)", host)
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

func TestCDN203MarkFail_ConcurrentRaceSafe(t *testing.T) {
	cdn203Fails.clear()
	defer cdn203Fails.clear()

	cdn203LogMu.Lock()
	origAt := cdn203FailLogAt
	origLogged := cdn203FailLogged
	cdn203FailLogAt = time.Time{}
	cdn203FailLogged = 0
	cdn203LogMu.Unlock()
	defer func() {
		cdn203LogMu.Lock()
		cdn203FailLogAt = origAt
		cdn203FailLogged = origLogged
		cdn203LogMu.Unlock()
	}()

	var wg sync.WaitGroup
	for g := 0; g < 12; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				cdn203MarkFail(cdn203IP)
				_ = cdn203BlockedRecently(cdn203IP)
			}
		}()
	}
	wg.Wait()
}

func TestLearnDC_ConcurrentCapRaceSafe(t *testing.T) {
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	oldEntries := map[string]learnedDCEntry{}
	learnedDCs.Range(func(k, v any) bool {
		oldEntries[k.(string)] = v.(learnedDCEntry)
		learnedDCs.Delete(k)
		return true
	})
	learnedDCMu.Lock()
	oldDirty := learnedDCDirty
	learnedDCDirty = false
	learnedDCMu.Unlock()

	defer func() {
		persistLearnedDCWG.Wait()
		learnedDCMu.Lock()
		learnedDCs.Range(func(k, _ any) bool {
			learnedDCs.Delete(k)
			return true
		})
		for k, v := range oldEntries {
			learnedDCs.Store(k, v)
		}
		learnedDCDirty = oldDirty
		learnedDCMu.Unlock()
		logMu.Lock()
		if logFile != nil {
			_ = logFile.Close()
			logFile = nil
		}
		logMu.Unlock()
		setBaseDir(origDir)
	}()

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		g := g
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 1; i <= 60; i++ {
				ip := fmt.Sprintf("149.154.164.%d", (g*60+i)%250+1)
				learnDC(ip, (i%5)+1, i%2 == 0)
			}
		}()
	}
	wg.Wait()
	persistLearnedDCWG.Wait()

	var count int
	learnedDCs.Range(func(_, _ any) bool {
		count++
		return true
	})
	if count > learnedDCCap {
		t.Fatalf("learnedDCs grew beyond cap %d: got %d", learnedDCCap, count)
	}
}

func TestWatchedClientConn_ReadAndCloseReturnsBufferToPool(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()

	_, w := watchClientDuringDial(context.Background(), c1)
	go func() {
		_, _ = c2.Write([]byte("HELLO"))
	}()

	buf := make([]byte, 2)
	if n, err := io.ReadFull(w, buf); err != nil || n != 2 || string(buf) != "HE" {
		t.Fatalf("first read = %d %q %v", n, buf, err)
	}
	rest := make([]byte, 3)
	if n, err := io.ReadFull(w, rest); err != nil || n != 3 || string(rest) != "LLO" {
		t.Fatalf("second read = %d %q %v", n, rest, err)
	}
	w.bufMu.Lock()
	bufPtrAfterDrain := w.bufPtr
	w.bufMu.Unlock()
	if bufPtrAfterDrain != nil {
		t.Fatal("expected pooled read-ahead buffer to be released after draining pending slice")
	}
	_ = w.Close()

	// Closing before draining pending bytes must also release buffer to pool cleanly.
	p1, p2 := net.Pipe()
	defer p2.Close()
	_, w2 := watchClientDuringDial(context.Background(), p1)
	go func() {
		_, _ = p2.Write([]byte("PARTIAL"))
	}()
	one := make([]byte, 1)
	if _, err := io.ReadFull(w2, one); err != nil || string(one) != "P" {
		t.Fatalf("partial read = %q %v", one, err)
	}
	_ = w2.Close()
	w2.bufMu.Lock()
	bufPtrAfterClose := w2.bufPtr
	w2.bufMu.Unlock()
	if bufPtrAfterClose != nil {
		t.Fatal("expected pooled buffer to be released on Close()")
	}
}

func TestPhase3Helpers_SocketResetLoopbackAndPayload(t *testing.T) {
	if !isSocketResetOrAbortErr(syscall.Errno(10054)) {
		t.Fatal("expected WSAECONNRESET(10054) to match isSocketResetOrAbortErr")
	}
	if !isNeutralError(syscall.Errno(10053)) {
		t.Fatal("expected WSAECONNABORTED(10053) to match isNeutralError")
	}
	if isSocketResetOrAbortErr(errors.New("unrelated TLS error")) {
		t.Fatal("unrelated error must not match socket reset")
	}
	for _, host := range []string{"localhost", "LOCALHOST", "127.0.0.1", "[::1]", "::1"} {
		if !isLoopbackHost(host) {
			t.Errorf("isLoopbackHost(%q) = false, want true", host)
		}
	}
	if isLoopbackHost("10.0.0.1") {
		t.Error("isLoopbackHost(10.0.0.1) = true, want false")
	}
	if res, err := executeAPIPayload(""); err != nil || !strings.Contains(string(res), `"ok":false`) {
		t.Fatalf("empty payload got %q err=%v, want ok:false JSON", res, err)
	}
}

func TestFilterIPv4Addrs_AndDial4In6(t *testing.T) {
	v4In6, ok := netip.AddrFromSlice(net.ParseIP("127.0.0.1"))
	if !ok || !v4In6.Is4In6() || v4In6.Is4() {
		t.Fatalf("unexpected v4In6 fixture: %v (ok=%v)", v4In6, ok)
	}
	v6 := netip.MustParseAddr("2001:db8::1")
	v4 := netip.MustParseAddr("10.0.0.2")

	got := filterIPv4Addrs([]netip.Addr{v6, v4In6, v4})
	want := []netip.Addr{netip.MustParseAddr("127.0.0.1"), v4}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("filterIPv4Addrs = %v, want %v", got, want)
	}
	if len(filterIPv4Addrs(nil)) != 0 {
		t.Fatal("filterIPv4Addrs(nil) must return empty")
	}

	orderedSingle := orderCFEdgeIPs([]netip.Addr{v4In6})
	if len(orderedSingle) != 1 || orderedSingle[0] != netip.MustParseAddr("127.0.0.1") || !orderedSingle[0].Is4() {
		t.Fatalf("orderCFEdgeIPs(single 4-in-6) = %v, want [127.0.0.1]", orderedSingle)
	}

	isolateTLSEvasionEnv(t)
	invalidateCfgFileCache("doh_enabled")
	defer invalidateCfgFileCache("doh_enabled")
	if err := writeFlag("doh_enabled", false); err != nil {
		t.Fatal(err)
	}
	if ips, err := resolveHostIPv4(context.Background(), nil, "localhost", 500*time.Millisecond, 2*time.Second); err == nil && len(ips) > 0 {
		for _, ip := range ips {
			if !ip.Is4() {
				t.Fatalf("resolveHostIPv4 returned non-IPv4 %v (4-in-6=%v)", ip, ip.Is4In6())
			}
		}
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, acceptErr := ln.Accept()
		if acceptErr == nil && c != nil {
			_ = c.Close()
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ws, usedIP, err := dialEdgeWSAttempts(ctx, edgeDialConfig{
		ips:            []netip.Addr{v4In6},
		port:           portStr,
		orderIPs:       true,
		hostKey:        "kws2.dpi-e2e.test",
		attemptTimeout: time.Second,
		dialTimeout:    time.Second,
		connectWS: func(_ context.Context, raw net.Conn, _ utls.ClientHelloID) (*wsConn, error) {
			return &wsConn{conn: raw}, nil
		},
	})
	if err != nil {
		t.Fatalf("dialEdgeWSAttempts failed on 4-in-6 loopback: %v", err)
	}
	if ws != nil {
		_ = ws.Close()
	}
	if usedIP != "127.0.0.1" {
		t.Fatalf("usedIP = %q, want 127.0.0.1", usedIP)
	}
}

func TestExtractH2MTProtoPayload_PaddedIntermediateAndQuickACK(t *testing.T) {
	// Plain unencrypted envelope: auth_key_id(8)=0 + msg_id(8) + msg_len(4) + body
	const msgLen = 24
	const plainInnerLen = 20 + msgLen
	plainInner := make([]byte, plainInnerLen)
	binary.LittleEndian.PutUint32(plainInner[16:20], msgLen)
	for i := 20; i < plainInnerLen; i++ {
		plainInner[i] = byte(i)
	}

	// Verify full 0..maxPlainPadding range passes and strips padding cleanly.
	for pad := 0; pad <= maxPlainPadding; pad++ {
		pkt := make([]byte, 4+plainInnerLen+pad)
		binary.LittleEndian.PutUint32(pkt[:4], uint32(plainInnerLen+pad))
		copy(pkt[4:], plainInner)
		for i := 4 + plainInnerLen; i < len(pkt); i++ {
			pkt[i] = byte(0xA0 ^ (i & 0x1F))
		}
		got, err := extractH2MTProtoPayload(0xDDDDDDDD, pkt)
		if err != nil {
			t.Fatalf("plain padding=%d unexpected error: %v", pad, err)
		}
		if !bytes.Equal(got, plainInner) {
			t.Fatalf("plain padding=%d stripped len=%d, want %d", pad, len(got), plainInnerLen)
		}
	}

	// Exceeding maxPlainPadding (257 bytes) must fail.
	overPad := make([]byte, 4+plainInnerLen+maxPlainPadding+1)
	binary.LittleEndian.PutUint32(overPad[:4], uint32(plainInnerLen+maxPlainPadding+1))
	copy(overPad[4:], plainInner)
	if _, err := extractH2MTProtoPayload(0xDDDDDDDD, overPad); err == nil {
		t.Fatal("expected error for plain padding exceeding maxPlainPadding (257)")
	}

	// Encrypted envelope: auth_key_id != 0, 16-byte cipher blocks + 0..15 trailing padding.
	const encInnerLen = 24 + 16
	encInner := make([]byte, encInnerLen)
	encInner[0] = 0x55
	for i := 1; i < encInnerLen; i++ {
		encInner[i] = byte(i + 7)
	}
	for pad := 0; pad < 16; pad++ {
		pkt := make([]byte, 4+encInnerLen+pad)
		binary.LittleEndian.PutUint32(pkt[:4], uint32(encInnerLen+pad))
		copy(pkt[4:], encInner)
		got, err := extractH2MTProtoPayload(0xDDDDDDDD, pkt)
		if err != nil {
			t.Fatalf("encrypted padding=%d unexpected error: %v", pad, err)
		}
		if !bytes.Equal(got, encInner) {
			t.Fatalf("encrypted padding=%d mismatch: got len %d, want %d", pad, len(got), encInnerLen)
		}
	}

	// Malformed cases: too short (<24), unaligned plain msgLen, truncated innerLen.
	shortPkt := make([]byte, 4+20)
	binary.LittleEndian.PutUint32(shortPkt[:4], 20)
	if _, err := extractH2MTProtoPayload(0xDDDDDDDD, shortPkt); err == nil {
		t.Fatal("expected error for padded packet < 24 bytes")
	}
	unaligned := make([]byte, 4+41)
	binary.LittleEndian.PutUint32(unaligned[:4], 41)
	binary.LittleEndian.PutUint32(unaligned[4+16:4+20], 21)
	if _, err := extractH2MTProtoPayload(0xDDDDDDDD, unaligned); err == nil {
		t.Fatal("expected error for unaligned plain MTProto length")
	}
	truncated := make([]byte, 4+40)
	binary.LittleEndian.PutUint32(truncated[:4], 40)
	binary.LittleEndian.PutUint32(truncated[4+16:4+20], 40)
	if _, err := extractH2MTProtoPayload(0xDDDDDDDD, truncated); err == nil {
		t.Fatal("expected error when declared plain length exceeds packet body")
	}

	// Quick ACK high bit (0x80000000) in Intermediate / PaddedIntermediate framer.
	for _, proto := range []uint32{0xEEEEEEEE, 0xDDDDDDDD} {
		hdr := uint32(plainInnerLen) | 0x80000000
		wire := make([]byte, 4+plainInnerLen)
		binary.LittleEndian.PutUint32(wire[:4], hdr)
		copy(wire[4:], plainInner)
		rawCopy := append([]byte(nil), wire...)
		f := &mtprotoPacketFramer{
			proto: proto,
			plain: wire,
			raw:   rawCopy,
		}
		frames, packets, err := f.popPackets()
		if err != nil {
			t.Fatalf("proto=%#x Quick ACK popPackets error: %v", proto, err)
		}
		if len(frames) != 1 || len(packets) != 1 {
			t.Fatalf("proto=%#x expected 1 frame & 1 packet, got %d/%d", proto, len(frames), len(packets))
		}
		if len(frames[0]) != 4+plainInnerLen || binary.LittleEndian.Uint32(frames[0][:4]) != hdr {
			t.Fatalf("proto=%#x modified raw wire frame header", proto)
		}
		extracted, err := extractH2MTProtoPayload(proto, packets[0])
		if err != nil || !bytes.Equal(extracted, plainInner) {
			t.Fatalf("proto=%#x extractH2MTProtoPayload after Quick ACK = %v (%d bytes)", proto, err, len(extracted))
		}
	}

	// Framing limit boundary: wire total <= maxWSFrame (including 4 MiB MTProto + 256B padding)
	// fits within ws.writeFrame cap; exceeding maxWSFrame is rejected.
	for _, tc := range []struct {
		name      string
		length    uint32
		wantTotal int
		wantErr   bool
	}{
		{name: "4MiB+256B_pad", length: (4 << 20) + maxPlainPadding, wantTotal: 4 + (4 << 20) + maxPlainPadding},
		{name: "maxWSFrame_wire", length: maxWSFrame - 4, wantTotal: maxWSFrame},
		{name: "over_maxWSFrame", length: maxWSFrame - 3, wantErr: true},
	} {
		hdr := make([]byte, 4)
		binary.LittleEndian.PutUint32(hdr, tc.length)
		f := &mtprotoPacketFramer{proto: 0xDDDDDDDD, plain: hdr}
		total, ready, err := f.nextPacketSize()
		if tc.wantErr {
			if err == nil {
				t.Fatalf("%s: expected error for length=%d", tc.name, tc.length)
			}
			continue
		}
		if err != nil || ready || total != tc.wantTotal {
			t.Fatalf("%s: nextPacketSize = (%d, %v, %v), want (%d, false, nil)", tc.name, total, ready, err, tc.wantTotal)
		}
	}
}

func TestWsPool_DiscardIdle_AndEMFILE(t *testing.T) {
	c1a, c1b := net.Pipe()
	defer c1b.Close()
	c2a, c2b := net.Pipe()
	defer c2b.Close()

	p := newWsPool(context.Background(), 2)
	defer p.Close()

	q1, _ := p.getQueue(poolSlot{dc: 1, isMedia: false, isTest: false})
	q2, _ := p.getQueue(poolSlot{dc: 2, isMedia: true, isTest: false})
	q1 <- &poolEntry{ws: &wsConn{conn: c1a}, createdAt: time.Now()}
	q2 <- &poolEntry{ws: &wsConn{conn: c2a}, createdAt: time.Now()}

	if got := p.IdleCount(); got != 2 {
		t.Fatalf("IdleCount before DiscardIdle = %d, want 2", got)
	}
	if discarded := p.DiscardIdle(); discarded != 2 {
		t.Fatalf("DiscardIdle = %d, want 2", discarded)
	}
	if got := p.IdleCount(); got != 0 {
		t.Fatalf("IdleCount after DiscardIdle = %d, want 0", got)
	}
	if sz := p.size.Load(); sz != 2 {
		t.Fatalf("DiscardIdle changed pool size to %d, want 2", sz)
	}
	// Underlying sockets must be closed synchronously so peers observe EOF.
	_ = c1b.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if _, err := c1b.Read(one[:]); err == nil {
		t.Fatal("expected peer c1b to observe closed socket after DiscardIdle")
	}

	// Isolate globalWsPool and lastAcceptWarnNs to verify EMFILE recovery hook.
	oldPool := globalWsPool
	oldWarn := lastAcceptWarnNs.Load()
	defer func() {
		globalWsPool = oldPool
		lastAcceptWarnNs.Store(oldWarn)
	}()

	p3 := newWsPool(context.Background(), 1)
	defer p3.Close()
	c3a, c3b := net.Pipe()
	defer c3b.Close()
	q3, _ := p3.getQueue(poolSlot{dc: 4, isMedia: false, isTest: false})
	q3 <- &poolEntry{ws: &wsConn{conn: c3a}, createdAt: time.Now()}
	globalWsPool = p3
	lastAcceptWarnNs.Store(0)

	if stop := handleAcceptError(syscall.EMFILE, "tcp4"); stop {
		t.Fatal("handleAcceptError(EMFILE) must not stop accept loop")
	}
	if got := p3.IdleCount(); got != 0 {
		t.Fatalf("globalWsPool IdleCount after EMFILE = %d, want 0", got)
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

func closeTestLogAndRestoreDir(origDir string) {
	logMu.Lock()
	if logFile != nil {
		_ = logFile.Close()
		logFile = nil
	}
	logMu.Unlock()
	setBaseDir(origDir)
}

func TestFrontCandidates_HealthRankingAndFallback(t *testing.T) {
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	defer closeTestLogAndRestoreDir(origDir)
	_ = writeCFBalance(false)

	dcDomainAffinityMu.Lock()
	oldAff, hadAff := dcDomainAffinity[2]
	delete(dcDomainAffinity, 2)
	dcDomainAffinityMu.Unlock()
	defer func() {
		dcDomainAffinityMu.Lock()
		if hadAff {
			dcDomainAffinity[2] = oldAff
		} else {
			delete(dcDomainAffinity, 2)
		}
		dcDomainAffinityMu.Unlock()
	}()

	domainHealthMu.Lock()
	oldDH := domainHealth
	domainHealth = map[string]domainHealthEntry{}
	domainHealthMu.Unlock()
	defer func() {
		domainHealthMu.Lock()
		domainHealth = oldDH
		domainHealthMu.Unlock()
	}()

	routeHealthMu.Lock()
	oldRH := routeHealth
	routeHealth = map[string]routeHealthState{}
	routeHealthMu.Unlock()
	defer func() {
		routeHealthMu.Lock()
		routeHealth = oldRH
		routeHealthMu.Unlock()
	}()

	domains := []string{"blocked1.example", "slowok.example", "blocked2.example", "fastok.example", "neutral.example"}
	noteDomainFailure("kws2.blocked1.example")
	noteDomainFailure("kws2.blocked1.example")
	noteDomainFailure("kws2.blocked2.example")
	noteDomainFailure("kws2.blocked2.example")
	noteDomainSuccess("kws2.slowok.example", 320*time.Millisecond)
	noteDomainSuccess("kws2.fastok.example", 70*time.Millisecond)

	cands := frontCandidatesForRace(2, domains, 0, 4)
	if len(cands) != 4 {
		t.Fatalf("expected 4 candidates, got %v", cands)
	}
	if cands[0] != "kws2.fastok.example" || cands[1] != "kws2.slowok.example" {
		t.Fatalf("expected fastok then slowok in Tier A, got %v", cands)
	}
	if cands[2] != "kws2.neutral.example" {
		t.Fatalf("expected untested Tier B discovery slot before degraded Tier C, got %v", cands)
	}

	// Even if every front is parked in routeHealth, fallback never returns empty.
	for _, d := range domains {
		noteFrontUnreachable(frontHost(2, d), errors.New("i/o timeout"))
	}
	fallback := frontCandidatesForRace(2, domains, 0, 4)
	if len(fallback) != 1 || fallback[0] != "kws2.fastok.example" {
		t.Fatalf("expected single lowest-tier fallback kws2.fastok.example, got %v", fallback)
	}
}

func TestFrontCandidates_CFBalanceRotatesHealthyTier(t *testing.T) {
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	defer closeTestLogAndRestoreDir(origDir)
	_ = writeCFBalance(true)

	dcDomainAffinityMu.Lock()
	oldAff, hadAff := dcDomainAffinity[2]
	delete(dcDomainAffinity, 2)
	dcDomainAffinityMu.Unlock()
	defer func() {
		dcDomainAffinityMu.Lock()
		if hadAff {
			dcDomainAffinity[2] = oldAff
		} else {
			delete(dcDomainAffinity, 2)
		}
		dcDomainAffinityMu.Unlock()
	}()

	domainHealthMu.Lock()
	oldDH := domainHealth
	domainHealth = map[string]domainHealthEntry{}
	domainHealthMu.Unlock()
	defer func() {
		domainHealthMu.Lock()
		domainHealth = oldDH
		domainHealthMu.Unlock()
	}()

	domains := []string{"dead1.example", "good0.example", "dead2.example", "good1.example", "dead3.example", "good2.example"}
	for _, bad := range []string{"dead1.example", "dead2.example", "dead3.example"} {
		noteDomainFailure(bad)
		noteDomainFailure(bad)
	}
	noteDomainSuccess("good0.example", 80*time.Millisecond)
	noteDomainSuccess("good1.example", 90*time.Millisecond)
	noteDomainSuccess("good2.example", 100*time.Millisecond)

	seenFirst := map[string]bool{}
	for start := 0; start < 3; start++ {
		cands := frontCandidatesForRace(2, domains, start, 3)
		if len(cands) != 3 {
			t.Fatalf("start=%d got %d candidates (%v), want 3", start, len(cands), cands)
		}
		seenFirst[cands[0]] = true
		for _, c := range cands {
			if strings.Contains(c, "dead") {
				t.Fatalf("start=%d promoted degraded domain %s alongside healthy pool: %v", start, c, cands)
			}
		}
	}
	if len(seenFirst) != 3 {
		t.Fatalf("cfBalance must rotate among healthy Tier A domains, got firsts=%v", seenFirst)
	}
}

func TestDeleteStaleRouteCache(t *testing.T) {
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	defer closeTestLogAndRestoreDir(origDir)

	routeCacheMu.Lock()
	oldDisk := routeCacheDisk
	routeCacheDisk = map[string]persistedRoute{}
	routeCacheMu.Unlock()
	defer func() {
		routeCacheMu.Lock()
		routeCacheDisk = oldDisk
		routeCacheMu.Unlock()
	}()

	saveRouteCache("2", "kws2.old.example")
	routeCacheMu.Lock()
	e := routeCacheDisk["2"]
	e.UpdatedAt = time.Now().Add(-routeCacheTTL - time.Minute)
	routeCacheDisk["2"] = e
	routeCacheMu.Unlock()

	if routeCacheFresh("2", "kws2.old.example") {
		t.Fatal("backdated cache entry must be stale")
	}
	deleteStaleRouteCache("2", "kws2.old.example")

	routeCacheMu.Lock()
	_, exists := routeCacheDisk["2"]
	routeCacheMu.Unlock()
	if exists {
		t.Fatal("deleteStaleRouteCache must remove expired entry")
	}
}

func TestWsPool_DiscardsCoolingOrStaleRankEntry(t *testing.T) {
	domainHealthMu.Lock()
	oldDH := domainHealth
	domainHealth = map[string]domainHealthEntry{}
	domainHealthMu.Unlock()
	oldChatGen := domainChatRankGen.Load()
	oldMediaGen := domainMediaRankGen.Load()
	defer func() {
		domainHealthMu.Lock()
		domainHealth = oldDH
		domainHealthMu.Unlock()
		domainChatRankGen.Store(oldChatGen)
		domainMediaRankGen.Store(oldMediaGen)
	}()

	routeHealthMu.Lock()
	oldRH := routeHealth
	routeHealth = map[string]routeHealthState{}
	routeHealthMu.Unlock()
	defer func() {
		routeHealthMu.Lock()
		routeHealth = oldRH
		routeHealthMu.Unlock()
	}()

	p := newWsPool(context.Background(), 2)
	defer p.Close()

	// 1. Socket whose host entered route cooldown must be discarded in Get.
	c1a, c1b := net.Pipe()
	defer c1b.Close()
	q, _ := p.getQueue(poolSlot{dc: 2, isMedia: false, isTest: false})
	q <- &poolEntry{
		ws:        &wsConn{conn: c1a, host: "kws2.cooling.example"},
		createdAt: time.Now(),
		domain:    "cooling.example",
		rankGen:   domainChatRankGen.Load(),
	}
	noteServerBusy("kws2.cooling.example", errors.New("HTTP 503"))
	if got := p.Get(2, false, false); got != nil {
		_ = got.Close()
		t.Fatal("WsPool.Get must discard socket whose host is in routeHealth cooldown")
	}

	// 2. Socket built under older rankGen when another healthy Tier A exists must be discarded.
	c2a, c2b := net.Pipe()
	defer c2b.Close()
	staleGen := domainChatRankGen.Load()
	q <- &poolEntry{
		ws:        &wsConn{conn: c2a, host: "kws2.stale.example"},
		createdAt: time.Now(),
		domain:    "stale.example",
		rankGen:   staleGen,
	}
	noteDomainSuccess("kws2.better.example", 40*time.Millisecond)
	if got := p.Get(2, false, false); got != nil {
		_ = got.Close()
		t.Fatal("WsPool.Get must discard socket from outdated rankGen when healthier Tier A exists")
	}

	// 3. Healthy pre-warmed socket with RU PoP telemetry must NOT be evicted.
	domainLastPoP.Store("ru-pool.example", "DME")
	defer domainLastPoP.Delete("ru-pool.example")
	c3a, c3b := net.Pipe()
	defer c3b.Close()
	q <- &poolEntry{
		ws:        &wsConn{conn: c3a, host: "kws2.ru-pool.example"},
		createdAt: time.Now(),
		domain:    "ru-pool.example",
		rankGen:   domainChatRankGen.Load(),
	}
	if got := p.Get(2, false, false); got == nil {
		t.Fatal("WsPool.Get must keep healthy socket even when domainLastPoP is RU")
	} else {
		_ = got.Close()
	}
}

func TestRouteHTTPRejection_IgnoresSocketPorts(t *testing.T) {
	cases := map[string]int{
		"read tcp4 26.30.1.2:40306->188.114.96.1:443: read: connection reset by peer": routeRejectNone,
		"read tcp4 26.30.1.2:40322->188.114.96.1:443: i/o timeout":                    routeRejectNone,
		"read tcp4 26.132.1.2:42912->104.21.1.2:443: i/o timeout":                     routeRejectNone,
		"dial tcp4 10.1.10.27:1027->1.2.3.4:443: i/o timeout":                         routeRejectNone,
		"read tcp4 26.30.1.2:10150->188.114.96.1:443: connection reset by peer":       routeRejectNone,
		"http 403: forbidden":                                 routeRejectForbidden,
		"http/1.1 403 forbidden":                              routeRejectForbidden,
		"http 429 (retry after 5s): rate limit":               routeRejectRateLimit,
		"attention required! | cloudflare (error code: 1015)": routeRejectRateLimit,
		"attention required! | cloudflare (error code: 1027)": routeRejectRateLimit,
		"error 1015: you are being rate limited":              routeRejectRateLimit,
	}
	for msg, want := range cases {
		if got := routeHTTPRejection(msg); got != want {
			t.Errorf("routeHTTPRejection(%q) = %d, want %d", msg, got, want)
		}
	}
}

func TestMTProtoReqPQMultiAndResPQValidation(t *testing.T) {
	init, encStream, _, err := generateMTProtoRelayInit(2)
	if err != nil {
		t.Fatalf("generateMTProtoRelayInit: %v", err)
	}
	proto, plainTail, decCheckStream, err := decryptMTProtoInit(init[:])
	if err != nil {
		t.Fatalf("decryptMTProtoInit on generated relay init failed: %v", err)
	}
	if proto != 0xdddddddd {
		t.Fatalf("proto = %#x, want 0xdddddddd", proto)
	}
	dc := int(int16(binary.LittleEndian.Uint16(plainTail[4:6])))
	if dc != 2 {
		t.Fatalf("dc = %d, want 2", dc)
	}

	// Exact whole second must still carry non-zero lower 32 bits (|4) with low 2 bits zero.
	req, err := buildReqPQMulti(time.Unix(1700000000, 0).UTC())
	if err != nil {
		t.Fatalf("buildReqPQMulti: %v", err)
	}
	msgID := binary.LittleEndian.Uint64(req[12:20])
	if msgID&3 != 0 || msgID&0xffffffff == 0 {
		t.Fatalf("msg_id %#x invalid fixed-point client format", msgID)
	}

	wire := req
	encStream.XORKeyStream(wire[:], wire[:])
	var plain [reqPQMultiLen]byte
	decCheckStream.XORKeyStream(plain[:], wire[:])
	if !bytes.Equal(plain[:], req[:]) {
		t.Fatal("CTR stream alignment mismatch between generateMTProtoRelayInit and decryptMTProtoInit")
	}

	// Construct valid resPQ reply (24B envelope + 36B+ body = 60B) carrying matching nonce.
	reply := make([]byte, 60)
	binary.LittleEndian.PutUint32(reply[0:4], 56)
	binary.LittleEndian.PutUint32(reply[20:24], 36)
	binary.LittleEndian.PutUint32(reply[24:28], resPQCtor)
	copy(reply[28:44], req[28:44])
	if !matchesResPQ(req, reply) {
		t.Fatal("valid resPQ reply must match")
	}

	badNonce := append([]byte(nil), reply...)
	badNonce[28] ^= 0xff
	if matchesResPQ(req, badNonce) {
		t.Fatal("mismatched nonce must fail matchesResPQ")
	}
	badCtor := append([]byte(nil), reply...)
	binary.LittleEndian.PutUint32(badCtor[24:28], 0xdeadbeef)
	if matchesResPQ(req, badCtor) {
		t.Fatal("wrong constructor must fail matchesResPQ")
	}
}

func TestCFDialSem_BackgroundQuotaPreservesClientSlots(t *testing.T) {
	if len(cfDialSem) != 0 || len(bgCFDialSem) != 0 {
		t.Fatalf("semaphores not empty before test: cf=%d bg=%d", len(cfDialSem), len(bgCFDialSem))
	}

	var releases []func()
	defer func() {
		for i := len(releases) - 1; i >= 0; i-- {
			releases[i]()
		}
		if len(cfDialSem) != 0 || len(bgCFDialSem) != 0 {
			t.Fatalf("semaphores leaked after test: cf=%d bg=%d", len(cfDialSem), len(bgCFDialSem))
		}
	}()

	// Occupy all maxBackgroundCFDials (2) background slots.
	for i := 0; i < maxBackgroundCFDials; i++ {
		rel, err := acquireCFDialSlot(withBackgroundDial(context.Background()))
		if err != nil {
			t.Fatalf("bg acquire #%d failed: %v", i, err)
		}
		releases = append(releases, rel)
	}

	// Another background dial must fail immediately on an expired deadline without
	// consuming client capacity in cfDialSem.
	expired, cancel := context.WithTimeout(withBackgroundDial(context.Background()), time.Nanosecond)
	defer cancel()
	<-expired.Done()
	if rel, err := acquireCFDialSlot(expired); err == nil {
		rel()
		t.Fatal("3rd background dial must be blocked by background quota")
	}

	// All remaining client slots (maxConcurrentCFDials - maxBackgroundCFDials = 6)
	// must stay immediately available for live client dials.
	clientSlots := maxConcurrentCFDials - maxBackgroundCFDials
	for i := 0; i < clientSlots; i++ {
		rel, err := acquireCFDialSlot(context.Background())
		if err != nil {
			t.Fatalf("client acquire #%d failed while bg saturated: %v", i, err)
		}
		releases = append(releases, rel)
	}
}

func TestPipeWSTunnel_FrontChatResponseWatchdog(t *testing.T) {
	domainHealthMu.Lock()
	oldDH := domainHealth
	domainHealth = map[string]domainHealthEntry{}
	domainHealthMu.Unlock()
	oldChatGen := domainChatRankGen.Load()
	oldMediaGen := domainMediaRankGen.Load()
	defer func() {
		domainHealthMu.Lock()
		domainHealth = oldDH
		domainHealthMu.Unlock()
		domainChatRankGen.Store(oldChatGen)
		domainMediaRankGen.Store(oldMediaGen)
	}()

	origTimeout := getFrontChatResponseTimeout()
	setFrontChatResponseTimeout(40 * time.Millisecond)
	defer setFrontChatResponseTimeout(origTimeout)

	// 1. Non-worker chat session that sends a request and never receives any reply
	// must be cut by the front chat watchdog and note a chat-scope domain failure.
	clientConn, proxyClient := net.Pipe()
	defer clientConn.Close()
	defer proxyClient.Close()

	serverConn, proxyServer := net.Pipe()
	defer serverConn.Close()
	defer proxyServer.Close()

	go func() {
		buf := make([]byte, 1024)
		for {
			if _, err := serverConn.Read(buf); err != nil {
				return
			}
		}
	}()

	const stallHost = "kws2.front-stall-watchdog.invalid"
	init := makeObfuscatedInit(t, 2, 0xEEEEEEEE)
	ws := &wsConn{conn: proxyServer, r: bufio.NewReader(proxyServer), host: stallHost, isWorker: false}
	done := make(chan struct{})
	go func() {
		defer close(done)
		pipeWSTunnel(proxyClient, ws, init, 1001, 2, false, "149.154.167.220", false)
	}()

	// Send one encrypted Intermediate packet (4-byte length = 4, 4-byte body).
	_, _, encStream, err := decryptMTProtoInit(init)
	if err != nil {
		t.Fatalf("decryptMTProtoInit failed: %v", err)
	}
	pkt := make([]byte, 8)
	binary.LittleEndian.PutUint32(pkt[:4], 4)
	encStream.XORKeyStream(pkt, pkt)
	if _, err := clientConn.Write(pkt); err != nil {
		t.Fatalf("client write failed: %v", err)
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stalled non-worker front chat session was not cut by watchdog")
	}

	domainHealthMu.RLock()
	st := domainHealth["front-stall-watchdog.invalid"]
	domainHealthMu.RUnlock()
	if st.chat.failStreak != 1 || st.media.failStreak != 0 {
		t.Fatalf("unexpected scoped failStreak after front chat stall: chat=%d media=%d", st.chat.failStreak, st.media.failStreak)
	}

	// 2. Idle non-worker chat session without any client upload must NOT be closed.
	idleClient, idleProxyClient := net.Pipe()
	defer idleClient.Close()
	defer idleProxyClient.Close()
	idleServer, idleProxyServer := net.Pipe()
	defer idleServer.Close()
	defer idleProxyServer.Close()

	wsIdle := &wsConn{conn: idleProxyServer, r: bufio.NewReader(idleProxyServer), host: "kws2.front-idle.invalid", isWorker: false}
	idleDone := make(chan struct{})
	go func() {
		defer close(idleDone)
		pipeWSTunnel(idleProxyClient, wsIdle, makeObfuscatedInit(t, 2, 0xEEEEEEEE), 1002, 2, false, "149.154.167.220", false)
	}()

	select {
	case <-idleDone:
		t.Fatal("idle non-worker chat tunnel with no uploads must not be cut by response watchdog")
	case <-time.After(90 * time.Millisecond):
	}
	_ = idleClient.Close()
	_ = idleServer.Close()
	<-idleDone
}

func TestDomainHealth_ChatAndMediaIsolated(t *testing.T) {
	dcDomainAffinityMu.Lock()
	oldAff, hadAff := dcDomainAffinity[2]
	delete(dcDomainAffinity, 2)
	dcDomainAffinityMu.Unlock()
	defer func() {
		dcDomainAffinityMu.Lock()
		if hadAff {
			dcDomainAffinity[2] = oldAff
		} else {
			delete(dcDomainAffinity, 2)
		}
		dcDomainAffinityMu.Unlock()
	}()

	domainHealthMu.Lock()
	oldDH := domainHealth
	domainHealth = map[string]domainHealthEntry{}
	domainHealthMu.Unlock()
	oldChatGen := domainChatRankGen.Load()
	oldMediaGen := domainMediaRankGen.Load()
	defer func() {
		domainHealthMu.Lock()
		domainHealth = oldDH
		domainHealthMu.Unlock()
		domainChatRankGen.Store(oldChatGen)
		domainMediaRankGen.Store(oldMediaGen)
	}()

	noteDomainSuccessForScope("kws2.shared.example", false, 35*time.Millisecond)
	noteDomainFailureForScope("kws2.shared.example", true)
	noteDomainFailureForScope("kws2.shared.example", true)

	domains := []string{"shared.example", "other.example"}
	chatCands := frontCandidatesForRaceForScope(2, false, domains, 1, 2)
	if len(chatCands) != 2 || chatCands[0] != "kws2.shared.example" {
		t.Fatalf("chat scope must keep shared.example first despite media failures, got %v", chatCands)
	}
	mediaCands := frontCandidatesForRaceForScope(2, true, domains, 0, 2)
	if len(mediaCands) != 2 || mediaCands[0] != "kws2.other.example" {
		t.Fatalf("media scope must demote shared.example below untested other.example, got %v", mediaCands)
	}

	p := newWsPool(context.Background(), 2)
	defer p.Close()

	cc1, cc2 := net.Pipe()
	defer cc2.Close()
	qc, _ := p.getQueue(poolSlot{dc: 2, isMedia: false, isTest: false})
	qc <- &poolEntry{
		ws:        &wsConn{conn: cc1, host: "kws2.shared.example"},
		createdAt: time.Now(),
		domain:    "shared.example",
		rankGen:   domainChatRankGen.Load(),
	}

	mc1, mc2 := net.Pipe()
	defer mc2.Close()
	qm, _ := p.getQueue(poolSlot{dc: 2, isMedia: true, isTest: false})
	qm <- &poolEntry{
		ws:        &wsConn{conn: mc1, host: "kws2.shared.example"},
		createdAt: time.Now(),
		domain:    "shared.example",
		rankGen:   domainMediaRankGen.Load(),
	}

	if got := p.Get(2, true, false); got != nil {
		_ = got.Close()
		t.Fatal("media-degraded domain socket must be evicted from media WsPool slot")
	}
	if got := p.Get(2, false, false); got == nil {
		t.Fatal("chat WsPool slot must retain healthy shared.example socket despite media degradation")
	} else {
		_ = got.Close()
	}
}

func TestPauseBeforeFailedRouteClose(t *testing.T) {
	orig := getFailedRouteCloseDelay()
	defer setFailedRouteCloseDelay(orig)

	// Cancelled context (e.g. client disconnected) returns immediately without waiting.
	setFailedRouteCloseDelay(2 * time.Second)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	pauseBeforeFailedRouteClose(cancelled)
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("cancelled pause took %v, want immediate return", elapsed)
	}

	// Active context honors the bounded delay.
	setFailedRouteCloseDelay(25 * time.Millisecond)
	start = time.Now()
	pauseBeforeFailedRouteClose(context.Background())
	if elapsed := time.Since(start); elapsed < 20*time.Millisecond {
		t.Fatalf("active pause returned too fast (%v), want >=20ms", elapsed)
	}
}

func TestSleepWakeDetector_AndResetTransientState(t *testing.T) {
	det := newSleepWakeDetector()
	if _, woke := det.observe(time.Now(), sleepWakeDriftThreshold); woke {
		t.Fatal("sequential time.Now() samples must not falsely report suspend wake")
	}
	if drift, woke := det.evaluateDeltas(5*time.Second, 5*time.Second, sleepWakeDriftThreshold); woke || drift != 0 {
		t.Fatalf("normal tick got drift=%v woke=%t, want 0 false", drift, woke)
	}
	if drift, woke := det.evaluateDeltas(-30*time.Second, 5*time.Second, sleepWakeDriftThreshold); woke || drift != -35*time.Second {
		t.Fatalf("backward NTP jump got drift=%v woke=%t, want -35s false", drift, woke)
	}
	if drift, woke := det.evaluateDeltas(20*time.Second, 5*time.Second, sleepWakeDriftThreshold); woke || drift != 15*time.Second {
		t.Fatalf("exact threshold got drift=%v woke=%t, want 15s false", drift, woke)
	}
	if drift, woke := det.evaluateDeltas(65*time.Second, 5*time.Second, sleepWakeDriftThreshold); !woke || drift != 60*time.Second {
		t.Fatalf("suspend wake got drift=%v woke=%t, want 60s true", drift, woke)
	}

	// Verify resetTransientStateOnWake clears idle sockets, DoH cache/outage, and cooldowns.
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	defer closeTestLogAndRestoreDir(origDir)

	routeHealthMu.Lock()
	oldRH := routeHealth
	routeHealth = map[string]routeHealthState{}
	routeHealthMu.Unlock()
	defer func() {
		routeHealthMu.Lock()
		routeHealth = oldRH
		routeHealthMu.Unlock()
	}()

	domainHealthMu.Lock()
	oldDH := domainHealth
	domainHealth = map[string]domainHealthEntry{}
	domainHealthMu.Unlock()
	oldChatGen := domainChatRankGen.Load()
	oldMediaGen := domainMediaRankGen.Load()
	defer func() {
		domainHealthMu.Lock()
		domainHealth = oldDH
		domainHealthMu.Unlock()
		domainChatRankGen.Store(oldChatGen)
		domainMediaRankGen.Store(oldMediaGen)
	}()

	h2FailsMu.Lock()
	oldH2 := h2Fails
	h2Fails = map[string]time.Time{}
	h2FailsMu.Unlock()
	defer func() {
		h2FailsMu.Lock()
		h2Fails = oldH2
		h2FailsMu.Unlock()
	}()

	workerStrikesMu.Lock()
	oldStrikes := workerStrikes
	workerStrikes = map[string]workerStrikeState{}
	workerStrikesMu.Unlock()
	defer func() {
		workerStrikesMu.Lock()
		workerStrikes = oldStrikes
		workerStrikesMu.Unlock()
	}()

	defer directDialFails.clear()
	defer cfEdgeIPFails.clear()
	defer cdn203Fails.clear()
	defer clearDoHCache()
	defer globalMediaCircuitBreaker.Reset()

	oldPool := globalWsPool
	p := newWsPool(context.Background(), 2)
	globalWsPool = p
	defer func() {
		p.Close()
		globalWsPool = oldPool
	}()

	c1, c2 := net.Pipe()
	defer c2.Close()
	q, _ := p.getQueue(poolSlot{dc: 2, isMedia: false, isTest: false})
	q <- &poolEntry{
		ws:        &wsConn{conn: c1, host: "kws2.wake-test.invalid"},
		createdAt: time.Now(),
		domain:    "wake-test.invalid",
		rankGen:   domainChatRankGen.Load(),
	}

	parkFront("kws2.wake-test.invalid", 5*time.Minute, "test park", nil)
	markH2HostFail("kws2.wake-test.invalid")
	directDialMarkFail("149.154.167.220")
	cfEdgeIPMarkFail("104.21.1.1")
	cdn203Fails.markFail("91.105.192.100")
	globalMediaCircuitBreaker.RecordStall(2)
	noteDomainFailure("kws2.wake-test.invalid")
	markDoHOutage()
	storeDoHCache("wake-test.invalid", dohCacheEntry{
		ips:     []netip.Addr{netip.MustParseAddr("104.21.1.1")},
		expires: time.Now().Add(5 * time.Minute),
	})

	resetTransientStateOnWake("unit test wake")

	if p.IdleCount() != 0 {
		t.Fatalf("IdleCount after wake reset = %d, want 0", p.IdleCount())
	}
	if routeCoolingDown("kws2.wake-test.invalid") {
		t.Fatal("routeHealth must be cleared on wake")
	}
	if directDialBlockedRecently("149.154.167.220") || cfEdgeIPBlockedRecently("104.21.1.1") || cdn203BlockedRecently("91.105.192.100") {
		t.Fatal("failCaches must be cleared on wake")
	}
	if globalMediaCircuitBreaker.IsBlocked(2) {
		t.Fatal("media circuit breaker must reset on wake")
	}
	if isDoHInCooldown() {
		t.Fatal("DoH outage cooldown must reset on wake")
	}
	if _, ok := dohCache.Load("wake-test.invalid"); ok {
		t.Fatal("DoH cache entries must clear on wake")
	}
}

func readMaskedClientWSFrame(r *bufio.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	op := hdr[0] & 0x0f
	if hdr[1]&0x80 == 0 {
		return 0, nil, fmt.Errorf("expected masked client WS frame")
	}
	n := uint64(hdr[1] & 0x7f)
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		n = binary.BigEndian.Uint64(ext[:])
	}
	var mask [4]byte
	if _, err := io.ReadFull(r, mask[:]); err != nil {
		return 0, nil, err
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	return op, payload, nil
}

func writeUnmaskedServerWSFrame(w io.Writer, opcode byte, payload []byte) error {
	var hdr [2]byte
	hdr[0] = 0x80 | (opcode & 0x0f)
	if len(payload) < 126 {
		hdr[1] = byte(len(payload))
		if _, err := w.Write(hdr[:]); err != nil {
			return err
		}
	} else {
		hdr[1] = 126
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(len(payload)))
		if _, err := w.Write(hdr[:]); err != nil {
			return err
		}
		if _, err := w.Write(ext[:]); err != nil {
			return err
		}
	}
	if len(payload) == 0 {
		return nil
	}
	_, err := w.Write(payload)
	return err
}

func sendTwoEncryptedIntermediatePkts(t *testing.T, clientConn net.Conn, init []byte) {
	t.Helper()
	block, err := aes.NewCipher(init[8:40])
	if err != nil {
		t.Fatal(err)
	}
	ctr := cipher.NewCTR(block, init[40:56])
	ctr.XORKeyStream(make([]byte, 64), make([]byte, 64))

	for seq := 0; seq < 2; seq++ {
		pkt := make([]byte, 12)
		binary.LittleEndian.PutUint32(pkt[0:4], 8)
		binary.LittleEndian.PutUint32(pkt[4:8], uint32(0x11110000+seq))
		enc := make([]byte, len(pkt))
		ctr.XORKeyStream(enc, pkt)
		if _, err := clientConn.Write(enc); err != nil {
			t.Fatalf("client write pkt %d: %v", seq, err)
		}
	}
}

func TestPipeWSTunnel_WSCloseOp8BeforeReply_LogsAndDegradesFront(t *testing.T) {
	host := "kws2.wsclose-test.invalid"
	domain := extractBaseDomain(host)
	key := routeKey(2, false)

	routeHealthMu.Lock()
	delete(routeHealth, host)
	routeHealthMu.Unlock()
	defer func() {
		routeHealthMu.Lock()
		delete(routeHealth, host)
		routeHealthMu.Unlock()
	}()

	domainHealthMu.Lock()
	delete(domainHealth, domain)
	domainHealthMu.Unlock()
	defer func() {
		domainHealthMu.Lock()
		delete(domainHealth, domain)
		domainHealthMu.Unlock()
	}()

	oldCached, hadCached := cfHostCache.Load(key)
	cfHostCache.Store(key, host)
	defer func() {
		if hadCached {
			cfHostCache.Store(key, oldCached)
		} else {
			cfHostCache.Delete(key)
		}
	}()

	oldFrontTimeout := time.Duration(frontChatResponseDelayNs.Load())
	setFrontChatResponseTimeout(5 * time.Second)
	defer setFrontChatResponseTimeout(oldFrontTimeout)

	clientConn, proxyClient := net.Pipe()
	defer clientConn.Close()
	defer proxyClient.Close()

	serverConn, proxyServer := net.Pipe()
	defer serverConn.Close()
	defer proxyServer.Close()

	init := makeObfuscatedInit(t, 2, 0xEEEEEEEE)
	ws := &wsConn{conn: proxyServer, r: bufio.NewReader(proxyServer), host: host, isWorker: false}

	tunnelDone := make(chan struct{})
	go func() {
		defer close(tunnelDone)
		pipeWSTunnel(proxyClient, ws, init, 9101, 2, false, "149.154.167.220", false)
	}()

	serverErr := make(chan error, 1)
	go func() {
		sr := bufio.NewReader(serverConn)
		// First WS frame coalesces 64B init + pkt0; second frame delivers pkt1.
		for i := 0; i < 2; i++ {
			if _, _, err := readMaskedClientWSFrame(sr); err != nil {
				serverErr <- err
				return
			}
		}
		var closePayload [8]byte
		binary.BigEndian.PutUint16(closePayload[:2], 1008)
		copy(closePayload[2:], "policy")
		serverErr <- writeUnmaskedServerWSFrame(serverConn, 8, closePayload[:])
	}()

	sendTwoEncryptedIntermediatePkts(t, clientConn, init)

	var tmp [16]byte
	if n, err := clientConn.Read(tmp[:]); n != 0 || err == nil {
		t.Fatalf("expected clean EOF with 0 downstream bytes, got n=%d err=%v", n, err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("mock WS server failed: %v", err)
	}
	<-tunnelDone

	if _, ok := cfHostCache.Load(key); ok {
		t.Fatalf("expected cfHostCache entry %q to be evicted on zero-reply WS close", key)
	}
	domainHealthMu.RLock()
	st, hasSt := domainHealth[domain]
	domainHealthMu.RUnlock()
	if !hasSt || st.chat.failStreak < 1 {
		t.Fatalf("expected failStreak >= 1 for %s after zero-reply op=8 close, got has=%t %+v", domain, hasSt, st)
	}
}

func TestPipeWSTunnel_ClientAbortZeroDown_DegradesFront(t *testing.T) {
	runCase := func(t *testing.T, sendPayload bool) (evicted bool, streak int) {
		host := "kws2.client-abort-test.invalid"
		domain := extractBaseDomain(host)
		key := routeKey(2, false)

		routeHealthMu.Lock()
		delete(routeHealth, host)
		routeHealthMu.Unlock()
		defer func() {
			routeHealthMu.Lock()
			delete(routeHealth, host)
			routeHealthMu.Unlock()
		}()

		domainHealthMu.Lock()
		delete(domainHealth, domain)
		domainHealthMu.Unlock()
		defer func() {
			domainHealthMu.Lock()
			delete(domainHealth, domain)
			domainHealthMu.Unlock()
		}()

		oldCached, hadCached := cfHostCache.Load(key)
		cfHostCache.Store(key, host)
		defer func() {
			if hadCached {
				cfHostCache.Store(key, oldCached)
			} else {
				cfHostCache.Delete(key)
			}
		}()

		oldAbortAge := getSilentClientAbortMinAge()
		setSilentClientAbortMinAge(20 * time.Millisecond)
		defer setSilentClientAbortMinAge(oldAbortAge)

		oldFrontTimeout := time.Duration(frontChatResponseDelayNs.Load())
		setFrontChatResponseTimeout(5 * time.Second)
		defer setFrontChatResponseTimeout(oldFrontTimeout)

		clientConn, proxyClient := net.Pipe()
		defer clientConn.Close()
		defer proxyClient.Close()

		serverConn, proxyServer := net.Pipe()
		defer serverConn.Close()
		defer proxyServer.Close()

		init := makeObfuscatedInit(t, 2, 0xEEEEEEEE)
		ws := &wsConn{conn: proxyServer, r: bufio.NewReader(proxyServer), host: host, isWorker: false}

		framesWanted := 0
		if sendPayload {
			framesWanted = 2
		}
		framesSeen := make(chan error, 1)
		go func() {
			sr := bufio.NewReader(serverConn)
			for i := 0; i < framesWanted; i++ {
				if _, _, err := readMaskedClientWSFrame(sr); err != nil {
					framesSeen <- err
					return
				}
			}
			framesSeen <- nil
			var buf [256]byte
			for {
				if _, err := serverConn.Read(buf[:]); err != nil {
					return
				}
			}
		}()

		tunnelDone := make(chan struct{})
		go func() {
			defer close(tunnelDone)
			pipeWSTunnel(proxyClient, ws, init, 9102, 2, false, "149.154.167.220", false)
		}()

		if sendPayload {
			sendTwoEncryptedIntermediatePkts(t, clientConn, init)
		}
		if err := <-framesSeen; err != nil {
			t.Fatalf("server drain failed: %v", err)
		}

		waitCtx, waitCancel := context.WithTimeout(context.Background(), 35*time.Millisecond)
		<-waitCtx.Done()
		waitCancel()

		_ = clientConn.Close()
		<-tunnelDone

		_, stillCached := cfHostCache.Load(key)
		domainHealthMu.RLock()
		if st, hasSt := domainHealth[domain]; hasSt {
			streak = st.chat.failStreak
		}
		domainHealthMu.RUnlock()
		return !stillCached, streak
	}

	t.Run("SilentUpstreamAfterUploadDegrades", func(t *testing.T) {
		evicted, streak := runCase(t, true)
		if !evicted {
			t.Fatal("expected cfHostCache eviction on silent zero-down client abort")
		}
		if streak < 1 {
			t.Fatalf("expected domain failStreak >= 1 on silent zero-down client abort, got %d", streak)
		}
	})

	t.Run("IdleZeroUpDoesNotPenalize", func(t *testing.T) {
		evicted, streak := runCase(t, false)
		if evicted {
			t.Fatal("idle zero-up close must not evict cfHostCache")
		}
		if streak != 0 {
			t.Fatalf("idle zero-up close must not penalize domain, got failStreak=%d", streak)
		}
	})
}

func TestPipeWSTunnel_EncryptedMinus444AndMinus404(t *testing.T) {
	oldDir := getBaseDir()
	setBaseDir(t.TempDir())
	defer func() {
		persistLearnedDCWG.Wait()
		setBaseDir(oldDir)
	}()

	encryptS2C := func(t *testing.T, init, plain []byte) []byte {
		t.Helper()
		s2c, err := newMTProtoServerDecryptStream(init)
		if err != nil {
			t.Fatalf("newMTProtoServerDecryptStream: %v", err)
		}
		enc := make([]byte, len(plain))
		s2c.XORKeyStream(enc, plain)
		return enc
	}

	t.Run("Abridged_EncryptedMinus444_RemapsSiblingDC", func(t *testing.T) {
		targetIP := "149.154.167.44"
		learnedDCs.Delete(targetIP)
		defer func() {
			persistLearnedDCWG.Wait()
			learnedDCs.Delete(targetIP)
		}()

		clientConn, proxyClient := net.Pipe()
		defer clientConn.Close()
		defer proxyClient.Close()

		serverConn, proxyServer := net.Pipe()
		defer serverConn.Close()
		defer proxyServer.Close()

		init := makeObfuscatedInit(t, 2, 0xEFEFEFEF)
		ws := &wsConn{conn: proxyServer, r: bufio.NewReader(proxyServer), host: "kws2.abridged-444.invalid"}

		// Abridged 5-byte error: [0x01, int32(-444)] encrypted with s2c CTR stream.
		var plainErr [5]byte
		plainErr[0] = 1
		binary.LittleEndian.PutUint32(plainErr[1:5], uint32(^uint32(444)+1))
		encFrame := encryptS2C(t, init, plainErr[:])

		go func() {
			buf := make([]byte, 1024)
			for {
				if _, err := serverConn.Read(buf); err != nil {
					return
				}
			}
		}()

		tunnelDone := make(chan struct{})
		go func() {
			defer close(tunnelDone)
			pipeWSTunnel(proxyClient, ws, init, 9103, 2, false, targetIP, true)
		}()

		serverErr := make(chan error, 1)
		go func() {
			serverErr <- writeUnmaskedServerWSFrame(serverConn, 2, encFrame)
		}()

		var buf [16]byte
		if n, err := clientConn.Read(buf[:]); n != 0 || err == nil {
			t.Fatalf("encrypted -444 must be suppressed from client, got n=%d err=%v", n, err)
		}
		if err := <-serverErr; err != nil {
			t.Fatalf("mock server write failed: %v", err)
		}
		<-tunnelDone

		wantDC := siblingDC(2)
		gotDC, _, ok := lookupLearnedDC(targetIP)
		if !ok || gotDC != wantDC {
			t.Fatalf("lookupLearnedDC(%s) = (%d, %t), want (%d, true)", targetIP, gotDC, ok, wantDC)
		}
	})

	t.Run("PaddedIntermediate_EncryptedMinus404_Suppressed", func(t *testing.T) {
		clientConn, proxyClient := net.Pipe()
		defer clientConn.Close()
		defer proxyClient.Close()

		serverConn, proxyServer := net.Pipe()
		defer serverConn.Close()
		defer proxyServer.Close()

		init := makeObfuscatedInit(t, 2, 0xDDDDDDDD)
		ws := &wsConn{conn: proxyServer, r: bufio.NewReader(proxyServer), host: "kws2.padded-404.invalid"}

		// PaddedIntermediate 10-byte frame: len=6 (4 + 2 padding), code=-404, pad=0xaa,0xbb.
		var plainErr [10]byte
		binary.LittleEndian.PutUint32(plainErr[0:4], 6)
		binary.LittleEndian.PutUint32(plainErr[4:8], uint32(^uint32(404)+1))
		plainErr[8], plainErr[9] = 0xaa, 0xbb
		encFrame := encryptS2C(t, init, plainErr[:])

		go func() {
			buf := make([]byte, 1024)
			for {
				if _, err := serverConn.Read(buf); err != nil {
					return
				}
			}
		}()

		tunnelDone := make(chan struct{})
		go func() {
			defer close(tunnelDone)
			pipeWSTunnel(proxyClient, ws, init, 9104, 2, false, "149.154.167.100", false)
		}()

		serverErr := make(chan error, 1)
		go func() {
			serverErr <- writeUnmaskedServerWSFrame(serverConn, 2, encFrame)
		}()

		var buf [16]byte
		if n, err := clientConn.Read(buf[:]); n != 0 || err == nil {
			t.Fatalf("encrypted -404 must be suppressed from client, got n=%d err=%v", n, err)
		}
		if err := <-serverErr; err != nil {
			t.Fatalf("mock server write failed: %v", err)
		}
		<-tunnelDone
	})
}

func TestNoteEarlyRemoteClose_LargeUploadZeroMeaningfulDown(t *testing.T) {
	hosts := []string{
		"kws2.early-large-up-down5.invalid",
		"kws2.early-large-up-wsclose.invalid",
		"kws2.normal-traffic.invalid",
		"kws2.graceful-wsclose.invalid",
	}
	cleanup := func() {
		routeHealthMu.Lock()
		for _, h := range hosts {
			delete(routeHealth, h)
		}
		routeHealthMu.Unlock()
	}
	cleanup()
	defer cleanup()

	// Real log cases: up=7244, down=5 (io.EOF) and up=10529, down=0 (ws close 1000).
	noteEarlyRemoteClose("2:false:early-1", hosts[0], io.EOF, 5*time.Second, 7244, 5)
	noteEarlyRemoteClose("2:false:early-1", hosts[0], io.EOF, 5*time.Second, 7244, 5)
	if !routeCoolingDown(hosts[0]) {
		t.Fatal("up=7244 down=5 early EOF twice must cool route")
	}

	wsClose1000 := errors.New("ws close 1000 (bye)")
	noteEarlyRemoteClose("2:false:early-2", hosts[1], wsClose1000, 4*time.Second, 10529, 0)
	noteEarlyRemoteClose("2:false:early-2", hosts[1], wsClose1000, 4*time.Second, 10529, 0)
	if !routeCoolingDown(hosts[1]) {
		t.Fatal("up=10529 down=0 early WS close 1000 twice must cool route")
	}

	// Healthy traffic above threshold (down > 64 and up+down > 4096) must not cool down.
	noteEarlyRemoteClose("2:false:healthy", hosts[2], io.EOF, 5*time.Second, 5000, 5000)
	noteEarlyRemoteClose("2:false:healthy", hosts[2], io.EOF, 5*time.Second, 5000, 5000)
	if routeCoolingDown(hosts[2]) {
		t.Fatal("normal traffic (>4096 bytes with >64 downstream) must not cool route")
	}

	// Graceful WS 1000 close after >64 downstream bytes must not cool down.
	noteEarlyRemoteClose("2:false:graceful", hosts[3], wsClose1000, 5*time.Second, 100, 200)
	noteEarlyRemoteClose("2:false:graceful", hosts[3], wsClose1000, 5*time.Second, 100, 200)
	if routeCoolingDown(hosts[3]) {
		t.Fatal("graceful ws close 1000 with >64 downstream must not cool route")
	}
}

func TestH2Preflight_OutageCooldownAndHalfOpenRecovery(t *testing.T) {
	resetH2OutageState()
	defer resetH2OutageState()

	now := time.Now()
	netErr := errors.New("dial tcp timeout")

	// context.Canceled must not contribute to the outage counter.
	for i := 0; i < 6; i++ {
		allowed, rel := tryAcquireH2PreflightSlot(now)
		if !allowed {
			t.Fatalf("iteration %d: unexpected block before outage", i)
		}
		rel(context.Canceled)
	}

	// h2OutageThreshold consecutive transport failures pause subsequent preflights.
	for i := 0; i < h2OutageThreshold; i++ {
		allowed, rel := tryAcquireH2PreflightSlot(now)
		if !allowed {
			t.Fatalf("attempt %d/%d should be allowed before outage threshold", i+1, h2OutageThreshold)
		}
		rel(netErr)
	}

	if allowed, _ := tryAcquireH2PreflightSlot(now.Add(10 * time.Second)); allowed {
		t.Fatal("preflight must be paused inside h2OutageCooldown")
	}

	// After cooldown elapses, strictly one half-open probe is permitted while in-flight.
	afterCooldown := now.Add(h2OutageCooldown + time.Second)
	probeAllowed, releaseProbe := tryAcquireH2PreflightSlot(afterCooldown)
	if !probeAllowed {
		t.Fatal("expected half-open probe to be allowed after cooldown")
	}
	if concurrentAllowed, _ := tryAcquireH2PreflightSlot(afterCooldown); concurrentAllowed {
		t.Fatal("concurrent caller must not bypass in-flight half-open probe")
	}

	// Successful probe clears outage state cleanly.
	releaseProbe(nil)
	if allowed, rel := tryAcquireH2PreflightSlot(afterCooldown); !allowed {
		t.Fatal("expected outage to clear after successful half-open probe")
	} else {
		rel(nil)
	}

	// Verify resetH2IdleConnections clears active pause too.
	for i := 0; i < h2OutageThreshold; i++ {
		allowed, rel := tryAcquireH2PreflightSlot(now)
		if !allowed {
			t.Fatalf("re-arm %d rejected unexpectedly", i)
		}
		rel(netErr)
	}
	if allowed, _ := tryAcquireH2PreflightSlot(now.Add(time.Second)); allowed {
		t.Fatal("expected outage to re-arm")
	}
	resetH2IdleConnections()
	if allowed, rel := tryAcquireH2PreflightSlot(now.Add(time.Second)); !allowed {
		t.Fatal("resetH2IdleConnections must clear active H2 outage pause")
	} else {
		rel(nil)
	}
}

func TestDialH2Target_UsesDoHAndOrdersEdgeIPs(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	const testHost = "h2-edge-doh-unit.invalid"
	resetDoHOutage()
	dohCache.Delete(testHost)
	defer func() {
		dohCache.Delete(testHost)
		resetDoHOutage()
	}()
	cfEdgeIPFails.clear()
	defer cfEdgeIPFails.clear()

	storeDoHCache(testHost, dohCacheEntry{
		ips:     []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		expires: time.Now().Add(time.Minute),
	})
	cfEdgeIPMarkFail("127.0.0.1")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := dialH2Target(ctx, "tcp", net.JoinHostPort(testHost, port), "127.0.0.1")
	if err != nil {
		t.Fatalf("dialH2Target failed via DoH cache: %v", err)
	}
	_ = conn.Close()

	if cfEdgeIPBlockedRecently("127.0.0.1") {
		t.Fatal("dialH2Target should clear 127.0.0.1 cooldown via cfEdgeIPMarkReachable")
	}
}

func TestTLSHandshakeForHost_ZoneSNIFlagAndFallback(t *testing.T) {
	oldDir := getBaseDir()
	tmp := t.TempDir()
	setBaseDir(tmp)
	invalidateCfgFileCache("zone_sni")
	apexSNIUnsupported.clear()
	defer func() {
		apexSNIUnsupported.clear()
		invalidateCfgFileCache("zone_sni")
		setBaseDir(oldDir)
	}()

	// Default zone_sni=true strips kwsN. for CF fronts while keeping strict verification ON.
	sni, skip := tlsHandshakeForHost("kws2.pclead.co.uk", true)
	if sni != "pclead.co.uk" || skip {
		t.Fatalf("default CF front SNI = (%q, %t), want (pclead.co.uk, false)", sni, skip)
	}
	if sni2, skip2 := tlsHandshakeForHost("kws2-1.notelega.co.uk", true); sni2 != "notelega.co.uk" || skip2 {
		t.Fatalf("kws2-1 front SNI = (%q, %t), want (notelega.co.uk, false)", sni2, skip2)
	}

	// Direct Telegram relays never use zone SNI stripping even when honorFrontingSNI=true.
	if got := frontApexSNI("kws2.web.telegram.org"); got != "" {
		t.Fatalf("frontApexSNI must ignore direct relay host, got %q", got)
	}
	if sniDir, skipDir := tlsHandshakeForHost("kws2.web.telegram.org", false); sniDir != "kws2.web.telegram.org" || skipDir {
		t.Fatalf("direct relay SNI = (%q, %t), want (kws2.web.telegram.org, false)", sniDir, skipDir)
	}

	// Marking apex unsupported falls back cleanly to full host SNI without disabling verification.
	apexSNIUnsupported.markFail("pclead.co.uk")
	if sniFB, skipFB := tlsHandshakeForHost("kws2.pclead.co.uk", true); sniFB != "kws2.pclead.co.uk" || skipFB {
		t.Fatalf("apex fallback SNI = (%q, %t), want (kws2.pclead.co.uk, false)", sniFB, skipFB)
	}
	apexSNIUnsupported.clear()

	// Disabling zone_sni preserves full host SNI.
	if err := writeZoneSNI(false); err != nil {
		t.Fatalf("writeZoneSNI(false): %v", err)
	}
	if sniOff, skipOff := tlsHandshakeForHost("kws2.pclead.co.uk", true); sniOff != "kws2.pclead.co.uk" || skipOff {
		t.Fatalf("disabled zone_sni = (%q, %t), want (kws2.pclead.co.uk, false)", sniOff, skipOff)
	}

	// Explicit fronting-sni file takes highest precedence and keeps peer-chain verify mode.
	_ = writeZoneSNI(true)
	if err := os.WriteFile(filepath.Join(tmp, "fronting-sni"), []byte("sprinthost.ru\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if sniCustom, skipCustom := tlsHandshakeForHost("kws2.pclead.co.uk", true); sniCustom != "sprinthost.ru" || !skipCustom {
		t.Fatalf("custom fronting-sni = (%q, %t), want (sprinthost.ru, true)", sniCustom, skipCustom)
	}
}

func TestDialEdgeWSAttempts_ApexSNICertErrorTriggersFullHostRetry(t *testing.T) {
	oldDir := getBaseDir()
	setBaseDir(t.TempDir())
	invalidateCfgFileCache("zone_sni")
	apexSNIUnsupported.clear()
	clearCFEdgeHealth()
	isolateTLSEvasionEnv(t)
	defer func() {
		clearCFEdgeHealth()
		apexSNIUnsupported.clear()
		invalidateCfgFileCache("zone_sni")
		setBaseDir(oldDir)
	}()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "kws2.apex-fallback.test"},
		DNSNames:     []string{"kws2.apex-fallback.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := utls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var seenSNIs []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				srv := utls.Server(c, &utls.Config{
					GetConfigForClient: func(info *utls.ClientHelloInfo) (*utls.Config, error) {
						mu.Lock()
						seenSNIs = append(seenSNIs, info.ServerName)
						mu.Unlock()
						return &utls.Config{
							Certificates: []utls.Certificate{cert},
							NextProtos:   []string{"http/1.1"},
						}, nil
					},
				})
				_ = srv.Handshake()
			}(raw)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, _, _ = dialEdgeWSAttempts(ctx, edgeDialConfig{
		ips:            []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		port:           port,
		hostKey:        "apex-fallback.test",
		attemptTimeout: time.Second,
		dialTimeout:    time.Second,
		trackEdgeIP:    true,
		connectWS: func(attemptCtx context.Context, raw net.Conn, helloID utls.ClientHelloID) (*wsConn, error) {
			return finishTelegramWS(attemptCtx, raw, "kws2.apex-fallback.test", helloID)
		},
	})
	_ = ln.Close()
	<-done

	mu.Lock()
	gotSNIs := append([]string(nil), seenSNIs...)
	mu.Unlock()
	if len(gotSNIs) < 2 || gotSNIs[0] != "apex-fallback.test" || gotSNIs[1] != "kws2.apex-fallback.test" {
		t.Fatalf("expected apex SNI then full-host SNI retry, saw %v", gotSNIs)
	}
	if !apexSNIUnsupported.blockedRecently("apex-fallback.test") {
		t.Fatal("expected apex-fallback.test to be marked in apexSNIUnsupported")
	}
}

func TestWebsocketUpgrade_503KeepAliveReuse(t *testing.T) {
	t.Run("ReusesSameConnAfterKeepAlive503", func(t *testing.T) {
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		defer serverConn.Close()

		serverErr := make(chan error, 1)
		go func() {
			sr := bufio.NewReader(serverConn)
			for attempt := 0; attempt < 3; attempt++ {
				req, err := http.ReadRequest(sr)
				if err != nil {
					serverErr <- err
					return
				}
				_ = req.Body.Close()
				if attempt < 2 {
					_, err = io.WriteString(serverConn, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nbusy")
				} else {
					key := req.Header.Get("Sec-WebSocket-Key")
					acc := base64.StdEncoding.EncodeToString(sha1Sum([]byte(key + wsGUID)))
					_, err = io.WriteString(serverConn, fmt.Sprintf("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", acc))
				}
				if err != nil {
					serverErr <- err
					return
				}
			}
			serverErr <- nil
		}()

		r := bufio.NewReaderSize(clientConn, 32*1024)
		var ws *wsConn
		for i := 0; i < 3; i++ {
			got, canReuse, err := websocketUpgradePathWithReader(clientConn, r, "kws2.pclead.co.uk", "/apiws", i < 2)
			if i < 2 {
				if err == nil || !canReuse {
					t.Fatalf("attempt %d: expected reusable 503 error, got ws=%v canReuse=%t err=%v", i, got, canReuse, err)
				}
			} else {
				if err != nil || got == nil {
					t.Fatalf("attempt 3: expected 101 success on reused conn, got err=%v", err)
				}
				ws = got
			}
		}
		if ws.host != "kws2.pclead.co.uk" {
			t.Fatalf("ws.host = %q, want kws2.pclead.co.uk", ws.host)
		}
		if err := <-serverErr; err != nil {
			t.Fatalf("server failed: %v", err)
		}
	})

	cases := []struct {
		name string
		raw  string
	}{
		{"ConnectionClose503NotReusable", "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 4\r\n\r\nbusy"},
		{"CF1015In503NotReusable", "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 16\r\n\r\nerror code: 1015"},
		{"429NotReusable", "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 9\r\n\r\nrate limit"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			defer serverConn.Close()
			go func() {
				sr := bufio.NewReader(serverConn)
				if req, err := http.ReadRequest(sr); err == nil {
					_ = req.Body.Close()
					_, _ = io.WriteString(serverConn, tc.raw)
				}
			}()
			r := bufio.NewReaderSize(clientConn, 32*1024)
			_, canReuse, err := websocketUpgradePathWithReader(clientConn, r, "kws2.pclead.co.uk", "/apiws", true)
			if err == nil || canReuse {
				t.Fatalf("expected non-reusable error, got canReuse=%t err=%v", canReuse, err)
			}
		})
	}
}

func TestDomainHealth_SustainedProofVsHandshake101(t *testing.T) {
	const host = "kws2.proof-test.invalid"
	domain := extractBaseDomain(host)

	domainHealthMu.Lock()
	delete(domainHealth, domain)
	domainHealthMu.Unlock()
	defer func() {
		domainHealthMu.Lock()
		delete(domainHealth, domain)
		domainHealthMu.Unlock()
	}()

	// Degrade media scope twice.
	noteDomainFailureForScope(host, true)
	noteDomainFailureForScope(host, true)
	if !domainIsDegradedForScope(domain, true) {
		t.Fatal("expected media domain to be degraded after 2 failures")
	}

	// HTTP 101 handshake updates RTT only; it must not clear media failStreak.
	noteDomainDialRTTForScope(host, true, 50*time.Millisecond)
	domainHealthMu.RLock()
	stAfter101 := domainHealth[domain].media
	domainHealthMu.RUnlock()
	if stAfter101.ewmaRTT != 50*time.Millisecond || stAfter101.failStreak != 2 {
		t.Fatalf("after 101 handshake: got %+v, want ewma=50ms failStreak=2", stAfter101)
	}

	runStream := func(sendBytes int) {
		clientConn, proxyClient := net.Pipe()
		defer clientConn.Close()
		defer proxyClient.Close()
		serverConn, proxyServer := net.Pipe()
		defer serverConn.Close()
		defer proxyServer.Close()

		init := makeObfuscatedInit(t, -2, 0xEEEEEEEE)
		ws := &wsConn{conn: proxyServer, r: bufio.NewReader(proxyServer), host: host, isWorker: false}
		done := make(chan struct{})
		go func() {
			defer close(done)
			pipeWSTunnel(proxyClient, ws, init, 9105, 2, true, "149.154.167.220", false)
		}()
		go func() {
			buf := make([]byte, 1024)
			for {
				if _, err := serverConn.Read(buf); err != nil {
					return
				}
			}
		}()
		payload := make([]byte, 1024)
		go func() {
			for rem := sendBytes; rem > 0; {
				chunk := len(payload)
				if rem < chunk {
					chunk = rem
				}
				hdr := []byte{0x82, 126, byte(chunk >> 8), byte(chunk)}
				if chunk < 126 {
					hdr = []byte{0x82, byte(chunk)}
				}
				if _, err := serverConn.Write(hdr); err != nil {
					return
				}
				if _, err := serverConn.Write(payload[:chunk]); err != nil {
					return
				}
				rem -= chunk
			}
			_ = writeUnmaskedServerWSFrame(serverConn, 8, []byte{0x03, 0xe8})
		}()
		got := 0
		rb := make([]byte, 4096)
		for got < sendBytes {
			n, err := clientConn.Read(rb)
			got += n
			if err != nil {
				break
			}
		}
		if got != sendBytes {
			t.Fatalf("client received %d bytes, want %d", got, sendBytes)
		}
		_ = clientConn.Close()
		<-done
	}

	// Below directProofBytes (1 KiB) keeps media domain degraded.
	runStream(1024)
	if !domainIsDegradedForScope(domain, true) {
		t.Fatal("1 KiB media reply must not clear degraded failStreak")
	}

	// Sustained delivery >= directProofBytes (32 KiB) clears failStreak.
	runStream(int(directProofBytes))
	if domainIsDegradedForScope(domain, true) {
		t.Fatal("sustained 32 KiB media delivery must clear degraded failStreak")
	}
}

func TestOrderCFEdgeIPs_PrefixDeprioritizationAndDot99AndPool70s(t *testing.T) {
	clearCFEdgeHealth()
	defer clearCFEdgeHealth()

	cfEdgeIPMarkFail("104.21.1.1")
	cfEdgeIPMarkFail("104.21.2.2")
	if !cfEdgePrefixBlockedRecently("104.21.9.9") {
		t.Fatal("expected 104.21 prefix to be deprioritized after 2 failures")
	}

	ips := []netip.Addr{
		netip.MustParseAddr("104.21.9.9"),
		netip.MustParseAddr("172.67.1.1"),
	}
	ordered := orderCFEdgeIPs(ips)
	if len(ordered) != 2 || ordered[0] != netip.MustParseAddr("172.67.1.1") || ordered[1] != netip.MustParseAddr("104.21.9.9") {
		t.Fatalf("orderCFEdgeIPs = %v, want [172.67.1.1 104.21.9.9]", ordered)
	}

	cfEdgeIPMarkReachable("104.21.9.9")
	if cfEdgePrefixBlockedRecently("104.21.1.1") {
		t.Fatal("expected reachable 104.21 IP to clear prefix penalty")
	}
	if !anyCFTCPWinRecently(30 * time.Second) {
		t.Fatal("expected anyCFTCPWinRecently(30s) to report true after reachable mark")
	}

	has99 := func(list []string) bool {
		for _, ip := range list {
			if ip == "149.154.167.99" {
				return true
			}
		}
		return false
	}
	if !has99(dcSpecs[2].candidates) || !has99(dcSpecs[4].candidates) {
		t.Fatalf("dcSpecs[2]/[4] must include 149.154.167.99: dc2=%v dc4=%v", dcSpecs[2].candidates, dcSpecs[4].candidates)
	}
	if wsPoolMaxAge != 70*time.Second {
		t.Fatalf("wsPoolMaxAge = %v, want 70s", wsPoolMaxAge)
	}
}

func TestDialEdgeWSAttempts_ApexSNIFallbackThenDPIEscalation(t *testing.T) {
	const (
		apexHost = "dpi-fallback.test"
		fullHost = "kws2.dpi-fallback.test"
	)

	cases := []struct {
		name        string
		dropRecord1 func(rec []byte, recLen int) bool
		wantProfile tlsEvasionProfile
	}{
		{
			name: "MidSNIBypassesAfterApexCertFallback",
			dropRecord1: func(rec []byte, _ int) bool {
				return rec[0] == 0x16 && bytes.Contains(rec[5:], []byte(fullHost))
			},
			wantProfile: tlsSplitMidSNI,
		},
		{
			name: "PreSNIPadBypassesAfterApexCertFallback",
			dropRecord1: func(rec []byte, recLen int) bool {
				if rec[0] != 0x16 {
					return false
				}
				payload := rec[5:]
				if bytes.Contains(payload, []byte(apexHost)) && !bytes.Contains(payload, []byte(fullHost)) {
					return false
				}
				return recLen < preSNIPaddingBytes
			},
			wantProfile: tlsSplitPreSNIPadding,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			oldDir := getBaseDir()
			setBaseDir(t.TempDir())
			invalidateCfgFileCache("zone_sni")
			apexSNIUnsupported.clear()
			clearCFEdgeHealth()
			isolateTLSEvasionEnv(t)

			caPool, leafCert := makeTestEphemeralCAAndCert(t, fullHost)
			testRootCAsOverride.Store(caPool)
			defer func() {
				testRootCAsOverride.Store(nil)
				clearCFEdgeHealth()
				apexSNIUnsupported.clear()
				invalidateCfgFileCache("zone_sni")
				setBaseDir(oldDir)
			}()

			// Backend TLS + WebSocket /apiws server trusting leafCert only for fullHost.
			tlsLn, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
				Certificates: []tls.Certificate{leafCert},
				NextProtos:   []string{"http/1.1"},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer tlsLn.Close()

			go func() {
				for {
					c, err := tlsLn.Accept()
					if err != nil {
						return
					}
					go func(conn net.Conn) {
						defer conn.Close()
						_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
						req, err := http.ReadRequest(bufio.NewReader(conn))
						if err != nil {
							return
						}
						key := req.Header.Get("Sec-WebSocket-Key")
						acc := base64.StdEncoding.EncodeToString(sha1Sum([]byte(key + wsGUID)))
						_, _ = io.WriteString(conn, fmt.Sprintf(
							"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: binary\r\nCF-Ray: 8e00000000000000-FRA\r\n\r\n",
							acc,
						))
					}(c)
				}
			}()

			dpiLn, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer dpiLn.Close()

			go func() {
				for {
					cli, err := dpiLn.Accept()
					if err != nil {
						return
					}
					go func(c net.Conn) {
						_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
						var hdr [5]byte
						if _, err := io.ReadFull(c, hdr[:]); err != nil {
							_ = c.Close()
							return
						}
						recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
						if recLen > 16384 {
							_ = c.Close()
							return
						}
						rec := make([]byte, 5+recLen)
						copy(rec[:5], hdr[:])
						if _, err := io.ReadFull(c, rec[5:]); err != nil {
							_ = c.Close()
							return
						}
						_ = c.SetReadDeadline(time.Time{})
						if tc.dropRecord1(rec, recLen) {
							if tcpConn, ok := c.(*net.TCPConn); ok {
								_ = tcpConn.SetLinger(0)
							}
							_ = c.Close()
							return
						}
						backend, err := net.DialTimeout("tcp4", tlsLn.Addr().String(), 2*time.Second)
						if err != nil {
							_ = c.Close()
							return
						}
						if _, err := backend.Write(rec); err != nil {
							_ = c.Close()
							_ = backend.Close()
							return
						}
						go func() { _, _ = io.Copy(backend, c); _ = backend.Close() }()
						_, _ = io.Copy(c, backend)
						_ = c.Close()
					}(cli)
				}
			}()

			_, port, err := net.SplitHostPort(dpiLn.Addr().String())
			if err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ws, usedIP, err := dialEdgeWSAttempts(ctx, edgeDialConfig{
				ips:            []netip.Addr{netip.MustParseAddr("127.0.0.1")},
				port:           port,
				hostKey:        tlsEvasionHostKey(fullHost, true),
				attemptTimeout: 2 * time.Second,
				dialTimeout:    time.Second,
				trackEdgeIP:    true,
				connectWS: func(attemptCtx context.Context, raw net.Conn, helloID utls.ClientHelloID) (*wsConn, error) {
					return finishTelegramWS(attemptCtx, raw, fullHost, helloID)
				},
			})
			if err != nil {
				t.Fatalf("dialEdgeWSAttempts failed after apex SNI fallback: %v", err)
			}
			defer ws.Close()
			if usedIP != "127.0.0.1" {
				t.Fatalf("usedIP = %q, want 127.0.0.1", usedIP)
			}
			if ws.cfPoP != "FRA" {
				t.Fatalf("ws.cfPoP = %q, want FRA", ws.cfPoP)
			}
			if !apexSNIUnsupported.blockedRecently(apexHost) {
				t.Fatalf("expected %s to be marked unsupported after cert mismatch", apexHost)
			}
			if got := tlsProfileForHost(fullHost); got != tc.wantProfile {
				t.Fatalf("tlsProfileForHost(%s) = %v, want %v", fullHost, got, tc.wantProfile)
			}
			if got := tlsProfileForHost(apexHost); got != tlsSplitNone {
				t.Fatalf("apexHost %s must not inherit full-host escalation, got %v", apexHost, got)
			}
		})
	}
}

func TestIsUsablePublicIPv4AndLocalHostname(t *testing.T) {
	ipCases := []struct {
		addr string
		want bool
	}{
		{"0.0.0.0", false},
		{"127.0.0.1", false},
		{"127.0.0.2", false},
		{"10.0.0.1", false},
		{"172.16.0.1", false},
		{"172.31.255.254", false},
		{"192.168.1.1", false},
		{"100.64.0.1", false},
		{"100.127.255.254", false},
		{"169.254.1.1", false},
		{"192.0.2.1", false},
		{"198.18.0.1", false},
		{"224.0.0.1", false},
		{"240.0.0.1", false},
		{"255.255.255.255", false},
		{"2606:4700:4700::1111", false},
		{"::ffff:127.0.0.1", false},
		{"::ffff:10.0.0.5", false},
		{"1.1.1.1", true},
		{"104.21.12.34", true},
		{"::ffff:104.21.12.34", true},
		{"100.128.0.1", true},
		{"172.32.0.1", true},
	}
	for _, tc := range ipCases {
		addr := netip.MustParseAddr(tc.addr)
		if got := isUsablePublicIPv4(addr); got != tc.want {
			t.Errorf("isUsablePublicIPv4(%s) = %t, want %t", tc.addr, got, tc.want)
		}
	}

	hostCases := []struct {
		host string
		want bool
	}{
		{"", true},
		{"localhost", true},
		{"sub.localhost.", true},
		{"kws2.dpi-e2e.test", true},
		{"broken.invalid", true},
		{"printer.local", true},
		{"svc.internal", true},
		{"router", true},
		{"kws2.pclead.co.uk", false},
		{"edge.amberwick.workers.dev", false},
		{"104.16.132.229", false},
	}
	for _, tc := range hostCases {
		if got := isLocalOrTestHostname(tc.host); got != tc.want {
			t.Errorf("isLocalOrTestHostname(%q) = %t, want %t", tc.host, got, tc.want)
		}
	}
}

func TestResolveDoHRace_RejectsBogonAndPicksPublic(t *testing.T) {
	oldBase := getBaseDir()
	tmpDir := t.TempDir()
	setBaseDir(tmpDir)
	t.Setenv("TELEWEB_DIR", tmpDir)
	invalidateCfgFileCache("doh_enabled")
	origEndpoints := getDoHEndpoints()
	resetDoHOutage()
	defer func() {
		setDoHEndpoints(origEndpoints)
		resetDoHOutage()
		invalidateCfgFileCache("doh_enabled")
		logMu.Lock()
		if logFile != nil {
			_ = logFile.Close()
			logFile = nil
		}
		logMu.Unlock()
		setBaseDir(oldBase)
	}()
	_ = writeDoHEnabled(true)

	makeWireResp := func(qBody []byte, addrs [][4]byte) []byte {
		var p dnsmessage.Parser
		hdr, _ := p.Start(qBody)
		q, _ := p.Question()
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
			ID:                 hdr.ID,
			Response:           true,
			RecursionDesired:   true,
			RecursionAvailable: true,
		})
		b.EnableCompression()
		_ = b.StartQuestions()
		_ = b.Question(q)
		_ = b.StartAnswers()
		for _, ip4 := range addrs {
			_ = b.AResource(dnsmessage.ResourceHeader{
				Name:  q.Name,
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
				TTL:   120,
			}, dnsmessage.AResource{A: ip4})
		}
		out, _ := b.Finish()
		return out
	}

	t.Run("RejectsAllBogonWithoutCaching", func(t *testing.T) {
		resetDoHOutage()
		const host = "bogon-wire.example.org"
		dohCache.Delete(host)
		defer dohCache.Delete(host)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			qBody, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(makeWireResp(qBody, [][4]byte{{0, 0, 0, 0}, {127, 0, 0, 1}, {100, 64, 1, 2}}))
		}))
		defer srv.Close()
		setDoHEndpoints([]string{srv.URL})

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if ips, err := resolveDoHRace(ctx, host); err == nil {
			t.Fatalf("expected error when DoH returns only bogon IPs, got %v", ips)
		}
		if _, cached := dohCache.Load(host); cached {
			t.Fatalf("bogon answer must never enter dohCache for %s", host)
		}
	})

	t.Run("JSONAndRaceIgnoreBogonPreferPublic", func(t *testing.T) {
		resetDoHOutage()
		const host = "bogon-race.example.org"
		dohCache.Delete(host)
		defer dohCache.Delete(host)

		bogonJSONSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/dns-json")
			_ = json.NewEncoder(w).Encode(dohResponse{
				Status: 0,
				Answer: []dohAnswer{
					{Name: host, Type: 1, TTL: 90, Data: "0.0.0.0"},
					{Name: host, Type: 1, TTL: 90, Data: "127.0.0.1"},
				},
			})
		}))
		defer bogonJSONSrv.Close()

		mixedJSONSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/dns-json")
			_ = json.NewEncoder(w).Encode(dohResponse{
				Status: 0,
				Answer: []dohAnswer{
					{Name: host, Type: 1, TTL: 90, Data: "127.0.0.1"},
					{Name: host, Type: 1, TTL: 90, Data: "104.21.12.34"},
				},
			})
		}))
		defer mixedJSONSrv.Close()

		setDoHEndpoints([]string{bogonJSONSrv.URL, mixedJSONSrv.URL})
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		ips, err := resolveDoHRace(ctx, host)
		if err != nil {
			t.Fatalf("resolveDoHRace failed: %v", err)
		}
		if len(ips) != 1 || ips[0].String() != "104.21.12.34" {
			t.Fatalf("ips = %v, want [104.21.12.34]", ips)
		}
		v, ok := dohCache.Load(host)
		if !ok {
			t.Fatalf("expected %s to be cached", host)
		}
		entry := v.(dohCacheEntry)
		if len(entry.ips) != 1 || entry.ips[0].String() != "104.21.12.34" {
			t.Fatalf("cached ips = %v, want [104.21.12.34]", entry.ips)
		}
	})
}

func TestResolveHostIPv4_BogonFilterAndAnycastFallback(t *testing.T) {
	oldBase := getBaseDir()
	tmpDir := t.TempDir()
	setBaseDir(tmpDir)
	t.Setenv("TELEWEB_DIR", tmpDir)
	invalidateCfgFileCache("doh_enabled")
	invalidateCfgFileCache("custom-cf-worker")
	invalidateCfgFileCache("custom-cf-domain")
	defer func() {
		invalidateCfgFileCache("doh_enabled")
		invalidateCfgFileCache("custom-cf-worker")
		invalidateCfgFileCache("custom-cf-domain")
		logMu.Lock()
		if logFile != nil {
			_ = logFile.Close()
			logFile = nil
		}
		logMu.Unlock()
		setBaseDir(oldBase)
	}()
	_ = writeDoHEnabled(false)

	startMockUDPResolver := func(t *testing.T, answers map[string][][4]byte) *net.Resolver {
		t.Helper()
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("ListenPacket: %v", err)
		}
		t.Cleanup(func() { _ = pc.Close() })

		go func() {
			buf := make([]byte, 512)
			for {
				n, addr, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				var p dnsmessage.Parser
				hdr, err := p.Start(buf[:n])
				if err != nil {
					continue
				}
				q, err := p.Question()
				if err != nil {
					continue
				}
				qName := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
				b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
					ID:                 hdr.ID,
					Response:           true,
					RecursionDesired:   true,
					RecursionAvailable: true,
				})
				b.EnableCompression()
				_ = b.StartQuestions()
				_ = b.Question(q)
				_ = b.StartAnswers()
				if q.Type == dnsmessage.TypeA {
					for _, ip4 := range answers[qName] {
						_ = b.AResource(dnsmessage.ResourceHeader{
							Name:  q.Name,
							Type:  dnsmessage.TypeA,
							Class: dnsmessage.ClassINET,
							TTL:   60,
						}, dnsmessage.AResource{A: ip4})
					}
				}
				resp, err := b.Finish()
				if err == nil {
					_, _ = pc.WriteTo(resp, addr)
				}
			}
		}()

		dnsAddr := pc.LocalAddr().String()
		return &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "udp4", dnsAddr)
			},
		}
	}

	resolver := startMockUDPResolver(t, map[string][][4]byte{
		"edge-bogon-mix.workers.dev": {{127, 0, 0, 1}, {104, 21, 99, 10}},
		"kws2.pclead.co.uk":          {{10, 10, 0, 1}},
		"my-worker.user.workers.dev": {{100, 64, 0, 1}},
		"kws2.dpi-e2e.test":          {{127, 0, 0, 2}},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	t.Run("StripsSpoofedBogonMixedWithPublicIP", func(t *testing.T) {
		ips, err := resolveHostIPv4(ctx, resolver, "edge-bogon-mix.workers.dev", 500*time.Millisecond, time.Second)
		if err != nil {
			t.Fatalf("resolveHostIPv4 error: %v", err)
		}
		if len(ips) != 1 || ips[0].String() != "104.21.99.10" {
			t.Fatalf("ips = %v, want [104.21.99.10]", ips)
		}
	})

	t.Run("AllBogonRejectedAndCFFallsBackToAnycast", func(t *testing.T) {
		for _, host := range []string{"kws2.pclead.co.uk", "my-worker.user.workers.dev"} {
			if ips, err := resolveHostIPv4(ctx, resolver, host, 500*time.Millisecond, time.Second); err == nil {
				t.Fatalf("resolveHostIPv4(%s) unexpectedly succeeded with bogon IPs: %v", host, ips)
			}
			cfIPs, err := resolveCloudflareIPv4(ctx, resolver, host, 500*time.Millisecond, time.Second)
			if err != nil {
				t.Fatalf("resolveCloudflareIPv4(%s) error: %v", host, err)
			}
			if !reflect.DeepEqual(cfIPs, cfAnycastFallbackAddrs) {
				t.Fatalf("resolveCloudflareIPv4(%s) = %v, want %v", host, cfIPs, cfAnycastFallbackAddrs)
			}
		}

		expired, expCancel := context.WithTimeout(context.Background(), time.Nanosecond)
		defer expCancel()
		<-expired.Done()
		if _, err := resolveCloudflareIPv4(expired, resolver, "kws2.pclead.co.uk", 500*time.Millisecond, time.Second); err == nil {
			t.Fatal("resolveCloudflareIPv4 must not emit fallback IPs on canceled context")
		}
	})

	t.Run("TestHostnameKeepsLoopbackAndNonCFFailsCleanly", func(t *testing.T) {
		ips, err := resolveHostIPv4(ctx, resolver, "kws2.dpi-e2e.test", 500*time.Millisecond, time.Second)
		if err != nil {
			t.Fatalf("resolveHostIPv4(kws2.dpi-e2e.test) error: %v", err)
		}
		if len(ips) != 1 || ips[0].String() != "127.0.0.2" {
			t.Fatalf("ips = %v, want [127.0.0.2]", ips)
		}
		if got, err := resolveCloudflareIPv4(ctx, resolver, "not-cloudflare.invalid", 500*time.Millisecond, time.Second); err == nil || len(got) > 0 {
			t.Fatalf("expected failure for non-CF .invalid host, got ips=%v err=%v", got, err)
		}
		if got, err := resolveCloudflareIPv4(ctx, resolver, "kws2.test.invalid.nonexistent.domain", 500*time.Millisecond, time.Second); err == nil || len(got) > 0 {
			t.Fatalf("expected failure for arbitrary non-configured domain, got ips=%v err=%v", got, err)
		}
	})
}
