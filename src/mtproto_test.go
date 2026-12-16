package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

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

func TestDirectCheckIPsMatchDialEndpoints(t *testing.T) {
	old := getBaseDir()
	setBaseDir(t.TempDir())
	defer setBaseDir(old)
	for dc := 1; dc <= 5; dc++ {
		checks := directWSCheckIPsForDC(dc)
		endpoints := directWSEndpointsForDC(dc, false, false)
		if len(checks) == 0 || len(checks) != len(endpoints) {
			t.Fatalf("DC%d checks=%v endpoints=%v", dc, checks, endpoints)
		}
		for i, ep := range endpoints {
			if checks[i] != ep.ip {
				t.Errorf("DC%d check %s differs from dial endpoint %s", dc, checks[i], ep.ip)
			}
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

func TestParseMTProtoDCAndMediaFlag(t *testing.T) {
	makeInit := func(dcIndex int16) []byte { return makeObfuscatedInit(t, dcIndex, 0xEEEEEEEE) }
	if dc, media, ok := parseMTProtoDC(makeInit(2)); !ok || dc != 2 || media {
		t.Fatalf("normal DC parse=(%d,%t,%t)", dc, media, ok)
	}
	if dc, media, ok := parseMTProtoDC(makeInit(-4)); !ok || dc != 4 || !media {
		t.Fatalf("media DC parse=(%d,%t,%t)", dc, media, ok)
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

func TestCandidateIngressesForDC(t *testing.T) {
	dc2Candidates := dcSpecs[2].candidates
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

	dc1Candidates := dcSpecs[1].candidates
	if len(dc1Candidates) < 3 || dc1Candidates[0] != "149.154.175.50" {
		t.Errorf("unexpected DC1 candidates: %#v", dc1Candidates)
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
	stripped, err := extractH2MTProtoPayload(0xEFEFEFEF, abridgedShort)
	if err != nil || !bytes.Equal(stripped, []byte{1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Fatalf("abridged short prefix mismatch: %v err=%v", stripped, err)
	}

	// Abridged extended length (>= 0x7f): 4 byte prefix (0x7f, len0, len1, len2)
	abridgedLong := []byte{0x7f, 0x80, 0x00, 0x00, 10, 20, 30, 40}
	stripped, err = extractH2MTProtoPayload(0xEFEFEFEF, abridgedLong)
	if err != nil || !bytes.Equal(stripped, []byte{10, 20, 30, 40}) {
		t.Fatalf("abridged long prefix mismatch: %v err=%v", stripped, err)
	}

	// Intermediate: 4 byte little-endian length
	intermediate := []byte{0x04, 0x00, 0x00, 0x00, 99, 98, 97, 96}
	stripped, err = extractH2MTProtoPayload(0xEEEEEEEE, intermediate)
	if err != nil || !bytes.Equal(stripped, []byte{99, 98, 97, 96}) {
		t.Fatalf("intermediate prefix mismatch: %v err=%v", stripped, err)
	}

	// Raw / Unknown
	raw := []byte{1, 2, 3}
	stripped, err = extractH2MTProtoPayload(0x12345678, raw)
	if err != nil || !bytes.Equal(stripped, raw) {
		t.Fatalf("unknown proto mismatch: %v err=%v", stripped, err)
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

func TestMTProtoReqPQMultiAndResPQValidation(t *testing.T) {
	init, encStream, _, err := generateMTProtoRelayInit(2)
	if err != nil {
		t.Fatalf("generateMTProtoRelayInit: %v", err)
	}
	proto, plainTail, decCheckStream, _, _, err := decryptMTProtoInitWithState(init[:])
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

func TestFramer_StartsCompactAndGrowsOnDemand(t *testing.T) {
	init := make([]byte, 64)
	for i := 0; i < 56; i++ {
		init[i] = byte(i + 1)
	}
	block, err := aes.NewCipher(init[8:40])
	if err != nil {
		t.Fatal(err)
	}
	iv := make([]byte, 16)
	copy(iv, init[40:56])
	ctr := cipher.NewCTR(block, iv)
	ctr.XORKeyStream(make([]byte, 56), make([]byte, 56))
	plainTail := make([]byte, 8)
	binary.LittleEndian.PutUint32(plainTail[:4], 0xEEEEEEEE)
	binary.LittleEndian.PutUint16(plainTail[4:6], 2)
	ctr.XORKeyStream(init[56:], plainTail)

	f, err := newMTProtoPacketFramerWithRaw(init, true)
	if err != nil {
		t.Fatalf("newMTProtoPacketFramerWithRaw: %v", err)
	}
	if cap(f.rawStorage) != mtprotoFramerInitCap || cap(f.plainStorage) != mtprotoFramerInitCap {
		t.Fatalf("expected %d B initial framer capacity, got raw=%d plain=%d", mtprotoFramerInitCap, cap(f.rawStorage), cap(f.plainStorage))
	}

	clientStream := cipher.NewCTR(block, init[40:56])
	clientStream.XORKeyStream(make([]byte, 64), make([]byte, 64))

	// Small chat packet (64B payload) must stay inside the initial 4 KiB backing.
	smallPlain := make([]byte, 4+64)
	binary.LittleEndian.PutUint32(smallPlain[:4], 64)
	smallEnc := make([]byte, len(smallPlain))
	clientStream.XORKeyStream(smallEnc, smallPlain)

	f.plain = append(f.plain, smallEnc...)
	f.stream.XORKeyStream(f.plain, smallEnc)
	f.raw = append(f.raw, smallEnc...)
	frames, packets, err := f.popPacketsMode(true, false)
	if err != nil {
		t.Fatalf("popPacketsMode small: %v", err)
	}
	if len(frames) != 1 || len(packets) != 0 {
		t.Fatalf("want 1 frame and 0 packets when wantPackets=false, got %d / %d", len(frames), len(packets))
	}
	if cap(f.raw) != mtprotoFramerInitCap || cap(f.plain) != mtprotoFramerInitCap {
		t.Fatalf("small chat packet expanded backing unnecessarily: rawCap=%d plainCap=%d", cap(f.raw), cap(f.plain))
	}

	// Large >128 KiB burst grows dynamically and shrinks back to 4 KiB once drained.
	const bigLen = 140 * 1024
	bigPlain := make([]byte, 4+bigLen)
	binary.LittleEndian.PutUint32(bigPlain[:4], bigLen)
	bigEnc := make([]byte, len(bigPlain))
	clientStream.XORKeyStream(bigEnc, bigPlain)

	prev := len(f.plain)
	f.plain = append(f.plain, bigEnc...)
	f.stream.XORKeyStream(f.plain[prev:], bigEnc)
	f.raw = append(f.raw, bigEnc...)
	frames, _, err = f.popPacketsMode(true, false)
	if err != nil {
		t.Fatalf("popPacketsMode large: %v", err)
	}
	if len(frames) != 1 || len(frames[0]) != 4+bigLen {
		t.Fatalf("unexpected large frame count/len: %d", len(frames))
	}
	if cap(f.raw) != mtprotoFramerInitCap || cap(f.plain) != mtprotoFramerInitCap {
		t.Fatalf("expected drain to shrink capacity back to %d, got rawCap=%d plainCap=%d", mtprotoFramerInitCap, cap(f.raw), cap(f.plain))
	}
}

func TestDirectWSEndpointsForDC_ChatAndMediaIsolation(t *testing.T) {
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	invalidateCfgFileCache("dc-override")
	defer func() {
		invalidateCfgFileCache("dc-override")
		closeTestLogAndRestoreDir(origDir)
	}()

	// Non-media routes must use real WSS frontends paired with their matching Host
	// and never dial MTProto-only IPs or `-1` media hosts (even if passed via DNS).
	dc1Chat := directWSEndpointsForDC(1, false, false, directWSEndpoint{ip: "149.154.174.100", host: "kws1-1.web.telegram.org"})
	wantDC1Chat := []directWSEndpoint{
		{ip: "149.154.174.100", host: "kws1.web.telegram.org"},
		{ip: "149.154.174.200", host: "zws1.web.telegram.org"},
		{ip: "149.154.175.209", host: "pluto.web.telegram.org"},
	}
	if len(dc1Chat) != len(wantDC1Chat) {
		t.Fatalf("DC1 chat endpoints len=%d, want %d: %+v", len(dc1Chat), len(wantDC1Chat), dc1Chat)
	}
	for i, want := range wantDC1Chat {
		if dc1Chat[i] != want {
			t.Fatalf("DC1 chat[%d]=%+v, want %+v", i, dc1Chat[i], want)
		}
	}
	for dc := 1; dc <= 5; dc++ {
		for _, ep := range directWSEndpointsForDC(dc, false, false) {
			if strings.Contains(ep.host, "-1.") {
				t.Fatalf("DC%d non-media leaked -1 host: %+v", dc, ep)
			}
		}
		if eps := directWSEndpointsForDC(dc, false, false); len(eps) == 0 || eps[0].ip == dcSpecs[dc].workerDst {
			if dc != 2 && dc != 4 {
				t.Fatalf("DC%d direct WS tried MTProto-only workerDst IP %q first: %+v", dc, dcSpecs[dc].workerDst, eps)
			}
		}
	}

	// Media routes must try `-1` hosts first, then fall back to main cluster hosts.
	dc5Media := directWSEndpointsForDC(5, true, false)
	if len(dc5Media) != 6 {
		t.Fatalf("DC5 media endpoints len=%d, want 6: %+v", len(dc5Media), dc5Media)
	}
	for i := 0; i < 3; i++ {
		if !strings.Contains(dc5Media[i].host, "-1.") {
			t.Fatalf("DC5 media[%d]=%+v expected -1 cluster host first", i, dc5Media[i])
		}
	}
	for i := 3; i < 6; i++ {
		if strings.Contains(dc5Media[i].host, "-1.") {
			t.Fatalf("DC5 media[%d]=%+v expected base fallback host after -1", i, dc5Media[i])
		}
	}
	if dc5Media[2] != (directWSEndpoint{ip: "149.154.170.96", host: "flora-1.web.telegram.org"}) ||
		dc5Media[5] != (directWSEndpoint{ip: "149.154.170.96", host: "flora.web.telegram.org"}) {
		t.Fatalf("unexpected DC5 flora pairing: %+v", dc5Media)
	}

	// Test mode must target testIP, and dc-override must override static fronts.
	if err := writeDCOverrides("1:198.51.100.10"); err != nil {
		t.Fatal(err)
	}
	dc1Override := directWSEndpointsForDC(1, false, false)
	if len(dc1Override) != 1 || dc1Override[0] != (directWSEndpoint{ip: "198.51.100.10", host: "kws1.web.telegram.org"}) {
		t.Fatalf("DC1 override endpoints=%+v", dc1Override)
	}
	dc1Test := directWSEndpointsForDC(1, false, true)
	if len(dc1Test) != 1 || dc1Test[0] != (directWSEndpoint{ip: dcSpecs[1].testIP, host: "kws1.web.telegram.org"}) {
		t.Fatalf("DC1 test endpoints=%+v", dc1Test)
	}
}

func TestSharedWSFronts_DoNotContradictDC3InitAndMapDC5(t *testing.T) {
	for _, ip := range []string{"149.154.174.100", "149.154.174.200", "149.154.175.209"} {
		if dcInitContradictsKnownIP(ip, 3) {
			t.Fatalf("shared front %s must not contradict DC3 init tag", ip)
		}
	}
	for _, ip := range []string{"149.154.170.100", "149.154.170.200", "149.154.170.96", "149.154.171.236", "149.154.171.237"} {
		if got := dcFor(netip.MustParseAddr(ip)); got != 5 {
			t.Fatalf("dcFor(%s) = %d, want 5", ip, got)
		}
	}
}

func TestAllDirectIPsBlockedForDC_UsesDirectWSFronts(t *testing.T) {
	origDir := getBaseDir()
	setBaseDir(t.TempDir())
	invalidateCfgFileCache("dc-override")
	directDialFails.clear()
	defer func() {
		directDialFails.clear()
		invalidateCfgFileCache("dc-override")
		closeTestLogAndRestoreDir(origDir)
	}()

	if allDirectIPsBlockedForDC(1) {
		t.Fatal("DC1 direct WS fronts must start unblocked")
	}
	for _, ip := range directWSCheckIPsForDC(1) {
		directDialMarkFail(ip)
	}
	if !allDirectIPsBlockedForDC(1) {
		t.Fatal("DC1 direct WS fronts must report blocked when dcWSFronts[1] IPs fail")
	}
}

func TestMTProtoCTRSeekParity(t *testing.T) {
	var key [32]byte
	var baseIV [16]byte
	for i := range key {
		key[i] = byte(i*17 + 3)
	}
	for i := range baseIV {
		baseIV[i] = byte(255 - i*11)
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		t.Fatal(err)
	}
	// Reference CTR XOR over 5000 bytes starting at offset 0.
	src := make([]byte, 5000)
	for i := range src {
		src[i] = byte((i*31 + 19) & 0xff)
	}
	ref := make([]byte, len(src))
	cipher.NewCTR(block, baseIV[:]).XORKeyStream(ref, src)

	offsets := []int{0, 1, 7, 15, 16, 17, 63, 64, 65, 511, 512, 513, 4096 + 9}
	lengths := []int{1, 2, 4, 8, 15, 16, 19, 31}
	dst := make([]byte, 64)
	for _, off := range offsets {
		for _, n := range lengths {
			if off+n > len(src) {
				continue
			}
			ctrXorAtOffset(block, baseIV, uint64(off), dst[:n], src[off:off+n])
			if !bytes.Equal(dst[:n], ref[off:off+n]) {
				t.Fatalf("ctrXorAtOffset mismatch at off=%d len=%d: got=%x want=%x", off, n, dst[:n], ref[off:off+n])
			}
		}
	}

	// Verify overflow carry across the low-64 bits of IV (at uint64 wrap boundary).
	wrapIV := baseIV
	for i := 8; i < 16; i++ {
		wrapIV[i] = 0xff
	}
	wrapIV[15] = 0xfe // +2 blocks triggers carry into byte 7..0
	wrapRef := make([]byte, 64)
	cipher.NewCTR(block, wrapIV[:]).XORKeyStream(wrapRef, src[:64])
	ctrXorAtOffset(block, wrapIV, 33, dst[:19], src[33:52])
	if !bytes.Equal(dst[:19], wrapRef[33:52]) {
		t.Fatalf("ctrXorAtOffset 128-bit IV carry mismatch: got=%x want=%x", dst[:19], wrapRef[33:52])
	}

	// End-to-end feed() parity across Abridged (short+extended), Intermediate, and PaddedIntermediate.
	protos := []uint32{0xEFEFEFEF, 0xEEEEEEEE, 0xDDDDDDDD}
	for _, proto := range protos {
		init := makeObfuscatedInit(t, 2, proto)
		_, _, clientEnc, _, _, err := decryptMTProtoInitWithState(init)
		if err != nil {
			t.Fatal(err)
		}
		var plain []byte
		// Build 3 packets covering short/extended lengths and odd sizes crossing 16B AES blocks.
		sizes := []int{12, 540, 20}
		if proto == 0xDDDDDDDD {
			sizes = []int{13, 541, 27}
		}
		var packets [][]byte
		for _, sz := range sizes {
			body := make([]byte, sz)
			for i := range body {
				body[i] = byte(sz + i*7)
			}
			var pkt []byte
			if proto == 0xEFEFEFEF {
				words := sz / 4
				if words < 0x7f {
					pkt = append(pkt, byte(words))
				} else {
					pkt = append(pkt, 0x7f, byte(words), byte(words>>8), byte(words>>16))
				}
			} else {
				var hdr [4]byte
				binary.LittleEndian.PutUint32(hdr[:], uint32(sz))
				pkt = append(pkt, hdr[:]...)
			}
			pkt = append(pkt, body...)
			encPkt := make([]byte, len(pkt))
			clientEnc.XORKeyStream(encPkt, pkt)
			packets = append(packets, encPkt)
			plain = append(plain, encPkt...)
		}

		c1, c2 := net.Pipe()
		framer, err := newMTProtoPacketFramerForFeed(init, mtprotoInitInfo{})
		if err != nil {
			t.Fatal(err)
		}
		ws := &wsConn{conn: c1, r: bufio.NewReader(c1)}
		var received [][]byte
		done := make(chan error, 1)
		go func() {
			defer close(done)
			reader := &wsConn{conn: c2, r: bufio.NewReader(c2)}
			for range packets {
				_, data, ptr, rerr := reader.readFrame()
				if rerr != nil {
					done <- rerr
					return
				}
				received = append(received, append([]byte(nil), data...))
				releaseFrame(ptr)
			}
		}()

		// Split raw encrypted bytes in awkward 1/3/17-byte chunks to force partial header reads across blocks.
		chunkSizes := []int{1, 3, 2, 17, 5, 64, 19}
		for pos, ci := 0, 0; pos < len(plain); ci++ {
			step := chunkSizes[ci%len(chunkSizes)]
			if pos+step > len(plain) {
				step = len(plain) - pos
			}
			if ferr := framer.feed(plain[pos:pos+step], ws); ferr != nil {
				c1.Close()
				c2.Close()
				t.Fatalf("proto=%#x feed error at pos=%d: %v", proto, pos, ferr)
			}
			pos += step
		}
		if rerr := <-done; rerr != nil {
			c1.Close()
			c2.Close()
			t.Fatalf("proto=%#x read error: %v", proto, rerr)
		}
		c1.Close()
		c2.Close()

		wantFirst := append(append([]byte(nil), init...), packets[0]...)
		if !bytes.Equal(received[0], wantFirst) {
			t.Fatalf("proto=%#x pkt0 mismatch: len %d vs %d", proto, len(received[0]), len(wantFirst))
		}
		for i := 1; i < len(packets); i++ {
			if !bytes.Equal(received[i], packets[i]) {
				t.Fatalf("proto=%#x pkt%d mismatch: len %d vs %d", proto, i, len(received[i]), len(packets[i]))
			}
		}
	}
}
