package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"
)

// telegramSubnets is the single source of Telegram IPv4 aggregates: the
// iptables REDIRECT list (telegramV4) and dcFor's prefix lookup are derived
// from it. dc 0 marks the shared 149.154.160.0/20 pool, which dcFor resolves
// by octet because it hosts several DCs.
var telegramSubnets = []struct {
	cidr string
	dc   int
}{
	{"149.154.160.0/20", 0},
	{"91.108.4.0/22", 1},
	{"91.108.8.0/22", 2},
	{"91.108.12.0/22", 3},
	{"91.108.16.0/22", 4},
	{"91.108.20.0/22", 5},
	{"91.108.56.0/22", 5},
	{"95.161.64.0/20", 2},
	{"185.76.151.0/24", 2},
	{"91.105.192.0/23", 2},
	{"172.121.110.0/24", 2},
	{"142.252.58.0/24", 2},
}

var telegramV4 = func() []string {
	out := make([]string, len(telegramSubnets))
	for i, sub := range telegramSubnets {
		out[i] = sub.cidr
	}
	return out
}()

// telegramV6 lists the broad IPv6 aggregates handed to ip6tables. It is the
// single source for telegramV6Prefixes (the transparency checks); the
// finer telegramV6Subnets table refines some of these aggregates into per-DC
// /48-/64 mappings for dcFor and is deliberately kept separate.
var telegramV6 = []string{
	"2001:b28::/32",
	"2001:67c:4e8::/48",
	"2a0a:f280::/32",
	"2001:b88::/32", // legacy compatibility alias
}

var telegramV6Prefixes = func() []netip.Prefix {
	out := make([]netip.Prefix, len(telegramV6))
	for i, c := range telegramV6 {
		out[i] = netip.MustParsePrefix(c)
	}
	return out
}()

// knownTestDCMap is derived from dcSpecs so test endpoints are defined once.
var knownTestDCMap = func() map[string]int {
	out := make(map[string]int)
	for dc, spec := range dcSpecs {
		if spec.testIP != "" {
			out[spec.testIP] = dc
		}
	}
	return out
}()

var (
	knownDCMap = map[string]int{
		"149.154.175.50": 1, "149.154.175.51": 1, "149.154.175.53": 1, "149.154.175.54": 1, "149.154.175.55": 1,
		"149.154.175.100": 3, "149.154.175.101": 3, "149.154.175.211": 1,
		"149.154.167.41": 2, "149.154.167.43": 4, "149.154.167.50": 2, "149.154.167.51": 2, "149.154.167.52": 2, "149.154.167.91": 4, "149.154.167.92": 4,
		"149.154.167.99": 2, "149.154.167.118": 4, "149.154.167.151": 2, "149.154.167.220": 2, "149.154.167.222": 2,
		"149.154.167.223": 2, "149.154.167.255": 4, "149.154.162.123": 2, "149.154.164.250": 4, "149.154.165.111": 4, "149.154.166.120": 4,
		"149.154.166.121": 4, "149.154.175.52": 1, "149.154.175.102": 3, "149.154.174.100": 1, "149.154.174.200": 1, "149.154.175.209": 1,
		"149.154.170.100": 5, "149.154.170.200": 5, "149.154.170.96": 5, "149.154.171.236": 5, "149.154.171.237": 5,
		"149.154.171.5": 5, "91.108.56.100": 5, "91.108.56.102": 5, "91.108.56.118": 5, "91.108.56.128": 5, "91.108.56.151": 5,
		cdn203IP: 203,
	}

	// sharedIngressIPs are endpoints that appear in more than one DC's
	// candidate or WebSocket front list. Endpoints like 149.154.174.100,
	// 149.154.174.200, and 149.154.175.209 serve both DC1 and DC3, so the
	// destination IP says nothing authoritative about the DC and the tag parsed
	// from the init header must win (a DC3 session to that ingress used to be
	// re-labelled DC1 and rejected by the far side).
	sharedIngressIPs = func() map[string]bool {
		count := map[string]int{}
		allDCs := map[int]bool{}
		for dc := range dcSpecs {
			allDCs[dc] = true
		}
		for dc := range dcWSFronts {
			allDCs[dc] = true
		}
		for dc := range allDCs {
			seenForDC := map[string]bool{}
			for _, ip := range dcSpecs[dc].candidates {
				if ip != "" && !seenForDC[ip] {
					seenForDC[ip] = true
					count[ip]++
				}
			}
			for _, front := range dcWSFronts[dc] {
				if front.ip != "" && !seenForDC[front.ip] {
					seenForDC[front.ip] = true
					count[front.ip]++
				}
			}
		}
		shared := make(map[string]bool)
		for ip, n := range count {
			if n > 1 {
				shared[ip] = true
			}
		}
		return shared
	}()

	// telegramParsedSubnets mirrors telegramSubnets with parsed prefixes; the
	// octet-resolved 149.154.160.0/20 entry is skipped in dcFor's prefix loop.
	telegramParsedSubnets = func() []telegramSubnet {
		out := make([]telegramSubnet, len(telegramSubnets))
		for i, sub := range telegramSubnets {
			out[i] = telegramSubnet{prefix: netip.MustParsePrefix(sub.cidr), dc: sub.dc}
		}
		return out
	}()

	prefix149_160 = telegramParsedSubnets[0].prefix

	telegramV6Subnets = []telegramSubnet{
		{prefix: netip.MustParsePrefix("2001:b28:f23d:f001::/64"), dc: 1},
		{prefix: netip.MustParsePrefix("2001:67c:4e8:f002::/64"), dc: 2},
		{prefix: netip.MustParsePrefix("2001:b28:f23d:f003::/64"), dc: 3},
		{prefix: netip.MustParsePrefix("2001:67c:4e8:f004::/64"), dc: 4},
		{prefix: netip.MustParsePrefix("2001:b28:f23f:f005::/64"), dc: 5},
		{prefix: netip.MustParsePrefix("2001:b28:f23d::/48"), dc: 1},
		{prefix: netip.MustParsePrefix("2001:b28:f23f::/48"), dc: 5},
		{prefix: netip.MustParsePrefix("2001:b28:f23c::/48"), dc: 1},
		{prefix: netip.MustParsePrefix("2001:67c:4e8::/48"), dc: 2},
		{prefix: netip.MustParsePrefix("2001:b28::/32"), dc: 2},
		{prefix: netip.MustParsePrefix("2a0a:f280::/32"), dc: 2},
		// Legacy compatibility aliases for tests
		{prefix: netip.MustParsePrefix("2001:b88:0::/48"), dc: 1},
		{prefix: netip.MustParsePrefix("2001:b88:2::/48"), dc: 3},
		{prefix: netip.MustParsePrefix("2001:b88:3::/48"), dc: 5},
		{prefix: netip.MustParsePrefix("2001:b88::/32"), dc: 2},
	}
)

type telegramSubnet struct {
	prefix netip.Prefix
	dc     int
}

// siblingDC returns the paired datacenter for sites sharing physical hosting:
// Miami pair DC 1 <-> DC 3, Amsterdam pair DC 2 <-> DC 4. When a guessed IP
// yields -444 (Invalid DC), the traffic is retried on its sibling DC.
func siblingDC(dc int) int {
	switch dc {
	case 1:
		return 3
	case 3:
		return 1
	case 2:
		return 4
	case 4:
		return 2
	}
	return 0
}

// dcInitContradictsKnownIP reports whether a DC tag parsed from the MTProto
// init has to be discarded as random CTR keystream noise. Only an
// unambiguous single-DC endpoint may override the tag; for a shared ingress
// the tag is the only real signal.
func dcInitContradictsKnownIP(ip string, dc int) bool {
	if sharedIngressIPs[ip] {
		return false
	}
	known := knownDCMap[ip]
	return known != 0 && known != dc
}

func dcFor(ip netip.Addr) int {
	// SO_ORIGINAL_DST may yield IPv4-mapped IPv6 addresses such as
	// ::ffff:149.154.167.51. Normalize these before IPv4 DC matching.
	ip = ip.Unmap()
	if !ip.Is4() {
		if dc, _, ok := lookupLearnedDC(ip.String()); ok {
			return dc
		}
		for _, sub := range telegramV6Subnets {
			if sub.dc != 0 && sub.prefix.Contains(ip) {
				return sub.dc
			}
		}
		return 0
	}
	ipStr := ip.String()
	if d := knownDCMap[ipStr]; d != 0 {
		return d
	}
	if d := knownTestDCMap[ipStr]; d != 0 {
		return d
	}
	if dc, _, ok := lookupLearnedDC(ipStr); ok {
		return dc
	}
	if ip.IsPrivate() {
		return 0
	}
	if prefix149_160.Contains(ip) {
		b := ip.As4()
		// Telegram has several DC pools in the same aggregate. These rules
		// cover common production addresses; explicit addresses above take
		// precedence where the aggregate alone is ambiguous.
		switch {
		case b[2] >= 160 && b[2] <= 163:
			return 2
		case b[2] == 167:
			if b[3] >= 128 {
				return 4
			}
			return 2
		case b[2] == 175:
			if b[3] >= 128 {
				return 3
			}
			return 1
		case b[2] == 164 || b[2] == 166:
			return 4
		case b[2] == 165:
			// 149.154.165.x belongs to the DC4 pool; observed media endpoint 149.154.165.111 is MEDIA DcId{4}.
			return 4
		case b[2] >= 168 && b[2] <= 171:
			// 149.154.168.0/22 contains Telegram DC5 addresses (including
			// the documented 149.154.171.5 endpoint). Do not classify this
			// Singapore range as DC3 merely because it sits in the aggregate.
			return 5
		case b[2] >= 172 && b[2] <= 174:
			return 1
		}
	}
	for _, sub := range telegramParsedSubnets {
		if sub.dc != 0 && sub.prefix.Contains(ip) {
			return sub.dc
		}
	}
	return 0
}

// isTelegramEndpoint reports whether ip falls into a Telegram DC aggregate
// that the transparent mode intercepts as well. Every aggregate, including the
// CDN203 /23, comes from telegramSubnets, so this stays in sync with both the
// iptables REDIRECT list and the WinDivert filter by construction.
func isTelegramEndpoint(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is4() {
		return false
	}
	if isCDN203IP(ip) {
		return true
	}
	for _, sub := range telegramParsedSubnets {
		if sub.prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// isTelegramAggregate reports whether ip (either address family) belongs to a
// Telegram network aggregate. It guards learned-DC bookkeeping against
// pollution from forged init packets.
func isTelegramAggregate(ip netip.Addr) bool {
	return isTelegramEndpoint(ip) || isTelegramEndpointV6(ip)
}

func isTelegramEndpointV6(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is6() {
		return false
	}
	for _, prefix := range telegramV6Prefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// cdn203Prefix is the CDN203 aggregate from telegramSubnets (91.105.192.0/23).
var cdn203Prefix = netip.MustParsePrefix("91.105.192.0/23")

func isCDN203IP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.Is4() && (cdn203Prefix.Contains(ip) || ip.String() == cdn203IP)
}

// cdn203Dispatch reports whether a connection must take the CDN203 path: the
// client dialed the dedicated CDN203 endpoint, or sent a DC203 init tag while
// aiming at an address inside the CDN203 aggregate. A DC203 tag combined with
// a destination outside the aggregate is a forgery (open-proxy attempt) and
// must be refused by the caller.
func cdn203Dispatch(orig netip.AddrPort, dc int) bool {
	if orig.Addr().String() == cdn203IP {
		return true
	}
	return dc == 203 && isCDN203IP(orig.Addr())
}

// newMTProtoServerDecryptStream derives the AES-256-CTR decrypt stream for
// server->client payloads from a client 64-byte Obfuscated2 init header.
func newMTProtoServerDecryptStream(init []byte) (cipher.Stream, error) {
	if len(init) < 56 {
		return nil, fmt.Errorf("mtproto init too short: %d", len(init))
	}
	var rev [48]byte
	for i := 0; i < len(rev); i++ {
		rev[i] = init[55-i]
	}
	decBlock, err := aes.NewCipher(rev[:32])
	if err != nil {
		return nil, err
	}
	return cipher.NewCTR(decBlock, rev[32:48]), nil
}

// detectMTProtoTransportError inspects the first downstream payload for -444
// (Invalid DC) or -404 (KEY_NOT_FOUND), supporting both synthetic raw 4-byte
// frames and Obfuscated2-encrypted Abridged/Intermediate/PaddedIntermediate errors.
func detectMTProtoTransportError(payload []byte, proto uint32, decStream cipher.Stream) (int32, bool) {
	if len(payload) < 4 {
		return 0, false
	}
	if len(payload) <= 7 {
		code := int32(binary.LittleEndian.Uint32(payload[:4]))
		if code == -444 || code == -404 {
			return code, true
		}
	}
	if decStream == nil || len(payload) < 5 || len(payload) > 23 {
		return 0, false
	}
	var decBuf [23]byte
	dec := decBuf[:len(payload)]
	decStream.XORKeyStream(dec, payload)
	var rawCode []byte
	switch proto {
	case 0xEFEFEFEF:
		if len(dec) == 5 && (dec[0]&0x7f) == 1 {
			rawCode = dec[1:5]
		}
	case 0xEEEEEEEE:
		if len(dec) == 8 {
			n := binary.LittleEndian.Uint32(dec[:4]) & 0x7fffffff
			if n == 4 {
				rawCode = dec[4:8]
			}
		}
	case 0xDDDDDDDD:
		if len(dec) >= 8 {
			n := binary.LittleEndian.Uint32(dec[:4]) & 0x7fffffff
			pad := int(n) - 4
			if pad >= 0 && pad <= 15 && len(dec) == 4+int(n) {
				rawCode = dec[4:8]
			}
		}
	}
	if len(rawCode) != 4 {
		return 0, false
	}
	code := int32(binary.LittleEndian.Uint32(rawCode))
	if code == -444 || code == -404 {
		return code, true
	}
	return 0, false
}

// classifyNonMTProtoStream classifies non-MTProto incoming traffic (such as HTTP probes,
// TLS records, or zeroed scans) without logging raw payloads or secrets.
func classifyNonMTProtoStream(b []byte) string {
	if len(b) == 0 {
		return "zero_bytes"
	}
	allZero := true
	for _, v := range b {
		if v != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return "zero_bytes"
	}
	// Plain HTTP methods and HTTP/2 connection preface
	httpPrefixes := []string{"GET ", "POST ", "HEAD ", "OPTIONS ", "PUT ", "DELETE ", "CONNECT ", "PRI * HTTP/2.0"}
	for _, prefix := range httpPrefixes {
		if len(b) >= len(prefix) && string(b[:len(prefix)]) == prefix {
			return "plain_http"
		}
	}
	// TLS records (0x14 CCS, 0x15 Alert, 0x16 Handshake, 0x17 AppData) with TLS version major 0x03
	if len(b) >= 2 && b[1] == 0x03 {
		switch b[0] {
		case 0x16: // Handshake
			if len(b) >= 6 && b[5] == 0x01 {
				return "tls_client_hello"
			}
			return "tls_record"
		case 0x14, 0x15, 0x17:
			return "tls_record"
		}
	}
	return "unrecognized_binary"
}

func logNonMTProtoRejection(id int64, orig netip.AddrPort, cls string, err error) {
	count := atomic.AddInt64(&nonMTProtoCnt, 1)
	if count <= 2 || (count&(count-1) == 0) || (count%1000 == 0) {
		logf("conn #%d %s: transparent non-MTProto stream (class=%s, %v); refusing WSS tunnel (#%d)", id, orig, cls, err, count)
	}
}

// decryptMTProtoInit decrypts the obfuscated MTProto init header's control
// tail and returns the transport tag plus a CTR stream positioned exactly at
// payload offset 64. Obfuscated2 keeps bytes 0:56 as key/IV material: the
// keystream is advanced over those 56 bytes before decrypting the encrypted
// 8-byte tail at offset 56; payload decryption starts at offset 64. The
// original encrypted bytes must still be forwarded verbatim to the relay —
// this stream is for inspection and parallel framing only.
func decryptMTProtoInitWithState(init []byte) (proto uint32, plainTail [8]byte, stream cipher.Stream, block cipher.Block, baseIV [16]byte, err error) {
	if len(init) != 64 {
		return 0, plainTail, nil, nil, baseIV, fmt.Errorf("MTProto init length %d, want 64", len(init))
	}
	block, err = aes.NewCipher(init[8:40])
	if err != nil {
		return 0, plainTail, nil, nil, baseIV, err
	}
	copy(baseIV[:], init[40:56])
	// Normal direct MTProto obfuscation uses an empty secret: the IV is part
	// of the init itself. Copy baseIV so the stream cannot alias the caller's slice.
	stream = cipher.NewCTR(block, baseIV[:])
	var zero56 [56]byte
	stream.XORKeyStream(zero56[:], zero56[:])
	stream.XORKeyStream(plainTail[:], init[56:64])
	proto = binary.LittleEndian.Uint32(plainTail[0:4])
	if proto != 0xEFEFEFEF && proto != 0xEEEEEEEE && proto != 0xDDDDDDDD {
		return 0, plainTail, nil, nil, baseIV, fmt.Errorf("unsupported MTProto transport tag %#x", proto)
	}
	return proto, plainTail, stream, block, baseIV, nil
}

func decryptMTProtoInit(init []byte) (proto uint32, plainTail [8]byte, stream cipher.Stream, err error) {
	proto, plainTail, stream, _, _, err = decryptMTProtoInitWithState(init)
	return proto, plainTail, stream, err
}

type mtprotoInitInfo struct {
	proto     uint32
	plainTail [8]byte
	stream    cipher.Stream
	block     cipher.Block
	baseIV    [16]byte
	dc        int
	isMedia   bool
	parsedDC  bool
}

func parseMTProtoDCFromTail(plainTail [8]byte) (dc int, isMedia, ok bool) {
	idx := int(int16(binary.LittleEndian.Uint16(plainTail[4:6])))
	if idx == 0 {
		return 0, false, false
	}
	isMedia = idx < 0
	if idx < 0 {
		idx = -idx
	}
	if idx == 203 {
		return 203, isMedia, true
	}
	if (idx >= 1 && idx <= 5) || (idx >= 10001 && idx <= 10005) {
		return idx, isMedia, true
	}
	return 0, false, false
}

// inspectMTProtoInit performs a single AES-256-CTR init pass extracting the
// protocol tag, optional DC target, and payload-ready stream so serveConn,
// pipeWSTunnel, and mtprotoPacketFramer do not repeat key setup 3-4 times.
func inspectMTProtoInit(init []byte) (mtprotoInitInfo, error) {
	proto, plainTail, stream, block, baseIV, err := decryptMTProtoInitWithState(init)
	if err != nil {
		return mtprotoInitInfo{}, err
	}
	dc, isMedia, ok := parseMTProtoDCFromTail(plainTail)
	return mtprotoInitInfo{
		proto:     proto,
		plainTail: plainTail,
		stream:    stream,
		block:     block,
		baseIV:    baseIV,
		dc:        dc,
		isMedia:   isMedia,
		parsedDC:  ok,
	}, nil
}

func parseMTProtoDC(init []byte) (dc int, isMedia bool, ok bool) {
	_, plainTail, _, err := decryptMTProtoInit(init)
	if err != nil {
		return 0, false, false
	}
	return parseMTProtoDCFromTail(plainTail)
}

func mediaForIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is4() {
		return false
	}
	// Bootstrap list of media endpoints observed in Telegram client/proxy
	// tables: lookupLearnedDC below is empty until the first learned session,
	// so this list cannot be dropped. Authoritative static classification
	// takes precedence over the learned cache; do NOT extend it by hand when
	// an endpoint can be learned instead. Match via [4]byte array for zero heap allocations.
	b := ip.As4()
	switch b {
	case [4]byte{149, 154, 175, 52},
		[4]byte{149, 154, 175, 211},
		[4]byte{149, 154, 167, 151},
		[4]byte{149, 154, 167, 222},
		[4]byte{149, 154, 167, 223},
		[4]byte{149, 154, 162, 123},
		[4]byte{149, 154, 167, 35},
		[4]byte{149, 154, 175, 102},
		[4]byte{149, 154, 164, 250},
		[4]byte{149, 154, 166, 120},
		[4]byte{149, 154, 166, 121},
		[4]byte{149, 154, 167, 118},
		[4]byte{149, 154, 165, 111},
		[4]byte{149, 154, 165, 136},
		[4]byte{149, 154, 171, 255},
		[4]byte{91, 108, 56, 102},
		[4]byte{91, 108, 56, 128},
		[4]byte{91, 108, 56, 151}:
		return true
	}
	if _, isMedia, ok := lookupLearnedDC(ip.String()); ok {
		return isMedia
	}
	return false
}

func wsHostsForDC(dc int, isMedia bool) []string {
	if dc < 1 || dc > 5 {
		return nil
	}
	primary := fmt.Sprintf("kws%d.web.telegram.org", dc)
	alternate := fmt.Sprintf("kws%d-1.web.telegram.org", dc)
	if isMedia {
		return []string{alternate, primary}
	}
	return []string{primary, alternate}
}

// wsDirectHostNamesForDC returns the WebSocket hostnames suitable for a direct
// Telegram WebSocket dial. Ordinary sessions must never try `-1` media hosts
// (which reject normal auth key exchanges with -444), while media sessions try
// `-1` first and fall back to the main cluster hostname.
func wsDirectHostNamesForDC(dc int, isMedia bool) []string {
	if dc < 1 || dc > 5 {
		return nil
	}
	primary := fmt.Sprintf("kws%d.web.telegram.org", dc)
	if !isMedia {
		return []string{primary}
	}
	return []string{fmt.Sprintf("kws%d-1.web.telegram.org", dc), primary}
}

type wsFrontSpec struct {
	ip        string
	chatHost  string
	mediaHost string
}

type directWSEndpoint struct {
	ip   string
	host string
}

// dcWSFronts lists Telegram's actual TLS/WSS frontends paired with the Host
// header each IP serves. Native MTProto DC IPs (such as dcSpecs[dc].workerDst)
// do not speak TLS/WebSocket and are kept separate from this table.
var dcWSFronts = map[int][]wsFrontSpec{
	1: {
		{ip: "149.154.174.100", chatHost: "kws1.web.telegram.org", mediaHost: "kws1-1.web.telegram.org"},
		{ip: "149.154.174.200", chatHost: "zws1.web.telegram.org", mediaHost: "zws1-1.web.telegram.org"},
		{ip: "149.154.175.209", chatHost: "pluto.web.telegram.org", mediaHost: "pluto-1.web.telegram.org"},
	},
	2: {
		{ip: "149.154.167.220", chatHost: "kws2.web.telegram.org", mediaHost: "kws2-1.web.telegram.org"},
		{ip: "149.154.167.99", chatHost: "kws2.web.telegram.org", mediaHost: "kws2-1.web.telegram.org"},
	},
	3: {
		{ip: "149.154.174.100", chatHost: "kws3.web.telegram.org", mediaHost: "kws3-1.web.telegram.org"},
		{ip: "149.154.174.200", chatHost: "zws3.web.telegram.org", mediaHost: "zws3-1.web.telegram.org"},
		{ip: "149.154.175.209", chatHost: "aurora.web.telegram.org", mediaHost: "aurora-1.web.telegram.org"},
	},
	4: {
		{ip: "149.154.167.220", chatHost: "kws4.web.telegram.org", mediaHost: "kws4-1.web.telegram.org"},
		{ip: "149.154.167.99", chatHost: "kws4.web.telegram.org", mediaHost: "kws4-1.web.telegram.org"},
	},
	5: {
		{ip: "149.154.170.100", chatHost: "kws5.web.telegram.org", mediaHost: "kws5-1.web.telegram.org"},
		{ip: "149.154.170.200", chatHost: "zws5.web.telegram.org", mediaHost: "zws5-1.web.telegram.org"},
		{ip: "149.154.170.96", chatHost: "flora.web.telegram.org", mediaHost: "flora-1.web.telegram.org"},
	},
}

func appendUniqueDirectEndpoint(dst []directWSEndpoint, seen map[directWSEndpoint]bool, ep directWSEndpoint) []directWSEndpoint {
	if ep.ip == "" || ep.host == "" || seen[ep] {
		return dst
	}
	seen[ep] = true
	return append(dst, ep)
}

func directWSEndpointsForDC(dc int, isMedia, isTest bool, extraDNS ...directWSEndpoint) []directWSEndpoint {
	var out []directWSEndpoint
	seen := make(map[directWSEndpoint]bool, 8)
	hosts := wsDirectHostNamesForDC(dc, isMedia)
	if isTest {
		if testIP := dcSpecs[dc].testIP; testIP != "" {
			for _, h := range hosts {
				out = appendUniqueDirectEndpoint(out, seen, directWSEndpoint{ip: testIP, host: h})
			}
		}
		return out
	}
	if overrides := dcOverridesCached(); len(overrides) > 0 {
		if ip, ok := overrides[dc]; ok && ip != "" {
			for _, h := range hosts {
				out = appendUniqueDirectEndpoint(out, seen, directWSEndpoint{ip: ip, host: h})
			}
			return out
		}
	}
	fronts := dcWSFronts[dc]
	if isMedia {
		for _, f := range fronts {
			out = appendUniqueDirectEndpoint(out, seen, directWSEndpoint{ip: f.ip, host: f.mediaHost})
		}
	}
	for _, f := range fronts {
		out = appendUniqueDirectEndpoint(out, seen, directWSEndpoint{ip: f.ip, host: f.chatHost})
	}
	for _, ep := range extraDNS {
		if !isMedia && strings.Contains(ep.host, "-1.") {
			continue
		}
		out = appendUniqueDirectEndpoint(out, seen, ep)
	}
	return out
}

func directWSCheckIPsForDC(dc int) []string {
	if overrides := dcOverridesCached(); len(overrides) > 0 {
		if ip, ok := overrides[dc]; ok && ip != "" {
			return []string{ip}
		}
	}
	fronts := dcWSFronts[dc]
	if len(fronts) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(fronts))
	out := make([]string, 0, len(fronts))
	for _, f := range fronts {
		if f.ip == "" || seen[f.ip] {
			continue
		}
		seen[f.ip] = true
		out = append(out, f.ip)
	}
	return out
}

// cdn203IP is the CDN203 endpoint, shared by the worker ?dst= target and the
// native TCP pass-through.
const cdn203IP = "91.105.192.100"

// dcSpec is the single source of truth for per-DC endpoint tables: the
// preferred ingress IP, the direct-dial candidate list, the Cloudflare Worker
// ?dst= target and the test-DC endpoint (empty when Telegram defines none).
type dcSpec struct {
	ingress    string
	candidates []string
	workerDst  string
	testIP     string
}

var dcSpecs = map[int]dcSpec{
	1: {
		ingress:    "149.154.175.50",
		candidates: []string{"149.154.175.50", "149.154.175.51", "149.154.175.53", "149.154.175.54", "149.154.175.55", "149.154.174.100"},
		workerDst:  "149.154.175.50",
		testIP:     "149.154.175.10",
	},
	2: {
		ingress:    "149.154.167.220",
		candidates: []string{"149.154.167.220", "149.154.167.99", "149.154.167.51", "149.154.167.50", "149.154.167.41", "149.154.167.35", "149.154.167.36"},
		workerDst:  "149.154.167.51",
		testIP:     "149.154.167.40",
	},
	3: {
		ingress:    "",
		candidates: []string{"149.154.175.100", "149.154.175.101", "149.154.174.100"},
		workerDst:  "149.154.175.100",
		testIP:     "149.154.175.117",
	},
	4: {
		ingress:    "149.154.167.220",
		candidates: []string{"149.154.167.220", "149.154.167.99", "149.154.167.91", "149.154.167.92"},
		workerDst:  "149.154.167.91",
	},
	5: {
		ingress:    "",
		candidates: []string{"91.108.56.100", "91.108.56.101", "91.108.56.116", "91.108.56.126", "91.108.56.198", "149.154.171.5", "149.154.170.100"},
		workerDst:  "149.154.171.5",
	},
	203: {
		ingress:    cdn203IP,
		candidates: []string{cdn203IP},
		workerDst:  cdn203IP,
	},
}

func preferredIngressForDC(dc int) string {
	if overrides := dcOverridesCached(); len(overrides) > 0 {
		if ip, ok := overrides[dc]; ok && ip != "" {
			return ip
		}
	}
	return dcSpecs[dc].ingress
}

func candidateIngressesForDC(dc int) []string {
	if overrides := dcOverridesCached(); len(overrides) > 0 {
		if ip, ok := overrides[dc]; ok && ip != "" {
			return []string{ip}
		}
	}
	return dcSpecs[dc].candidates
}

// mtprotoPacketFramer converts the encrypted TCP byte stream into WebSocket
// messages aligned to individual MTProto transport packets. Telegram's WSS
// relay silently discards bytes after the first packet in a frame, so forwarding
// arbitrary TCP Read() chunks as frames is not safe.
type mtprotoPacketFramer struct {
	proto        uint32
	stream       cipher.Stream
	block        cipher.Block
	baseIV       [16]byte
	ctrOffset    uint64
	raw          []byte
	plain        []byte
	rawStorage   []byte
	plainStorage []byte
	rawPoolPtr   *[]byte
	initial      []byte
	headerSent   bool
}

func newMTProtoPacketFramer(initial []byte) (*mtprotoPacketFramer, error) {
	return newMTProtoPacketFramerWithRaw(initial, true)
}

const mtprotoFramerInitCap = 4 * 1024

func newMTProtoPacketFramerWithRaw(initial []byte, trackRaw bool) (*mtprotoPacketFramer, error) {
	proto, _, stream, block, baseIV, err := decryptMTProtoInitWithState(initial)
	if err != nil {
		return nil, err
	}
	return newMTProtoPacketFramerWithState(initial, trackRaw, proto, stream, block, baseIV, true)
}

func newMTProtoPacketFramerWithStream(initial []byte, trackRaw bool, proto uint32, stream cipher.Stream) (*mtprotoPacketFramer, error) {
	if stream == nil {
		return newMTProtoPacketFramerWithRaw(initial, trackRaw)
	}
	return newMTProtoPacketFramerWithState(initial, trackRaw, proto, stream, nil, [16]byte{}, true)
}

func newMTProtoPacketFramerForFeed(initial []byte, info mtprotoInitInfo) (*mtprotoPacketFramer, error) {
	if info.block == nil {
		var err error
		info.proto, _, info.stream, info.block, info.baseIV, err = decryptMTProtoInitWithState(initial)
		if err != nil {
			return nil, err
		}
	}
	return newMTProtoPacketFramerWithState(initial, true, info.proto, info.stream, info.block, info.baseIV, false)
}

func newMTProtoPacketFramerWithState(initial []byte, trackRaw bool, proto uint32, stream cipher.Stream, block cipher.Block, baseIV [16]byte, initPlain bool) (*mtprotoPacketFramer, error) {
	var rawBuf []byte
	var initCopy []byte
	if trackRaw {
		rawBuf = make([]byte, 0, mtprotoFramerInitCap)
		initCopy = append([]byte(nil), initial...)
	}
	var plainBuf []byte
	if initPlain {
		plainBuf = make([]byte, 0, mtprotoFramerInitCap)
	}
	return &mtprotoPacketFramer{
		proto:        proto,
		stream:       stream,
		block:        block,
		baseIV:       baseIV,
		ctrOffset:    64, // decryptMTProtoInit consumed 56 + 8 bytes of keystream
		raw:          rawBuf,
		plain:        plainBuf,
		rawStorage:   rawBuf,
		plainStorage: plainBuf,
		initial:      initCopy,
	}, nil
}

func addUint64BE(ctr *[16]byte, delta uint64) {
	carry := delta
	for i := 15; i >= 0 && carry > 0; i-- {
		sum := uint64(ctr[i]) + (carry & 0xff)
		ctr[i] = byte(sum)
		carry = (carry >> 8) + (sum >> 8)
	}
}

func ctrXorAtOffset(block cipher.Block, baseIV [16]byte, offset uint64, dst, src []byte) {
	blkIdx := offset >> 4
	inBlk := int(offset & 15)
	var ctr, ks [16]byte
	for pos := 0; pos < len(src); {
		ctr = baseIV
		addUint64BE(&ctr, blkIdx)
		block.Encrypt(ks[:], ctr[:])
		for inBlk < 16 && pos < len(src) {
			dst[pos] = src[pos] ^ ks[inBlk]
			pos++
			inBlk++
		}
		blkIdx++
		inBlk = 0
	}
}

func packetSizeFromHeader(proto uint32, hdr []byte, totalAvail int) (int, bool, error) {
	switch proto {
	case 0xEFEFEFEF: // abridged: length in 4-byte words; high bit requests Quick ACK
		if len(hdr) < 1 {
			return 0, false, nil
		}
		marker := hdr[0]
		prefix, words := 1, uint32(marker&0x7f)
		// Abridged transport uses 0x7f for an ordinary extended length and
		// 0xff for the same 3-byte length with Quick ACK requested. For short
		// packets, bit 7 is the Quick ACK flag, not an invalid length marker.
		if marker == 0x7f || marker == 0xff {
			if len(hdr) < 4 {
				return 0, false, nil
			}
			prefix = 4
			words = uint32(hdr[1]) | uint32(hdr[2])<<8 | uint32(hdr[3])<<16
		}
		if words == 0 {
			return 0, false, fmt.Errorf("zero-length abridged packet")
		}
		if uint64(words)*4+uint64(prefix) > maxWSFrame {
			return 0, false, fmt.Errorf("abridged packet exceeds limit")
		}
		total := prefix + int(words)*4
		return total, totalAvail >= total, nil
	case 0xEEEEEEEE, 0xDDDDDDDD: // intermediate / padded intermediate
		if len(hdr) < 4 {
			return 0, false, nil
		}
		// High bit marks Quick ACK in Intermediate/PaddedIntermediate; strip it when
		// measuring frame size while leaving encrypted wire bytes intact.
		n := binary.LittleEndian.Uint32(hdr[:4]) & 0x7fffffff
		if n == 0 {
			return 0, false, fmt.Errorf("zero-length intermediate packet")
		}
		if uint64(n)+4 > maxWSFrame {
			return 0, false, fmt.Errorf("intermediate packet exceeds limit")
		}
		total := 4 + int(n)
		return total, totalAvail >= total, nil
	}
	return 0, false, fmt.Errorf("unsupported MTProto transport tag %#x", proto)
}

// nextPacketSize returns total encrypted packet length (including transport
// length prefix). The prefix is decrypted only in a parallel inspection buffer;
// the exact original encrypted bytes are forwarded unchanged.
func (f *mtprotoPacketFramer) nextPacketSize() (int, bool, error) {
	return packetSizeFromHeader(f.proto, f.plain, len(f.plain))
}

// shrinkBuffers releases oversized framer buffers once the residual data is
// small, so one large media packet does not pin megabytes for the lifetime of
// the connection.
func shrinkSliceWithBacking(s, backing []byte) []byte {
	if len(s) == 0 {
		if backing != nil {
			return backing[:0]
		}
		if cap(s) > 128*1024 {
			return nil
		}
		if s != nil {
			return s[:0]
		}
		return s
	}
	if cap(s) > 128*1024 && len(s) < 32*1024 {
		if backing != nil && len(s) <= cap(backing) {
			dst := backing[:len(s)]
			copy(dst, s)
			return dst
		}
		dst := make([]byte, len(s), 64*1024)
		copy(dst, s)
		return dst
	}
	return s
}

func (f *mtprotoPacketFramer) releaseRawPoolLocked() {
	if f.rawPoolPtr != nil {
		largeFrameBufPool.Put(f.rawPoolPtr)
		f.rawPoolPtr = nil
	}
}

func (f *mtprotoPacketFramer) shrinkBuffers() {
	if f.rawStorage != nil {
		f.raw = shrinkSliceWithBacking(f.raw, f.rawStorage)
		if f.rawPoolPtr != nil && cap(f.raw) < cap(*f.rawPoolPtr) {
			f.releaseRawPoolLocked()
		}
	}
	f.plain = shrinkSliceWithBacking(f.plain, f.plainStorage)
}

// popPackets drains every complete packet currently buffered and advances the
// framer past them. It returns, per packet, both the original encrypted frame
// (with the transport length prefix, forwarded verbatim by the WSS relay) and
// the decrypted packet (same prefix, POSTed by the H2 bridge). Consumers that
// only feed the decrypted side -- the H2 bridge -- leave raw empty and get nil
// frames. This is the single framing loop shared by both transports, which
// previously carried two divergent copies.
func (f *mtprotoPacketFramer) popPackets() (frames, packets [][]byte, err error) {
	return f.popPacketsMode(true, true)
}

func (f *mtprotoPacketFramer) popPacketsMode(wantFrames, wantPackets bool) (frames, packets [][]byte, err error) {
	popped := false
	for {
		n, ready, err := f.nextPacketSize()
		if err != nil {
			if popped {
				f.shrinkBuffers()
			}
			return frames, packets, err
		}
		if !ready {
			if popped {
				f.shrinkBuffers()
			}
			return frames, packets, nil
		}
		popped = true
		if wantFrames {
			if len(f.raw) >= n {
				frames = append(frames, f.raw[:n])
			} else {
				frames = append(frames, nil)
			}
		}
		if wantPackets {
			packets = append(packets, f.plain[:n])
		}
		f.raw = f.raw[min(n, len(f.raw)):]
		f.plain = f.plain[n:]
	}
}

func (f *mtprotoPacketFramer) appendRaw(encrypted []byte) {
	if len(f.raw)+len(encrypted) <= cap(f.raw) {
		f.raw = append(f.raw, encrypted...)
		return
	}
	needed := len(f.raw) + len(encrypted)
	if f.rawStorage != nil && needed <= cap(f.rawStorage) {
		dst := f.rawStorage[:len(f.raw)]
		copy(dst, f.raw)
		f.releaseRawPoolLocked()
		f.raw = append(dst, encrypted...)
		return
	}
	// Compact back into a pooled 512 KiB buffer before falling back to heap make.
	if f.rawPoolPtr == nil {
		if ptr := largeFrameBufPool.Get().(*[]byte); needed <= cap(*ptr) {
			dst := (*ptr)[:len(f.raw)]
			copy(dst, f.raw)
			f.rawPoolPtr = ptr
			f.raw = append(dst, encrypted...)
			return
		} else {
			largeFrameBufPool.Put(ptr)
		}
	} else if needed <= cap(*f.rawPoolPtr) {
		dst := (*f.rawPoolPtr)[:len(f.raw)]
		copy(dst, f.raw)
		f.raw = append(dst, encrypted...)
		return
	}
	f.raw = append(f.raw, encrypted...)
}

func (f *mtprotoPacketFramer) feed(encrypted []byte, ws *wsConn) error {
	if len(encrypted) == 0 {
		return nil
	}
	// Fast O(1) CTR seek path: decrypt only 1..4 header bytes at f.ctrOffset without
	// copying or decrypting entire payloads into f.plain.
	if f.block != nil && len(f.plain) == 0 {
		f.appendRaw(encrypted)
		popped := false
		for len(f.raw) > 0 {
			var hdr [4]byte
			avail := len(f.raw)
			if avail > 4 {
				avail = 4
			}
			ctrXorAtOffset(f.block, f.baseIV, f.ctrOffset, hdr[:avail], f.raw[:avail])
			n, ready, err := packetSizeFromHeader(f.proto, hdr[:avail], len(f.raw))
			if err != nil {
				if popped {
					f.shrinkBuffers()
				}
				return err
			}
			if !ready {
				break
			}
			popped = true
			frame := f.raw[:n]
			if !f.headerSent {
				if err := ws.writeFramePrefix(2, f.initial, frame); err != nil {
					return err
				}
				f.headerSent = true
				f.initial = nil
			} else if err := ws.writeFrame(2, frame); err != nil {
				return err
			}
			f.raw = f.raw[n:]
			f.ctrOffset += uint64(n)
		}
		if len(f.raw) == 0 {
			if f.rawStorage != nil {
				f.raw = f.rawStorage[:0]
			}
			f.releaseRawPoolLocked()
		} else if popped {
			f.shrinkBuffers()
		}
		return nil
	}

	prevPlain := len(f.plain)
	f.plain = append(f.plain, encrypted...)
	f.stream.XORKeyStream(f.plain[prevPlain:], encrypted)
	f.raw = append(f.raw, encrypted...)
	frames, _, err := f.popPacketsMode(true, false)
	if err != nil {
		return err
	}
	for _, frame := range frames {
		if !f.headerSent {
			if err := ws.writeFramePrefix(2, f.initial, frame); err != nil {
				return err
			}
			f.headerSent = true
			f.initial = nil
		} else if err := ws.writeFrame(2, frame); err != nil {
			return err
		}
		f.ctrOffset += uint64(len(frame))
	}
	if len(f.raw) == 0 && f.rawStorage != nil {
		f.raw = f.rawStorage[:0]
	}
	if len(f.plain) == 0 && f.plainStorage != nil {
		f.plain = f.plainStorage[:0]
	}
	return nil
}

const (
	reqPQMultiLen        = 44
	reqPQMultiCtor       = uint32(0xbe7e8ef1)
	resPQCtor            = uint32(0x05162463)
	maxMTProtoProbeReply = 1028
)

// generateMTProtoRelayInit creates a 64-byte PaddedIntermediate obfuscated2 init
// packet for dc and returns the matching encrypt (post-init) and decrypt CTR streams.
func generateMTProtoRelayInit(dc int16) (init [64]byte, encStream, decStream cipher.Stream, err error) {
	for {
		if _, err = rand.Read(init[:]); err != nil {
			return init, nil, nil, err
		}
		if init[0] == 0xef {
			continue
		}
		head := string(init[:4])
		if head == "HEAD" || head == "POST" || head == "GET " || head == "OPTI" {
			continue
		}
		tag32 := binary.LittleEndian.Uint32(init[:4])
		if tag32 == 0xeeeeeeee || tag32 == 0xdddddddd || tag32 == 0x02010316 {
			continue
		}
		if binary.LittleEndian.Uint32(init[4:8]) == 0 {
			continue
		}
		break
	}

	encBlock, err := aes.NewCipher(init[8:40])
	if err != nil {
		return init, nil, nil, err
	}
	encStream = cipher.NewCTR(encBlock, append([]byte(nil), init[40:56]...))
	var zero56 [56]byte
	encStream.XORKeyStream(zero56[:], zero56[:])

	var tailPlain [8]byte
	binary.LittleEndian.PutUint32(tailPlain[0:4], 0xdddddddd)
	binary.LittleEndian.PutUint16(tailPlain[4:6], uint16(dc))
	copy(tailPlain[6:8], init[62:64])
	encStream.XORKeyStream(init[56:64], tailPlain[:])

	decStream, err = newMTProtoServerDecryptStream(init[:])
	if err != nil {
		return init, nil, nil, err
	}
	return init, encStream, decStream, nil
}

// buildReqPQMulti constructs an unencrypted PaddedIntermediate req_pq_multi frame
// with a fractional fixed-point Unix msg_id and fresh 128-bit nonce.
func buildReqPQMulti(now time.Time) ([reqPQMultiLen]byte, error) {
	var frame [reqPQMultiLen]byte
	fraction := (uint64(now.Nanosecond()) << 32) / 1_000_000_000
	sub := fraction &^ 3
	if sub == 0 {
		sub = 4
	}
	msgID := (uint64(now.Unix()) << 32) | sub
	binary.LittleEndian.PutUint32(frame[0:4], reqPQMultiLen-4)
	binary.LittleEndian.PutUint64(frame[12:20], msgID)
	binary.LittleEndian.PutUint32(frame[20:24], 20)
	binary.LittleEndian.PutUint32(frame[24:28], reqPQMultiCtor)
	if _, err := rand.Read(frame[28:44]); err != nil {
		return frame, err
	}
	return frame, nil
}

// matchesResPQ validates a decrypted PaddedIntermediate reply against req.
func matchesResPQ(req [reqPQMultiLen]byte, reply []byte) bool {
	if len(reply) < reqPQMultiLen {
		return false
	}
	frameLen := binary.LittleEndian.Uint32(reply[0:4])
	if int(frameLen) != len(reply)-4 {
		return false
	}
	if binary.LittleEndian.Uint64(reply[4:12]) != 0 {
		return false
	}
	bodyLen := int(binary.LittleEndian.Uint32(reply[20:24]))
	if bodyLen < 36 || bodyLen > len(reply)-24 {
		return false
	}
	if binary.LittleEndian.Uint32(reply[24:28]) != resPQCtor {
		return false
	}
	return bytes.Equal(reply[28:44], req[28:44])
}
