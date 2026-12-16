//go:build windows

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestChooseNATPortRangeAvoidsDynamicRange(t *testing.T) {
	tests := []struct {
		name                string
		dynStart, dynEnd    uint32
		wantFirst, wantLast uint16
		wantErr             bool
	}{
		{"windows default", 49152, 65535, natPortDefaultFirst, natPortDefaultLast, false},
		{"widened low", 1024, 65535, 0, 0, true},
		{"widened overlap", 15000, 45000, 45001, 65535, false},
		{"low window fallback", 25000, 65000, 1024, 24999, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			first, last, err := chooseNATPortRangeMulti([][2]uint32{{tc.dynStart, tc.dynEnd}})
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v, wantErr=%t", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if first != tc.wantFirst || last != tc.wantLast {
				t.Fatalf("range=%d-%d, want %d-%d", first, last, tc.wantFirst, tc.wantLast)
			}
			if uint32(last) >= tc.dynStart && uint32(first) <= tc.dynEnd {
				t.Fatalf("range %d-%d overlaps dynamic %d-%d", first, last, tc.dynStart, tc.dynEnd)
			}
		})
	}
}

func TestProcessRet6RejectsForeignLoopbackSource(t *testing.T) {
	client := netip.MustParseAddr("2a02:1234:5678::42")
	telegram := netip.MustParseAddr("2001:b28:f23d:f001::a")
	const natPort = 23456
	orig := netip.MustParseAddrPort("[2001:b28:f23d:f001::a]:443")
	flow := natFlowKeyV6{srcIP: client.As16(), srcPort: 40000, dstIP: telegram.As16(), dstPort: 443}

	oldFlows, oldPorts, oldNext := natTable.flowsV6, natTable.ports, natTable.next
	natTable.flowsV6, natTable.ports, natTable.next = map[natFlowKeyV6]*natEntry{}, map[uint16]*natEntry{}, natPortFirst
	t.Cleanup(func() { natTable.flowsV6, natTable.ports, natTable.next = oldFlows, oldPorts, oldNext })
	if e := natGetOrCreateV6(flow, orig, true); e == nil || e.natPort != natPortFirst {
		t.Fatalf("mapping: %+v", e)
	}

	// A reply from a local process on a non-listener source port must not be
	// rewritten even when its destination port matches an active NAT entry.
	foreign := buildV6TCPPacket(netip.MustParseAddr("::1"), netip.MustParseAddr("::1"), 44444, natPortFirst, 0x12)
	if processRet6(foreign) {
		t.Error("foreign loopback packet was rewritten")
	}

	// The genuine listener reply is still rewritten.
	genuine := buildV6TCPPacket(netip.MustParseAddr("::1"), netip.MustParseAddr("::1"), uint16(defaultPort), natPortFirst, 0x12)
	if !processRet6(genuine) {
		t.Error("listener reply was not rewritten")
	}
}

func TestNatGetOrCreate_SynPurgesStale(t *testing.T) {
	orig := netip.MustParseAddrPort("149.154.167.51:443")
	flow := natFlowKey{
		srcIP:   [4]byte{192, 168, 1, 50},
		srcPort: 54321,
		dstIP:   [4]byte{149, 154, 167, 51},
		dstPort: 443,
	}

	// 1. Initial connection with SYN
	e1 := natGetOrCreate(flow, orig, true)
	if e1 == nil {
		t.Fatal("expected natEntry to be created")
	}
	port1 := e1.natPort

	// 2. Mid-connection packet (ACK/PSH) without SYN
	e2 := natGetOrCreate(flow, orig, false)
	if e2 != e1 || e2.natPort != port1 {
		t.Fatalf("expected same entry for non-SYN packet, got port %d != %d", e2.natPort, port1)
	}

	// 3. Reconnect with new SYN (after previous connection closed)
	e3 := natGetOrCreate(flow, orig, true)
	if e3 == nil {
		t.Fatal("expected new natEntry to be created for SYN")
	}
	if e3.natPort == port1 {
		t.Fatalf("expected fresh natPort on SYN to avoid TIME_WAIT collision, got %d", e3.natPort)
	}

	// Lookup for new port must resolve to orig
	resolved, ok := natLookup(e3.natPort)
	if !ok || resolved != orig {
		t.Fatalf("natLookup(%d) = %v, %v; want %v, true", e3.natPort, resolved, ok, orig)
	}
}

func TestPrefixLast_Subnets(t *testing.T) {
	cases := []struct {
		cidr string
		want string
	}{
		{"149.154.160.0/20", "149.154.175.255"},
		{"91.108.4.0/22", "91.108.7.255"},
		{"91.108.8.0/22", "91.108.11.255"},
		{"91.108.12.0/22", "91.108.15.255"},
		{"91.108.16.0/22", "91.108.19.255"},
		{"91.108.20.0/22", "91.108.23.255"},
		{"91.108.56.0/22", "91.108.59.255"},
		{"185.76.151.0/24", "185.76.151.255"},
		{"91.105.192.0/23", "91.105.193.255"},
		{"95.161.64.0/20", "95.161.79.255"},
		{"172.121.110.0/24", "172.121.110.255"},
		{"142.252.58.0/24", "142.252.58.255"},
	}

	for _, tc := range cases {
		p := netip.MustParsePrefix(tc.cidr)
		got := prefixLast(p)
		if got.String() != tc.want {
			t.Errorf("prefixLast(%s) = %s; want %s", tc.cidr, got, tc.want)
		}
	}
}

// buildV6TCPPacket lays out a minimal IPv6 + TCP header, which is all the
// parser and the rewrites look at.
func buildV6TCPPacket(src, dst netip.Addr, sport, dport uint16, flags byte) []byte {
	pkt := make([]byte, 60)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], 20) // payload length: the TCP header
	pkt[6] = 6                               // next header: TCP
	pkt[7] = 64
	s, d := src.As16(), dst.As16()
	copy(pkt[8:24], s[:])
	copy(pkt[24:40], d[:])
	binary.BigEndian.PutUint16(pkt[40:], sport)
	binary.BigEndian.PutUint16(pkt[42:], dport)
	pkt[40+12] = 0x50 // data offset: five words
	pkt[40+13] = flags
	return pkt
}

func addr16From(b []byte) netip.Addr {
	var a [16]byte
	copy(a[:], b)
	return netip.AddrFrom16(a)
}

func TestParseTCPv6(t *testing.T) {
	src := netip.MustParseAddr("2a02:1234:5678::42")
	dst := netip.MustParseAddr("2001:b28:f23d:f001::a")
	pkt := buildV6TCPPacket(src, dst, 54321, 443, 0x12)

	meta, ok := parseTCPv6(pkt)
	if !ok {
		t.Fatal("parseTCPv6 rejected a well formed IPv6/TCP packet")
	}
	if addr16From(meta.srcIP[:]) != src || addr16From(meta.dstIP[:]) != dst {
		t.Errorf("addresses parsed as %s -> %s, want %s -> %s", addr16From(meta.srcIP[:]), addr16From(meta.dstIP[:]), src, dst)
	}
	if meta.sport != 54321 || meta.dport != 443 || meta.flags != 0x12 || meta.tcpOff != 40 {
		t.Errorf("meta = %+v, want sport 54321, dport 443, flags 0x12, tcpOff 40", meta)
	}

	v4 := make([]byte, 60)
	v4[0] = 0x45
	v4[9] = 6
	if _, ok := parseTCPv6(v4); ok {
		t.Error("parseTCPv6 accepted an IPv4 packet")
	}
	udp := buildV6TCPPacket(src, dst, 1, 2, 0)
	udp[6] = 17
	if _, ok := parseTCPv6(udp); ok {
		t.Error("parseTCPv6 accepted an IPv6/UDP packet")
	}

	// F14: an extension-header chain must not make the packet escape.
	hop := append([]byte(nil), pkt[:40]...)
	hop = append(hop, make([]byte, 8)...) // Hop-by-Hop: 8*(0+1) = 8 bytes
	hop = append(hop, pkt[40:]...)        // then the TCP header
	hop[6] = 0                            // next after IPv6 header: Hop-by-Hop
	hop[40] = 6                           // next after options: TCP
	metaH, okH := parseTCPv6(hop)
	if !okH {
		t.Fatal("parseTCPv6 rejected an IPv6 packet with a Hop-by-Hop header")
	}
	if metaH.dport != meta.dport || metaH.tcpOff != 48 {
		t.Errorf("hop-by-hop parse: tcpOff=%d dport=%d, want 48/%d", metaH.tcpOff, metaH.dport, meta.dport)
	}

	frag := append([]byte(nil), pkt[:40]...)
	frag = append(frag, make([]byte, 8)...) // Fragment: fixed 8 bytes
	frag = append(frag, pkt[40:]...)        // then the TCP header
	frag[6] = 44                            // next after IPv6 header: Fragment
	frag[40] = 6                            // next after fragment header: TCP
	if metaF, okF := parseTCPv6(frag); !okF || metaF.tcpOff != 48 {
		t.Fatalf("fragment chain: ok=%v tcpOff=%d, want true/48", okF, metaF.tcpOff)
	}
	// A non-first fragment has Next Header=6 but no TCP header at this
	// offset; parsing it would fabricate a flow from payload bytes.
	nonFirst := append([]byte(nil), frag...)
	binary.BigEndian.PutUint16(nonFirst[42:44], 8<<3) // fragment offset 8
	if _, ok := parseTCPv6(nonFirst); ok {
		t.Error("parseTCPv6 accepted a non-first IPv6 fragment as TCP")
	}
	if _, ok := parseTCPv6(pkt[:59]); ok {
		t.Error("parseTCPv6 accepted a truncated packet")
	}
}

func TestV6LoopbackRewriteBothDirections(t *testing.T) {
	client := netip.MustParseAddr("2a02:1234:5678::42")
	telegram := netip.MustParseAddr("2001:b28:f23d:f001::a")
	const natPort = 23456

	// Request: the client's packet is redirected onto the listener.
	req := buildV6TCPPacket(client, telegram, 54321, 443, 0x02)
	meta, ok := parseTCPv6(req)
	if !ok {
		t.Fatal("parseTCPv6 rejected the packet under test")
	}
	v6ToLoopback(req, meta, natPort)
	if got := addr16From(req[8:24]); got != netip.IPv6Loopback() {
		t.Errorf("request source address = %s, want ::1", got)
	}
	if got := addr16From(req[24:40]); got != netip.IPv6Loopback() {
		t.Errorf("request destination address = %s, want ::1", got)
	}
	if sp := binary.BigEndian.Uint16(req[40:]); sp != natPort {
		t.Errorf("request source port = %d, want the NAT port %d, which is what maps the accepted socket back to Telegram", sp, natPort)
	}
	if dp := binary.BigEndian.Uint16(req[42:]); dp != defaultPort {
		t.Errorf("request destination port = %d, want the listener port %d", dp, defaultPort)
	}
	if req[40+13] != 0x02 {
		t.Errorf("request flags changed to %#x", req[40+13])
	}

	// Reply: what the listener sends back has to reach the client as the
	// Telegram endpoint.
	reply := buildV6TCPPacket(netip.IPv6Loopback(), netip.IPv6Loopback(), defaultPort, natPort, 0x12)
	rmeta, ok := parseTCPv6(reply)
	if !ok {
		t.Fatal("parseTCPv6 rejected the reply packet")
	}
	v6FromLoopback(reply, rmeta, netip.AddrPortFrom(telegram, 443), client, 54321)
	if got := addr16From(reply[8:24]); got != telegram {
		t.Errorf("reply source address = %s, want %s", got, telegram)
	}
	if got := addr16From(reply[24:40]); got != client {
		t.Errorf("reply destination address = %s, want %s", got, client)
	}
	if sp := binary.BigEndian.Uint16(reply[40:]); sp != 443 {
		t.Errorf("reply source port = %d, want 443", sp)
	}
	if dp := binary.BigEndian.Uint16(reply[42:]); dp != 54321 {
		t.Errorf("reply destination port = %d, want the client port 54321", dp)
	}
	if reply[40+13] != 0x12 {
		t.Errorf("reply flags changed to %#x", reply[40+13])
	}
}

func TestNatTableV6AllocationAndPrune(t *testing.T) {
	natTable.mu.Lock()
	oldFlows, oldFlowsV6, oldPorts, oldNext := natTable.flows, natTable.flowsV6, natTable.ports, natTable.next
	natTable.flows = map[natFlowKey]*natEntry{}
	natTable.flowsV6 = map[natFlowKeyV6]*natEntry{}
	natTable.ports = map[uint16]*natEntry{}
	natTable.next = natPortFirst
	natTable.mu.Unlock()
	t.Cleanup(func() {
		natTable.mu.Lock()
		natTable.flows, natTable.flowsV6, natTable.ports, natTable.next = oldFlows, oldFlowsV6, oldPorts, oldNext
		natTable.mu.Unlock()
	})

	client := netip.MustParseAddr("2a02:1234:5678::42")
	telegram1 := netip.MustParseAddr("2001:b28:f23d:f001::a")
	telegram2 := netip.MustParseAddr("2a0a:f280::1")
	key1 := natFlowKeyV6{srcIP: client.As16(), srcPort: 54321, dstIP: telegram1.As16(), dstPort: 443}
	key2 := natFlowKeyV6{srcIP: client.As16(), srcPort: 54322, dstIP: telegram2.As16(), dstPort: 443}

	e1 := natGetOrCreateV6(key1, netip.AddrPortFrom(telegram1, 443), true)
	if e1 == nil {
		t.Fatal("no mapping allocated for an IPv6 flow")
	}
	if got := natLookupFlowV6(key1); got != e1 {
		t.Error("the flow lookup did not return the mapping just created")
	}
	if ap, ok := natLookup(e1.natPort); !ok || ap != netip.AddrPortFrom(telegram1, 443) {
		t.Errorf("natLookup(%d) = %v, %t; want the Telegram endpoint", e1.natPort, ap, ok)
	}
	if e1.clientAddr != client || e1.clientPort != 54321 {
		t.Errorf("mapping recorded the client as %s:%d", e1.clientAddr, e1.clientPort)
	}

	e2 := natGetOrCreateV6(key2, netip.AddrPortFrom(telegram2, 443), true)
	if e2 == nil {
		t.Fatal("second IPv6 flow got no mapping")
	}
	if e2.natPort == e1.natPort {
		t.Fatalf("two flows share local port %d", e1.natPort)
	}

	// A SYN for an existing tuple rebinds a fresh port and drops the old one.
	before := e1.natPort
	e1b := natGetOrCreateV6(key1, netip.AddrPortFrom(telegram1, 443), true)
	if e1b == nil || e1b.natPort == before {
		t.Errorf("SYN reuse kept local port %d, want a fresh one", before)
	}
	if _, busy := natTable.ports[before]; busy {
		t.Errorf("port %d stayed indexed after the mapping was replaced", before)
	}

	// Established but long idle: pruned. Fresh: kept.
	e2.lastSeen.Store(time.Now().Add(-3 * time.Hour).UnixNano())
	e2.established.Store(true)
	pruneFlows(time.Now())
	if natLookupFlowV6(key2) != nil {
		t.Error("a stale IPv6 mapping survived pruning")
	}
	if _, busy := natTable.ports[e2.natPort]; busy {
		t.Error("the port index kept a pruned IPv6 mapping")
	}
	if natLookupFlowV6(key1) == nil {
		t.Error("a fresh IPv6 mapping was pruned")
	}
}

func TestV6FiltersAndInterceptDecision(t *testing.T) {
	out := buildOutboundFilterV6()
	if !strings.Contains(out, "ipv6") || !strings.Contains(out, "tcp") || !strings.Contains(out, "not loopback") {
		t.Errorf("outbound v6 filter is missing a guard: %s", out)
	}
	if strings.Contains(out, "ipv6.DstAddr") {
		t.Errorf("the outbound v6 filter cannot test a range, so it must capture all IPv6 TCP: %s", out)
	}
	ret := buildReturnFilterV6()
	for _, want := range []string{"ipv6.SrcAddr == ::1", "ipv6.DstAddr == ::1", fmt.Sprintf("tcp.SrcPort == %d", defaultPort)} {
		if !strings.Contains(ret, want) {
			t.Errorf("return v6 filter %q is missing %q", ret, want)
		}
	}

	telegram := netip.MustParseAddr("2001:b28:f23d:f001::a").As16()
	other := netip.MustParseAddr("2606:4700::1111").As16()
	if !v6InterceptTarget(telegram, 49152, 443) {
		t.Error("a Telegram IPv6 destination was not taken into the tunnel")
	}
	if v6InterceptTarget(other, 49152, 443) {
		t.Error("a non-Telegram IPv6 destination was taken into the tunnel")
	}
	selfDialRegister(49222)
	defer selfDialDelete(49222)
	if v6InterceptTarget(telegram, 49222, 443) {
		t.Error("the daemon's own dial was taken into the tunnel")
	}
}

func TestProcessOut6AndRet6Pipeline(t *testing.T) {
	natTable.mu.Lock()
	oldFlows, oldFlowsV6, oldPorts, oldNext := natTable.flows, natTable.flowsV6, natTable.ports, natTable.next
	natTable.flows = map[natFlowKey]*natEntry{}
	natTable.flowsV6 = map[natFlowKeyV6]*natEntry{}
	natTable.ports = map[uint16]*natEntry{}
	natTable.next = natPortFirst
	natTable.mu.Unlock()
	t.Cleanup(func() {
		natTable.mu.Lock()
		natTable.flows, natTable.flowsV6, natTable.ports, natTable.next = oldFlows, oldFlowsV6, oldPorts, oldNext
		natTable.mu.Unlock()
	})

	client := netip.MustParseAddr("2a02:1234:5678::42")
	telegram := netip.MustParseAddr("2001:b28:f23d:f001::a")

	req := buildV6TCPPacket(client, telegram, 40000, 443, 0x02)
	if processOut6(req) != v6Rewritten {
		t.Fatal("a Telegram IPv6 flow was not folded into the tunnel")
	}
	meta, ok := parseTCPv6(req)
	if !ok {
		t.Fatal("the folded packet no longer parses")
	}
	if addr16From(req[24:40]) != netip.IPv6Loopback() || meta.dport != defaultPort {
		t.Errorf("folded packet targets %s:%d, want ::1:%d", addr16From(req[24:40]), meta.dport, defaultPort)
	}
	flow := natFlowKeyV6{srcIP: client.As16(), srcPort: 40000, dstIP: telegram.As16(), dstPort: 443}
	e := natLookupFlowV6(flow)
	if e == nil {
		t.Fatal("no mapping was created for the folded flow")
	}
	if e.orig != netip.AddrPortFrom(telegram, 443) {
		t.Errorf("mapping points at %s, want the Telegram endpoint", e.orig)
	}
	if meta.sport != e.natPort {
		t.Errorf("folded packet source port = %d, want the NAT port %d so the accepted socket maps back", meta.sport, e.natPort)
	}

	other := netip.MustParseAddr("2606:4700::1111")
	pass := buildV6TCPPacket(client, other, 40001, 443, 0x02)
	before := append([]byte(nil), pass...)
	if processOut6(pass) != v6PassThrough {
		t.Error("a non-Telegram IPv6 flow was folded into the tunnel")
	}
	if !bytes.Equal(pass, before) {
		t.Error("a packet that is not tunnel material was modified")
	}

	selfDialRegister(40002)
	defer selfDialDelete(40002)
	self := buildV6TCPPacket(client, telegram, 40002, 443, 0x02)
	if processOut6(self) != v6PassThrough {
		t.Error("the daemon's own dial was folded into the tunnel")
	}

	reply := buildV6TCPPacket(netip.IPv6Loopback(), netip.IPv6Loopback(), defaultPort, e.natPort, 0x12)
	if !processRet6(reply) {
		t.Fatal("a reply with a live mapping was not rewritten")
	}
	rm, ok := parseTCPv6(reply)
	if !ok {
		t.Fatal("the rewritten reply no longer parses")
	}
	if addr16From(reply[8:24]) != telegram || rm.sport != 443 {
		t.Errorf("reply source = %s:%d, want the Telegram endpoint", addr16From(reply[8:24]), rm.sport)
	}
	if addr16From(reply[24:40]) != client || rm.dport != 40000 {
		t.Errorf("reply destination = %s:%d, want the client's address and port", addr16From(reply[24:40]), rm.dport)
	}

	stray := buildV6TCPPacket(netip.IPv6Loopback(), netip.IPv6Loopback(), defaultPort, 32001, 0x12)
	if processRet6(stray) {
		t.Error("a reply without a mapping was rewritten")
	}
}

func TestV6CoverageNoticeNamesEveryRange(t *testing.T) {
	withV6 := v6CoverageNotice(true)
	for _, p := range telegramV6Prefixes {
		if !strings.Contains(withV6, p.String()) {
			t.Errorf("notice omits %s: %s", p, withV6)
		}
	}
	if !strings.Contains(withV6, "not intercepted") || !strings.Contains(withV6, "unproxied") {
		t.Errorf("notice does not spell out that the ranges bypass the tunnel: %s", withV6)
	}
	withoutV6 := v6CoverageNotice(false)
	if withoutV6 == withV6 {
		t.Error("a host without IPv6 reads the same notice as one that has it")
	}
	if !strings.Contains(withoutV6, "no global IPv6") {
		t.Errorf("notice for a v4-only host does not explain why nothing can bypass: %s", withoutV6)
	}
}

func TestNatEntryTouchMarksEstablished(t *testing.T) {
	cases := []struct {
		name  string
		flags byte
		want  bool
	}{
		{"SYN alone starts the handshake", 0x02, false},
		{"SYN-ACK is not completion", 0x12, false},
		{"bare ACK completes it", 0x10, true},
		{"PSH-ACK carries data", 0x18, true},
		{"FIN-ACK closes an established flow", 0x11, true},
	}

	for _, tc := range cases {
		var e natEntry
		e.touch(tc.flags, 12345)
		if got := e.established.Load(); got != tc.want {
			t.Errorf("%s: flags %#x -> established=%t, want %t", tc.name, tc.flags, got, tc.want)
		}
		if e.lastSeen.Load() != 12345 {
			t.Errorf("%s: lastSeen=%d, want the value passed in", tc.name, e.lastSeen.Load())
		}
	}
}

func TestPruneFlowsTwoPhaseTimeouts(t *testing.T) {
	natTable.mu.Lock()
	oldFlows, oldPorts, oldNext := natTable.flows, natTable.ports, natTable.next
	natTable.flows, natTable.ports, natTable.next = map[natFlowKey]*natEntry{}, map[uint16]*natEntry{}, 20000
	natTable.mu.Unlock()
	t.Cleanup(func() {
		natTable.mu.Lock()
		natTable.flows, natTable.ports, natTable.next = oldFlows, oldPorts, oldNext
		natTable.mu.Unlock()
	})

	now := time.Now()
	add := func(port uint16, established bool, age time.Duration) {
		e := &natEntry{natPort: port}
		e.lastSeen.Store(now.Add(-age).UnixNano())
		e.established.Store(established)
		key := natFlowKey{srcPort: port}
		natTable.mu.Lock()
		natTable.flows[key] = e
		natTable.ports[port] = e
		natTable.mu.Unlock()
	}
	add(20001, true, time.Hour)       // established, quiet for an hour: keep
	add(20002, true, 3*time.Hour)     // established but past the RFC timeout: drop
	add(20003, false, time.Minute)    // handshake in flight: keep
	add(20004, false, 10*time.Minute) // never completed, stale: drop

	pruneFlows(now)

	natTable.mu.RLock()
	defer natTable.mu.RUnlock()
	kept := map[uint16]bool{}
	for _, e := range natTable.flows {
		kept[e.natPort] = true
	}
	for _, port := range []uint16{20001, 20003} {
		if !kept[port] {
			t.Errorf("port %d was pruned, want it kept", port)
			continue
		}
		if _, ok := natTable.ports[port]; !ok {
			t.Errorf("port index lost %d while its flow survived", port)
		}
	}
	for _, port := range []uint16{20002, 20004} {
		if kept[port] {
			t.Errorf("port %d survived pruning, want it dropped", port)
		}
		if _, ok := natTable.ports[port]; ok {
			t.Errorf("port index still holds %d after the flow was dropped", port)
		}
	}
}

func TestParseNetshDynamicPortRange(t *testing.T) {
	en := "\r\nProtocol tcp Dynamic Port Range\r\n---------------------------------\r\nStart Port      : 49152\r\nNumber of Ports : 16384\r\n"
	if s, e, ok := parseNetshDynamicPortRange(en); !ok || s != 49152 || e != 65535 {
		t.Fatalf("EN parse failed: s=%d e=%d ok=%t", s, e, ok)
	}

	ru := "\r\nПротокол tcp: диапазон динамических портов\r\n---------------------------------\r\nНачальный порт  : 10000\r\nЧисло портов    : 5000\r\n"
	if s, e, ok := parseNetshDynamicPortRange(ru); !ok || s != 10000 || e != 14999 {
		t.Fatalf("RU parse failed: s=%d e=%d ok=%t", s, e, ok)
	}

	if _, _, ok := parseNetshDynamicPortRange("unrelated text"); ok {
		t.Fatal("invalid output should not succeed")
	}
}

func TestAllocNatEntryIncludesUpperBound65535(t *testing.T) {
	oldFirst, oldLast := natPortFirst, natPortLast
	oldFlows, oldPorts, oldNext := natTable.flows, natTable.ports, natTable.next
	t.Cleanup(func() {
		natPortFirst, natPortLast = oldFirst, oldLast
		natTable.flows, natTable.ports, natTable.next = oldFlows, oldPorts, oldNext
	})

	natPortFirst, natPortLast = 65534, 65535
	natTable.flows = map[natFlowKey]*natEntry{}
	natTable.ports = map[uint16]*natEntry{}
	natTable.next = 65534

	orig := netip.MustParseAddrPort("149.154.167.51:443")
	client := netip.MustParseAddr("127.0.0.1")

	e1 := allocNatEntry(orig, client, 41001)
	e2 := allocNatEntry(orig, client, 41002)
	e3 := allocNatEntry(orig, client, 41003)

	if e1 == nil || e1.natPort != 65534 {
		t.Fatalf("first alloc = %+v, want port 65534", e1)
	}
	if e2 == nil || e2.natPort != 65535 {
		t.Fatalf("second alloc = %+v, want port 65535 (no off-by-one/uint16 overflow)", e2)
	}
	if natTable.next != 65534 {
		t.Fatalf("natTable.next wrapped to %d, want 65534", natTable.next)
	}
	if e3 != nil {
		t.Fatalf("third alloc unexpectedly succeeded: %+v", e3)
	}
}

func TestParseTCPv4_RejectsNonZeroFragmentOffset(t *testing.T) {
	pkt := make([]byte, 40)
	pkt[0] = 0x45 // IPv4, IHL=5 (20 bytes)
	pkt[6] = 0x40 // DF flag set, fragment offset = 0
	pkt[7] = 0x00
	pkt[9] = 6 // TCP
	binary.BigEndian.PutUint16(pkt[20:], 50000)
	binary.BigEndian.PutUint16(pkt[22:], 443)
	pkt[33] = tcpFlagSYN

	if m, ok := parseTCPv4(pkt); !ok || m.dport != 443 {
		t.Fatalf("valid unfragmented TCPv4 rejected: ok=%t meta=%+v", ok, m)
	}

	pkt[6] = 0x00
	pkt[7] = 0x08 // non-zero fragment offset
	if _, ok := parseTCPv4(pkt); ok {
		t.Fatal("non-first IPv4 fragment must not be parsed as a TCP header")
	}
}

func TestRedirectWindows_NonFirstFragmentsDroppedForTelegram(t *testing.T) {
	// Non-first IPv6 fragment for Telegram destination must fail closed (v6Drop).
	v6Frag := make([]byte, 40+8+20)
	v6Frag[0] = 0x60
	v6Frag[6] = 44 // Fragment Header
	tgV6 := netip.MustParseAddr("2001:67c:4e8::1").As16()
	copy(v6Frag[24:40], tgV6[:])
	v6Frag[40] = 6                                    // Next header: TCP
	binary.BigEndian.PutUint16(v6Frag[42:44], 0x0008) // fragment offset = 1 (8 bytes)
	if got := processOut6(v6Frag); got != v6Drop {
		t.Fatalf("non-first Telegram IPv6 fragment verdict = %v, want v6Drop", got)
	}

	// Non-first IPv6 fragment for unrelated public destination must pass through.
	nonTGV6 := netip.MustParseAddr("2606:4700:4700::1111").As16()
	copy(v6Frag[24:40], nonTGV6[:])
	if got := processOut6(v6Frag); got != v6PassThrough {
		t.Fatalf("non-Telegram IPv6 fragment verdict = %v, want v6PassThrough", got)
	}

	// Non-first IPv4 TCP fragment for Telegram must also be flagged to drop instead of leak.
	v4Frag := make([]byte, 40)
	v4Frag[0] = 0x45
	v4Frag[7] = 0x08 // non-zero fragment offset
	v4Frag[9] = 6    // TCP
	tgV4 := netip.MustParseAddr("149.154.167.50").As4()
	copy(v4Frag[16:20], tgV4[:])
	if !isNonFirstIPv4FragmentForTelegram(v4Frag) {
		t.Fatal("expected non-first Telegram IPv4 fragment to be dropped")
	}
	nonTGV4 := netip.MustParseAddr("1.1.1.1").As4()
	copy(v4Frag[16:20], nonTGV4[:])
	if isNonFirstIPv4FragmentForTelegram(v4Frag) {
		t.Fatal("non-Telegram IPv4 fragment must not be dropped")
	}
}

func TestSelfDialPortTarget_ScopedToDestination(t *testing.T) {
	dst1 := netip.MustParseAddrPort("149.154.167.50:443")
	dst2 := netip.MustParseAddrPort("149.154.175.100:443")
	const port = uint16(54321)
	selfDialDelete(port)
	t.Cleanup(func() { selfDialDelete(port) })

	selfDialRegisterTarget(port, dst1, time.Second)
	if !isSelfDialPortTarget(port, dst1) {
		t.Fatal("expected registered (port, dst1) to match")
	}
	if isSelfDialPortTarget(port, dst2) {
		t.Fatal("reused ephemeral port targeting a different Telegram IP must not be treated as self-dial")
	}
}

func TestNatGetOrCreate_DropsOrphanNonSYN(t *testing.T) {
	clearNatTable()
	t.Cleanup(clearNatTable)

	orig4 := netip.MustParseAddrPort("149.154.167.50:443")
	flow4 := natFlowKey{srcIP: [4]byte{127, 0, 0, 1}, srcPort: 50001}
	if got := natGetOrCreate(flow4, orig4, false); got != nil {
		t.Fatalf("orphaned non-SYN IPv4 packet must not allocate NAT slot, got %+v", got)
	}
	if e := natGetOrCreate(flow4, orig4, true); e == nil {
		t.Fatal("expected SYN packet to allocate IPv4 NAT entry")
	}
	if got := natGetOrCreate(flow4, orig4, false); got == nil {
		t.Fatal("expected subsequent non-SYN packet to reuse established IPv4 NAT entry")
	}

	orig6 := netip.MustParseAddrPort("[2001:67c:4e8::1]:443")
	flow6 := natFlowKeyV6{srcIP: [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, srcPort: 50002}
	if got := natGetOrCreateV6(flow6, orig6, false); got != nil {
		t.Fatalf("orphaned non-SYN IPv6 packet must not allocate NAT slot, got %+v", got)
	}
}

func TestChooseNATPortRangeMulti_RespectsBothV4AndV6(t *testing.T) {
	lo, hi, err := chooseNATPortRangeMulti([][2]uint32{{49152, 65535}, {40000, 49151}})
	if err != nil {
		t.Fatalf("chooseNATPortRangeMulti: %v", err)
	}
	if hi >= 40000 || lo < 1024 || hi <= lo {
		t.Fatalf("chosen NAT range [%d, %d] overlaps IPv6/IPv4 dynamic ports or violates floor", lo, hi)
	}
}

func TestWinDivertConflictCoexistenceHelpers(t *testing.T) {
	for _, match := range []string{"winws.exe", "WINWS2.EXE", `C:\zapret\bin\WinWs.exe`, "goodbyedpi.exe", "GoodByeDPI64.exe"} {
		if !isThirdPartyWinDivertProcess(match) {
			t.Errorf("isThirdPartyWinDivertProcess(%q) = false, want true", match)
		}
	}
	for _, nonMatch := range []string{"", "teleweb.exe", "byedpi.exe", "ciadpi.exe", "winws_installer.exe", "svchost.exe"} {
		if isThirdPartyWinDivertProcess(nonMatch) {
			t.Errorf("isThirdPartyWinDivertProcess(%q) = true, want false", nonMatch)
		}
	}

	if !canAttemptWinDivertUnload(fwpEInUse, false, false) {
		t.Fatal("expected FWP_E_IN_USE with no third-party driver user to allow one-shot unload")
	}
	if !canAttemptWinDivertUnload(fmt.Errorf("wrapped: %w", fwpEAlreadyExists), false, false) {
		t.Fatal("expected FWP_E_ALREADY_EXISTS with no third-party driver user to allow one-shot unload")
	}
	if canAttemptWinDivertUnload(fwpEInUse, true, false) {
		t.Fatal("must NOT unload WinDivert service when another WinDivert bypass is running")
	}
	if canAttemptWinDivertUnload(fwpEInUse, false, true) {
		t.Fatal("must NOT unload WinDivert service more than once per wdOpenHandle call")
	}
	if canAttemptWinDivertUnload(syscall.Errno(577), false, false) {
		t.Fatal("non-WFP-conflict error (577 invalid image hash) must not attempt driver unload")
	}

	// Verify live Toolhelp32 snapshot helper runs safely without admin rights.
	_ = hasOtherWinDivertBypassRunning()
}

func refFoldOnesComp(sum uint32) uint16 {
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func refAddBytes(sum uint32, b []byte) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)&1 != 0 {
		sum += uint32(b[len(b)-1]) << 8
	}
	return sum
}

func refIPv4Checksums(pkt []byte, ihl int) (ipSum, tcpSum uint16) {
	ipHdr := append([]byte(nil), pkt[:ihl]...)
	ipHdr[10], ipHdr[11] = 0, 0
	ipSum = refFoldOnesComp(refAddBytes(0, ipHdr))

	tcpSeg := append([]byte(nil), pkt[ihl:]...)
	tcpSeg[16], tcpSeg[17] = 0, 0
	var s uint32
	s = refAddBytes(s, pkt[12:16])
	s = refAddBytes(s, pkt[16:20])
	s += 6 // TCP proto
	s += uint32(len(tcpSeg))
	s = refAddBytes(s, tcpSeg)
	tcpSum = refFoldOnesComp(s)
	return ipSum, tcpSum
}

func refIPv6TCPChecksum(pkt []byte, tcpOff int) uint16 {
	tcpSeg := append([]byte(nil), pkt[tcpOff:]...)
	tcpSeg[16], tcpSeg[17] = 0, 0
	var s uint32
	s = refAddBytes(s, pkt[8:24])
	s = refAddBytes(s, pkt[24:40])
	s += uint32(len(tcpSeg) >> 16)
	s += uint32(len(tcpSeg) & 0xffff)
	s += 6 // TCP next header
	s = refAddBytes(s, tcpSeg)
	return refFoldOnesComp(s)
}

func TestRFC1624IncrementalChecksumParity(t *testing.T) {
	// IPv4 with IP options (IHL=24) and odd TCP payload (7 bytes).
	for _, payloadLen := range []int{0, 1, 7, 13, 1460} {
		ihl := 24
		pkt := make([]byte, ihl+20+payloadLen)
		pkt[0] = 0x46 // IPv4, IHL=6 (24B)
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		pkt[8] = 64
		pkt[9] = 6
		oldSrc := [4]byte{192, 168, 10, 42}
		oldDst := [4]byte{149, 154, 167, 51}
		copy(pkt[12:16], oldSrc[:])
		copy(pkt[16:20], oldDst[:])
		pkt[20], pkt[21], pkt[22], pkt[23] = 1, 1, 2, 4 // NOP+MSS option
		oldSP, oldDP := uint16(54321), uint16(443)
		binary.BigEndian.PutUint16(pkt[ihl:], oldSP)
		binary.BigEndian.PutUint16(pkt[ihl+2:], oldDP)
		pkt[ihl+12] = 0x50
		pkt[ihl+13] = tcpFlagACK
		for i := ihl + 20; i < len(pkt); i++ {
			pkt[i] = byte(i*17 ^ 0x5a)
		}
		initIPSum, initTCPSum := refIPv4Checksums(pkt, ihl)
		binary.BigEndian.PutUint16(pkt[10:12], initIPSum)
		binary.BigEndian.PutUint16(pkt[ihl+16:ihl+18], initTCPSum)

		newSrc := [4]byte{127, 0, 0, 1}
		newDst := [4]byte{127, 0, 0, 1}
		newSP, newDP := uint16(20005), uint16(defaultPort)
		copy(pkt[12:16], newSrc[:])
		copy(pkt[16:20], newDst[:])
		binary.BigEndian.PutUint16(pkt[ihl:], newSP)
		binary.BigEndian.PutUint16(pkt[ihl+2:], newDP)
		rfc1624UpdateNATv4(pkt, ihl, oldSrc, oldDst, newSrc, newDst, oldSP, oldDP, newSP, newDP)

		wantIP, wantTCP := refIPv4Checksums(pkt, ihl)
		gotIP := binary.BigEndian.Uint16(pkt[10:12])
		gotTCP := binary.BigEndian.Uint16(pkt[ihl+16 : ihl+18])
		if gotIP != wantIP || gotTCP != wantTCP {
			t.Fatalf("IPv4 len=%d mismatch: got (%#04x,%#04x) want (%#04x,%#04x)", payloadLen, gotIP, gotTCP, wantIP, wantTCP)
		}
	}

	// IPv6 with 8-byte Destination Options extension header and odd payload.
	oldSrc6 := netip.MustParseAddr("2001:db8::42").As16()
	oldDst6 := netip.MustParseAddr("2001:67c:4e8::1").As16()
	tcpOff := 48
	pkt6 := make([]byte, tcpOff+20+11)
	pkt6[0] = 0x60
	binary.BigEndian.PutUint16(pkt6[4:6], uint16(len(pkt6)-40))
	pkt6[6] = 60 // Destination Options
	pkt6[7] = 64
	copy(pkt6[8:24], oldSrc6[:])
	copy(pkt6[24:40], oldDst6[:])
	pkt6[40] = 6 // next: TCP
	pkt6[41] = 0 // 8 bytes
	oldSP6, oldDP6 := uint16(49152), uint16(443)
	binary.BigEndian.PutUint16(pkt6[tcpOff:], oldSP6)
	binary.BigEndian.PutUint16(pkt6[tcpOff+2:], oldDP6)
	pkt6[tcpOff+12] = 0x50
	pkt6[tcpOff+13] = tcpFlagSYN
	for i := tcpOff + 20; i < len(pkt6); i++ {
		pkt6[i] = byte(i * 29)
	}
	initTCP6 := refIPv6TCPChecksum(pkt6, tcpOff)
	binary.BigEndian.PutUint16(pkt6[tcpOff+16:tcpOff+18], initTCP6)

	var addr wdAddr
	addr[10] = 0x40 // TCPChecksum=1, Impostor=0
	natTable.mu.Lock()
	oldFlows, oldFlowsV6, oldPorts, oldFree, oldHead, oldNext := natTable.flows, natTable.flowsV6, natTable.ports, natTable.freePorts, natTable.freeHead, natTable.next
	natTable.flows = map[natFlowKey]*natEntry{}
	natTable.flowsV6 = map[natFlowKeyV6]*natEntry{}
	natTable.ports = map[uint16]*natEntry{}
	natTable.freePorts, natTable.freeHead, natTable.next = nil, 0, natPortFirst
	natTable.mu.Unlock()
	t.Cleanup(func() {
		natTable.mu.Lock()
		natTable.flows, natTable.flowsV6, natTable.ports, natTable.freePorts, natTable.freeHead, natTable.next = oldFlows, oldFlowsV6, oldPorts, oldFree, oldHead, oldNext
		natTable.mu.Unlock()
	})

	if v := processOut6At(pkt6, &addr, time.Now().UnixNano()); v != v6Rewritten {
		t.Fatalf("processOut6At verdict = %v, want v6Rewritten", v)
	}
	wantTCP6 := refIPv6TCPChecksum(pkt6, tcpOff)
	gotTCP6 := binary.BigEndian.Uint16(pkt6[tcpOff+16 : tcpOff+18])
	if gotTCP6 != wantTCP6 {
		t.Fatalf("processOut6At RFC1624 checksum mismatch: got %#04x want %#04x", gotTCP6, wantTCP6)
	}
}

func TestExtractBatchPackets(t *testing.T) {
	v4 := make([]byte, 40)
	v4[0] = 0x45
	binary.BigEndian.PutUint16(v4[2:4], 40)
	v6 := make([]byte, 64)
	v6[0] = 0x60
	binary.BigEndian.PutUint16(v6[4:6], 24)

	var buf []byte
	buf = append(buf, v4...)
	buf = append(buf, v6...)
	buf = append(buf, v4[:12]...) // truncated trailing fragment must be ignored safely

	spans := extractBatchPackets(buf, 8, nil)
	if len(spans) != 2 {
		t.Fatalf("spans count = %d, want 2 (%+v)", len(spans), spans)
	}
	if spans[0] != (wdPktSpan{0, 40}) || spans[1] != (wdPktSpan{40, 104}) {
		t.Fatalf("unexpected spans: %+v", spans)
	}
	if limited := extractBatchPackets(buf, 1, spans); len(limited) != 1 {
		t.Fatalf("addrCount=1 cap violated: len=%d", len(limited))
	}
}

func TestAllocNatEntry_FreePortsFIFORingAndSelfDialFastPath(t *testing.T) {
	natTable.mu.Lock()
	oldFirst, oldLast := natPortFirst, natPortLast
	oldFlows, oldPorts, oldFree, oldHead, oldNext := natTable.flows, natTable.ports, natTable.freePorts, natTable.freeHead, natTable.next
	natPortFirst, natPortLast = 20010, 20012
	natTable.flows = map[natFlowKey]*natEntry{}
	natTable.ports = map[uint16]*natEntry{}
	natTable.freePorts, natTable.freeHead, natTable.next = nil, 0, 20010
	natTable.mu.Unlock()
	t.Cleanup(func() {
		natTable.mu.Lock()
		natPortFirst, natPortLast = oldFirst, oldLast
		natTable.flows, natTable.ports, natTable.freePorts, natTable.freeHead, natTable.next = oldFlows, oldPorts, oldFree, oldHead, oldNext
		natTable.mu.Unlock()
	})

	orig := netip.MustParseAddrPort("149.154.167.51:443")
	client := netip.MustParseAddr("127.0.0.1")
	now := time.Now()
	// Fill all 3 ports via natTable.flows + natTable.ports, marking 20011 expired.
	for idx, p := range []uint16{20010, 20011, 20012} {
		e := &natEntry{orig: orig, clientAddr: client, clientPort: uint16(30000 + idx), natPort: p}
		if p == 20011 {
			e.lastSeen.Store(now.Add(-10 * time.Minute).UnixNano())
		} else {
			e.lastSeen.Store(now.UnixNano())
		}
		natTable.mu.Lock()
		natTable.flows[natFlowKey{srcPort: uint16(30000 + idx)}] = e
		natTable.ports[p] = e
		natTable.mu.Unlock()
	}
	pruneFlows(now)
	natTable.mu.Lock()
	reused := allocNatEntry(orig, client, 39999)
	natTable.mu.Unlock()
	if reused == nil || reused.natPort != 20011 {
		t.Fatalf("expected O(1) reuse of pruned FIFO port 20011, got %+v", reused)
	}

	// SelfDial fast-path atomic counter checks.
	selfDialDelete(51111)
	if selfDialActive.Load() != 0 && isSelfDialPortTarget(51111, orig) {
		t.Fatal("expected unregistered self-dial port to return false")
	}
	selfDialRegisterTarget(51111, orig, time.Minute)
	if selfDialActive.Load() == 0 || !isSelfDialPortTarget(51111, orig) {
		t.Fatal("expected registered self-dial port to be detected")
	}
	selfDialDeleteTarget(51111, orig)
	if isSelfDialPortTarget(51111, orig) {
		t.Fatal("expected deleted self-dial target to return false")
	}
}

// processOut6 folds one captured outbound IPv6 packet into the tunnel in place
// and reports what it did with it. Pulled out of the loop so the whole decision
// chain - parse, range check, mapping, rewrite - can be exercised without
// WinDivert and without a routed IPv6 stack.
func processOut6(p []byte) v6Verdict {
	return processOut6At(p, nil, time.Now().UnixNano())
}

// processRet6 restores the client's view of one reply from the listener and
// reports whether it rewrote the packet.
func processRet6(p []byte) bool {
	return processRet6At(p, nil, time.Now().UnixNano())
}

func selfDialRegister(port uint16) {
	selfDialRegisterTarget(port, netip.AddrPort{}, selfDialGrace)
}

func selfDialDelete(port uint16) {
	selfDialMu.Lock()
	delete(selfDialPorts, port)
	selfDialActive.Store(int32(len(selfDialPorts)))
	selfDialMu.Unlock()
}
