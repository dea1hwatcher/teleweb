package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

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
	ws, _, err := websocketUpgradePathWithReader(client, bufio.NewReader(client), "pluto.web.telegram.org", "/apiws", false)
	if err != nil {
		t.Fatal(err)
	}
	if ws == nil {
		t.Fatal("websocketUpgradePathWithReader returned nil")
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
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

func TestPipeWSTunnel_ForwardMinus404_KeyNotFound(t *testing.T) {
	testHost := "kws2.key-not-found-raw.invalid"
	clearRouteHealth(testHost)
	defer clearRouteHealth(testHost)
	domainHealthMu.Lock()
	delete(domainHealth, extractBaseDomain(testHost))
	domainHealthMu.Unlock()
	defer func() {
		domainHealthMu.Lock()
		delete(domainHealth, extractBaseDomain(testHost))
		domainHealthMu.Unlock()
	}()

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
		host: testHost,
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

	// Client MUST receive the exact -404 frame so tgnet/tdesktop clears and renegotiates temp auth keys.
	clientBuf := make([]byte, 16)
	_ = clientConn.SetReadDeadline(time.Now().Add(1000 * time.Millisecond))
	n, readErr := clientConn.Read(clientBuf)
	if readErr != nil || n != 4 || !bytes.Equal(clientBuf[:n], minus404Payload) {
		t.Fatalf("expected raw 4-byte -404 forwarded to client, got n=%d data=%x err=%v", n, clientBuf[:n], readErr)
	}
	_ = clientConn.Close()

	<-done
	if routeCoolingDown(testHost) {
		t.Fatalf("host %s must not enter cooldown on upstream -404", testHost)
	}
	if domainIsDegradedForScope(testHost, false) {
		t.Fatalf("host %s must not degrade domain health on upstream -404", testHost)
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

	// 2. Server responds with 5000 bytes (> 4096 bytes) concurrently with
	// client reads because media streams chunks before frame completion.
	mediaChunk := make([]byte, 5000)
	wsServer := &wsConn{conn: serverConn, r: bufio.NewReader(serverConn), host: "srv"}
	writeErrCh := make(chan error, 1)
	go func() {
		writeErrCh <- wsServer.writeFrame(2, mediaChunk)
	}()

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
	if err := <-writeErrCh; err != nil {
		t.Fatalf("writeFrame error: %v", err)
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

	// 2. Now send real >=1KB request; server replies >=4KB promptly concurrently with client read
	sendIntermediate(1500)
	wsServer := &wsConn{conn: serverConn, r: bufio.NewReader(serverConn), host: "srv"}
	mediaChunk := make([]byte, 5000)
	writeErrCh := make(chan error, 1)
	go func() {
		writeErrCh <- wsServer.writeFrame(2, mediaChunk)
	}()

	replyBuf := make([]byte, 6000)
	_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(clientConn, replyBuf[:len(mediaChunk)]); err != nil {
		t.Fatalf("client ReadFull: %v", err)
	}
	if err := <-writeErrCh; err != nil {
		t.Fatalf("server writeFrame: %v", err)
	}
	if globalMediaCircuitBreaker.IsBlocked(2) {
		t.Fatal("media circuit breaker must remain unblocked after idle ping + responsive transfer")
	}

	_ = clientConn.Close()
	<-done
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
	_, _, encStream, _, _, err := decryptMTProtoInitWithState(init)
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

	t.Run("PaddedIntermediate_EncryptedMinus404_Forwarded", func(t *testing.T) {
		testHost := "kws2.padded-404.invalid"
		clearRouteHealth(testHost)
		defer clearRouteHealth(testHost)
		domainHealthMu.Lock()
		delete(domainHealth, extractBaseDomain(testHost))
		domainHealthMu.Unlock()
		defer func() {
			domainHealthMu.Lock()
			delete(domainHealth, extractBaseDomain(testHost))
			domainHealthMu.Unlock()
		}()

		clientConn, proxyClient := net.Pipe()
		defer clientConn.Close()
		defer proxyClient.Close()

		serverConn, proxyServer := net.Pipe()
		defer serverConn.Close()
		defer proxyServer.Close()

		init := makeObfuscatedInit(t, 2, 0xDDDDDDDD)
		ws := &wsConn{conn: proxyServer, r: bufio.NewReader(proxyServer), host: testHost}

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
			err := writeUnmaskedServerWSFrame(serverConn, 2, encFrame)
			_ = serverConn.Close()
			serverErr <- err
		}()

		buf := make([]byte, len(encFrame))
		_ = clientConn.SetReadDeadline(time.Now().Add(1000 * time.Millisecond))
		if _, err := io.ReadFull(clientConn, buf); err != nil || !bytes.Equal(buf, encFrame) {
			t.Fatalf("encrypted -404 must be forwarded verbatim to client, got %x err=%v (want %x)", buf, err, encFrame)
		}
		_ = clientConn.Close()
		if err := <-serverErr; err != nil {
			t.Fatalf("mock server write failed: %v", err)
		}
		<-tunnelDone
		if routeCoolingDown(testHost) {
			t.Fatalf("host %s must not enter cooldown on upstream -404", testHost)
		}
	})

	t.Run("Media_Abridged_EncryptedMinus404_ForwardedWithoutRoutePenalty", func(t *testing.T) {
		testHost := "kws2.media-404.invalid"
		targetIP := "149.154.167.222"
		learnedDCs.Delete(targetIP)
		clearRouteHealth(testHost)
		globalMediaCircuitBreaker.Reset()
		domainHealthMu.Lock()
		delete(domainHealth, extractBaseDomain(testHost))
		domainHealthMu.Unlock()
		defer func() {
			persistLearnedDCWG.Wait()
			learnedDCs.Delete(targetIP)
			clearRouteHealth(testHost)
			globalMediaCircuitBreaker.Reset()
			domainHealthMu.Lock()
			delete(domainHealth, extractBaseDomain(testHost))
			domainHealthMu.Unlock()
		}()

		// Exercise 3 consecutive early-EOF sessions (noteEarlyRemoteClose triggers
		// route cooldown on series >= 2) to prove -404 responses never quarantine CF fronts.
		for iter := 0; iter < 3; iter++ {
			clientConn, proxyClient := net.Pipe()
			serverConn, proxyServer := net.Pipe()

			init := makeObfuscatedInit(t, -2, 0xEFEFEFEF)
			ws := &wsConn{conn: proxyServer, r: bufio.NewReader(proxyServer), host: testHost}

			var plainErr [5]byte
			plainErr[0] = 1
			binary.LittleEndian.PutUint32(plainErr[1:5], uint32(^uint32(404)+1))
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
				pipeWSTunnel(proxyClient, ws, init, int64(9200+iter), 2, true, targetIP, true)
			}()

			serverErr := make(chan error, 1)
			go func() {
				err := writeUnmaskedServerWSFrame(serverConn, 2, encFrame)
				if iter == 2 {
					// Also verify WS close frame 1002 with -404 payload doesn't penalize CF domain.
					closePayload := []byte{0x03, 0xea, '4', '0', '4'}
					_ = writeUnmaskedServerWSFrame(serverConn, 8, closePayload)
				}
				_ = serverConn.Close()
				serverErr <- err
			}()

			buf := make([]byte, len(encFrame))
			_ = clientConn.SetReadDeadline(time.Now().Add(1000 * time.Millisecond))
			if _, err := io.ReadFull(clientConn, buf); err != nil || !bytes.Equal(buf, encFrame) {
				t.Fatalf("iter %d: encrypted media -404 must reach client intact, got %x err=%v", iter, buf, err)
			}
			_ = clientConn.Close()
			if err := <-serverErr; err != nil {
				t.Fatalf("iter %d: mock server write failed: %v", iter, err)
			}
			<-tunnelDone
		}

		if routeCoolingDown(testHost) {
			t.Fatalf("media host %s must not enter early-close cooldown after forwarding -404", testHost)
		}
		if domainIsDegradedForScope(testHost, true) {
			t.Fatalf("media host %s must not be penalized in media domainHealth after -404", testHost)
		}
		if globalMediaCircuitBreaker.IsBlocked(2) {
			t.Fatal("DC2 media circuit breaker must not open on -404 responses")
		}
		if _, _, ok := lookupLearnedDC(targetIP); ok {
			t.Fatalf("-404 must not trigger learnedDC remap for %s", targetIP)
		}
	})
}

func TestResolveInitDCTarget_ExplicitTestDC(t *testing.T) {
	unknownIP := netip.MustParseAddr("198.51.100.20")

	initTest2 := makeObfuscatedInit(t, 10002, 0xEEEEEEEE)
	dc, isMedia, isTest, parsed, ignored := resolveInitDCTarget(initTest2, unknownIP, false)
	if !parsed || ignored || dc != 2 || isMedia || !isTest {
		t.Fatalf("DC 10002: got dc=%d media=%t test=%t parsed=%t ignored=%t, want (2, false, true, true, false)", dc, isMedia, isTest, parsed, ignored)
	}

	initMediaTest2 := makeObfuscatedInit(t, -10002, 0xEEEEEEEE)
	dc, isMedia, isTest, parsed, ignored = resolveInitDCTarget(initMediaTest2, unknownIP, false)
	if !parsed || ignored || dc != 2 || !isMedia || !isTest {
		t.Fatalf("DC -10002: got dc=%d media=%t test=%t parsed=%t ignored=%t, want (2, true, true, true, false)", dc, isMedia, isTest, parsed, ignored)
	}

	initDC4 := makeObfuscatedInit(t, 4, 0xEEEEEEEE)
	dc, _, isTest, parsed, _ = resolveInitDCTarget(initDC4, unknownIP, true)
	if !parsed || dc != 4 || isTest {
		t.Fatalf("DC 4 with forceTest=true: got dc=%d test=%t parsed=%t, want (4, false, true)", dc, isTest, parsed)
	}

	initTest4 := makeObfuscatedInit(t, 10004, 0xEEEEEEEE)
	dc, _, isTest, parsed, _ = resolveInitDCTarget(initTest4, unknownIP, false)
	if !parsed || dc != 4 || isTest {
		t.Fatalf("DC 10004 (no test endpoint): got dc=%d test=%t parsed=%t, want (4, false, false)", dc, isTest, parsed)
	}
}

func writeMaskedServerWSHeader(w io.Writer, fin bool, op byte, payloadLen int, mask [4]byte) error {
	var hdr [14]byte
	hdr[0] = op & 0x0f
	if fin {
		hdr[0] |= 0x80
	}
	hLen := 2
	switch {
	case payloadLen < 126:
		hdr[1] = 0x80 | byte(payloadLen)
	case payloadLen <= 65535:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(payloadLen))
		hLen = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(payloadLen))
		hLen = 10
	}
	copy(hdr[hLen:hLen+4], mask[:])
	hLen += 4
	_, err := w.Write(hdr[:hLen])
	return err
}

func TestPipeWSTunnel_MediaStreamsBeforeFINAndControlFrames(t *testing.T) {
	routeHealthMu.Lock()
	oldRH := routeHealth
	routeHealth = map[string]routeHealthState{}
	routeHealthMu.Unlock()
	domainHealthMu.Lock()
	oldDH := domainHealth
	domainHealth = map[string]domainHealthEntry{}
	domainHealthMu.Unlock()
	globalMediaCircuitBreaker.Reset()
	defer func() {
		globalMediaCircuitBreaker.Reset()
		routeHealthMu.Lock()
		routeHealth = oldRH
		routeHealthMu.Unlock()
		domainHealthMu.Lock()
		domainHealth = oldDH
		domainHealthMu.Unlock()
	}()

	t.Run("StreamsChunksBeforeFINWithMaskedInterleavedPing", func(t *testing.T) {
		clientConn, proxyClient := net.Pipe()
		serverConn, proxyServer := net.Pipe()
		defer clientConn.Close()
		defer serverConn.Close()

		init := makeObfuscatedInit(t, -2, 0xEEEEEEEE)
		ws := &wsConn{
			conn: proxyServer,
			r:    bufio.NewReader(proxyServer),
			host: "kws2.stream-test.invalid",
		}

		tunnelDone := make(chan struct{})
		go func() {
			defer close(tunnelDone)
			pipeWSTunnel(proxyClient, ws, init, 9301, 2, true, "149.154.167.220", false)
		}()

		const frag1Len = 24576
		const preTailBytes = 18000
		const frag2Len = 1024
		totalMedia := frag1Len + frag2Len
		expected := make([]byte, totalMedia)
		for i := range expected {
			expected[i] = byte((i*7 + 13) % 251)
		}

		wsServer := &wsConn{conn: serverConn, r: bufio.NewReader(serverConn), host: "srv"}
		pongCh := make(chan []byte, 1)
		go func() {
			for {
				op, pl, bufPtr, err := wsServer.readFrame()
				if err != nil {
					releaseFrame(bufPtr)
					return
				}
				if op == 10 {
					cp := append([]byte(nil), pl...)
					select {
					case pongCh <- cp:
					default:
					}
				}
				releaseFrame(bufPtr)
			}
		}()

		releaseTail := make(chan struct{})
		serverErr := make(chan error, 1)
		go func() {
			mask1 := [4]byte{0x13, 0x57, 0x9b, 0xdf}
			masked1 := make([]byte, frag1Len)
			xorMask64(masked1, expected[:frag1Len], mask1)

			if err := writeMaskedServerWSHeader(serverConn, false, 2, frag1Len, mask1); err != nil {
				serverErr <- err
				return
			}
			// Send only the first 18 KiB before waiting on releaseTail so client must
			// observe >16 KiB streamed data before Frame 1 or Frame 2 FIN arrives.
			if err := writeFull(serverConn, masked1[:preTailBytes]); err != nil {
				serverErr <- err
				return
			}
			<-releaseTail
			if err := writeFull(serverConn, masked1[preTailBytes:]); err != nil {
				serverErr <- err
				return
			}

			// Interleave masked Ping between fragments and await Pong before continuation.
			maskPing := [4]byte{0xa1, 0xb2, 0xc3, 0xd4}
			pingPlain := []byte("ping")
			pingMasked := make([]byte, len(pingPlain))
			xorMask64(pingMasked, pingPlain, maskPing)
			if err := writeMaskedServerWSHeader(serverConn, true, 9, len(pingPlain), maskPing); err != nil {
				serverErr <- err
				return
			}
			if err := writeFull(serverConn, pingMasked); err != nil {
				serverErr <- err
				return
			}

			mask2 := [4]byte{0x24, 0x68, 0xac, 0xf0}
			masked2 := make([]byte, frag2Len)
			xorMask64(masked2, expected[frag1Len:], mask2)
			if err := writeMaskedServerWSHeader(serverConn, true, 0, frag2Len, mask2); err != nil {
				serverErr <- err
				return
			}
			serverErr <- writeFull(serverConn, masked2)
		}()

		got := make([]byte, totalMedia)
		_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(clientConn, got[:mediaStreamChunkLimit]); err != nil {
			close(releaseTail)
			t.Fatalf("expected >=%d B streamed before FIN, err=%v", mediaStreamChunkLimit, err)
		}
		if !bytes.Equal(got[:mediaStreamChunkLimit], expected[:mediaStreamChunkLimit]) {
			close(releaseTail)
			t.Fatalf("first streamed chunk mismatch before FIN")
		}

		// Now unblock remaining Frame 1 tail, Ping, and Continuation Frame 2.
		close(releaseTail)
		if _, err := io.ReadFull(clientConn, got[mediaStreamChunkLimit:]); err != nil {
			t.Fatalf("reading remaining fragmented payload failed: %v", err)
		}
		if !bytes.Equal(got, expected) {
			t.Fatalf("reassembled multi-frame masked payload mismatch")
		}

		select {
		case pong := <-pongCh:
			if string(pong) != "ping" {
				t.Fatalf("interleaved Pong payload = %q, want %q", pong, "ping")
			}
		case <-time.After(time.Second):
			t.Fatal("expected Pong reply to interleaved Ping between fragmented media frames")
		}

		if err := <-serverErr; err != nil {
			t.Fatalf("mock server write failed: %v", err)
		}
		_ = clientConn.Close()
		_ = serverConn.Close()
		<-tunnelDone
	})

	t.Run("LiveChunkProgressDefersStallTimeout", func(t *testing.T) {
		prevStall := getMediaStallTimeout()
		setMediaStallTimeout(100 * time.Millisecond)
		t.Cleanup(func() { setMediaStallTimeout(prevStall) })
		globalMediaCircuitBreaker.Reset()

		clientConn, proxyClient := net.Pipe()
		serverConn, proxyServer := net.Pipe()
		defer clientConn.Close()
		defer serverConn.Close()

		init := makeObfuscatedInit(t, -2, 0xEEEEEEEE)
		ws := &wsConn{
			conn: proxyServer,
			r:    bufio.NewReader(proxyServer),
			host: "kws2.drip-test.invalid",
		}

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
			pipeWSTunnel(proxyClient, ws, init, 9302, 2, true, "149.154.167.220", false)
		}()

		block, err := aes.NewCipher(init[8:40])
		if err != nil {
			t.Fatal(err)
		}
		stream := cipher.NewCTR(block, init[40:56])
		stream.XORKeyStream(make([]byte, 64), make([]byte, 64))
		pkt := make([]byte, 4+1500)
		binary.LittleEndian.PutUint32(pkt[:4], 1500)
		stream.XORKeyStream(pkt, pkt)
		_ = clientConn.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := clientConn.Write(pkt); err != nil {
			t.Fatalf("client upload write: %v", err)
		}

		// Drip three 1 KiB chunks (total 3072 < mediaMinMeaningfulDown=4096) spaced
		// 45ms apart so total duration (135ms) exceeds mediaStallTimeout (100ms),
		// proving live downstream progress keeps lastDownNs fresh.
		chunk := bytes.Repeat([]byte{0x5a}, 1024)
		wsServer := &wsConn{conn: serverConn, r: bufio.NewReader(serverConn), host: "srv"}
		writeDone := make(chan error, 1)
		go func() {
			for i := 0; i < 3; i++ {
				time.Sleep(45 * time.Millisecond)
				if err := wsServer.writeFrame(2, chunk); err != nil {
					writeDone <- err
					return
				}
			}
			writeDone <- nil
		}()

		recv := make([]byte, 3*len(chunk))
		_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(clientConn, recv); err != nil {
			t.Fatalf("dripped media relay cut prematurely: %v", err)
		}
		if err := <-writeDone; err != nil {
			t.Fatalf("mock drip write failed: %v", err)
		}
		if globalMediaCircuitBreaker.IsBlocked(2) {
			t.Fatal("media circuit breaker must stay unblocked when chunks arrive continuously")
		}
		_ = clientConn.Close()
		<-tunnelDone
	})
}

func TestAdaptiveRelayReader_StartsSmallPromotesOnceAndReleases(t *testing.T) {
	r := newAdaptiveRelayReader()
	defer r.release()

	if len(r.buf()) != 4*1024 || r.promoted {
		t.Fatalf("initial adaptive buffer = %d promoted=%t, want 4096 promoted=false", len(r.buf()), r.promoted)
	}
	// Partial reads (<4 KiB) keep the lightweight 4 KiB buffer.
	r.growIfFull(128)
	if len(r.buf()) != 4*1024 || r.promoted {
		t.Fatalf("partial read unexpectedly promoted buffer: len=%d promoted=%t", len(r.buf()), r.promoted)
	}
	// First full 4 KiB read promotes to the 32 KiB ioBufPool buffer.
	r.growIfFull(4 * 1024)
	if len(r.buf()) != 32*1024 || !r.promoted {
		t.Fatalf("full read buffer = %d promoted=%t, want 32768 promoted=true", len(r.buf()), r.promoted)
	}
	// Subsequent calls stay a no-op once promoted.
	bufPtr := r.ptr
	r.growIfFull(32 * 1024)
	if r.ptr != bufPtr || len(r.buf()) != 32*1024 {
		t.Fatal("already promoted reader must retain its 32 KiB buffer")
	}
}

func TestDialCDN203PlainWS_AllowlistAndMinimalHeaders(t *testing.T) {
	// Strict CDN203 IP and port 80 allowlist (Invariant #5).
	for _, bad := range []string{"8.8.8.8:80", "149.154.167.51:80", "91.105.192.100:443", "not-an-addr"} {
		if ws, err := dialCDN203PlainWS(context.Background(), bad); err == nil || ws != nil {
			if ws != nil {
				_ = ws.Close()
			}
			t.Fatalf("expected dialCDN203PlainWS to reject %q", bad)
		}
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			srvErr <- err
			return
		}
		defer conn.Close()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			srvErr <- err
			return
		}
		if req.URL.Path != "/apiws" {
			srvErr <- fmt.Errorf("unexpected path %q", req.URL.Path)
			return
		}
		if req.Host != cdn203IP {
			srvErr <- fmt.Errorf("unexpected Host %q, want %q", req.Host, cdn203IP)
			return
		}
		if gotOrigin := req.Header.Get("Origin"); gotOrigin != "" {
			srvErr <- fmt.Errorf("plaintext port 80 WS must omit Origin header, got %q", gotOrigin)
			return
		}
		if gotUA := req.Header.Get("User-Agent"); gotUA != "" {
			srvErr <- fmt.Errorf("plaintext port 80 WS must omit User-Agent header, got %q", gotUA)
			return
		}
		if req.Header.Get("Sec-WebSocket-Protocol") != "binary" {
			srvErr <- fmt.Errorf("missing binary subprotocol: %q", req.Header.Get("Sec-WebSocket-Protocol"))
			return
		}
		accept := base64.StdEncoding.EncodeToString(sha1Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + wsGUID)))
		_, err = fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: binary\r\n\r\n", accept)
		srvErr <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ws, err := dialPlainWSRaw(ctx, ln.Addr().String(), cdn203IP)
	if err != nil {
		t.Fatalf("dialPlainWSRaw failed: %v", err)
	}
	_ = ws.Close()
	if err := <-srvErr; err != nil {
		t.Fatalf("mock WS port 80 server check failed: %v", err)
	}
}

func TestPipeWSTunnel_LogsRedeployHintOnWorker1003(t *testing.T) {
	origDir := getBaseDir()
	tmpDir := t.TempDir()
	setBaseDir(tmpDir)
	logPath := filepath.Join(tmpDir, "tgws.log")
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		setBaseDir(origDir)
		t.Fatal(err)
	}
	logMu.Lock()
	oldLF := logFile
	logFile = lf
	logMu.Unlock()
	t.Cleanup(func() {
		logMu.Lock()
		logFile = oldLF
		logMu.Unlock()
		_ = lf.Close()
		setBaseDir(origDir)
	})

	clientA, clientB := net.Pipe()
	wsClient, wsServer := net.Pipe()
	defer clientB.Close()
	defer wsServer.Close()

	init := makeObfuscatedInit(t, 2, 0xEEEEEEEE)
	ws := &wsConn{conn: wsClient, r: bufio.NewReader(wsClient), host: "old-worker.workers.dev", isWorker: true}

	tunnelDone := make(chan struct{})
	go func() {
		defer close(tunnelDone)
		pipeWSTunnel(clientA, ws, init, 4242, 2, false, "149.154.167.51", false)
	}()

	// Send Worker close 1003 directly from the remote WebSocket endpoint.
	_ = wsServer.SetWriteDeadline(time.Now().Add(2 * time.Second))
	srvConn := &wsConn{conn: wsServer, r: bufio.NewReader(wsServer), host: "srv"}
	closePayload := append([]byte{0x03, 0xeb}, []byte("binary messages required")...)
	writeErrCh := make(chan error, 1)
	go func() {
		writeErrCh <- srvConn.writeFrame(8, closePayload)
	}()

	select {
	case <-tunnelDone:
	case <-time.After(2 * time.Second):
		t.Fatal("pipeWSTunnel did not finish after worker close 1003")
	}
	if err := <-writeErrCh; err != nil {
		t.Fatalf("write close frame: %v", err)
	}

	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logBytes), "redeploy worker/cloudflare-worker.js") {
		t.Fatalf("expected worker 1003 log to contain redeploy hint, got:\n%s", string(logBytes))
	}
}

func TestProbeWSRouteMTProto_ResetsCachedWriteDeadline(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	ws := &wsConn{conn: c1, r: bufio.NewReader(c1), host: "kws2.probe-dl.invalid"}
	peerErr := make(chan error, 1)
	go func() {
		srv := &wsConn{conn: c2, r: bufio.NewReader(c2), host: "srv"}
		for i := 0; i < 2; i++ {
			_, _, ptr, err := srv.readFrame()
			releaseFrame(ptr)
			if err != nil {
				peerErr <- err
				return
			}
		}
		// Close after consuming the two outbound probe frames so probeWSRouteMTProto exits cleanly via EOF.
		_ = c2.Close()
		peerErr <- nil
	}()

	err := probeWSRouteMTProto(ws, 2, time.Second)
	if err == nil {
		t.Fatal("expected probeWSRouteMTProto to fail on closed peer after handshake frames")
	}
	if perr := <-peerErr; perr != nil {
		t.Fatalf("mock peer failed reading probe frames: %v", perr)
	}
	if !ws.writeDeadline.IsZero() || ws.lastWriteTimeout != 0 {
		t.Fatalf("probeWSRouteMTProto left stale cached write deadline: writeDeadline=%v lastWriteTimeout=%v", ws.writeDeadline, ws.lastWriteTimeout)
	}
}

func TestPipeTCPToWSCountWithInit_ReleasesRawPoolOnFeedError(t *testing.T) {
	clientA, clientB := net.Pipe()
	wsA, wsB := net.Pipe()
	defer clientA.Close()
	defer clientB.Close()
	defer wsA.Close()
	_ = wsB.Close() // Force framer.feed's ws.writeFrame to fail as soon as the >4 KiB packet completes.

	init := makeObfuscatedInit(t, 2, 0xEEEEEEEE)
	block, err := aes.NewCipher(init[8:40])
	if err != nil {
		t.Fatal(err)
	}
	encStream := cipher.NewCTR(block, init[40:56])
	encStream.XORKeyStream(make([]byte, 64), make([]byte, 64))

	const payloadLen = 5000 // > mtprotoFramerInitCap (4096) so appendRaw borrows from largeFrameBufPool.
	rawPkt := make([]byte, 4+payloadLen)
	binary.LittleEndian.PutUint32(rawPkt[:4], payloadLen)
	encStream.XORKeyStream(rawPkt, rawPkt)

	framer, err := newMTProtoPacketFramerWithRaw(init, true)
	if err != nil {
		t.Fatal(err)
	}
	ws := &wsConn{conn: wsA, r: bufio.NewReader(wsA), host: "kws2.feed-leak.invalid"}

	// Feed 4500 bytes (incomplete packet > mtprotoFramerInitCap) so rawPoolPtr is leased from largeFrameBufPool.
	const splitAt = 4500
	if ferr := framer.feed(rawPkt[:splitAt], ws); ferr != nil {
		t.Fatalf("unexpected feed error on partial chunk: %v", ferr)
	}
	if framer.rawPoolPtr == nil {
		t.Fatal("precondition failed: expected framer.rawPoolPtr != nil after feeding >4 KiB partial packet")
	}

	go func() {
		_, _ = clientB.Write(rawPkt[splitAt:])
	}()

	err = pipeTCPToWSCountWithFramer(clientA, ws, framer, nil, nil)
	if err == nil {
		t.Fatal("expected pipeTCPToWSCountWithFramer to fail when downstream WS is closed")
	}
	if framer.rawPoolPtr != nil {
		framer.releaseRawPoolLocked()
		t.Fatal("expected defer releaseRawPoolLocked to release framer.rawPoolPtr on framer.feed error")
	}
}
