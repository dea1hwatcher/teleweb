package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestH2Media_ConfigAndReplyEncoding(t *testing.T) {
	origBase := getBaseDir()
	setBaseDir(t.TempDir())
	invalidateCfgFileCache("h2_media_enabled")
	t.Cleanup(func() {
		invalidateCfgFileCache("h2_media_enabled")
		closeTestLogAndRestoreDir(origBase)
	})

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
	invalidateCfgFileCache("h2_media_enabled")
	invalidateCfgFileCache("cf-domains")
	defer func() {
		invalidateCfgFileCache("h2_media_enabled")
		invalidateCfgFileCache("cf-domains")
		setBaseDir(origBase)
		logMu.Lock()
		if logFile != nil && logFile != origLog {
			_ = logFile.Close()
		}
		logFile = origLog
		logMu.Unlock()
	}()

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
	conn, err := dialH2Edge(ctx, "tcp", net.JoinHostPort(testHost, port), "127.0.0.1", nil)
	if err != nil {
		t.Fatalf("dialH2Edge failed via DoH cache: %v", err)
	}
	_ = conn.Close()

	if cfEdgeIPBlockedRecently("127.0.0.1") {
		t.Fatal("dialH2Edge should clear 127.0.0.1 cooldown via cfEdgeIPMarkReachable")
	}
}

func TestCreateClientEncryptorMatchesServerDecryptStream(t *testing.T) {
	init := make([]byte, 64)
	for i := range init {
		init[i] = byte(i + 17)
	}
	enc, err := createClientEncryptor(init)
	if err != nil {
		t.Fatalf("createClientEncryptor: %v", err)
	}
	dec, err := newMTProtoServerDecryptStream(init)
	if err != nil {
		t.Fatalf("newMTProtoServerDecryptStream: %v", err)
	}

	plain := []byte("0123456789abcdef0123456789abcdef")
	cipherBuf := append([]byte(nil), plain...)
	enc.XORKeyStream(cipherBuf, cipherBuf)
	dec.XORKeyStream(cipherBuf, cipherBuf)
	for i := range plain {
		if cipherBuf[i] != plain[i] {
			t.Fatalf("byte %d mismatch: dec(enc(plain))=%x want %x (stream offset out of sync)", i, cipherBuf[i], plain[i])
		}
	}
}

type h2MockRoundTrip func(*http.Request) (*http.Response, error)

func (f h2MockRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestH2PostPacket_TextHTMLMarksFailAndEmpty200ReturnsNonNil(t *testing.T) {
	h2FailsMu.Lock()
	origH2 := h2Fails
	h2Fails = make(map[string]time.Time)
	h2FailsMu.Unlock()
	t.Cleanup(func() {
		h2FailsMu.Lock()
		h2Fails = origH2
		h2FailsMu.Unlock()
	})

	h2SuccessMu.Lock()
	origSucc := h2Success
	h2Success = map[string]time.Time{"html-host.invalid": time.Now(), "ok-host.invalid": time.Now()}
	h2SuccessMu.Unlock()
	t.Cleanup(func() {
		h2SuccessMu.Lock()
		h2Success = origSucc
		h2SuccessMu.Unlock()
	})

	htmlClient := &http.Client{
		Transport: h2MockRoundTrip(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     http.Header{"Content-Type": {"text/html; charset=utf-8"}},
				Body:       http.NoBody,
			}, nil
		}),
	}
	if res := h2PostPacket(context.Background(), htmlClient, "https://html-host.invalid/api", "html-host.invalid", []byte("1234")); res != nil {
		t.Fatalf("expected nil on 200 text/html block page, got %x", res)
	}
	h2FailsMu.RLock()
	_, markedFail := h2Fails["html-host.invalid"]
	h2FailsMu.RUnlock()
	if !markedFail {
		t.Fatal("expected text/html 200 response to mark host failed")
	}

	okClient := &http.Client{
		Transport: h2MockRoundTrip(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     http.Header{"Content-Type": {"application/octet-stream"}},
				Body:       http.NoBody,
			}, nil
		}),
	}
	res := h2PostPacket(context.Background(), okClient, "https://ok-host.invalid/api", "ok-host.invalid", []byte("1234"))
	if res == nil || len(res) != 0 {
		t.Fatalf("expected non-nil empty slice on clean HTTP 200 ack, got %#v", res)
	}
	h2FailsMu.RLock()
	_, okFailed := h2Fails["ok-host.invalid"]
	h2FailsMu.RUnlock()
	if okFailed {
		t.Fatal("clean empty 200 ack must not mark host failed")
	}
}

func TestResetH2IdleConnections_ClearsAtomicLastUsed(t *testing.T) {
	h2ClientsMu.Lock()
	origClients := h2Clients
	origLastUsed := h2LastUsed
	h2Clients = map[string]*http.Client{
		"h2-reset-leak.invalid": {Transport: &http.Transport{}},
	}
	h2LastUsed = map[string]time.Time{
		"h2-reset-leak.invalid": time.Now(),
	}
	h2ClientsMu.Unlock()

	stamp := &atomic.Int64{}
	stamp.Store(time.Now().UnixNano())
	h2LastUsedAtomic.Store("h2-reset-leak.invalid", stamp)
	h2LastUsedAtomic.Store("orphan-atomic.invalid", stamp)

	t.Cleanup(func() {
		h2LastUsedAtomic.Delete("h2-reset-leak.invalid")
		h2LastUsedAtomic.Delete("orphan-atomic.invalid")
		h2ClientsMu.Lock()
		h2Clients = origClients
		h2LastUsed = origLastUsed
		h2ClientsMu.Unlock()
	})

	resetH2IdleConnections()

	if _, exists := h2LastUsedAtomic.Load("h2-reset-leak.invalid"); exists {
		t.Fatal("resetH2IdleConnections leaked key in h2LastUsedAtomic")
	}
	if _, exists := h2LastUsedAtomic.Load("orphan-atomic.invalid"); exists {
		t.Fatal("resetH2IdleConnections left stale orphan key in h2LastUsedAtomic")
	}
}

// Exercise the production framing path with an identity stream.
type identityStream struct{}

func (identityStream) XORKeyStream(dst, src []byte) { copy(dst, src) }

func encodeH2Reply(body []byte, proto uint32) []byte {
	out, ptr, pool := encodeAndEncryptH2Reply(body, proto, identityStream{})
	if ptr != nil {
		out = bytes.Clone(out)
		pool.Put(ptr)
	}
	return out
}
