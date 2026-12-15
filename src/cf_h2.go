package main

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	h2OutageThreshold = 4
	h2OutageCooldown  = 60 * time.Second
)

var (
	h2ClientsMu            sync.RWMutex
	h2Clients              = make(map[string]*http.Client)
	h2LastUsed             = make(map[string]time.Time)
	h2LastUsedAtomic       sync.Map // host -> *atomic.Int64 (UnixNano) for RLock reads
	h2FailsMu              sync.RWMutex
	h2Fails                = make(map[string]time.Time)
	h2SuccessMu            sync.RWMutex
	h2Success              = make(map[string]time.Time)
	h2OutageMu             sync.Mutex
	h2ConsecPreflightFails int
	h2OutageUntil          time.Time
	h2OutageProbeInFlight  bool
)

func readH2MediaEnabled() bool         { return readFlag("h2_media_enabled", false) }
func writeH2MediaEnabled(v bool) error { return writeFlag("h2_media_enabled", v) }

func touchH2LastUsedAtomic(host string, nowNano int64) {
	if v, ok := h2LastUsedAtomic.Load(host); ok {
		v.(*atomic.Int64).Store(nowNano)
		return
	}
	a := &atomic.Int64{}
	a.Store(nowNano)
	actual, _ := h2LastUsedAtomic.LoadOrStore(host, a)
	actual.(*atomic.Int64).Store(nowNano)
}

func getH2Client(host string) *http.Client {
	h2ClientsMu.RLock()
	c, ok := h2Clients[host]
	h2ClientsMu.RUnlock()
	if ok && c != nil {
		touchH2LastUsedAtomic(host, time.Now().UnixNano())
		return c
	}

	h2ClientsMu.Lock()
	defer h2ClientsMu.Unlock()
	if c, ok := h2Clients[host]; ok {
		now := time.Now()
		h2LastUsed[host] = now
		touchH2LastUsedAtomic(host, now.UnixNano())
		return c
	}

	// Bound cache to 8 hosts to avoid socket/memory leaks (deterministic LRU)
	if len(h2Clients) >= 8 {
		var oldestHost string
		var oldestNano int64
		for h := range h2Clients {
			tNano := h2LastUsed[h].UnixNano()
			if v, exists := h2LastUsedAtomic.Load(h); exists {
				if atomicNano := v.(*atomic.Int64).Load(); atomicNano > tNano {
					tNano = atomicNano
				}
			}
			if oldestHost == "" || tNano < oldestNano {
				oldestHost = h
				oldestNano = tNano
			}
		}
		if oldestHost != "" {
			if tr, ok := h2Clients[oldestHost].Transport.(*http.Transport); ok {
				tr.CloseIdleConnections()
			}
			delete(h2Clients, oldestHost)
			delete(h2LastUsed, oldestHost)
			h2LastUsedAtomic.Delete(oldestHost)
		}
	}

	tlsCfg := &tls.Config{
		ServerName: host,
		RootCAs:    getSystemRootCAs(),
		// ServerName always equals the dialed host here (no fronting-SNI
		// override in the H2 path), so certificate verification stays on.
		InsecureSkipVerify: false,
		NextProtos:         []string{"h2", "http/1.1"},
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256},
	}
	tr := &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialH2TLS(ctx, network, addr, host, tlsCfg)
		},
		TLSClientConfig:     tlsCfg,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
		DisableKeepAlives:   false,
	}

	c = &http.Client{
		Transport: tr,
		Timeout:   65 * time.Second,
	}
	now := time.Now()
	h2Clients[host] = c
	h2LastUsed[host] = now
	touchH2LastUsedAtomic(host, now.UnixNano())
	return c
}

func dialH2Target(ctx context.Context, network, addr, serverHost string) (net.Conn, error) {
	return dialH2Edge(ctx, network, addr, serverHost, nil)
}

func dialH2TLS(ctx context.Context, network, addr, serverHost string, tlsCfg *tls.Config) (net.Conn, error) {
	return dialH2Edge(ctx, network, addr, serverHost, tlsCfg)
}

func dialH2Edge(ctx context.Context, network, addr, serverHost string, tlsCfg *tls.Config) (net.Conn, error) {
	handshake := func(raw net.Conn) (net.Conn, error) {
		setConnSockOpts(raw)
		wrapped := wrapStdTLSConn(raw, serverHost)
		if tlsCfg == nil {
			return wrapped, nil
		}
		tc := tls.Client(wrapped, tlsCfg.Clone())
		hsCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		defer cancel()
		if err := tc.HandshakeContext(hsCtx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return tc, nil
	}

	dialHost, port, err := net.SplitHostPort(addr)
	if err != nil {
		conn, dialErr := trackedDial(ctx, network, addr, 5*time.Second)
		if dialErr != nil {
			return nil, dialErr
		}
		return handshake(conn)
	}
	cleanHost := strings.TrimSuffix(strings.TrimSpace(dialHost), ".")
	if _, parseErr := netip.ParseAddr(cleanHost); parseErr == nil {
		conn, dialErr := trackedDial(ctx, network, addr, 3*time.Second)
		if dialErr != nil {
			return nil, dialErr
		}
		return handshake(conn)
	}
	ips, dnsErr := resolveCloudflareIPv4(ctx, nil, cleanHost, 1200*time.Millisecond, 1200*time.Millisecond)
	ordered := orderCFEdgeIPs(ips)
	if len(ordered) == 0 {
		if !isLocalOrTestHostname(cleanHost) {
			if dnsErr != nil {
				return nil, fmt.Errorf("DNS %s: %w", cleanHost, dnsErr)
			}
			return nil, fmt.Errorf("no usable edge IP for %s", cleanHost)
		}
		conn, dialErr := trackedDial(ctx, network, addr, 3*time.Second)
		if dialErr != nil {
			return nil, dialErr
		}
		return handshake(conn)
	}
	if len(ordered) > 4 {
		ordered = ordered[:4]
	}
	var lastErr error
	hostKey := tlsEvasionHostKey(serverHost, false)
	for _, ip := range ordered {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		ipStr := ip.String()
		target := net.JoinHostPort(ipStr, port)
		conn, dialErr := trackedDial(ctx, network, target, 1200*time.Millisecond)
		if dialErr != nil {
			lastErr = dialErr
			cfEdgeIPMarkFail(ipStr)
			continue
		}
		resConn, hsErr := handshake(conn)
		if hsErr != nil {
			lastErr = hsErr
			if tlsCfg != nil {
				if kind := classifyTLSHandshakeErr(hsErr); kind != tlsFailNone {
					escalateTLSEvasion(hostKey, kind)
					cfEdgeIPMarkFail(ipStr)
				}
			}
			continue
		}
		cfEdgeIPMarkReachable(ipStr)
		return resConn, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no reachable edge IP for %s", cleanHost)
	}
	return nil, lastErr
}

func resetH2OutageState() {
	h2OutageMu.Lock()
	h2ConsecPreflightFails = 0
	h2OutageUntil = time.Time{}
	h2OutageProbeInFlight = false
	h2OutageMu.Unlock()
}

func tryAcquireH2PreflightSlot(now time.Time) (bool, func(error)) {
	h2OutageMu.Lock()
	defer h2OutageMu.Unlock()
	if !h2OutageUntil.IsZero() {
		if now.Before(h2OutageUntil) || h2OutageProbeInFlight {
			return false, nil
		}
		h2OutageProbeInFlight = true
		return true, func(outcome error) {
			h2OutageMu.Lock()
			defer h2OutageMu.Unlock()
			h2OutageProbeInFlight = false
			if outcome == nil {
				h2ConsecPreflightFails = 0
				h2OutageUntil = time.Time{}
			} else if !errors.Is(outcome, context.Canceled) {
				h2OutageUntil = time.Now().Add(h2OutageCooldown)
			}
		}
	}
	return true, func(outcome error) {
		h2OutageMu.Lock()
		defer h2OutageMu.Unlock()
		if outcome == nil {
			h2ConsecPreflightFails = 0
			h2OutageUntil = time.Time{}
			return
		}
		if errors.Is(outcome, context.Canceled) {
			return
		}
		h2ConsecPreflightFails++
		if h2ConsecPreflightFails >= h2OutageThreshold && h2OutageUntil.IsZero() {
			h2OutageUntil = time.Now().Add(h2OutageCooldown)
			logf("H2 media bridge: pausing preflight checks for %s after %d consecutive transport failures", h2OutageCooldown, h2ConsecPreflightFails)
		}
	}
}

func resetH2IdleConnections() {
	resetH2OutageState()
	h2ClientsMu.Lock()
	defer h2ClientsMu.Unlock()
	for h, c := range h2Clients {
		if c != nil {
			if tr, ok := c.Transport.(*http.Transport); ok {
				tr.CloseIdleConnections()
			}
		}
		delete(h2Clients, h)
		delete(h2LastUsed, h)
		h2LastUsedAtomic.Delete(h)
	}
	h2LastUsedAtomic.Range(func(k, _ any) bool {
		h2LastUsedAtomic.Delete(k)
		return true
	})
}

func encodeAndEncryptH2Reply(body []byte, proto uint32, enc cipher.Stream) (out []byte, pooledPtr *[]byte, pool *sync.Pool) {
	if len(body) == 0 {
		return nil, nil, nil
	}
	hdrLen := 0
	words := len(body) / 4
	switch proto {
	case 0xEFEFEFEF:
		if words < 0x7f {
			hdrLen = 1
		} else {
			hdrLen = 4
		}
	case 0xEEEEEEEE, 0xDDDDDDDD:
		hdrLen = 4
	}
	totalLen := hdrLen + len(body)
	if totalLen <= 64*1024+14 {
		pooledPtr = frameBufPool.Get().(*[]byte)
		pool = &frameBufPool
		out = (*pooledPtr)[:totalLen]
	} else if totalLen <= 512*1024+14 {
		pooledPtr = largeFrameBufPool.Get().(*[]byte)
		pool = &largeFrameBufPool
		out = (*pooledPtr)[:totalLen]
	} else {
		out = make([]byte, totalLen)
	}
	switch proto {
	case 0xEFEFEFEF:
		if words < 0x7f {
			out[0] = byte(words)
		} else {
			out[0] = 0x7f
			out[1] = byte(words)
			out[2] = byte(words >> 8)
			out[3] = byte(words >> 16)
		}
	case 0xEEEEEEEE, 0xDDDDDDDD:
		binary.LittleEndian.PutUint32(out[:4], uint32(len(body)))
	}
	copy(out[hdrLen:], body)
	enc.XORKeyStream(out, out)
	return out, pooledPtr, pool
}

func encodeH2Reply(body []byte, proto uint32) []byte {
	if len(body) == 0 {
		return nil
	}
	switch proto {
	case 0xEFEFEFEF: // Abridged
		words := len(body) / 4
		if words < 0x7f {
			out := make([]byte, 1+len(body))
			out[0] = byte(words)
			copy(out[1:], body)
			return out
		}
		out := make([]byte, 4+len(body))
		out[0] = 0x7f
		out[1] = byte(words)
		out[2] = byte(words >> 8)
		out[3] = byte(words >> 16)
		copy(out[4:], body)
		return out
	case 0xEEEEEEEE, 0xDDDDDDDD: // Intermediate / Padded Intermediate
		out := make([]byte, 4+len(body))
		binary.LittleEndian.PutUint32(out[:4], uint32(len(body)))
		copy(out[4:], body)
		return out
	default:
		return body
	}
}

func stripPaddedIntermediate(body []byte) ([]byte, error) {
	if len(body) < 24 {
		return nil, fmt.Errorf("padded MTProto packet too short (%d bytes)", len(body))
	}
	var zero8 [8]byte
	var innerLen uint64
	var maxPad uint64
	if bytes.Equal(body[:8], zero8[:]) {
		// Unencrypted handshake/service envelope: 8B auth_key_id(0) + 8B msg_id + 4B msg_len.
		innerLen = 20 + uint64(binary.LittleEndian.Uint32(body[16:20]))
		maxPad = maxPlainPadding
	} else {
		// Encrypted envelope: 8B auth_key_id + 16B msg_key + N*16B ciphertext blocks.
		innerLen = uint64(24 + ((len(body) - 24) / 16 * 16))
		maxPad = 15
	}
	if innerLen < 24 || innerLen > uint64(len(body)) || uint64(len(body))-innerLen > maxPad {
		return nil, fmt.Errorf("invalid padded MTProto packet (frame=%d inner=%d limit=%d)", len(body), innerLen, maxPad)
	}
	trimmed := body[:int(innerLen)]
	if len(trimmed)%4 != 0 || len(trimmed) > maxWSFrame {
		return nil, fmt.Errorf("invalid padded MTProto alignment or size (%d)", len(trimmed))
	}
	return trimmed, nil
}

// extractH2MTProtoPayload strips the transport length prefix and, for
// PaddedIntermediate (0xDDDDDDDD), removes trailing random padding so H2 POSTs
// deliver clean MTProto payloads.
func extractH2MTProtoPayload(proto uint32, packetBody []byte) ([]byte, error) {
	switch proto {
	case 0xEFEFEFEF: // Abridged
		if len(packetBody) > 0 {
			if (packetBody[0] & 0x7f) == 0x7f {
				if len(packetBody) >= 4 {
					return packetBody[4:], nil
				}
			} else {
				return packetBody[1:], nil
			}
		}
		return nil, fmt.Errorf("truncated abridged MTProto packet")
	case 0xEEEEEEEE: // Intermediate
		if len(packetBody) >= 4 {
			return packetBody[4:], nil
		}
		return nil, fmt.Errorf("truncated intermediate MTProto packet")
	case 0xDDDDDDDD: // Padded Intermediate
		if len(packetBody) < 4 {
			return nil, fmt.Errorf("truncated padded intermediate MTProto packet")
		}
		return stripPaddedIntermediate(packetBody[4:])
	default:
		return packetBody, nil
	}
}

func createClientEncryptor(initial []byte) (cipher.Stream, error) {
	// Server->client AES-256-CTR stream starts at offset 0 (no 64-byte skip).
	return newMTProtoServerDecryptStream(initial)
}

// h2Reply carries one HTTP/2 response to the ordered writer. A nil data field
// means the request failed: the sequence slot is consumed without writing so
// later replies are not blocked behind it. isProbe flags speculative receive-slot
// polling requests whose nil response must not tear down the session.
type h2Reply struct {
	seq     uint64
	data    []byte
	isProbe bool
}

// h2ReplySequencer reassembles HTTP/2 responses in dispatch order. MTProto's
// server->client CTR stream is strictly sequential, so a response that arrives
// out of order must wait for its predecessors before being encrypted: writing
// keystream blocks in arrival order would desynchronize the whole session.
const (
	// h2MaxBufferedReplies and h2MaxBufferedBytes bound the reorder window.
	// A single stalled POST (seq N) used to let every later reply accumulate
	// in buffered without limit -- with 16 MiB frames that is an OOM on an
	// Android device. Exceeding the window means the CTR stream is no longer
	// recoverable, so the caller tears the bridge down.
	h2MaxBufferedReplies = 32
	h2MaxBufferedBytes   = 4 << 20
)

const h2ReplyRingCap = 64

type h2ReplySequencer struct {
	next          uint64
	slots         [h2ReplyRingCap][]byte
	present       [h2ReplyRingCap]bool
	bufferedCount int
	bufferedBytes int
	write         func(body []byte) error
}

func newH2ReplySequencer(write func(body []byte) error) *h2ReplySequencer {
	return &h2ReplySequencer{write: write}
}

func markH2HostFail(host string) {
	if host == "" {
		return
	}
	h2FailsMu.Lock()
	h2Fails[host] = time.Now().Add(10 * time.Minute)
	capFailMapLocked(h2Fails)
	h2FailsMu.Unlock()
	h2SuccessMu.Lock()
	delete(h2Success, host)
	h2SuccessMu.Unlock()
}

// push hands one reply to the sequencer. A nil body marks a failed request:
// it consumes its sequence slot without writing so later replies still flow.
// Only a single goroutine (the reply writer) may call push.
func (s *h2ReplySequencer) push(seq uint64, body []byte) error {
	if seq < s.next {
		return fmt.Errorf("H2 reply seq %d already consumed", seq)
	}
	if seq == s.next {
		// In-order replies stream immediately without hitting the out-of-order
		// 4 MiB reorder cap, allowing legitimate 4-16 MiB media frames through.
		s.next++
		if len(body) > 0 {
			if err := s.write(body); err != nil {
				return err
			}
		}
	} else {
		gap := seq - s.next
		if gap >= h2ReplyRingCap || s.bufferedCount >= h2MaxBufferedReplies || s.bufferedBytes+len(body) > h2MaxBufferedBytes {
			return fmt.Errorf("H2 reply reorder window exhausted (%d replies, %d bytes): seq=%d", s.bufferedCount, s.bufferedBytes, seq)
		}
		idx := seq & (h2ReplyRingCap - 1)
		if s.present[idx] {
			return fmt.Errorf("H2 reply seq %d delivered twice", seq)
		}
		s.present[idx] = true
		s.slots[idx] = body
		s.bufferedCount++
		s.bufferedBytes += len(body)
	}
	for {
		idx := s.next & (h2ReplyRingCap - 1)
		if !s.present[idx] {
			return nil
		}
		data := s.slots[idx]
		s.slots[idx] = nil
		s.present[idx] = false
		s.bufferedCount--
		s.bufferedBytes -= len(data)
		s.next++
		if data == nil {
			continue
		}
		if err := s.write(data); err != nil {
			return err
		}
	}
}

// h2PostPacket performs one MTProto-over-HTTP/2 POST and returns the decoded
// response body, or nil when the request failed for any reason.
func h2PostPacket(ctx context.Context, client *http.Client, apiURL, host string, body []byte) []byte {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(body))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Accept-Encoding", "identity")

	resp, err := client.Do(req)
	if err != nil {
		// Cancellation from local client EOF (bridgeCancel) cancels active POSTs
		// and receive-slot probes; do not quarantine a healthy Cloudflare front.
		if ctx.Err() == nil && shouldPenalizeRoute(ctx, err) {
			markH2HostFail(host)
		}
		return nil
	}
	defer resp.Body.Close()

	// Capture CF-Ray & CF-PoP telemetry from response
	noteCFRay(resp.Header.Get("CF-Ray"), host)

	if resp.StatusCode != http.StatusOK {
		if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusForbidden) && shouldPenalizeRoute(ctx) {
			noteRouteHTTPFailure(host, fmt.Errorf("HTTP %s", resp.Status))
		}
		markH2HostFail(host)
		return nil
	}

	// Reject HTML error pages or invalid MTProto frame alignment cleanly with host cooldown.
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") {
		markH2HostFail(host)
		return nil
	}

	var respData []byte
	if resp.ContentLength > 0 && resp.ContentLength <= int64(maxWSFrame) {
		respData = make([]byte, int(resp.ContentLength))
		if _, err := io.ReadFull(resp.Body, respData); err != nil {
			return nil
		}
		if len(respData)%4 != 0 {
			markH2HostFail(host)
			return nil
		}
		return respData
	}
	if resp.ContentLength > int64(maxWSFrame) {
		return nil
	}
	respData, err = io.ReadAll(io.LimitReader(resp.Body, int64(maxWSFrame)+1))
	if err != nil || len(respData) > maxWSFrame || len(respData)%4 != 0 {
		if err == nil && len(respData)%4 != 0 {
			markH2HostFail(host)
		}
		return nil
	}
	if len(respData) == 0 {
		return []byte{} // valid empty HTTP 200 acknowledgement (e.g. msgs_ack); non-nil distinguishes from failure
	}
	return respData
}

// h2PostFn is the packet POST function; kept as a variable so tests can
// substitute a fake and observe concurrent in-flight requests.
var h2PostFn = h2PostPacket

// dispatchH2Post acquires an in-flight slot, then asynchronously performs the
// POST and hands the reply to replyCh. The slot is held for the whole
// lifetime of the request; when the bridge is cancelled while waiting for a
// slot the packet is not dispatched and the caller should stop dispatching.
func dispatchH2Post(h2InFlight chan struct{}, bridgeCtx context.Context, client *http.Client, apiURL, host string, replyCh chan<- h2Reply, seq uint64, body []byte) bool {
	return dispatchH2PostInternal(h2InFlight, bridgeCtx, client, apiURL, host, replyCh, seq, body, false)
}

func dispatchH2PostInternal(h2InFlight chan struct{}, bridgeCtx context.Context, client *http.Client, apiURL, host string, replyCh chan<- h2Reply, seq uint64, body []byte, isProbe bool) bool {
	select {
	case h2InFlight <- struct{}{}:
	case <-bridgeCtx.Done():
		return false
	}
	bodyCopy := append([]byte(nil), body...)
	go func() {
		defer func() { <-h2InFlight }()
		postCtx, postCancel := context.WithTimeout(bridgeCtx, 45*time.Second)
		defer postCancel()
		data := h2PostFn(postCtx, client, apiURL, host, bodyCopy)
		select {
		case replyCh <- h2Reply{seq: seq, data: data, isProbe: isProbe}:
		case <-bridgeCtx.Done():
		}
	}()
	return true
}

// selectH2MediaHost picks the highest-priority Cloudflare domain for H2 media
// bridging while respecting shared routeHealth parks, per-DC domain affinity,
// media domain health, and H2-specific preflight failures.
func selectH2MediaHost(dc int, domains []string, now time.Time) string {
	if len(domains) == 0 {
		return ""
	}
	start := 0
	if len(domains) > 1 {
		start = int(atomic.AddUint64(&cfFrontSeq, 1) % uint64(len(domains)))
	}
	hosts := frontCandidatesForRaceForScope(dc, true, domains, start, len(domains))
	h2FailsMu.RLock()
	defer h2FailsMu.RUnlock()
	for _, h := range hosts {
		if routeCoolingDown(h) {
			continue
		}
		if until, failed := h2Fails[h]; failed && !now.After(until) {
			continue
		}
		return h
	}
	return ""
}

func tryBridgeH2Media(c net.Conn, init []byte, id int64, dc int, isTest bool) bool {
	// Cloudflare does not front Telegram Test DCs; only production DCs 1-5
	if isTest || !h2MediaEnabledCached() {
		return false
	}

	// 1. Pick candidate host for DC honoring affinity, routeHealth, media domain score, and h2Fails
	now := time.Now()
	selectedHost := selectH2MediaHost(dc, cfDomainsCached(), now)
	if selectedHost == "" {
		return false
	}

	client := getH2Client(selectedHost)
	apiURL := fmt.Sprintf("https://%s/api", selectedHost)

	// 2. Preflight check: verify HTTP/2 support (cached for 5m to avoid adding 1 RTT to every media stream)
	h2SuccessMu.RLock()
	validUntil, preflightCached := h2Success[selectedHost]
	h2SuccessMu.RUnlock()

	if !preflightCached || now.After(validUntil) {
		allowed, releaseOutageSlot := tryAcquireH2PreflightSlot(now)
		if !allowed {
			return false
		}
		headReq, err := http.NewRequest(http.MethodHead, apiURL, nil)
		if err != nil {
			releaseOutageSlot(context.Canceled)
			return false
		}
		preflightCtx, preCancel := context.WithTimeout(context.Background(), 3*time.Second)
		headReq = headReq.WithContext(preflightCtx)
		headReq.Header.Set("User-Agent", "Mozilla/5.0")
		headResp, err := client.Do(headReq)
		preCancel() // release context timer immediately after request completes
		releaseOutageSlot(err)
		if err != nil {
			if kind := classifyTLSHandshakeErr(err); kind != tlsFailNone {
				escalateTLSEvasion(tlsEvasionHostKey(selectedHost, false), kind)
			}
			markH2HostFail(selectedHost)
			logf("H2 media bridge: %s preflight HEAD failed: %v; falling back to WSS", selectedHost, err)
			return false
		}
		_ = headResp.Body.Close()

		// Must negotiate HTTP/2, return 2xx (status 200..299), and not be a fronted HTML landing page.
		headCT := strings.ToLower(headResp.Header.Get("Content-Type"))
		if headResp.ProtoMajor < 2 || headResp.StatusCode < 200 || headResp.StatusCode >= 300 || strings.Contains(headCT, "text/html") {
			markH2HostFail(selectedHost)
			logf("H2 media bridge: %s does not support HTTP/2 POST /api (proto=%s, status=%d, ct=%q); falling back to WSS", selectedHost, headResp.Proto, headResp.StatusCode, headCT)
			return false
		}
		touchTLSEvasionHost(tlsEvasionHostKey(selectedHost, false))
		h2SuccessMu.Lock()
		h2Success[selectedHost] = time.Now().Add(5 * time.Minute)
		h2SuccessMu.Unlock()
	}

	// 3. Initialize MTProto framer (without allocating unused raw buffers) and client encryptor
	framer, err := newMTProtoPacketFramerWithRaw(init, false)
	if err != nil {
		return false
	}
	cltEnc, err := createClientEncryptor(init)
	if err != nil {
		return false
	}

	startedAt := time.Now()
	var h2UpBytes, h2DownBytes atomic.Int64
	var closeReasonPtr atomic.Pointer[string]
	setCloseReason := func(r string) {
		closeReasonPtr.CompareAndSwap(nil, &r)
	}
	logf("conn #%d DC%d media bridged via HTTP/2 host=%s (%s)", id, dc, selectedHost, apiURL)
	atomic.AddInt64(&trafficUpBytes, int64(len(init)))

	// 4. Run HTTP/2 pipeline
	bridgeCtx, bridgeCancel := context.WithCancel(context.Background())
	var helperWG sync.WaitGroup
	defer func() {
		bridgeCancel()
		helperWG.Wait()
		reason := "eof"
		if p := closeReasonPtr.Load(); p != nil {
			reason = *p
		}
		logf("conn #%d DC%d media HTTP/2 session closed (%s, reason=%s, dur=%v, up=%d down=%d)",
			id, dc, selectedHost, reason, time.Since(startedAt).Round(time.Millisecond),
			h2UpBytes.Load(), h2DownBytes.Load())
	}()

	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())

	// Single reply writer: response bodies are handed over out of band and
	// reassembled in dispatch order before touching the shared CTR stream.
	replyCh := make(chan h2Reply, 16)
	helperWG.Add(1)
	go func() {
		defer helperWG.Done()
		var lastWriteDeadline time.Time
		seq := newH2ReplySequencer(func(body []byte) error {
			encrypted, bufPtr, pool := encodeAndEncryptH2Reply(body, framer.proto, cltEnc)
			now := time.Now()
			if now.Sub(lastWriteDeadline) > 5*time.Second {
				_ = c.SetWriteDeadline(now.Add(30 * time.Second))
				lastWriteDeadline = now
			}
			err := writeFull(c, encrypted)
			nWritten := len(encrypted)
			if bufPtr != nil && pool != nil {
				pool.Put(bufPtr)
			}
			if err != nil {
				setCloseReason("client write error")
				return err
			}
			// Count the full encoded frame (length prefix + body) so the
			// H2 path's download statistics match the WSS path, which
			// accounts whole frames.
			h2DownBytes.Add(int64(nWritten))
			atomic.AddInt64(&trafficDownBytes, int64(nWritten))
			lastActivity.Store(time.Now().UnixNano())
			return nil
		})
		for {
			select {
			case r := <-replyCh:
				if r.data == nil && !r.isProbe {
					// A lost client POST must not silently consume a sequence slot:
					// the server has already advanced its CTR stream, so every
					// later reply would decrypt into garbage. Tear the session
					// down instead — the MTProto client reconnects on its own.
					setCloseReason("post slot lost")
					logf("H2 media bridge: request seq=%d lost; closing session to avoid CTR desync", r.seq)
					bridgeCancel()
					return
				}
				if err := seq.push(r.seq, r.data); err != nil {
					setCloseReason("reply reorder error")
					bridgeCancel()
					return
				}
			case <-bridgeCtx.Done():
				return
			}
		}
	}()

	// Unblock client read loop and teardown socket immediately when the bridge is cancelled
	helperWG.Add(1)
	go func() {
		defer helperWG.Done()
		<-bridgeCtx.Done()
		_ = c.SetReadDeadline(time.Now())
		_ = c.Close()
	}()

	// Bound concurrent H2 POSTs. Without a cap, a media upload fans out
	// hundreds of parallel H2 streams (one goroutine + POST per packet) and
	// Cloudflare throttles the whole bridge with 429s. Packets wait for a
	// slot instead of being dropped.
	h2InFlight := make(chan struct{}, 16)

	var (
		postSeq       atomic.Uint64
		replayMu      sync.Mutex
		replayBody    []byte
		replayCreated time.Time
		replayTries   int
	)

	// Background receive-slot poller: HTTP/2 POST is half-duplex. When downloading
	// media, Telegram may acknowledge an upload or return a partial chunk while
	// subsequent chunks stay queued on the server. If the client is idle waiting
	// for the download, reposting the last small RPC request (up to 3 times within 30s)
	// opens a receive slot. Telegram deduplicates msg_id and returns queued data.
	helperWG.Add(1)
	go func() {
		defer helperWG.Done()
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-bridgeCtx.Done():
				return
			case <-ticker.C:
				if len(h2InFlight) > 0 {
					continue
				}
				if time.Since(time.Unix(0, lastActivity.Load())) < 2*time.Second {
					continue
				}
				replayMu.Lock()
				if len(replayBody) == 0 || replayTries >= 3 || time.Since(replayCreated) > 30*time.Second {
					replayMu.Unlock()
					continue
				}
				bodyCopy := append([]byte(nil), replayBody...)
				replayTries++
				tries := replayTries
				replayMu.Unlock()

				seq := postSeq.Add(1) - 1
				logf("H2 media bridge: no reply progress; dispatching receive slot probe seq=%d (attempt %d/3)", seq, tries)
				if !dispatchH2PostInternal(h2InFlight, bridgeCtx, client, apiURL, selectedHost, replyCh, seq, bodyCopy, true) {
					return
				}
			}
		}
	}()

	// Read loop from client
	r := newAdaptiveRelayReader()
	defer r.release()
	var lastReadDeadline time.Time
	for {
		if now := time.Now(); now.Sub(lastReadDeadline) > 30*time.Second {
			_ = c.SetReadDeadline(now.Add(3 * time.Minute))
			lastReadDeadline = now
		}
		buf := r.buf()
		nr, err := c.Read(buf)
		if nr > 0 {
			h2UpBytes.Add(int64(nr))
			atomic.AddInt64(&trafficUpBytes, int64(nr))
			lastActivity.Store(time.Now().UnixNano())
			prevPlain := len(framer.plain)
			chunk := buf[:nr]
			framer.plain = append(framer.plain, chunk...)
			framer.stream.XORKeyStream(framer.plain[prevPlain:], chunk)

			_, packets, perr := framer.popPacketsMode(false, true)
			r.growIfFull(nr)
			if perr != nil {
				// A framing error means the CTR stream desynchronised: the old
				// loop silently swallowed it and kept decrypting garbage. Tear
				// the session down -- the MTProto client reconnects on its own.
				setCloseReason("framing error")
				logf("H2 media bridge: framing error: %v; closing session", perr)
				bridgeCancel()
				break
			}
			if len(framer.plain) > maxWSFrame {
				setCloseReason("plain buffer limit")
				logf("H2 media bridge: buffered plain payload exceeds %d bytes; closing session", maxWSFrame)
				bridgeCancel()
				break
			}
			for _, packetBody := range packets {
				// Strip transport prefix and any PaddedIntermediate trailing padding
				// before HTTP/2 POST.
				rawMTProto, serr := extractH2MTProtoPayload(framer.proto, packetBody)
				if serr != nil {
					setCloseReason("framing error")
					logf("H2 media bridge: framing error: %v; closing session", serr)
					bridgeCancel()
					return true
				}

				if len(rawMTProto) == 0 {
					continue
				}

				// Remember small, encrypted client requests (<= 64KB, auth_key_id != 0)
				// as receive-slot replay candidates.
				if len(rawMTProto) >= 8 && len(rawMTProto) <= 64*1024 {
					var zero8 [8]byte
					if !bytes.Equal(rawMTProto[:8], zero8[:]) {
						replayMu.Lock()
						replayBody = append([]byte(nil), rawMTProto...)
						replayCreated = time.Now()
						replayTries = 0
						replayMu.Unlock()
					}
				}

				// Asynchronous HTTP/2 POST stream; every dispatched packet owns
				// one sequence slot, even when its request ultimately fails.
				seq := postSeq.Add(1) - 1
				if !dispatchH2Post(h2InFlight, bridgeCtx, client, apiURL, selectedHost, replyCh, seq, rawMTProto) {
					setCloseReason("bridge cancelled")
					return true
				}
			}
		}

		if err != nil {
			if !isNeutralError(err) {
				setCloseReason("client read error")
			}
			break
		}
	}

	return true
}
