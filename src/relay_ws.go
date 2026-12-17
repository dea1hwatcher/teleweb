package main

import (
	"bufio"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	randv2 "math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

func setConnSockOpts(conn net.Conn) {
	if conn == nil {
		return
	}
	type tcpConnSetter interface {
		SetNoDelay(bool) error
		SetReadBuffer(int) error
		SetWriteBuffer(int) error
	}
	if tc, ok := conn.(tcpConnSetter); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetReadBuffer(256 * 1024)
		_ = tc.SetWriteBuffer(256 * 1024)
	}
	type tcpKeepAliveSetter interface {
		SetKeepAlive(bool) error
		SetKeepAlivePeriod(time.Duration) error
	}
	if tk, ok := conn.(tcpKeepAliveSetter); ok {
		_ = tk.SetKeepAlive(true)
		_ = tk.SetKeepAlivePeriod(30 * time.Second)
	}
}

var errNoOriginalDst = errors.New("no intercepted flow mapping for this socket")

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func isNeutralError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) || errors.Is(err, errNoOriginalDst) || isSocketResetOrAbortErr(err) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "use of closed network connection") ||
		strings.Contains(msg, "context canceled")
}

func handleClient(c net.Conn) {
	setConnSockOpts(c)
	orig, err := originalDestination(c)
	if err != nil {
		if !isNeutralError(err) {
			count := atomic.AddInt64(&nonMTProtoCnt, 1)
			if count <= 2 || (count&(count-1) == 0) || (count%1000 == 0) {
				logf("failed to determine original destination: %v (#%d)", err, count)
			}
		}
		_ = c.Close()
		return
	}
	serveConn(c, orig)
}

// serveConn runs the MTProto-over-WSS pipeline for an established client
// socket with a known original destination (transparent redirect).
// acceptPause decides how an accept loop reacts to Accept() returning an
// error. A closed listener (-1) means the loop must stop; a transient failure
// such as EMFILE/ENFILE returns immediately and would otherwise busy-spin the
// CPU, so the loop pauses briefly before retrying; anything else retries at
// once (0).
func acceptPause(err error) time.Duration {
	if err == nil {
		return 0
	}
	if errors.Is(err, net.ErrClosed) {
		return -1
	}
	return 50 * time.Millisecond
}

var (
	lastAcceptWarnNs      atomic.Int64
	lastFDPressureCheckNs atomic.Int64
)

func shouldWarnFDPressure(open, limit uint64) bool {
	if limit == 0 || limit == ^uint64(0) {
		return false
	}
	return open >= limit-limit/10
}

func noteAcceptedConn() {
	if shouldLogThrottled(&lastFDPressureCheckNs, time.Now(), 30*time.Second) {
		warnFDPressure()
	}
}

func isFDLimitError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "too many open files")
}

func handleAcceptError(err error, proto string) bool {
	pause := acceptPause(err)
	if pause < 0 {
		return true
	}
	if pause > 0 {
		fdLimit := isFDLimitError(err)
		discarded := 0
		if fdLimit {
			discarded = globalWsPool.DiscardIdle()
			resetH2IdleConnections()
		}
		if shouldLogThrottled(&lastAcceptWarnNs, time.Now(), 30*time.Second) {
			if fdLimit {
				logf("accept (%s): open file descriptor limit reached (%v); evicted %d idle pool sockets, throttling every %s", proto, err, discarded, pause)
			} else {
				logf("accept (%s): %v; retrying in %s", proto, err, pause)
			}
		}
		time.Sleep(pause)
	}
	return false
}

var clientWatchBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// watchedClientConn performs a single read-ahead on the client socket while an
// upstream dial race is in flight so an immediate client EOF/RST cancels the
// dial context without spawning a permanent concurrent reader.
type watchedClientConn struct {
	net.Conn
	bufMu          sync.Mutex
	bufPtr         *[]byte
	pending        []byte
	err            error
	done           chan struct{}
	cancel         context.CancelFunc
	releaseBufOnce sync.Once
	closeOnce      sync.Once
	closeErr       error
}

func (w *watchedClientConn) releaseBuf() {
	w.releaseBufOnce.Do(func() {
		if w.bufPtr != nil {
			w.pending = nil
			clientWatchBufPool.Put(w.bufPtr)
			w.bufPtr = nil
		}
	})
}

func watchClientDuringDial(ctx context.Context, c net.Conn) (context.Context, *watchedClientConn) {
	watchCtx, cancel := context.WithCancel(ctx)
	w := &watchedClientConn{
		Conn:   c,
		done:   make(chan struct{}),
		cancel: cancel,
	}
	go func() {
		defer close(w.done)
		bp := clientWatchBufPool.Get().(*[]byte)
		n, err := c.Read(*bp)
		if n > 0 {
			w.bufPtr = bp
			w.pending = (*bp)[:n]
		} else {
			clientWatchBufPool.Put(bp)
		}
		w.err = err
		if n == 0 && err != nil {
			cancel()
		}
	}()
	return watchCtx, w
}

func (w *watchedClientConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	<-w.done
	w.bufMu.Lock()
	if len(w.pending) > 0 {
		n := copy(p, w.pending)
		w.pending = w.pending[n:]
		rem := len(w.pending)
		if rem == 0 {
			w.releaseBuf()
			err := w.err
			w.bufMu.Unlock()
			return n, err
		}
		w.bufMu.Unlock()
		return n, nil
	}
	err := w.err
	w.bufMu.Unlock()
	if err != nil {
		return 0, err
	}
	return w.Conn.Read(p)
}

func (w *watchedClientConn) Close() error {
	w.closeOnce.Do(func() {
		w.cancel()
		w.closeErr = w.Conn.Close()
	})
	<-w.done
	w.bufMu.Lock()
	w.releaseBuf()
	w.bufMu.Unlock()
	return w.closeErr
}

func resolveInitDCTargetInfo(init []byte, dstIP netip.Addr, forceTest bool) (info mtprotoInitInfo, initErr error, dc int, isMedia, isTestDC, parsed, ignoredKnown bool) {
	info, initErr = inspectMTProtoInit(init)
	if initErr != nil {
		return info, initErr, 0, false, testDCRouting(0, forceTest, false), false, false
	}
	dc, isMedia, parsed = info.dc, info.isMedia, info.parsedDC
	explicitTest := dc >= 10000
	if explicitTest {
		dc -= 10000
	}
	dstIP = dstIP.Unmap()
	if parsed {
		// If the destination IP is an authoritative known Telegram endpoint,
		// check if parsed DC contradicts it. In direct MTProto connections,
		// bytes 60..62 of init are random CTR keystream padding. If random
		// bytes happen to form a valid DC tag that differs from the target IP's
		// DC, it is random keystream noise and MUST NOT be trusted.
		if dcInitContradictsKnownIP(dstIP.String(), dc) {
			ignoredKnown = true
			parsed = false
		}
	}
	if !parsed && !isCDN203IP(dstIP) {
		dc, explicitTest = knownTestDCMap[dstIP.String()]
		if !explicitTest {
			dc = dcFor(dstIP)
		}
		isMedia = mediaForIP(dstIP)
	}
	isTestDC = testDCRouting(dc, forceTest, explicitTest)
	return info, nil, dc, isMedia, isTestDC, parsed, ignoredKnown
}

func serveConn(c net.Conn, orig netip.AddrPort) {
	id := atomic.AddInt64(&connSeq, 1)
	atomic.AddInt64(&active, 1)
	defer atomic.AddInt64(&active, -1)
	defer c.Close()
	setConnSockOpts(c)

	// Read the obfuscated MTProto init before selecting the WSS frontend. Its
	// decrypted DC index is signed: negative values identify media-only DC
	// connections. This avoids guessing DC/media from overlapping IP pools.
	init := make([]byte, 64)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := io.ReadFull(c, init)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		if !isNeutralError(err) {
			cls := classifyNonMTProtoStream(init[:n])
			count := atomic.AddInt64(&nonMTProtoCnt, 1)
			if count <= 2 || (count&(count-1) == 0) || (count%1000 == 0) {
				logf("conn #%d %s: failed to read MTProto init (%d bytes, class=%s, %v); refusing WSS tunnel (#%d)", id, orig, n, cls, err, count)
			}
		}
		return
	}
	initInfo, initErr, dc, isMedia, isTestDC, parsed, ignoredKnown := resolveInitDCTargetInfo(init, orig.Addr(), forceTestDCCached())
	if ignoredKnown {
		logf("conn #%d %s: ignoring random CTR noise in init (parsed DC%d, known DC%d)", id, orig, initInfo.dc, dc)
	}
	if parsed {
		if !isTestDC {
			learnDC(orig.Addr().String(), dc, isMedia)
		}
	} else {
		if isCDN203IP(orig.Addr()) {
			// Unknown/unparseable transport to a CDN203 address: pass it
			// through verbatim instead of guessing a DC from the IP (the
			// 91.105.192.0/23 aggregate maps to DC2 in dcFor, which would
			// feed non-MTProto garbage into the WSS path).
			handleCDN203(c, orig, init, id)
			return
		}
		// Validate whether init is recognizable MTProto transport without repeating
		// AES init setup computed above; refuse non-MTProto traffic before WSS dial.
		if initErr != nil {
			cls := classifyNonMTProtoStream(init)
			logNonMTProtoRejection(id, orig, cls, initErr)
			return
		}
		logf("conn #%d %s: DC not recognized in init, fallback by IP -> DC%d (test=%t) media=%t", id, orig, dc, isTestDC, isMedia)
	}
	if cdn203Dispatch(orig, dc) {
		handleCDN203(c, orig, init, id)
		return
	}
	if dc == 203 {
		// DC203 in the init marks a CDN203 media session. A DC203 tag aimed
		// at a destination outside the CDN203 aggregate means the client
		// forged the tag to obtain a raw TCP tunnel to an arbitrary host.
		count := atomic.AddInt64(&nonMTProtoCnt, 1)
		if count <= 2 || (count&(count-1) == 0) || (count%1000 == 0) {
			logf("conn #%d %s: refusing forged CDN203 for non-Telegram dst (#%d)", id, orig, count)
		}
		return
	}
	if dc < 1 || dc > 5 {
		count := atomic.AddInt64(&nonMTProtoCnt, 1)
		if count <= 2 || (count&(count-1) == 0) || (count%1000 == 0) {
			logf("unknown DC for %s (conn %d); refusing direct send (#%d)", orig, id, count)
		}
		return
	}
	recordDCConnection(dc)

	var session *mediaSession
	var watched *watchedClientConn
	clientConn := c
	ctx := context.Background()
	if isMedia {
		session = &mediaSession{}
		queued := !isTestDC && mediaQueueEnabled()
		useH2 := !isTestDC && h2MediaEnabledCached()
		if queued || useH2 {
			ctx, watched = watchClientDuringDial(ctx, c)
			defer watched.Close()
			clientConn = watched
		}
		if queued {
			setup, stop, _ := networkSetupContext(ctx)
			queueCtx, done := context.WithTimeout(setup, 5*time.Second)
			session.lease, err = mediaQueue.acquire(queueCtx, dc)
			done()
			stop()
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					logf("DC%d media queue: %v", dc, err)
				}
				return
			}
		}
		mediaTotals.connecting.Add(1)
		defer session.finish()
		if useH2 && bridgeH2Media(ctx, clientConn, init, id, dc, isTestDC, session) {
			return
		}
	}

	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	var ws *wsConn
	if globalWsPool != nil && globalWsPool.size.Load() > 0 {
		ws = globalWsPool.Get(dc, isMedia, isTestDC)
	}
	if ws == nil {
		if watched == nil {
			ctx, watched = watchClientDuringDial(ctx, c)
			defer watched.Close()
			clientConn = watched
		}

		var err error
		ws, err = dialTelegramWS(ctx, dc, isMedia, isTestDC)
		if err != nil {
			if !isNeutralError(err) {
				atomic.AddInt64(&failCnt, 1)
				logf("DC%d (test=%t) media=%t WSS failed: %v; WSS-only, connection closed", dc, isTestDC, isMedia, err)
				pauseBeforeFailedRouteClose(ctx)
			}
			return
		}
		if globalWsPool != nil && globalWsPool.size.Load() > 0 {
			globalWsPool.ResetBackoff(dc, isMedia, isTestDC)
			globalWsPool.Refill(dc, isMedia, isTestDC)
		}
	}
	session.start()
	ws.media = session
	atomic.AddInt64(&wsCount, 1)
	defer atomic.AddInt64(&wsCount, -1)
	defer ws.Close()

	rayInfo := ""
	if ws.cfRay != "" {
		rayInfo = fmt.Sprintf(" [CF-Ray: %s PoP: %s]", ws.cfRay, ws.cfPoP)
	}
	testTag := ""
	if isTestDC {
		testTag = " (test)"
	}
	logf("conn #%d %s -> DC%d%s media=%t via WSS (%s)%s", id, orig, dc, testTag, isMedia, ws.host, rayInfo)
	pipeWSTunnelWithInit(clientConn, ws, init, initInfo, initErr == nil, id, dc, isMedia, orig.Addr().String(), !parsed)
}

func handleCDN203(c net.Conn, orig netip.AddrPort, init []byte, id int64) {
	recordDCConnection(203)

	if !isCDN203IP(orig.Addr()) {
		// Defense in depth: a forged DC203 tag must never turn this function
		// into a raw TCP tunnel to an arbitrary destination (Rule 5: Allowlist stays an allowlist).
		logf("conn #%d %s: refusing forged CDN203 for non-Telegram dst", id, orig)
		return
	}
	// The transparent redirect matches the CDN203 aggregate on destination IP
	// only (no --dport), and SO_ORIGINAL_DST preserves whatever port the local
	// client dialed. Using that port here would turn the allowlist into a raw
	// TCP tunnel to an arbitrary port inside the Telegram range. The service
	// only ever speaks MTProto on 443, so refuse anything else.
	if orig.Port() != 443 {
		logf("conn #%d %s: refusing CDN203 non-443 port %d", id, orig, orig.Port())
		return
	}

	// Level 1: Personal Cloudflare Worker (if configured)
	worker := customCFWorkerCached()
	if worker != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		ws, err := dialCFWorker(ctx, 203, cdn203IP, worker, false)
		cancel()
		if err == nil {
			atomic.AddInt64(&wsCount, 1)
			defer atomic.AddInt64(&wsCount, -1)
			logf("conn #%d %s -> CDN203 via Cloudflare Worker %s", id, orig, worker)
			defer ws.Close()
			pipeWSTunnel(c, ws, init, id, 203, false, orig.Addr().String(), false)
			return
		}
		logf("conn #%d CDN203: Cloudflare Worker %s did not respond: %v; falling back", id, worker, err)
	}

	cfPri := cfPriorityCached()
	directTCP := dc203DirectTCPCached()

	if !directTCP && !cfPri && worker == "" {
		logf("conn #%d CDN203 direct TCP disabled by configuration", id)
		return
	}

	// Always dial the canonical CDN203 endpoint: orig.Addr() is only used for
	// the allowlist check above, never for the outbound address (see the port
	// guard). Keeping one dst also keeps the negative cache stable.
	dst := net.JoinHostPort(cdn203IP, "443")

	// Helper to dial Cloudflare Fronts or Public Workers (WSS fallback)
	dialWSSFallback := func() bool {
		domains := cfDomainsCached()
		if len(domains) > 0 {
			resolver := systemDNSResolver()
			start := int(atomic.AddUint64(&cfFrontSeq, 1) % uint64(len(domains)))
			frontHosts := frontCandidatesForRaceForScope(203, true, domains, start, 2)
			if len(frontHosts) > 0 {
				var candList []dialCandidate
				for _, host := range frontHosts {
					h := host
					candList = append(candList, dialCandidate{
						name: fmt.Sprintf("cf-domain (%s)", h),
						dial: func(ctx context.Context) (*wsConn, error) {
							return dialCFHostForScope(ctx, resolver, h, true)
						},
					})
				}
				raceCtx, raceCancel := context.WithTimeout(context.Background(), 8*time.Second)
				ws, winner, err := raceCandidates(raceCtx, candList, 250*time.Millisecond, 2)
				raceCancel()
				if err == nil {
					atomic.AddInt64(&wsCount, 1)
					defer atomic.AddInt64(&wsCount, -1)
					logf("conn #%d %s -> CDN203 via Cloudflare front %s", id, orig, winner)
					defer ws.Close()
					pipeWSTunnel(c, ws, init, id, 203, true, orig.Addr().String(), false)
					return true
				}
				logf("conn #%d CDN203: Cloudflare fronts did not respond: %v; falling back", id, err)
			}
		}

		if worker == "" {
			for _, pubWorker := range availablePublicWorkers(203) {
				ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				ws, err := dialCFWorker(ctx, 203, cdn203IP, pubWorker, false)
				cancel()
				if err == nil {
					atomic.AddInt64(&wsCount, 1)
					defer atomic.AddInt64(&wsCount, -1)
					logf("conn #%d %s -> CDN203 via public Cloudflare Worker %s", id, orig, pubWorker)
					defer ws.Close()
					pipeWSTunnel(c, ws, init, id, 203, false, orig.Addr().String(), false)
					return true
				}
				logf("conn #%d CDN203: public Cloudflare Worker %s did not respond: %v", id, pubWorker, err)
			}
		}
		return false
	}

	// If CF priority is forced, try WSS first
	if cfPri {
		if dialWSSFallback() {
			return
		}
	}

	// Try dedicated native TCP pass-through if enabled and not blocked recently
	if directTCP && !cdn203BlockedRecently(dst) {
		remote, err := trackedDial(context.Background(), "tcp4", dst, 3*time.Second)
		if err == nil {
			defer remote.Close()
			setConnSockOpts(remote)
			if err := writeFull(remote, init); err == nil {
				atomic.AddInt64(&trafficUpBytes, int64(len(init)))
				logf("conn #%d %s -> CDN203 (%s) via direct TCP pass-through", id, orig, dst)
				pipeTCPToTCP(c, remote, id, 203, func(up, down int64) {
					if down >= directProofBytes {
						cdn203MarkReachable(dst)
					} else if (up > 0 || len(init) > 0) && down < directProofBytes {
						logf("conn #%d CDN203 (%s) direct TCP cut early (%d up, %d down < %d bytes threshold); marking fail", id, dst, up+int64(len(init)), down, directProofBytes)
						atomic.AddInt64(&failCnt, 1)
						cdn203MarkFail(dst)
					}
				})
				return
			}
			logf("conn #%d CDN203 write init failed: %v", id, err)
		}
		if err != nil && !isNeutralError(err) {
			atomic.AddInt64(&failCnt, 1)
			cdn203MarkFail(dst)
		}
	}

	// Direct TCP was blocked, failed, or disabled; fall back to WSS (Cloudflare Fronts & Public Workers)
	if !cfPri {
		if dialWSSFallback() {
			return
		}
	}

	// Last-resort direct WebSocket over port 80 strictly to pinned CDN203 IP.
	// Plaintext HTTP Upgrade carries no Origin/Telegram hostname, while MTProto
	// inside remains Obfuscated2-encrypted.
	dst80 := net.JoinHostPort(cdn203IP, "80")
	if !cdn203BlockedRecently(dst80) {
		ctx80, cancel80 := context.WithTimeout(context.Background(), 4*time.Second)
		ws, err := dialCDN203PlainWS(ctx80, dst80)
		cancel80()
		if err == nil {
			atomic.AddInt64(&wsCount, 1)
			defer atomic.AddInt64(&wsCount, -1)
			cdn203MarkReachable(dst80)
			logf("conn #%d %s -> CDN203 (%s) via plaintext port 80 WebSocket fallback", id, orig, dst80)
			defer ws.Close()
			pipeWSTunnel(c, ws, init, id, 203, true, orig.Addr().String(), false)
			return
		}
		if !isNeutralError(err) {
			cdn203MarkFail(dst80)
		}
		logf("conn #%d CDN203: port 80 WebSocket fallback (%s) failed: %v", id, dst80, err)
	}
}

// startIdleWatchdog closes the connection through onIdle once no bytes have
// moved for the 5-minute idle limit, and stops as soon as the relay tears the
// connection down for any other reason (stopIdle is closed by closeBoth).
// Shared by pipeTCPToTCP and pipeWSTunnel, which previously carried two
// verbatim copies of this goroutine.
func startIdleWatchdog(stopIdle <-chan struct{}, lastActivity *atomic.Int64, onIdle func()) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stopIdle:
			return
		case <-ticker.C:
			if time.Since(time.Unix(0, lastActivity.Load())) > 5*time.Minute {
				onIdle()
				return
			}
		}
	}
}

func pipeTCPToTCP(c, remote net.Conn, id int64, dc int, onFinish func(up, down int64)) {
	setConnSockOpts(c)
	setConnSockOpts(remote)
	var upBytes, downBytes int64
	var once sync.Once
	stopIdle := make(chan struct{})
	closeBoth := func() {
		once.Do(func() {
			close(stopIdle)
			_ = c.Close()
			_ = remote.Close()
		})
	}
	defer closeBoth()

	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())
	go startIdleWatchdog(stopIdle, &lastActivity, func() {
		logf("conn #%d DC%d (raw TCP) closed due to idle timeout (5m)", id, dc)
		closeBoth()
	})

	// halfClose marks one direction finished. For a TCP peer that means
	// shutting down our write side, so the other direction can drain: a client
	// that half-closes after its request still gets the final reply instead of
	// an abrupt close. Peers without half-close support fall back to a full
	// close, and so does a hard error -- those kill the session either way.
	halfClose := func(dst net.Conn) {
		type closeWriter interface {
			CloseWrite() error
		}
		if cw, ok := dst.(closeWriter); ok && cw.CloseWrite() == nil {
			return
		}
		closeBoth()
	}
	directionDone := func(err error, dst net.Conn) {
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			closeBoth()
			return
		}
		halfClose(dst)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	pump := func(src, dst net.Conn, sessBytes, totalBytes *int64) {
		defer wg.Done()
		r := newAdaptiveRelayReader()
		defer r.release()
		for {
			buf := r.buf()
			nr, err := src.Read(buf)
			if nr > 0 {
				lastActivity.Store(time.Now().UnixNano())
				if ew := writeFull(dst, buf[:nr]); ew != nil {
					closeBoth()
					return
				}
				atomic.AddInt64(sessBytes, int64(nr))
				atomic.AddInt64(totalBytes, int64(nr))
				r.growIfFull(nr)
			}
			if err != nil {
				directionDone(err, dst)
				return
			}
		}
	}
	go pump(c, remote, &upBytes, &trafficUpBytes)
	go pump(remote, c, &downBytes, &trafficDownBytes)
	wg.Wait()
	if onFinish != nil {
		onFinish(atomic.LoadInt64(&upBytes), atomic.LoadInt64(&downBytes))
	}
}

var (
	relayStallCloseNs         atomic.Int64
	relayAnswerDueNs          atomic.Int64
	relayGaveUpWithinNs       atomic.Int64
	mediaStallTimeoutNs       atomic.Int64
	frontChatResponseDelayNs  atomic.Int64
	failedRouteCloseDelayNs   atomic.Int64
	silentClientAbortMinAgeNs atomic.Int64
)

func init() {
	relayStallCloseNs.Store(int64(8 * time.Second))
	relayAnswerDueNs.Store(int64(150 * time.Millisecond))
	relayGaveUpWithinNs.Store(int64(300 * time.Millisecond))
	mediaStallTimeoutNs.Store(int64(mediaStallTimeout))
	frontChatResponseDelayNs.Store(int64(15 * time.Second))
	failedRouteCloseDelayNs.Store(int64(500 * time.Millisecond))
	silentClientAbortMinAgeNs.Store(int64(3 * time.Second))
}

func getSilentClientAbortMinAge() time.Duration {
	if ns := silentClientAbortMinAgeNs.Load(); ns > 0 {
		return time.Duration(ns)
	}
	return 3 * time.Second
}

func formatWSCloseDetail(payload []byte) (uint16, string) {
	if len(payload) < 2 {
		return 0, "ws close (empty)"
	}
	code := binary.BigEndian.Uint16(payload[:2])
	reasonRaw := payload[2:]
	if len(reasonRaw) == 0 {
		return code, fmt.Sprintf("ws close %d", code)
	}
	var b strings.Builder
	for _, r := range string(reasonRaw) {
		if r >= 0x20 && r <= 0x7e {
			b.WriteRune(r)
			if b.Len() >= 80 {
				break
			}
		}
	}
	reason := strings.TrimSpace(b.String())
	if reason == "" {
		return code, fmt.Sprintf("ws close %d", code)
	}
	return code, fmt.Sprintf("ws close %d (%s)", code, reason)
}

func getRelayStallClose() time.Duration {
	return time.Duration(relayStallCloseNs.Load())
}

func getRelayAnswerDue() time.Duration {
	return time.Duration(relayAnswerDueNs.Load())
}

func getMediaStallTimeout() time.Duration {
	return time.Duration(mediaStallTimeoutNs.Load())
}

func getRelayGaveUpWithin() time.Duration {
	return time.Duration(relayGaveUpWithinNs.Load())
}

func getFrontChatResponseTimeout() time.Duration {
	return time.Duration(frontChatResponseDelayNs.Load())
}

func getFailedRouteCloseDelay() time.Duration {
	return time.Duration(failedRouteCloseDelayNs.Load())
}

func pauseBeforeFailedRouteClose(ctx context.Context) {
	d := getFailedRouteCloseDelay()
	if d <= 0 || ctx.Err() != nil {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func watchRelayStall(stop <-chan struct{}, interval time.Duration, check func() bool) {
	ticker := time.NewTicker(max(10*time.Millisecond, min(interval, time.Second)))
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			if check() {
				return
			}
		}
	}
}

func pipeWSTunnel(c net.Conn, ws *wsConn, init []byte, id int64, dc int, isMedia bool, targetIP string, guessedDC bool) {
	initInfo, initErr := inspectMTProtoInit(init)
	pipeWSTunnelWithInit(c, ws, init, initInfo, initErr == nil, id, dc, isMedia, targetIP, guessedDC)
}

func pipeWSTunnelWithInit(c net.Conn, ws *wsConn, init []byte, initInfo mtprotoInitInfo, hasInit bool, id int64, dc int, isMedia bool, targetIP string, guessedDC bool) {
	startedAt := time.Now()
	atomic.AddInt64(&trafficUpBytes, int64(len(init)))
	var upBytes int64   // client -> WSS payload bytes observed after the init header
	var downBytes int64 // WSS -> client payload bytes
	var initProto uint32
	if hasInit {
		initProto = initInfo.proto
	}
	var s2cDecStream cipher.Stream
	var s2cStreamChecked bool
	var once sync.Once
	var closeStarted atomic.Bool
	stopIdle := make(chan struct{})
	closeBoth := func() {
		closeStarted.Store(true)
		once.Do(func() {
			close(stopIdle)
			_ = c.Close()
			_ = ws.Close()
		})
	}
	defer closeBoth()
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())
	// A WebSocket has no half-close: once one side is done the session ends,
	// so this relay keeps the plain closeBoth semantics.
	go startIdleWatchdog(stopIdle, &lastActivity, func() {
		logf("conn #%d DC%d closed due to idle timeout (5m)", id, dc)
		closeBoth()
	})

	var (
		upStateMu          sync.Mutex
		upSinceDownBytes   int64
		upWriteCount       int64
		lastUpNs           int64
		secondUpNs         int64
		lastDownNs         atomic.Int64
		stallReported      atomic.Bool
		earlyCloseReported atomic.Bool
		sawKeyNotFound     atomic.Bool
	)

	trial := ws.trial
	ws.trial = nil // The active relay now owns the lease through both copy loops.
	var progress mediaProgress
	var sample mediaSample
	if isMedia {
		sample = mediaSample{dc: dc, host: ws.host, epoch: currentNetworkEpoch()}
		defer func() {
			progress.finish()
			if ws.streamFrameLeft > 0 || ws.streamFragmented {
				mediaTotals.partial.Add(1)
			}
			if trial != nil {
				trial.finish(atomic.LoadInt64(&downBytes) == 0 && (trial.sent.Load() || trial.remoteClosed.Load()))
			}
		}()
	}

	startNano := time.Now().UnixNano()
	lastDownNs.Store(startNano)

	reportEarlyClose := func(key, host string, err error, age time.Duration, up, down int64) {
		if !earlyCloseReported.Swap(true) {
			noteEarlyRemoteClose(key, host, err, age, up, down)
		}
	}

	noteUp := func(n int, generation uint64) {
		now := time.Now().UnixNano()
		upStateMu.Lock()
		defer upStateMu.Unlock()
		if trial != nil {
			trial.sent.Store(true)
		}
		if generation != ws.replies.Load() {
			return
		}
		if isMedia {
			progress.sent(int64(n), now)
		}
		lastUpNs = now
		if upSinceDownBytes == 0 {
			upWriteCount = 0
		}
		upSinceDownBytes += int64(n)
		if upWriteCount == 1 {
			secondUpNs = now
		}
		upWriteCount++
	}

	noteDown := func(now int64, n int) {
		upStateMu.Lock()
		ws.replies.Add(1)
		lastDownNs.Store(now)
		upSinceDownBytes = 0
		upWriteCount = 0
		if isMedia {
			progress.received(int64(n), now, dc)
			progress.writing = true
		}
		upStateMu.Unlock()
	}

	stallClose := getRelayStallClose()
	answerDue := getRelayAnswerDue()
	gaveUpWithin := getRelayGaveUpWithin()

	pendingUpSnapshot := func() (bytes, writes, lastUp, secondUp int64) {
		upStateMu.Lock()
		bytes, writes, lastUp, secondUp = upSinceDownBytes, upWriteCount, lastUpNs, secondUpNs
		upStateMu.Unlock()
		return
	}

	stalled := func() bool {
		if ws == nil || !ws.isWorker || isMedia {
			return false
		}
		bytes, writes, lastUp, secondUp := pendingUpSnapshot()
		if bytes == 0 || writes < 2 {
			return false
		}
		now := time.Now()
		return now.Sub(time.Unix(0, secondUp)) >= stallClose &&
			now.Sub(time.Unix(0, lastUp)) >= answerDue
	}

	gaveUp := func() bool {
		if ws == nil || !ws.isWorker || isMedia {
			return false
		}
		bytes, _, lastUp, _ := pendingUpSnapshot()
		if bytes == 0 {
			return false
		}
		now := time.Now()
		return now.Sub(time.Unix(0, lastDownNs.Load())) >= stallClose &&
			now.Sub(time.Unix(0, lastUp)) <= gaveUpWithin
	}

	reportStall := func() {
		if !stallReported.Swap(true) {
			if ws != nil && ws.isWorker {
				recordWorkerStall(ws.host, dc)
			}
		}
	}

	host := ""
	if ws != nil {
		host = ws.host
	}
	if isMedia {
		stallDur := getMediaStallTimeout()
		if stallDur <= 0 {
			stallDur = mediaStallTimeout
		}
		go watchRelayStall(stopIdle, stallDur/4, func() bool {
			upStateMu.Lock()
			now := time.Now().UnixNano()
			stalled := progress.stalled(now, stallDur)
			if !progress.writing {
				progress.gap(now)
			}
			sent := progress.up
			upStateMu.Unlock()
			if !stalled || closeStarted.Load() {
				return false
			}
			logf("conn #%d DC%d media stalled on %s after %v (%d B sent)", id, dc, host, stallDur, sent)
			strikes, blockedFor := globalMediaCircuitBreaker.RecordStall(dc)
			if host != "" {
				parkFront(host, blockedFor, fmt.Sprintf("media relay stall strike %d", strikes), nil)
				noteDomainFailureForScope(host, true)
			}
			closeBoth()
			return true
		})
	} else if ws != nil && ws.isWorker {
		go watchRelayStall(stopIdle, stallClose/8, func() bool {
			if !stalled() {
				return false
			}
			bytes, _, _, _ := pendingUpSnapshot()
			logf("conn #%d DC%d: %s silent for >%v with %d B awaiting answer; cutting stalled relay",
				id, dc, host, stallClose, bytes)
			reportStall()
			closeBoth()
			return true
		})
	} else if frontDur := getFrontChatResponseTimeout(); frontDur > 0 {
		go watchRelayStall(stopIdle, frontDur/8, func() bool {
			pending, _, sentAt, _ := pendingUpSnapshot()
			if pending <= 0 || sentAt <= 0 || time.Since(time.Unix(0, sentAt)) < frontDur {
				return false
			}
			logf("conn #%d DC%d: front %s silent for >%v with %d B awaiting answer; cutting stalled relay",
				id, dc, host, frontDur, pending)
			if host != "" {
				noteDomainFailureForScope(host, false)
			}
			closeBoth()
			return true
		})
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := pipeTCPToWSCountWithInit(c, ws, init, initInfo, hasInit, &upBytes, &lastActivity, noteUp); err != nil && !isNeutralError(err) {
			logf("conn #%d DC%d client->WSS error: %T: %v (up=%d down=%d)", id, dc, err, err, atomic.LoadInt64(&upBytes), atomic.LoadInt64(&downBytes))
		}
		relayClosedFirst := closeStarted.Load()
		pendingBytes, _, _, _ := pendingUpSnapshot()
		if gaveUp() {
			logf("conn #%d DC%d: client gave up waiting for %s after >8s; recording stall", id, dc, ws.host)
			reportStall()
		} else if !relayClosedFirst && ws != nil && atomic.LoadInt64(&downBytes) == 0 && pendingBytes > 0 {
			age := time.Since(startedAt)
			if age >= getSilentClientAbortMinAge() {
				up := atomic.LoadInt64(&upBytes)
				logf("conn #%d DC%d (media=%t) closed by client without upstream reply after %s (host=%s up=%d)", id, dc, isMedia, age.Round(time.Millisecond), ws.host, up)
				if ws.isWorker {
					if isMedia {
						reportStall()
					}
				} else if ws.host != "" {
					reportEarlyClose(routeKey(dc, isMedia), ws.host, io.EOF, age, up, 0)
					noteDomainFailureForScope(ws.host, isMedia)
					evictCFHostCacheEntry(routeKey(dc, isMedia), ws.host)
				}
			}
		}
		closeBoth()
	}()
	go func() {
		defer wg.Done()
		var lastReadDeadline time.Time
		var lastReadTimeout time.Duration
		var lastWriteDeadline time.Time
		var frontProofRecorded bool
		for {
			readTimeout := 10 * time.Minute
			if isMedia && (ws.streamFrameLeft > 0 || ws.streamFragmented) {
				readTimeout = mediaMidFrameReadTimeout
			}
			now := time.Now()
			if readTimeout != lastReadTimeout || now.Sub(lastReadDeadline) > 30*time.Second {
				_ = ws.conn.SetReadDeadline(now.Add(readTimeout))
				lastReadDeadline = now
				lastReadTimeout = readTimeout
			}
			var (
				op      byte
				payload []byte
				bufPtr  *[]byte
				readErr error
			)
			if isMedia {
				op, payload, bufPtr, readErr = ws.readMediaStreamChunk(atomic.LoadInt64(&downBytes) == 0)
			} else {
				op, payload, bufPtr, readErr = ws.readFrame()
			}
			if readErr != nil {
				if trial != nil && !closeStarted.Load() {
					trial.remoteClosed.Store(true)
				}
				if !strings.Contains(readErr.Error(), "use of closed network connection") {
					if !sawKeyNotFound.Load() {
						reportEarlyClose(routeKey(dc, isMedia), ws.host, readErr, time.Since(startedAt), atomic.LoadInt64(&upBytes), atomic.LoadInt64(&downBytes))
					}
					logf("conn #%d DC%d WSS->client error: %T: %v (up=%d down=%d)", id, dc, readErr, readErr, atomic.LoadInt64(&upBytes), atomic.LoadInt64(&downBytes))
				}
				releaseFrame(bufPtr)
				break
			}
			now = time.Now()
			nowNs := now.UnixNano()
			lastActivity.Store(nowNs)
			switch op {
			case 2:
				if len(payload) > 0 {
					// Intercept 4-byte MTProto transport error from DC (e.g. -444 Invalid DC),
					// including obfuscated2-encrypted first frames. Only inspect complete
					// WebSocket messages so a partial 4-byte read from a large frame is
					// never misclassified as a standalone transport error.
					if atomic.LoadInt64(&downBytes) == 0 && (!isMedia || (ws.streamFrameLeft == 0 && !ws.streamFragmented)) {
						// Build reversed S2C AES cipher lazily only when the very first
						// downstream frame matches the small error payload length range.
						if hasInit && !s2cStreamChecked && len(payload) >= 5 && len(payload) <= 23 {
							s2cStreamChecked = true
							s2cDecStream, _ = newMTProtoServerDecryptStream(init)
						}
						code, matched := detectMTProtoTransportError(payload, initProto, s2cDecStream)
						s2cDecStream = nil
						if matched && code == -444 {
							logf("conn #%d DC%d: upstream returned -444 (Invalid DC); suppressing from client", id, dc)
							if guessedDC && targetIP != "" {
								if alt := siblingDC(dc); alt != 0 {
									learnDC(targetIP, alt, isMedia)
									logf("conn #%d %s: remapped to sibling DC%d (was DC%d) after -444", id, targetIP, alt, dc)
								}
							}
							releaseFrame(bufPtr)
							closeBoth()
							return
						}
						if matched && code == -404 {
							// Telegram Android (tgnet with PFS) uses separate temporary auth keys for
							// chat (HandshakeTypeTemp) and media (HandshakeTypeMediaTemp). When a temporary
							// key expires or is evicted, Telegram replies with -404 (KEY_NOT_FOUND) and
							// expects the client to receive -404 so it clears only that temporary key and
							// re-handshakes cleanly. Suppressing -404 to bare EOF traps media in an
							// infinite retry loop with the dead key. Mark the socket so its subsequent
							// close does not falsely penalize a healthy Cloudflare front.
							sawKeyNotFound.Store(true)
							logf("conn #%d DC%d (media=%t): upstream returned -404 (KEY_NOT_FOUND); forwarding to client for key renegotiation", id, dc, isMedia)
						}
					}
					noteDown(nowNs, len(payload))
					if now.Sub(lastWriteDeadline) > 5*time.Second {
						_ = c.SetWriteDeadline(now.Add(30 * time.Second))
						lastWriteDeadline = now
					}
					if readErr = writeFull(c, payload); readErr != nil {
						releaseFrame(bufPtr)
						logf("conn #%d DC%d write WSS->client finished: %v (up=%d down=%d)", id, dc, readErr, atomic.LoadInt64(&upBytes), atomic.LoadInt64(&downBytes))
						closeBoth()
						return
					}
					if isMedia {
						delivered := time.Now()
						upStateMu.Lock()
						progress.writing = false
						progress.last = delivered.UnixNano()
						upStateMu.Unlock()
						sample.delivered(now, delivered, len(payload))
						ws.media.delivered(delivered, len(payload))
					}
					atomic.AddInt64(&downBytes, int64(len(payload)))
					atomic.AddInt64(&trafficDownBytes, int64(len(payload)))
					s2cDecStream = nil
					if !frontProofRecorded && !sawKeyNotFound.Load() && ws != nil && !ws.isWorker && isCFFrontHost(ws.host) {
						proofThreshold := int64(32)
						if isMedia {
							proofThreshold = directProofBytes
						}
						if atomic.LoadInt64(&downBytes) >= proofThreshold {
							frontProofRecorded = true
							noteDomainSuccessForScope(ws.host, isMedia, 0)
						}
					}
				}
				releaseFrame(bufPtr)
			case 9:
				_ = ws.writeFrame(10, payload)
				releaseFrame(bufPtr)
			case 8:
				if trial != nil {
					trial.remoteClosed.Store(true)
				}
				wsCode, detail := formatWSCloseDetail(payload)
				releaseFrame(bufPtr)
				up := atomic.LoadInt64(&upBytes)
				down := atomic.LoadInt64(&downBytes)
				age := time.Since(startedAt)
				if down == 0 || (wsCode != 0 && wsCode != 1000 && wsCode != 1001) {
					logf("conn #%d DC%d WSS closed by %s: %s (age=%s up=%d down=%d)", id, dc, ws.host, detail, age.Round(time.Millisecond), up, down)
				}
				if ws != nil && ws.isWorker && wsCode == 1003 && strings.Contains(strings.ToLower(detail), "binary messages required") {
					logf("conn #%d DC%d worker %s closed with 1003 (%s); redeploy worker/cloudflare-worker.js in Cloudflare Dashboard", id, dc, ws.host, detail)
				}
				if !sawKeyNotFound.Load() {
					reportEarlyClose(routeKey(dc, isMedia), ws.host, fmt.Errorf("%s", detail), age, up, down)
				}
				pendingBytes, _, _, _ := pendingUpSnapshot()
				if down == 0 && pendingBytes > 0 && ws.host != "" {
					if ws.isWorker {
						reportStall()
					} else {
						noteDomainFailureForScope(ws.host, isMedia)
						evictCFHostCacheEntry(routeKey(dc, isMedia), ws.host)
					}
				} else if !sawKeyNotFound.Load() && ws.host != "" && !ws.isWorker && age <= 45*time.Second && down <= 64 && wsCode >= 1002 && wsCode != 1005 {
					noteDomainFailureForScope(ws.host, isMedia)
				}
				closeBoth()
				return
			case 10:
				releaseFrame(bufPtr)
			default:
				releaseFrame(bufPtr)
				logf("DC%d unknown WebSocket opcode: %d", dc, op)
			}
		}
		closeBoth()
	}()
	wg.Wait()
}

type wsConn struct {
	replies          atomic.Uint64
	trial            *directTrial
	media            *mediaSession
	conn             net.Conn
	host             string
	cfRay            string
	cfPoP            string
	r                *bufio.Reader
	mu               sync.Mutex
	maskRng          *randv2.ChaCha8
	writeDeadline    time.Time
	probeDeadline    time.Time
	lastWriteTimeout time.Duration
	fragOpcode       byte
	fragData         []byte
	isWorker         bool

	// Streaming state used exclusively by media tunnels so chunks up to 16 KiB
	// reach the client immediately without waiting for FIN.
	streamFrameLeft  uint64
	streamOp         byte
	streamMask       [4]byte
	streamMasked     bool
	streamMaskOffset uint64
	streamFragmented bool
	streamMsgBytes   uint64
	streamErr        error
}

const (
	mediaStreamChunkLimit    = 16 * 1024
	mediaMidFrameReadTimeout = 45 * time.Second
)

type wsFrameHeader struct {
	fin    bool
	op     byte
	masked bool
	length uint64
	mask   [4]byte
}

// adaptiveRelayReader starts with a compact 4 KiB buffer so idle and chat
// connections stay lightweight, promoting once to a pooled 32 KiB buffer on
// the first full read during bulk uploads.
type adaptiveRelayReader struct {
	ptr      *[]byte
	promoted bool
}

func newAdaptiveRelayReader() adaptiveRelayReader {
	return adaptiveRelayReader{ptr: smallIOBufPool.Get().(*[]byte)}
}

func (a *adaptiveRelayReader) buf() []byte {
	return *a.ptr
}

func (a *adaptiveRelayReader) growIfFull(n int) {
	if !a.promoted && a.ptr != nil && n == len(*a.ptr) {
		smallIOBufPool.Put(a.ptr)
		a.ptr = ioBufPool.Get().(*[]byte)
		a.promoted = true
	}
}

func (a *adaptiveRelayReader) release() {
	if a.ptr == nil {
		return
	}
	if a.promoted {
		ioBufPool.Put(a.ptr)
	} else {
		smallIOBufPool.Put(a.ptr)
	}
	a.ptr = nil
}

func pipeTCPToWSCountWithInit(src net.Conn, ws *wsConn, initial []byte, initInfo mtprotoInitInfo, hasInit bool, counter *int64, activity *atomic.Int64, onWrite ...func(int, uint64)) error {
	var (
		framer *mtprotoPacketFramer
		err    error
	)
	if hasInit && initInfo.block != nil {
		framer, err = newMTProtoPacketFramerForFeed(initial, initInfo)
	} else {
		var stream cipher.Stream
		if hasInit {
			stream = initInfo.stream
		}
		framer, err = newMTProtoPacketFramerWithStream(initial, true, initInfo.proto, stream)
	}
	if err != nil {
		return err
	}
	return pipeTCPToWSCountWithFramer(src, ws, framer, counter, activity, onWrite...)
}

func pipeTCPToWSCountWithFramer(src net.Conn, ws *wsConn, framer *mtprotoPacketFramer, counter *int64, activity *atomic.Int64, onWrite ...func(int, uint64)) error {
	defer framer.releaseRawPoolLocked()
	if len(onWrite) > 0 {
		framer.onPacket = onWrite[0]
	}
	r := newAdaptiveRelayReader()
	defer r.release()
	for {
		buf := r.buf()
		n, readErr := src.Read(buf)
		if n > 0 {
			if activity != nil {
				activity.Store(time.Now().UnixNano())
			}
			if counter != nil {
				atomic.AddInt64(counter, int64(n))
			}
			atomic.AddInt64(&trafficUpBytes, int64(n))
			if err := framer.feed(buf[:n], ws); err != nil {
				return err
			}
			r.growIfFull(n)
		}
		if readErr != nil {
			return readErr
		}
	}
}

func probeWSRouteMTProto(ws *wsConn, dc int16, timeout time.Duration) error {
	if ws == nil || ws.conn == nil {
		return errors.New("nil websocket")
	}
	init, encStream, decStream, err := generateMTProtoRelayInit(dc)
	if err != nil {
		return err
	}
	req, err := buildReqPQMulti(time.Now())
	if err != nil {
		return err
	}
	wire := req
	encStream.XORKeyStream(wire[:], wire[:])

	ws.probeDeadline = time.Now().Add(timeout)
	_ = ws.conn.SetDeadline(ws.probeDeadline)
	defer func() {
		_ = ws.conn.SetDeadline(time.Time{})
		ws.probeDeadline = time.Time{}
		ws.writeDeadline = time.Time{}
		ws.lastWriteTimeout = 0
	}()

	if err := ws.writeFrame(2, init[:]); err != nil {
		return err
	}
	if err := ws.writeFrame(2, wire[:]); err != nil {
		return err
	}

	reply := make([]byte, 0, maxMTProtoProbeReply)
	for {
		op, payload, bufPtr, err := ws.readFrame()
		if err != nil {
			if bufPtr != nil {
				frameBufPool.Put(bufPtr)
			}
			return err
		}
		if op == 8 {
			if bufPtr != nil {
				frameBufPool.Put(bufPtr)
			}
			return errors.New("server closed websocket before resPQ")
		}
		if op == 9 || op == 10 {
			if bufPtr != nil {
				frameBufPool.Put(bufPtr)
			}
			continue
		}
		decChunk := make([]byte, len(payload))
		decStream.XORKeyStream(decChunk, payload)
		if bufPtr != nil {
			frameBufPool.Put(bufPtr)
		}
		if len(decChunk) > maxMTProtoProbeReply-len(reply) {
			return errors.New("oversized MTProto probe reply")
		}
		reply = append(reply, decChunk...)
		if len(reply) >= 4 {
			frameLen := int(binary.LittleEndian.Uint32(reply[0:4]))
			if frameLen < 40 || frameLen > maxMTProtoProbeReply-4 {
				return fmt.Errorf("unexpected MTProto reply length %d", frameLen)
			}
			if len(reply) >= frameLen+4 {
				if !matchesResPQ(req, reply[:frameLen+4]) {
					return errors.New("invalid or mismatched resPQ response")
				}
				return nil
			}
		}
	}
}

func sha1Sum(b []byte) []byte { h := sha1.Sum(b); return h[:] }

func (w *wsConn) Close() error {
	if w.trial != nil {
		w.trial.finish(false)
	}
	return w.conn.Close()
}

func (w *wsConn) nextMaskKey() ([4]byte, error) {
	if w.maskRng == nil {
		var seed [32]byte
		if _, err := rand.Read(seed[:]); err != nil {
			return [4]byte{}, err
		}
		w.maskRng = randv2.NewChaCha8(seed)
	}
	var maskArr [4]byte
	binary.NativeEndian.PutUint32(maskArr[:], uint32(w.maskRng.Uint64()))
	return maskArr, nil
}

func (w *wsConn) writeFrame(op byte, p []byte) error {
	return w.writeFramePrefix(op, nil, p)
}

func (w *wsConn) writeFramePrefix(op byte, prefix, p []byte) error {
	if len(prefix) > maxWSFrame || len(p) > maxWSFrame-len(prefix) {
		return errors.New("WebSocket frame too large")
	}
	n := len(prefix) + len(p)
	w.mu.Lock()
	defer w.mu.Unlock()

	var hBuf [14]byte
	hBuf[0] = 0x80 | (op & 0x0f)
	var hLen int
	switch {
	case n < 126:
		hBuf[1] = 0x80 | byte(n)
		hLen = 2
	case n <= 65535:
		hBuf[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hBuf[2:4], uint16(n))
		hLen = 4
	default:
		hBuf[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hBuf[2:10], uint64(n))
		hLen = 10
	}
	maskArr, e := w.nextMaskKey()
	if e != nil {
		return e
	}
	copy(hBuf[hLen:hLen+4], maskArr[:])
	hLen += 4

	var frame []byte
	var bufPtr *[]byte
	var returnPool *sync.Pool
	totalLen := hLen + n
	if n <= 64*1024 {
		bufPtr = frameBufPool.Get().(*[]byte)
		returnPool = &frameBufPool
		frame = (*bufPtr)[:totalLen]
	} else if n <= 512*1024 {
		bufPtr = largeFrameBufPool.Get().(*[]byte)
		returnPool = &largeFrameBufPool
		frame = (*bufPtr)[:totalLen]
	} else {
		frame = make([]byte, totalLen)
	}
	copy(frame[:hLen], hBuf[:hLen])
	payload := frame[hLen:totalLen]
	if len(prefix) > 0 {
		xorMask64(payload[:len(prefix)], prefix, maskArr)
		if len(p) > 0 {
			xorMask64(payload[len(prefix):], p, rotateMask4(maskArr, uint64(len(prefix))))
		}
	} else if len(p) > 0 {
		xorMask64(payload, p, maskArr)
	}

	// Large media frames on a slow uplink can take well over 10s to flush;
	// scale the deadline with payload size and coalesce syscalls while valid.
	writeTimeout := 10 * time.Second
	if n > 1<<20 {
		writeTimeout = 60 * time.Second
	}
	now := time.Now()
	minRem := writeTimeout - writeTimeout/4
	if w.writeDeadline.IsZero() || writeTimeout != w.lastWriteTimeout || w.writeDeadline.Sub(now) < minRem {
		dl := now.Add(writeTimeout)
		if !w.probeDeadline.IsZero() && w.probeDeadline.Before(dl) {
			dl = w.probeDeadline
		}
		_ = w.conn.SetWriteDeadline(dl)
		w.writeDeadline = dl
		w.lastWriteTimeout = writeTimeout
	}
	err := writeFull(w.conn, frame)
	if err != nil {
		w.writeDeadline = time.Time{}
	}

	if bufPtr != nil && returnPool != nil {
		returnPool.Put(bufPtr)
	}
	return err
}

func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

func releaseFrame(bufPtr *[]byte) {
	if bufPtr != nil {
		frameBufPool.Put(bufPtr)
	}
}

func xorMask64(dst, src []byte, mask [4]byte) {
	n := len(src)
	var m8 [8]byte
	m8[0], m8[1], m8[2], m8[3] = mask[0], mask[1], mask[2], mask[3]
	m8[4], m8[5], m8[6], m8[7] = mask[0], mask[1], mask[2], mask[3]
	m64 := binary.NativeEndian.Uint64(m8[:])
	i := 0
	for ; i+8 <= n; i += 8 {
		w64 := binary.NativeEndian.Uint64(src[i:])
		binary.NativeEndian.PutUint64(dst[i:], w64^m64)
	}
	for ; i < n; i++ {
		dst[i] = src[i] ^ mask[i&3]
	}
}

func rotateMask4(mask [4]byte, offset uint64) [4]byte {
	shift := offset & 3
	if shift == 0 {
		return mask
	}
	var out [4]byte
	for i := 0; i < 4; i++ {
		out[i] = mask[(uint64(i)+shift)&3]
	}
	return out
}

func (w *wsConn) readFrameHeader() (wsFrameHeader, error) {
	var h [2]byte
	if _, err := io.ReadFull(w.r, h[:]); err != nil {
		return wsFrameHeader{}, err
	}
	if h[0]&0x70 != 0 {
		return wsFrameHeader{}, errors.New("unexpected WebSocket extension bits")
	}
	hdr := wsFrameHeader{
		fin:    h[0]&0x80 != 0,
		op:     h[0] & 0x0f,
		masked: h[1]&0x80 != 0,
		length: uint64(h[1] & 0x7f),
	}
	if hdr.length == 126 {
		var x [2]byte
		if _, err := io.ReadFull(w.r, x[:]); err != nil {
			return wsFrameHeader{}, err
		}
		hdr.length = uint64(binary.BigEndian.Uint16(x[:]))
	} else if hdr.length == 127 {
		var x [8]byte
		if _, err := io.ReadFull(w.r, x[:]); err != nil {
			return wsFrameHeader{}, err
		}
		hdr.length = binary.BigEndian.Uint64(x[:])
	}
	if hdr.length > maxWSFrame {
		return wsFrameHeader{}, fmt.Errorf("WebSocket frame exceeds %d bytes", maxWSFrame)
	}
	if hdr.op >= 8 && (!hdr.fin || hdr.length > 125) {
		return wsFrameHeader{}, errors.New("invalid WebSocket control frame")
	}
	if hdr.masked {
		if _, err := io.ReadFull(w.r, hdr.mask[:]); err != nil {
			return wsFrameHeader{}, err
		}
	}
	return hdr, nil
}

func (w *wsConn) readControlPayload(hdr wsFrameHeader) (byte, []byte, *[]byte, error) {
	bufPtr := frameBufPool.Get().(*[]byte)
	p := (*bufPtr)[:int(hdr.length)]
	if _, err := io.ReadFull(w.r, p); err != nil {
		frameBufPool.Put(bufPtr)
		return 0, nil, nil, err
	}
	if hdr.masked {
		xorMask64(p, p, hdr.mask)
	}
	return hdr.op, p, bufPtr, nil
}

// readMediaStreamChunk reads the next WebSocket control frame or up to 16 KiB
// of an incoming data frame so media transfers stream before FIN arrives.
func (w *wsConn) readMediaStreamChunk(requireCompleteSmall bool) (byte, []byte, *[]byte, error) {
	for {
		if w.streamErr != nil {
			err := w.streamErr
			w.streamErr = nil
			if w.streamFrameLeft > 0 && errors.Is(err, io.EOF) {
				return 0, nil, nil, io.ErrUnexpectedEOF
			}
			return 0, nil, nil, err
		}
		if w.streamFrameLeft == 0 {
			hdr, err := w.readFrameHeader()
			if err != nil {
				return 0, nil, nil, err
			}
			// Control frames may interleave between fragmented data frames without
			// perturbing the active fragment or message byte cursor.
			if hdr.op >= 8 {
				return w.readControlPayload(hdr)
			}
			switch hdr.op {
			case 1, 2:
				if w.streamFragmented {
					return 0, nil, nil, errors.New("new data frame before fragmented message completed")
				}
				w.streamMsgBytes = 0
				w.streamOp = hdr.op
			case 0:
				if !w.streamFragmented {
					return 0, nil, nil, errors.New("unexpected continuation frame")
				}
			default:
				return 0, nil, nil, fmt.Errorf("unsupported WebSocket opcode %d", hdr.op)
			}
			if hdr.length > maxWSFrame-w.streamMsgBytes {
				return 0, nil, nil, errors.New("fragmented WebSocket message too large")
			}
			w.streamMsgBytes += hdr.length
			w.streamFragmented = !hdr.fin
			w.streamFrameLeft = hdr.length
			w.streamMasked = hdr.masked
			w.streamMask = hdr.mask
			w.streamMaskOffset = 0
			if hdr.length == 0 {
				continue
			}
		}

		want := mediaStreamChunkLimit
		if w.streamFrameLeft < uint64(want) {
			want = int(w.streamFrameLeft)
		}
		bufPtr := frameBufPool.Get().(*[]byte)
		p := (*bufPtr)[:want]
		var (
			n       int
			readErr error
		)
		if requireCompleteSmall && w.streamFrameLeft <= 23 {
			n, readErr = io.ReadFull(w.r, p)
		} else {
			n, readErr = w.r.Read(p)
		}
		if n > 0 {
			chunk := p[:n]
			if w.streamMasked {
				xorMask64(chunk, chunk, rotateMask4(w.streamMask, w.streamMaskOffset))
				w.streamMaskOffset += uint64(n)
			}
			w.streamFrameLeft -= uint64(n)
			if readErr != nil {
				w.streamErr = readErr
			}
			return w.streamOp, chunk, bufPtr, nil
		}
		frameBufPool.Put(bufPtr)
		if readErr == nil {
			readErr = io.ErrUnexpectedEOF
		}
		if w.streamFrameLeft > 0 && errors.Is(readErr, io.EOF) {
			return 0, nil, nil, io.ErrUnexpectedEOF
		}
		return 0, nil, nil, readErr
	}
}

func (w *wsConn) readFrame() (byte, []byte, *[]byte, error) {
	for {
		hdr, err := w.readFrameHeader()
		if err != nil {
			return 0, nil, nil, err
		}
		// Control frames may be interleaved with fragmented data messages.
		if hdr.op >= 8 {
			return w.readControlPayload(hdr)
		}
		n := hdr.length
		var p []byte
		var bufPtr *[]byte
		if n <= 64*1024 {
			bufPtr = frameBufPool.Get().(*[]byte)
			p = (*bufPtr)[:int(n)]
		} else {
			p = make([]byte, int(n))
		}
		if _, err := io.ReadFull(w.r, p); err != nil {
			if bufPtr != nil {
				frameBufPool.Put(bufPtr)
			}
			return 0, nil, nil, err
		}
		if hdr.masked {
			xorMask64(p, p, hdr.mask)
		}
		switch hdr.op {
		case 1, 2:
			if w.fragOpcode != 0 {
				if bufPtr != nil {
					frameBufPool.Put(bufPtr)
				}
				return 0, nil, nil, errors.New("new data frame before fragmented message completed")
			}
			if hdr.fin {
				return hdr.op, p, bufPtr, nil
			}
			w.fragOpcode, w.fragData = hdr.op, append([]byte(nil), p...)
			if bufPtr != nil {
				frameBufPool.Put(bufPtr)
			}
		case 0:
			if w.fragOpcode == 0 {
				if bufPtr != nil {
					frameBufPool.Put(bufPtr)
				}
				return 0, nil, nil, errors.New("unexpected continuation frame")
			}
			if len(w.fragData)+len(p) > maxWSFrame {
				if bufPtr != nil {
					frameBufPool.Put(bufPtr)
				}
				return 0, nil, nil, errors.New("fragmented WebSocket message too large")
			}
			w.fragData = append(w.fragData, p...)
			if bufPtr != nil {
				frameBufPool.Put(bufPtr)
			}
			if hdr.fin {
				outOp, out := w.fragOpcode, w.fragData
				w.fragOpcode, w.fragData = 0, nil
				return outOp, out, nil, nil
			}
		default:
			if bufPtr != nil {
				frameBufPool.Put(bufPtr)
			}
			return 0, nil, nil, fmt.Errorf("unsupported WebSocket opcode %d", hdr.op)
		}
	}
}
