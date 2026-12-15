package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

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

func TestNewHTTP1UTLSConn_HelloCustomAndPreSNIPadding(t *testing.T) {
	for _, helloID := range []utls.ClientHelloID{utls.HelloChrome_Auto, utls.HelloFirefox_Auto} {
		for _, prof := range []tlsEvasionProfile{tlsSplitNone, tlsSplitPreSNIPadding} {
			c1, c2 := net.Pipe()
			uConfig := &utls.Config{
				ServerName:         "custom.example.com",
				InsecureSkipVerify: true,
			}
			uConn, err := newHTTP1UTLSConn(c1, uConfig, helloID, prof)
			if err != nil {
				_ = c1.Close()
				_ = c2.Close()
				t.Fatalf("newHTTP1UTLSConn(%v, %v): %v", helloID, prof, err)
			}
			if err := uConn.BuildHandshakeState(); err != nil {
				_ = c1.Close()
				_ = c2.Close()
				t.Fatalf("BuildHandshakeState(%v, %v): %v", helloID, prof, err)
			}
			hasHTTP1 := false
			sniIdx, padIdx := -1, -1
			for idx, ext := range uConn.Extensions {
				switch e := ext.(type) {
				case *utls.ALPNExtension:
					if len(e.AlpnProtocols) == 1 && e.AlpnProtocols[0] == "http/1.1" {
						hasHTTP1 = true
					}
				case *utls.SupportedCurvesExtension:
					for _, curve := range e.Curves {
						if curve != utls.X25519 && curve != utls.CurveP256 && curve != utls.CurveP384 && curve != utls.CurveP521 {
							t.Fatalf("unexpected curve %v preserved after PQ strip", curve)
						}
					}
				case *utls.SNIExtension:
					sniIdx = idx
				case *utls.UtlsPaddingExtension:
					padIdx = idx
				}
			}
			if !hasHTTP1 {
				t.Fatalf("missing http/1.1 ALPN for %v / %v", helloID, prof)
			}
			if prof == tlsSplitPreSNIPadding && (padIdx < 0 || sniIdx < 0 || padIdx > sniIdx) {
				t.Fatalf("expected Pre-SNI padding before SNI for %v (pad=%d sni=%d)", helloID, padIdx, sniIdx)
			}
			_ = c1.Close()
			_ = c2.Close()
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

func TestBackgroundDialMarker(t *testing.T) {
	if isBackgroundDial(context.Background()) {
		t.Fatal("plain context must not be marked as a background dial")
	}
	if !isBackgroundDial(withBackgroundDial(context.Background())) {
		t.Fatal("withBackgroundDial must mark the context")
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

func TestAndroidCACertPaths_Included(t *testing.T) {
	// Verify getSystemRootCAs() initializes cert pool without panicking
	pool := getSystemRootCAs()
	if pool == nil {
		t.Fatal("getSystemRootCAs returned nil pool")
	}
}

func TestCFTestProbe_InvalidTarget(t *testing.T) {
	resetDoHOutage()
	t.Cleanup(func() {
		dohCache.Delete("kws2.test.invalid.nonexistent.domain")
		dohCache.Delete("test.invalid.nonexistent.domain")
		resetDoHOutage()
	})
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
	resetDoHOutage()
	t.Cleanup(resetDoHOutage)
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
	dupDir := t.TempDir()
	pemData := fmt.Sprintf("-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n", base64.StdEncoding.EncodeToString(der))
	if err := os.WriteFile(filepath.Join(dir, "custom-ca.pem"), []byte(pemData), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dupDir, "custom-ca-apex.pem"), []byte(pemData), 0600); err != nil {
		t.Fatal(err)
	}

	pool, added := buildRootCertPool([]string{filepath.Join(dir, "missing"), dir, dupDir})
	if added != 1 {
		t.Fatalf("buildRootCertPool added = %d (with duplicate PEM copy), want 1", added)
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

func TestCFTestProbe_WorkerSubstringHostNotMisclassified(t *testing.T) {
	resetDoHOutage()
	t.Cleanup(func() {
		dohCache.Delete("kws2.worker-news.invalid")
		dohCache.Delete("worker-news.invalid")
		resetDoHOutage()
	})
	res, err := runCFTestProbe("worker-news.invalid")
	if err != nil {
		t.Fatalf("runCFTestProbe returned error: %v", err)
	}
	host, _ := res["host"].(string)
	if host != "kws2.worker-news.invalid" {
		t.Fatalf("expected fronting prefix kws2.worker-news.invalid, got %q (misclassified as worker?)", host)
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

func TestTLSHandshakeForHost_ZoneSNIFlagAndFallback(t *testing.T) {
	oldDir := getBaseDir()
	tmp := t.TempDir()
	setBaseDir(tmp)
	invalidateCfgFileCache("zone_sni")
	apexSNIUnsupported.clear()
	defer func() {
		apexSNIUnsupported.clear()
		invalidateCfgFileCache("zone_sni")
		closeTestLogAndRestoreDir(oldDir)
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
		closeTestLogAndRestoreDir(oldDir)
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
				closeTestLogAndRestoreDir(oldDir)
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

func TestExtractWinningCFHost_ShortCustomDomain(t *testing.T) {
	cases := []struct {
		route string
		want  string
	}{
		{"cf-domain (kws2.x.co)", "kws2.x.co"},
		{"cf-preferred (kws2-1.pclead.co.uk)", "kws2-1.pclead.co.uk"},
		{"cf-worker (edge.example.workers.dev)", "edge.example.workers.dev"},
		{"cf-domain ()", ""},
		{"cf-domain missing-parens", ""},
		{"direct (149.154.167.50:443)", ""},
	}
	for _, tc := range cases {
		if got := extractWinningCFHost(tc.route); got != tc.want {
			t.Errorf("extractWinningCFHost(%q) = %q, want %q", tc.route, got, tc.want)
		}
	}
	if base, ok := stripKWSSubdomain("kws2.x.co"); !ok || base != "x.co" {
		t.Errorf("stripKWSSubdomain(kws2.x.co) = (%q, %t), want (\"x.co\", true)", base, ok)
	}
	if got := frontApexSNI("kws2-1.x.co"); got != "x.co" {
		t.Errorf("frontApexSNI(kws2-1.x.co) = %q, want \"x.co\"", got)
	}
}

func TestCFDialSem_MediaQuotaPreservesChatSlots(t *testing.T) {
	var releases []func()
	defer func() {
		for i := len(releases) - 1; i >= 0; i-- {
			releases[i]()
		}
	}()

	// Saturate background dial quota (2 slots) and media dial quota (4 slots).
	for i := 0; i < maxBackgroundCFDials; i++ {
		rel, err := acquireCFDialSlotForScope(withBackgroundDial(context.Background()), false)
		if err != nil {
			t.Fatalf("bg acquire #%d failed: %v", i, err)
		}
		releases = append(releases, rel)
	}
	for i := 0; i < maxMediaCFDials; i++ {
		rel, err := acquireCFDialSlotForScope(context.Background(), true)
		if err != nil {
			t.Fatalf("media acquire #%d failed: %v", i, err)
		}
		releases = append(releases, rel)
	}

	// Next foreground media dial must respect its tight deadline while quota is full.
	mCtx, mCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer mCancel()
	if rel, err := acquireCFDialSlotForScope(mCtx, true); !errors.Is(err, context.DeadlineExceeded) {
		if rel != nil {
			rel()
		}
		t.Fatalf("5th media slot acquire = %v, want context.DeadlineExceeded", err)
	}

	// Remaining slots (maxConcurrentCFDials - maxBackgroundCFDials - maxMediaCFDials = 2)
	// must stay immediately available for foreground chat traffic.
	freeChatSlots := maxConcurrentCFDials - maxBackgroundCFDials - maxMediaCFDials
	for i := 0; i < freeChatSlots; i++ {
		cCtx, cCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		rel, err := acquireCFDialSlotForScope(cCtx, false)
		cCancel()
		if err != nil {
			t.Fatalf("chat slot #%d must succeed under full media/background load: %v", i, err)
		}
		releases = append(releases, rel)
	}
}

func TestSingleflightGroup_RecoversPanicAndCleansUp(t *testing.T) {
	var g singleflightGroup[string]
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	got, err := g.Do(ctx, "panic-key", func(context.Context) (string, error) {
		panic("boom")
	})
	if err == nil || !strings.Contains(err.Error(), "panic") {
		t.Fatalf("expected panic error from singleflight Do, got val=%q err=%v", got, err)
	}

	g.mu.Lock()
	remaining := len(g.calls)
	g.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected g.calls to be cleaned after panic, still has %d entries", remaining)
	}

	got, err = g.Do(ctx, "panic-key", func(context.Context) (string, error) {
		return "recovered", nil
	})
	if err != nil || got != "recovered" {
		t.Fatalf("subsequent Do after panic failed: val=%q err=%v", got, err)
	}
}
