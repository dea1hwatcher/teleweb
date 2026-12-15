package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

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

func TestDoH_ParsingAndCache(t *testing.T) {
	resetDoHOutage()
	oldBase := getBaseDir()
	tmpDir := t.TempDir()
	setBaseDir(tmpDir)
	invalidateCfgFileCache("doh_enabled")
	dohCache.Delete("kws2.test.invalid")
	t.Cleanup(func() {
		dohCache.Delete("kws2.test.invalid")
		invalidateCfgFileCache("doh_enabled")
		closeTestLogAndRestoreDir(oldBase)
		resetDoHOutage()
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
	invalidateCfgFileCache("doh_enabled")
	t.Cleanup(func() {
		invalidateCfgFileCache("doh_enabled")
		closeTestLogAndRestoreDir(oldBase)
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

func TestResolveDoHRace_RejectsBogonAndPicksPublic(t *testing.T) {
	oldBase := getBaseDir()
	tmpDir := t.TempDir()
	setBaseDir(tmpDir)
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
		for _, addr := range cfAnycastFallbackAddrs {
			if !isUsablePublicIPv4(addr) {
				t.Fatalf("cfAnycastFallbackAddrs contains non-usable IPv4: %s", addr)
			}
		}
		wantReserve := map[string]bool{
			"8.6.112.6": false,
			"8.47.69.6": false,
		}
		for _, addr := range cfAnycastFallbackAddrs {
			if _, ok := wantReserve[addr.String()]; ok {
				wantReserve[addr.String()] = true
			}
		}
		for ip, found := range wantReserve {
			if !found {
				t.Fatalf("reserve Cloudflare anycast IP %s missing from cfAnycastFallbackAddrs", ip)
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

func TestResolveDoHRace_OutageMarksCooldownAndShortCircuits(t *testing.T) {
	origBase := getBaseDir()
	setBaseDir(t.TempDir())
	t.Cleanup(func() { setBaseDir(origBase) })

	clearDoHCache()
	t.Cleanup(clearDoHCache)
	_ = writeDoHEnabled(true)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	hits := make(chan struct{}, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			hits <- struct{}{}
			_, _ = c.Write([]byte("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			_ = c.Close()
		}
	}()

	dohEndpointsMu.Lock()
	origEndpoints := append([]string(nil), dohEndpoints...)
	dohEndpoints = []string{"http://" + ln.Addr().String() + "/dns-query"}
	dohEndpointsMu.Unlock()
	t.Cleanup(func() {
		dohEndpointsMu.Lock()
		dohEndpoints = origEndpoints
		dohEndpointsMu.Unlock()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := resolveDoHRace(ctx, "kws2.outage.invalid"); err == nil {
		t.Fatal("expected resolveDoHRace failure when endpoint returns HTTP 503")
	}
	if !isDoHInCooldown() {
		t.Fatal("expected failed resolveDoHRace to enter DoH outage cooldown")
	}
	for len(hits) > 0 {
		<-hits
	}

	if _, err := resolveDoHRace(ctx, "kws2.outage.invalid"); err != errDoHOutageCooldown {
		t.Fatalf("expected second resolveDoHRace during cooldown to return errDoHOutageCooldown, got %v", err)
	}
	if len(hits) != 0 {
		t.Fatalf("cooldown must suppress network probes, got %d requests", len(hits))
	}
}

func TestDialDoHConn_RespectsTightDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	start := time.Now()
	c, err := dialDoHConn(ctx, "tcp", addr)
	if c != nil {
		_ = c.Close()
		t.Fatal("expected error dialing closed port")
	}
	if err == nil {
		t.Fatal("expected error from dialDoHConn")
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("dialDoHConn exceeded ctx deadline bound: took %v", time.Since(start))
	}
}

func TestResolveDoHRace_DiscardsStaleEpochOnWake(t *testing.T) {
	saved := map[any]any{}
	dohCache.Range(func(k, v any) bool {
		saved[k] = v
		dohCache.Delete(k)
		return true
	})
	resetDoHOutage()
	origPool := globalWsPool
	globalWsPool = nil
	defer func() {
		globalWsPool = origPool
		resetDoHOutage()
		dohCache.Range(func(k, _ any) bool { dohCache.Delete(k); return true })
		for k, v := range saved {
			dohCache.Store(k, v)
		}
	}()

	var returnError bool
	var mu sync.Mutex
	var reqArrived chan struct{}
	var releaseResp chan struct{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		arrived := reqArrived
		rel := releaseResp
		fail := returnError
		mu.Unlock()
		close(arrived)
		<-rel

		if fail {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var b dnsmessage.Builder
		wire := buildTestWireAnswer(t, "stale-epoch.test.invalid", [4]byte{1, 2, 3, 4}, &b)
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(wire)
	}))
	defer srv.Close()

	dohEndpointsMu.Lock()
	origEndpoints := append([]string(nil), dohEndpoints...)
	dohEndpoints = []string{srv.URL + "/dns-query"}
	dohEndpointsMu.Unlock()
	defer func() {
		dohEndpointsMu.Lock()
		dohEndpoints = origEndpoints
		dohEndpointsMu.Unlock()
	}()

	// 1. In-flight DoH answer completing after wake must not populate dohCache.
	mu.Lock()
	returnError = false
	reqArrived = make(chan struct{})
	releaseResp = make(chan struct{})
	mu.Unlock()

	type resPair struct {
		ips []netip.Addr
		err error
	}
	resCh := make(chan resPair, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		ips, err := resolveDoHRace(ctx, "stale-epoch.test.invalid")
		resCh <- resPair{ips: ips, err: err}
	}()

	<-reqArrived
	resetTransientStateOnWake("test-doh-success-wake")
	close(releaseResp)

	got := <-resCh
	if !errors.Is(got.err, errNetworkEpochChanged) || len(got.ips) != 0 {
		t.Fatalf("resolveDoHRace after wake = (%v, %v), want errNetworkEpochChanged", got.ips, got.err)
	}
	if _, cached := dohCache.Load("stale-epoch.test.invalid"); cached {
		t.Fatal("stale-epoch DoH response must not populate dohCache")
	}

	// 2. In-flight 503 failure completing after wake must not trigger DoH outage cooldown.
	mu.Lock()
	returnError = true
	reqArrived = make(chan struct{})
	releaseResp = make(chan struct{})
	mu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		ips, err := resolveDoHRace(ctx, "stale-epoch-err.test.invalid")
		resCh <- resPair{ips: ips, err: err}
	}()

	<-reqArrived
	resetTransientStateOnWake("test-doh-failure-wake")
	close(releaseResp)

	gotErr := <-resCh
	if !errors.Is(gotErr.err, errNetworkEpochChanged) {
		t.Fatalf("failed DoH after wake = %v, want errNetworkEpochChanged", gotErr.err)
	}
	if isDoHInCooldown() {
		t.Fatal("pre-wake DoH 503 must not mark DoH outage cooldown in new epoch")
	}
}

func buildTestWireAnswer(t *testing.T, host string, ip [4]byte, _ *dnsmessage.Builder) []byte {
	t.Helper()
	name := dnsmessage.MustNewName(host + ".")
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0, Response: true, RCode: dnsmessage.RCodeSuccess})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	if err := b.StartAnswers(); err != nil {
		t.Fatal(err)
	}
	if err := b.AResource(
		dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 120},
		dnsmessage.AResource{A: ip},
	); err != nil {
		t.Fatal(err)
	}
	wire, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestResolveDoHRace_SingleflightDeduplicatesConcurrentRequests(t *testing.T) {
	oldBase := getBaseDir()
	setBaseDir(t.TempDir())
	invalidateCfgFileCache("doh_enabled")
	oldEndpoints := getDoHEndpoints()
	t.Cleanup(func() {
		setDoHEndpoints(oldEndpoints)
		dohCache.Delete("sf-dedup.test.invalid")
		resetDoHOutage()
		invalidateCfgFileCache("doh_enabled")
		setBaseDir(oldBase)
	})
	_ = writeDoHEnabled(true)
	resetDoHOutage()
	dohCache.Delete("sf-dedup.test.invalid")

	var hits atomic.Int32
	gate := make(chan struct{})
	started := make(chan struct{}, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		started <- struct{}{}
		<-gate
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildTestWireAnswer(t, "sf-dedup.test.invalid", [4]byte{104, 21, 55, 66}, nil))
	}))
	defer srv.Close()
	setDoHEndpoints([]string{srv.URL})

	const callers = 6
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			ips, err := resolveDoHRace(ctx, "sf-dedup.test.invalid")
			if err != nil {
				errs <- err
				return
			}
			if len(ips) != 1 || ips[0].String() != "104.21.55.66" {
				errs <- fmt.Errorf("unexpected ips %v", ips)
			}
		}()
	}

	<-started
	time.Sleep(30 * time.Millisecond)
	close(gate)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent caller error: %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected 1 singleflight upstream DoH request across %d callers, got %d", callers, got)
	}
}
