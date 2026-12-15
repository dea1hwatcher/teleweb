package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type dohAnswer struct {
	Name string `json:"name"`
	Type int    `json:"type"` // 1 for A, 28 for AAAA
	TTL  int    `json:"TTL"`
	Data string `json:"data"`
}

type dohResponse struct {
	Status int         `json:"Status"`
	Answer []dohAnswer `json:"Answer"`
}

type dohCacheEntry struct {
	ips     []netip.Addr
	expires time.Time
}

var (
	dohCache      sync.Map // string -> dohCacheEntry
	dohHTTPClient *http.Client
	dohTransport  atomic.Pointer[http.Transport]
	dohClientOnce sync.Once
)

var (
	dohEndpointsMu sync.RWMutex
	dohEndpoints   = []string{
		"https://cloudflare-dns.com/dns-query",
		"https://dns.google/dns-query",
		"https://dns.quad9.net/dns-query",
		"https://dns.adguard-dns.com/dns-query",
	}
)

func getDoHEndpoints() []string {
	dohEndpointsMu.RLock()
	defer dohEndpointsMu.RUnlock()
	out := make([]string, len(dohEndpoints))
	copy(out, dohEndpoints)
	return out
}

var dohBootstrapIPs = map[string][]string{
	"cloudflare-dns.com":  {"1.1.1.1", "1.0.0.1"},
	"dns.google":          {"8.8.8.8", "8.8.4.4"},
	"dns.quad9.net":       {"9.9.9.9", "149.112.112.112"},
	"dns.adguard-dns.com": {"94.140.14.14", "94.140.15.15"},
}

func dialDoHConn(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, splitErr := net.SplitHostPort(addr)
	if splitErr != nil {
		host = addr
	}
	if conn, used, err := dialViaOutboundProxy(ctx, network, addr, 1500*time.Millisecond); used {
		if err != nil {
			return nil, err
		}
		setConnSockOpts(conn)
		return wrapStdTLSConn(conn, host), nil
	}
	// Primary dial takes 500ms and fallback bootstrap attempts share the
	// remaining bounded budget (< 1200ms total) so a silent DoH blackhole
	// finishes inside the 1500ms resolveHostIPv4 budget and triggers
	// markDoHOutage().
	dialDeadline := time.Now().Add(1100 * time.Millisecond)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(dialDeadline) {
		dialDeadline = ctxDeadline
	}
	dialCtx, dialCancel := context.WithDeadline(ctx, dialDeadline)
	defer dialCancel()
	d := net.Dialer{
		Resolver: systemDNSResolver(),
		Timeout:  500 * time.Millisecond,
		Control: func(network, address string, c syscall.RawConn) error {
			return setDialSockOpts(c)
		},
	}
	conn, err := d.DialContext(dialCtx, network, addr)
	if err == nil {
		clearDialLinger(conn)
		setConnSockOpts(conn)
		return wrapStdTLSConn(conn, host), nil
	}
	// System DNS failed to resolve or dial the endpoint: race bootstrap IPs in parallel.
	if splitErr == nil {
		if bootstrapIPs := dohBootstrapIPs[host]; len(bootstrapIPs) > 0 && dialCtx.Err() == nil {
			raceCtx, cancelRace := context.WithCancel(dialCtx)
			defer cancelRace()
			type bootRes struct {
				conn net.Conn
				err  error
			}
			resCh := make(chan bootRes, len(bootstrapIPs))
			for _, ip := range bootstrapIPs {
				target := net.JoinHostPort(ip, port)
				go func() {
					bd := net.Dialer{
						Timeout: 650 * time.Millisecond,
						Control: d.Control,
					}
					bConn, bErr := bd.DialContext(raceCtx, network, target)
					if bErr != nil {
						resCh <- bootRes{err: bErr}
						return
					}
					select {
					case resCh <- bootRes{conn: bConn}:
					default:
						_ = bConn.Close()
					}
				}()
			}
			for i := 0; i < len(bootstrapIPs); i++ {
				select {
				case r := <-resCh:
					if r.conn != nil {
						cancelRace()
						go func(rem int) {
							for j := 0; j < rem; j++ {
								if leftover := <-resCh; leftover.conn != nil {
									_ = leftover.conn.Close()
								}
							}
						}(len(bootstrapIPs) - i - 1)
						clearDialLinger(r.conn)
						setConnSockOpts(r.conn)
						return wrapStdTLSConn(r.conn, host), nil
					}
				case <-dialCtx.Done():
					return nil, dialCtx.Err()
				}
			}
		}
	}
	return nil, err
}

func getDoHClient() *http.Client {
	dohClientOnce.Do(func() {
		tr := &http.Transport{
			DialContext: dialDoHConn,
			TLSClientConfig: &tls.Config{
				RootCAs:          getSystemRootCAs(),
				CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
				// Certificate verification stays ON: DoH exists precisely to
				// defeat spoofing, and these endpoints involve no SNI games.
			},
			ForceAttemptHTTP2: true,
			DisableKeepAlives: false,
			MaxIdleConns:      16,
			IdleConnTimeout:   90 * time.Second,
		}
		dohTransport.Store(tr)
		dohHTTPClient = &http.Client{
			Transport: tr,
			Timeout:   2500 * time.Millisecond,
		}
	})
	return dohHTTPClient
}

func resetDoHIdleConnections() {
	if tr := dohTransport.Load(); tr != nil {
		tr.CloseIdleConnections()
	}
}

func clearDoHCache() {
	dohCache.Range(func(key, _ any) bool {
		dohCache.Delete(key)
		return true
	})
	resetDoHOutage()
}

func readDoHEnabled() bool         { return readFlag("doh_enabled", true) }
func writeDoHEnabled(v bool) error { return writeFlag("doh_enabled", v) }

func storeDoHCache(host string, entry dohCacheEntry) {
	dohCache.Store(host, entry)
	now := time.Now()
	type expItem struct {
		key string
		exp time.Time
	}
	var items []expItem
	dohCache.Range(func(key, val any) bool {
		e, ok := val.(dohCacheEntry)
		if !ok || now.After(e.expires) {
			dohCache.Delete(key)
			return true
		}
		if k, ok := key.(string); ok {
			items = append(items, expItem{key: k, exp: e.expires})
		}
		return true
	})
	for len(items) > 256 {
		oldestIdx := 0
		for i := 1; i < len(items); i++ {
			if items[i].exp.Before(items[oldestIdx].exp) {
				oldestIdx = i
			}
		}
		dohCache.Delete(items[oldestIdx].key)
		items[oldestIdx] = items[len(items)-1]
		items = items[:len(items)-1]
	}
}

var (
	dohOutageUntil atomic.Int64
	dohLastProbe   atomic.Int64
)

func resetDoHOutage() {
	dohOutageUntil.Store(0)
	dohLastProbe.Store(0)
}

const (
	dohOutageCooldownDuration = 30 * time.Second
	dohOutageProbeInterval    = 5 * time.Second
)

var errDoHOutageCooldown = errors.New("DoH is cooling down after total outage")

func isDoHInCooldown() bool {
	now := time.Now().UnixNano()
	until := dohOutageUntil.Load()
	if now >= until {
		return false
	}
	// Allow a single background probe every 5 seconds to test recovery
	last := dohLastProbe.Load()
	if now-last >= int64(dohOutageProbeInterval) {
		if dohLastProbe.CompareAndSwap(last, now) {
			return false // probe allowed
		}
	}
	return true
}

func markDoHOutage() {
	now := time.Now().UnixNano()
	dohOutageUntil.Store(now + int64(dohOutageCooldownDuration))
	dohLastProbe.Store(now)
}

func markDoHSuccess() {
	dohOutageUntil.Store(0)
}

func buildDoHWireQuery(host string) ([]byte, error) {
	qName := strings.TrimSuffix(host, ".") + "."
	name, err := dnsmessage.NewName(qName)
	if err != nil {
		return nil, err
	}
	b := dnsmessage.NewBuilder(make([]byte, 0, 64), dnsmessage.Header{
		ID:               0, // RFC 8484 §4.1 recommends ID=0 for HTTP caching
		RecursionDesired: true,
	})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{
		Name:  name,
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		return nil, err
	}
	return b.Finish()
}

func parseDoHWireResponse(body []byte) (ips []netip.Addr, minTTL int, err error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(body)
	if err != nil {
		return nil, 0, err
	}
	if hdr.RCode != dnsmessage.RCodeSuccess {
		return nil, 0, fmt.Errorf("dns rcode=%d", hdr.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, 0, err
	}
	minTTL = 300
	for {
		ah, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, 0, err
		}
		if ah.Type == dnsmessage.TypeA {
			res, err := p.AResource()
			if err != nil {
				return nil, 0, err
			}
			addr := netip.AddrFrom4(res.A)
			if !isUsablePublicIPv4(addr) {
				continue
			}
			ips = append(ips, addr)
			if ttl := int(ah.TTL); ttl > 0 && ttl < minTTL {
				minTTL = ttl
			}
		} else {
			if err := p.SkipAnswer(); err != nil {
				return nil, 0, err
			}
		}
	}
	if len(ips) == 0 {
		return nil, 0, errors.New("no A records")
	}
	return ips, minTTL, nil
}

func parseDoHJSONResponse(body []byte) (ips []netip.Addr, minTTL int, err error) {
	var dResp dohResponse
	if err := json.Unmarshal(body, &dResp); err != nil || dResp.Status != 0 {
		return nil, 0, errors.New("invalid DoH JSON response")
	}
	minTTL = 300
	for _, ans := range dResp.Answer {
		if ans.Type == 1 {
			if addr, err := netip.ParseAddr(strings.TrimSpace(ans.Data)); err == nil {
				addr = addr.Unmap()
				if isUsablePublicIPv4(addr) {
					ips = append(ips, addr)
					if ans.TTL > 0 && ans.TTL < minTTL {
						minTTL = ans.TTL
					}
				}
			}
		}
	}
	if len(ips) == 0 {
		return nil, 0, errors.New("no A records")
	}
	return ips, minTTL, nil
}

var dohFlight singleflightGroup[[]netip.Addr]

func resolveDoHRace(ctx context.Context, host string) ([]netip.Addr, error) {
	if !doHEnabledCached() {
		return nil, errors.New("DoH is disabled")
	}

	host = strings.TrimSpace(strings.ToLower(host))
	if host == "" {
		return nil, errors.New("empty host")
	}

	// 1. Check in-memory DoH cache before cooldown so valid cached entries still
	// serve requests while network DoH probes are cooling down.
	if val, ok := dohCache.Load(host); ok {
		entry := val.(dohCacheEntry)
		if time.Now().Before(entry.expires) && len(entry.ips) > 0 {
			return append([]netip.Addr(nil), entry.ips...), nil
		}
		dohCache.Delete(host)
	}

	if isDoHInCooldown() {
		return nil, errDoHOutageCooldown
	}

	epoch := currentNetworkEpoch()
	flightKey := fmt.Sprintf("%d:%s", epoch, host)
	return dohFlight.Do(ctx, flightKey, func(flightCtx context.Context) ([]netip.Addr, error) {
		if val, ok := dohCache.Load(host); ok {
			entry := val.(dohCacheEntry)
			if time.Now().Before(entry.expires) && len(entry.ips) > 0 {
				return append([]netip.Addr(nil), entry.ips...), nil
			}
		}
		return executeDoHRace(flightCtx, host, epoch)
	})
}

func executeDoHRace(ctx context.Context, host string, epoch uint64) ([]netip.Addr, error) {
	wireQuery, err := buildDoHWireQuery(host)
	if err != nil {
		return nil, err
	}

	// 2. Parallel race across RFC 8484 endpoints
	client := getDoHClient()
	type raceResult struct {
		ips []netip.Addr
		ttl int
	}

	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	endpoints := getDoHEndpoints()
	results := make(chan raceResult, len(endpoints))
	var wg sync.WaitGroup

	for _, ep := range endpoints {
		endpoint := ep
		wg.Add(1)
		go func() {
			defer wg.Done()

			req, err := http.NewRequestWithContext(raceCtx, http.MethodPost, endpoint, bytes.NewReader(wireQuery))
			if err != nil {
				return
			}
			req.Header.Set("Content-Type", "application/dns-message")
			req.Header.Set("Accept", "application/dns-message")
			req.Header.Set("User-Agent", "Mozilla/5.0")

			resp, err := client.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				return
			}

			body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
			if err != nil || len(body) == 0 {
				return
			}

			var ips []netip.Addr
			var minTTL int
			ct := strings.ToLower(resp.Header.Get("Content-Type"))
			if strings.Contains(ct, "json") || body[0] == '{' {
				ips, minTTL, err = parseDoHJSONResponse(body)
			} else {
				ips, minTTL, err = parseDoHWireResponse(body)
			}
			if err != nil || len(ips) == 0 {
				return
			}

			select {
			case results <- raceResult{ips: ips, ttl: minTTL}:
			default:
			}
		}()
	}

	// Wait in background and close channel when all done
	go func() {
		wg.Wait()
		close(results)
	}()

	select {
	case res, ok := <-results:
		if ok && len(res.ips) > 0 {
			if currentNetworkEpoch() != epoch {
				return nil, errNetworkEpochChanged
			}
			markDoHSuccess()
			ttlSec := res.ttl
			if ttlSec < 60 {
				ttlSec = 60
			}
			if ttlSec > 600 {
				ttlSec = 600
			}
			storeDoHCache(host, dohCacheEntry{
				ips:     res.ips,
				expires: time.Now().Add(time.Duration(ttlSec) * time.Second),
			})
			return append([]netip.Addr(nil), res.ips...), nil
		}
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	if currentNetworkEpoch() != epoch {
		return nil, errNetworkEpochChanged
	}
	markDoHOutage()
	return nil, fmt.Errorf("all DoH endpoints failed for %s", host)
}
