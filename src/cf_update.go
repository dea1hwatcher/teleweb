package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

var (
	dynamicCFMu      sync.RWMutex
	dynamicCFDomains []string
)

const (
	primaryCFDomainsURL  = "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt"
	fallbackCFDomainsURL = "https://raw.githubusercontent.com/spatiumstas/tg-ws-proxy-go/main-go/.github/cfproxy-domains.txt"
	mirrorCFDomainsURL   = "https://raw.githubusercontent.com/nikitos4683/nzapret/nztg/.github/cfproxy-domains.txt"
)

// decodeCFProxyDomain applies the Caesar-cipher de-obfuscation used by tg-ws-proxy:
// the base letters before .com are shifted backwards by the length of the base,
// and the .com TLD is converted to .co.uk.
func decodeCFProxyDomain(raw string) string {
	s := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
	if !strings.HasSuffix(s, ".com") {
		return s
	}

	base := strings.TrimSuffix(s, ".com")
	letters := 0
	for _, ch := range base {
		if ch >= 'a' && ch <= 'z' {
			letters++
		}
	}

	decoded := make([]byte, 0, len(base)+len(".co.uk"))
	for i := 0; i < len(base); i++ {
		ch := base[i]
		if ch >= 'a' && ch <= 'z' {
			shift := int(ch-'a') - letters
			shift = ((shift % 26) + 26) % 26
			decoded = append(decoded, byte('a'+shift))
			continue
		}
		decoded = append(decoded, ch)
	}
	return string(decoded) + ".co.uk"
}

func loadRemoteCFDomainsCache() {
	b, err := os.ReadFile(path("cf-domains.remote"))
	if err != nil {
		return
	}
	var domains []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		d := strings.ToLower(strings.TrimSpace(line))
		if d == "" || strings.HasPrefix(d, "#") || !domainPattern.MatchString(d) || d == "web.telegram.org" || strings.HasSuffix(d, ".web.telegram.org") || seen[d] {
			continue
		}
		seen[d] = true
		domains = append(domains, d)
	}
	if len(domains) >= 3 {
		dynamicCFMu.Lock()
		dynamicCFDomains = domains
		dynamicCFMu.Unlock()
		invalidateCfgFileCache("cf-domains")
		logf("cf-domains: loaded cached pool from cf-domains.remote (%d domains)", len(domains))
	}
}

func saveRemoteCFDomainsCache(domains []string) {
	if len(domains) < 3 {
		return
	}
	ensureDir()
	content := strings.Join(domains, "\n") + "\n"
	tmp := path("cf-domains.remote.tmp")
	if err := os.WriteFile(tmp, []byte(content), 0600); err != nil {
		return
	}
	if err := os.Rename(tmp, path("cf-domains.remote")); err != nil {
		_ = os.Remove(tmp)
	}
}

func fetchCFDomainsFromURL(ctx context.Context, client *http.Client, targetURL string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "TG-Open/2.1")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return nil, err
	}

	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		domain := decodeCFProxyDomain(line)
		if domain == "" || !domainPattern.MatchString(domain) || domain == "web.telegram.org" || strings.HasSuffix(domain, ".web.telegram.org") || seen[domain] {
			continue
		}
		seen[domain] = true
		out = append(out, domain)
	}
	if len(out) < 3 {
		return nil, fmt.Errorf("received too few valid domains (%d)", len(out))
	}
	return out, nil
}

func refreshCFDomains(ctx context.Context) error {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if conn, used, err := dialViaOutboundProxy(ctx, network, addr, 5*time.Second); used {
				return conn, err
			}
			d := net.Dialer{Resolver: systemDNSResolver(), Timeout: 5 * time.Second}
			return d.DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{
			RootCAs:          getSystemRootCAs(),
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
			// GitHub raw endpoints use their real hostname: verify certificates.
		},
		IdleConnTimeout: 90 * time.Second,
	}
	// Close idle keep-alive sockets eagerly: this client is created fresh on
	// every hourly refresh and an untimed Transport would otherwise hold FDs
	// until the garbage collector runs its finalizers.
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 12 * time.Second}
	domains, err := fetchCFDomainsFromURL(ctx, client, primaryCFDomainsURL)
	if err != nil {
		domains, err = fetchCFDomainsFromURL(ctx, client, fallbackCFDomainsURL)
	}
	if err != nil {
		domains, err = fetchCFDomainsFromURL(ctx, client, mirrorCFDomainsURL)
	}
	if err != nil {
		return err
	}

	dynamicCFMu.Lock()
	dynamicCFDomains = domains
	dynamicCFMu.Unlock()
	invalidateCfgFileCache("cf-domains")
	saveRemoteCFDomainsCache(domains)
	logf("cf-domains: successfully updated Cloudflare domains pool from network (%d domains)", len(domains))
	return nil
}

func startCFDomainsUpdater(ctx context.Context) {
	loadRemoteCFDomainsCache()
	go runCFDomainsUpdater(ctx, refreshCFDomains, 15*time.Second, 15*time.Second, 1*time.Hour, 1*time.Hour)
}

func runCFDomainsUpdater(ctx context.Context, refreshFn func(context.Context) error, initialDelay, initialRetryDelay, maxRetryDuration, steadyInterval time.Duration) {
	// Initial fetch shortly after boot, once network is likely up.
	if !sleepWithContext(ctx, initialDelay) {
		return
	}

	err := refreshFn(ctx)
	if err == nil {
		runSteadyCFDomainsLoop(ctx, refreshFn, steadyInterval)
		return
	}

	logf("cf-domains: initial update failed: %v; starting early-boot retry backoff...", err)

	// Exponential backoff retry loop (handles early boot before mobile/Wi-Fi uplink is ready)
	retryDelay := initialRetryDelay
	maxDelay := 5 * time.Minute
	if initialRetryDelay < time.Second {
		maxDelay = 100 * time.Millisecond
	}
	deadline := time.Now().Add(maxRetryDuration)

	for {
		if !sleepWithContext(ctx, retryDelay) {
			return
		}

		if err := refreshFn(ctx); err == nil {
			logf("cf-domains: early-boot retry succeeded; switching to steady refresh schedule")
			break
		}

		if time.Now().After(deadline) {
			logf("cf-domains: early-boot retry window expired; falling back to local pool until scheduled refresh")
			break
		}

		retryDelay *= 2
		if retryDelay > maxDelay {
			retryDelay = maxDelay
		}
	}

	runSteadyCFDomainsLoop(ctx, refreshFn, steadyInterval)
}

func runSteadyCFDomainsLoop(ctx context.Context, refreshFn func(context.Context) error, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := refreshFn(ctx); err != nil {
				logf("cf-domains: scheduled update failed: %v", err)
			}
		}
	}
}

func getDynamicCFDomains() []string {
	dynamicCFMu.RLock()
	defer dynamicCFMu.RUnlock()
	if len(dynamicCFDomains) == 0 {
		return nil
	}
	return append([]string(nil), dynamicCFDomains...)
}
