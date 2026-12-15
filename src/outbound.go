package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/proxy"
)

var (
	outboundSigMu   sync.Mutex
	outboundSigInit bool
	lastOutboundSig string
)

func noteOutboundProxyConfig(proxyURL, noProxy string) {
	sig := proxyURL + "\x00" + noProxy
	outboundSigMu.Lock()
	if !outboundSigInit {
		outboundSigInit = true
		lastOutboundSig = sig
		outboundSigMu.Unlock()
		return
	}
	changed := sig != lastOutboundSig
	if changed {
		lastOutboundSig = sig
	}
	outboundSigMu.Unlock()
	if changed {
		bumpNetworkEpoch()
		resetDoHIdleConnections()
		resetH2IdleConnections()
		if globalWsPool != nil {
			globalWsPool.drainAll()
			globalWsPool.ResetAllBackoffs()
		}
	}
}

// shouldBypassOutboundProxy evaluates destination address against loopback
// and standard NO_PROXY comma-separated patterns (IP, CIDR, suffix, wildcard).
func shouldBypassOutboundProxy(target string, noProxy string) bool {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		host = target
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	if isLoopbackHost(host) {
		return true
	}
	if noProxy == "" {
		return false
	}
	for _, rawRule := range strings.Split(noProxy, ",") {
		rule := strings.TrimSpace(strings.ToLower(rawRule))
		if rule == "" {
			continue
		}
		if rule == "*" {
			return true
		}
		// CIDR match (e.g. 192.168.0.0/16 or 10.0.0.0/8)
		if _, ipNet, err := net.ParseCIDR(rule); err == nil {
			if ip := net.ParseIP(host); ip != nil && ipNet.Contains(ip) {
				return true
			}
			continue
		}
		// Exact IP or host match
		if rule == host {
			return true
		}
		// Domain suffix match (*.example.com or .example.com or example.com)
		suffix := rule
		if strings.HasPrefix(suffix, "*.") {
			suffix = suffix[1:]
		} else if !strings.HasPrefix(suffix, ".") {
			suffix = "." + suffix
		}
		if strings.HasSuffix(host, suffix) || host == strings.TrimPrefix(suffix, ".") {
			return true
		}
	}
	return false
}

// readOutboundProxyConfig reads configured outbound proxy from path("outbound_proxy")
// or falls back to standard ALL_PROXY, HTTPS_PROXY, HTTP_PROXY environment variables.
func readOutboundProxyConfig() (proxyURL string, noProxy string) {
	defer func() {
		noteOutboundProxyConfig(proxyURL, noProxy)
	}()
	type fileProxyCfg struct {
		present bool
		url     string
		noProxy string
	}
	fileCfg := cachedFileRead("outbound_proxy", func() any {
		b, err := os.ReadFile(path("outbound_proxy"))
		if err != nil {
			return fileProxyCfg{}
		}
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		if len(lines) == 0 {
			return fileProxyCfg{}
		}
		u := strings.TrimSpace(lines[0])
		if u == "direct" || u == "none" || u == "off" || u == "" {
			return fileProxyCfg{present: true}
		}
		np := ""
		if len(lines) > 1 {
			np = strings.TrimSpace(lines[1])
		}
		return fileProxyCfg{present: true, url: u, noProxy: np}
	}).(fileProxyCfg)
	if fileCfg.present {
		if fileCfg.url == "" {
			return "", ""
		}
		np := fileCfg.noProxy
		if np == "" {
			np = os.Getenv("NO_PROXY")
			if np == "" {
				np = os.Getenv("no_proxy")
			}
		}
		return fileCfg.url, np
	}

	for _, envKey := range []string{"ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
			if v == "direct" || v == "none" || v == "off" {
				return "", ""
			}
			np := os.Getenv("NO_PROXY")
			if np == "" {
				np = os.Getenv("no_proxy")
			}
			return v, np
		}
	}
	return "", ""
}

type bufConn struct {
	net.Conn
	r io.Reader
}

func (b *bufConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func (b *bufConn) SetNoDelay(noDelay bool) error {
	if tc, ok := b.Conn.(interface{ SetNoDelay(bool) error }); ok {
		return tc.SetNoDelay(noDelay)
	}
	return nil
}

func (b *bufConn) SetReadBuffer(bytes int) error {
	if tc, ok := b.Conn.(interface{ SetReadBuffer(int) error }); ok {
		return tc.SetReadBuffer(bytes)
	}
	return nil
}

func (b *bufConn) SetWriteBuffer(bytes int) error {
	if tc, ok := b.Conn.(interface{ SetWriteBuffer(int) error }); ok {
		return tc.SetWriteBuffer(bytes)
	}
	return nil
}

func (b *bufConn) SetKeepAlive(keepalive bool) error {
	if tc, ok := b.Conn.(interface{ SetKeepAlive(bool) error }); ok {
		return tc.SetKeepAlive(keepalive)
	}
	return nil
}

func (b *bufConn) SetKeepAlivePeriod(d time.Duration) error {
	if tc, ok := b.Conn.(interface{ SetKeepAlivePeriod(time.Duration) error }); ok {
		return tc.SetKeepAlivePeriod(d)
	}
	return nil
}

// dialHTTPConnect establishes a TCP tunnel through an upstream HTTP proxy via HTTP CONNECT.
func dialHTTPConnect(ctx context.Context, proxyAddr, targetAddr, user, pass string, forward net.Dialer) (net.Conn, error) {
	conn, err := forward.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("http proxy dial failed: %w", err)
	}

	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(10 * time.Second)
	}
	_ = conn.SetDeadline(deadline)
	cancelDone := make(chan struct{})
	stopCancel := context.AfterFunc(ctx, func() {
		defer close(cancelDone)
		_ = conn.SetDeadline(time.Now())
	})
	clearCancel := func() {
		if !stopCancel() {
			<-cancelDone
		}
	}

	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetAddr, targetAddr)
	if user != "" || pass != "" {
		auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		req += fmt.Sprintf("Proxy-Authorization: Basic %s\r\n", auth)
	}
	req += "User-Agent: TeleWEB/2.1\r\n\r\n"

	if _, err := io.WriteString(conn, req); err != nil {
		clearCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("http proxy write failed: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		clearCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("http proxy response failed: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		clearCancel()
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("http proxy rejected CONNECT: status %d %s", resp.StatusCode, resp.Status)
	}
	_ = resp.Body.Close()

	clearCancel()
	_ = conn.SetDeadline(time.Time{})

	if br.Buffered() > 0 {
		return &bufConn{Conn: conn, r: io.MultiReader(br, conn)}, nil
	}
	return conn, nil
}

// normalizeProxyHostPort appends the scheme's default port when host lacks one,
// handling bare bracketed IPv6 literals such as "[::1]" cleanly.
func normalizeProxyHostPort(host, scheme string) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	port := "1080"
	if strings.EqualFold(scheme, "http") {
		port = "8080"
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), port)
}

// dialViaOutboundProxy checks whether an outbound proxy is configured and applicable,
// returning (conn, used, err). If used is false, the caller should perform standard direct dial.
func dialViaOutboundProxy(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, bool, error) {
	proxyRaw, noProxy := readOutboundProxyConfig()
	if proxyRaw == "" || shouldBypassOutboundProxy(addr, noProxy) {
		return nil, false, nil
	}

	u, err := url.Parse(proxyRaw)
	if err != nil {
		return nil, true, fmt.Errorf("invalid outbound proxy URL %q: %w", proxyRaw, err)
	}

	forwardDialer := net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			return setDialSockOpts(c)
		},
	}

	proxyHostPort := normalizeProxyHostPort(u.Host, u.Scheme)

	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}

	switch strings.ToLower(u.Scheme) {
	case "socks5", "socks5h":
		var auth *proxy.Auth
		if user != "" || pass != "" {
			auth = &proxy.Auth{User: user, Password: pass}
		}
		s5Dialer, err := proxy.SOCKS5("tcp", proxyHostPort, auth, &forwardDialer)
		if err != nil {
			return nil, true, fmt.Errorf("socks5 proxy init failed: %w", err)
		}
		if ctxDialer, ok := s5Dialer.(proxy.ContextDialer); ok {
			conn, err := ctxDialer.DialContext(ctx, network, addr)
			if err == nil && conn != nil {
				clearDialLinger(conn)
			}
			return conn, true, err
		}
		return nil, true, errors.New("socks5 dialer does not support context dialing")

	case "http":
		conn, err := dialHTTPConnect(ctx, proxyHostPort, addr, user, pass, forwardDialer)
		if err == nil && conn != nil {
			clearDialLinger(conn)
		}
		return conn, true, err

	default:
		return nil, true, fmt.Errorf("unsupported outbound proxy scheme: %q", u.Scheme)
	}
}
