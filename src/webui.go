package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

// cmdWebUI serves the bundled WebUI over loopback and bridges its API calls to
// the tgws binary, replacing the KernelSU ksu.exec transport on desktop.
func cmdWebUI(addr string) {
	if addr == "" {
		addr = "127.0.0.1:17842"
	}
	if !loopbackName(addr) {
		fmt.Fprintf(os.Stderr, "webui: refusing non-loopback bind address %q\n", addr)
		os.Exit(1)
	}
	root := findWebroot()
	var static http.Handler
	source := root
	if root != "" {
		static = http.FileServer(http.Dir(root))
	} else {
		fmt.Fprintln(os.Stderr, "webui: webroot/index.html not found (set TELEWEB_WEBROOT)")
		os.Exit(1)
	}
	logf("WebUI listening on http://%s (root: %s)", addr, source)
	fmt.Printf("TeleWEB WebUI: http://%s\n", addr)
	srv := &http.Server{
		Addr:              addr,
		Handler:           newWebUIHandler(static),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func newWebUIHandler(static http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !apiRequestAllowed(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		payload, err := apiPayload(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		out, err := executeAPIJSON(payload)
		w.Header().Set("Content-Type", "application/json")
		if err != nil && len(out) == 0 {
			errJSON, _ := json.Marshal(map[string]any{"ok": false, "error": err.Error()})
			_, _ = w.Write(errJSON)
			return
		}
		_, _ = w.Write(out)
	})
	mux.Handle("/", static)
	return mux
}

// apiRequestAllowed rejects cross-site and DNS-rebinding calls to the API.
// Browsers mark cross-origin requests with Origin / Sec-Fetch-Site, so a page
// on another site cannot toggle the transport; the Host allowlist defeats DNS
// rebinding, where the attacker's domain resolves to loopback but the request
// still carries the attacker's host name.
func apiRequestAllowed(r *http.Request) bool {
	if !loopbackName(r.Host) {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !loopbackName(u.Host) {
			return false
		}
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
		return true
	}
	return false
}

func loopbackName(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	return isLoopbackHost(host)
}

// apiPayload accepts both a raw JSON body (curl, scripts) and the base64 form
// the bundled WebUI forwards from its CLI bridge command.
func apiPayload(body []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, errors.New("empty payload")
	}
	if trimmed[0] == '{' {
		return trimmed, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(string(trimmed))
	if err != nil {
		return nil, fmt.Errorf("payload must be JSON or base64-encoded JSON: %w", err)
	}
	return decoded, nil
}

func findWebroot() string {
	candidates := []string{os.Getenv("TELEWEB_WEBROOT")}
	if mod := os.Getenv("TELEWEB_MOD"); mod != "" {
		candidates = append(candidates, filepath.Join(mod, "webroot"))
	}
	if self, err := os.Executable(); err == nil {
		dir := filepath.Dir(self)
		candidates = append(candidates,
			filepath.Join(dir, "webroot"),
			filepath.Join(dir, "..", "share", "teleweb", "webroot"),
		)
	}
	if wd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(wd, "webroot"))
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if st, err := os.Stat(filepath.Join(c, "index.html")); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}
