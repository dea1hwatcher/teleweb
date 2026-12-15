//go:build pprof

package main

import (
	"errors"
	"net/http"
	_ "net/http/pprof"
	"os"
	"time"
)

// maybeStartPprof serves net/http/pprof on TELEWEB_PPROF, e.g.
// TELEWEB_PPROF=127.0.0.1:6060. Only compiled into binaries built with -tags pprof.
func maybeStartPprof() {
	addr := loopbackPprofAddr(os.Getenv("TELEWEB_PPROF"))
	if addr == "" {
		if raw := os.Getenv("TELEWEB_PPROF"); raw != "" {
			logf("pprof: TELEWEB_PPROF=%q ignored: profiling only binds a loopback address", raw)
		}
		return
	}
	go func() {
		logf("pprof: listening on %s", addr)
		srv := &http.Server{
			Addr:              addr,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      120 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logf("pprof: server exited: %v", err)
		}
	}()
}
