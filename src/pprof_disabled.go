//go:build !pprof

package main

import "os"

// maybeStartPprof is a no-op when built without -tags pprof so release binaries
// omit net/http/pprof and runtime/pprof overhead.
func maybeStartPprof() {
	if raw := os.Getenv("TELEWEB_PPROF"); raw != "" {
		logf("pprof: build omits net/http/pprof (rebuild with -tags pprof to enable)")
	}
}
