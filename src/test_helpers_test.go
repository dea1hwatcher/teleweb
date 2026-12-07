package main

import (
	"time"

	utls "github.com/refraction-networking/utls"
)

// Test-only mutators and harness helpers kept out of production binaries.

func setDoHEndpoints(eps []string) {
	dohEndpointsMu.Lock()
	defer dohEndpointsMu.Unlock()
	dohEndpoints = make([]string, len(eps))
	copy(dohEndpoints, eps)
}

func detectStealthStatusWithDeps(base string, deps stealthProbeDeps) *StealthStatus {
	return resolveStealthStatus(base, probeStealthEnv(deps), deps.stat)
}

func (fc *failCache) size() int {
	fc.mu.RLock()
	defer fc.mu.RUnlock()
	return len(fc.m)
}

func setMediaStallTimeout(d time.Duration) {
	mediaStallTimeoutNs.Store(int64(d))
}

func setRelayStallTimeouts(close, due, gaveUp time.Duration) {
	relayStallCloseNs.Store(int64(close))
	relayAnswerDueNs.Store(int64(due))
	relayGaveUpWithinNs.Store(int64(gaveUp))
}

func setFrontChatResponseTimeout(d time.Duration) {
	frontChatResponseDelayNs.Store(int64(d))
}

func setFailedRouteCloseDelay(d time.Duration) {
	failedRouteCloseDelayNs.Store(int64(d))
}

func setSilentClientAbortMinAge(d time.Duration) {
	silentClientAbortMinAgeNs.Store(int64(d))
}

func prepareUTLSForHTTP1(conn *utls.UConn) error {
	return prepareUTLSForHTTP1WithProfile(conn, tlsSplitNone)
}
