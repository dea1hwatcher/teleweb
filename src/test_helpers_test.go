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

func resetDoHOutage() {
	dohOutageUntil.Store(0)
	dohLastProbe.Store(0)
}

func detectStealthStatusWithDeps(base string, deps stealthProbeDeps) *StealthStatus {
	return resolveStealthStatus(base, probeStealthEnv(deps), deps.stat)
}

func (m *mediaCircuitBreaker) Reset() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.states = make(map[int]mediaStallState)
}

func (fc *failCache) size() int {
	fc.mu.RLock()
	defer fc.mu.RUnlock()
	return len(fc.m)
}

func (fc *failCache) clear() {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	for k := range fc.m {
		delete(fc.m, k)
	}
}

func setMediaStallTimeout(d time.Duration) {
	mediaStallTimeoutNs.Store(int64(d))
}

func setRelayStallTimeouts(close, due, gaveUp time.Duration) {
	relayStallCloseNs.Store(int64(close))
	relayAnswerDueNs.Store(int64(due))
	relayGaveUpWithinNs.Store(int64(gaveUp))
}

func prepareUTLSForHTTP1(conn *utls.UConn) error {
	return prepareUTLSForHTTP1WithProfile(conn, tlsSplitNone)
}
