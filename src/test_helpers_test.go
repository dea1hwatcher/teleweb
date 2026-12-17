package main

import (
	"context"
	"net"
	"net/netip"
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

func setBaseDir(d string) {
	baseDirMu.Lock()
	defer baseDirMu.Unlock()
	baseDir = d
}

func buildStatus(apps []App) Status {
	return buildStatusBase(apps, true, true)
}

func currentStatus() Status {
	apps, _ := installedApps()
	s := buildStatus(apps)
	liveMetrics(&s)
	return s
}

func parseMTProtoDC(init []byte) (dc int, isMedia bool, ok bool) {
	info, err := inspectMTProtoInit(init)
	return info.dc, info.isMedia, err == nil && info.parsedDC
}

func newMTProtoPacketFramer(initial []byte) (*mtprotoPacketFramer, error) {
	return newMTProtoPacketFramerWithRaw(initial, true)
}

func (f *mtprotoPacketFramer) popPackets() (frames, packets [][]byte, err error) {
	return f.popPacketsMode(true, true)
}

func resolveInitDCTarget(init []byte, dstIP netip.Addr, forceTest bool) (dc int, isMedia, isTestDC, parsed, ignoredKnown bool) {
	_, _, dc, isMedia, isTestDC, parsed, ignoredKnown = resolveInitDCTargetInfo(init, dstIP, forceTest)
	return dc, isMedia, isTestDC, parsed, ignoredKnown
}

func clearRouteHealth(host string) {
	routeHealthMu.Lock()
	delete(routeHealth, host)
	routeHealthMu.Unlock()
}

func tryBridgeH2Media(c net.Conn, init []byte, id int64, dc int, isTest bool) bool {
	return bridgeH2Media(context.Background(), c, init, id, dc, isTest, nil)
}
