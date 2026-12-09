package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

func runCmd(name string, args ...string) error {
	base := strings.ToLower(filepath.Base(name))
	base = strings.TrimSuffix(base, ".exe")
	isIptables := base == "iptables" || base == "ip6tables" || strings.HasPrefix(base, "iptables-") || strings.HasPrefix(base, "ip6tables-")

	cmdArgs := args
	hasW := false
	if isIptables {
		for _, a := range args {
			if a == "-w" || strings.HasPrefix(a, "-w") {
				hasW = true
				break
			}
		}
		if !hasW {
			cmdArgs = append([]string{"-w", "5"}, args...)
		}
	}

	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		c := exec.CommandContext(ctx, name, cmdArgs...)
		setCmdNoWindow(c)
		b, e := c.CombinedOutput()
		cancel()
		if e == nil {
			return nil
		}
		outStr := strings.TrimSpace(string(b))
		outLower := strings.ToLower(outStr)

		// Fallback if iptables implementation does not support -w
		if isIptables && !hasW && (strings.Contains(outLower, "unrecognized option") || strings.Contains(outLower, "unknown option") || strings.Contains(outLower, "bad option")) {
			cmdArgs = args
			hasW = true
			attempt--
			continue
		}

		lastErr = fmt.Errorf("%s %s: %v (%s)", name, strings.Join(cmdArgs, " "), e, outStr)
		if strings.Contains(outLower, "xtables") ||
			strings.Contains(outLower, "lock") ||
			strings.Contains(outLower, "temporarily unavailable") ||
			strings.Contains(outLower, "holding") {
			time.Sleep(time.Duration(100*(1<<attempt)) * time.Millisecond)
			continue
		}
		return lastErr
	}
	return lastErr
}

func findBin(name string) string {
	if p, e := exec.LookPath(name); e == nil {
		return p
	}
	for _, p := range []string{"/system/bin/" + name, "/system/xbin/" + name, "/vendor/bin/" + name} {
		if _, e := os.Stat(p); e == nil {
			return p
		}
	}
	return ""
}

// deleteChainJumps removes the jumps an earlier run installed on OUTPUT: the
// global one, the root-excluding one and the per-UID ones. Each loop repeats
// until iptables reports nothing left to delete, which clears rules from every
// version this project has shipped before a new mode is installed.
func deleteChainJumps(bin string, uids []int, chain string) {
	for i := 0; i < 16; i++ {
		if runCmd(bin, "-t", "nat", "-D", "OUTPUT", "-j", chain) != nil {
			break
		}
	}
	for i := 0; i < 16; i++ {
		if runCmd(bin, "-t", "nat", "-D", "OUTPUT", "-m", "owner", "!", "--uid-owner", "0", "-j", chain) != nil {
			break
		}
	}
	for _, uid := range uids {
		for i := 0; i < 16; i++ {
			if runCmd(bin, "-t", "nat", "-D", "OUTPUT", "-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", chain) != nil {
				break
			}
		}
	}
	for i := 0; i < 16; i++ {
		if runCmd(bin, "-t", "nat", "-D", "PREROUTING", "-p", "tcp", "-j", chain) != nil {
			break
		}
	}
	for i := 0; i < 16; i++ {
		if runCmd(bin, "-t", "nat", "-D", "PREROUTING", "-j", chain) != nil {
			break
		}
	}
}

func iptSetup(bin string, uids []int, cidrs []string, chain string, family string) error {
	if bin == "" {
		return fmt.Errorf("%s is missing", family)
	}
	// Remove both previous global, root-excluding and UID-scoped jumps before
	// selecting a mode.
	deleteChainJumps(bin, uids, chain)
	_ = runCmd(bin, "-t", "nat", "-F", chain)
	if err := runCmd(bin, "-t", "nat", "-N", chain); err != nil { // likely already exists
		if e := runCmd(bin, "-t", "nat", "-F", chain); e != nil {
			return fmt.Errorf("failed to create chain %s: %w", chain, err)
		}
	}
	// 1. Root exclusion inside chain: the daemon's own WSS and direct dials to Telegram
	// must never be looped back into its listener.
	uid0SkipErr := runCmd(bin, "-t", "nat", "-A", chain, "-m", "owner", "--uid-owner", "0", "-j", "RETURN")

	// 2. Telegram destination redirects
	for _, cidr := range cidrs {
		if e := runCmd(bin, "-t", "nat", "-A", chain, "-p", "tcp", "-d", cidr, "-j", "REDIRECT", "--to-ports", strconv.Itoa(defaultPort)); e != nil {
			logf("rule %s skipped: %v", cidr, e)
		}
	}
	// 3. Universal non-root redirection: every local TCP flow to a Telegram DC
	// aggregate is redirected. This ensures 100% compatibility with all Telegram
	// clients, mods, and clones regardless of package name.
	var outputErr error
	if err := runCmd(bin, "-t", "nat", "-I", "OUTPUT", "1", "-m", "owner", "!", "--uid-owner", "0", "-j", chain); err != nil {
		if uid0SkipErr != nil {
			outputErr = fmt.Errorf("%s owner module unavailable (%w); refusing root-looping OUTPUT jump", family, err)
		} else {
			outputErr = runCmd(bin, "-t", "nat", "-I", "OUTPUT", "1", "-j", chain)
		}
	}

	// 4. Hotspot / Tethering redirection: forwarded inbound TCP flows from
	// Wi-Fi hotspot / USB tethering traverse PREROUTING (not OUTPUT).
	_ = runCmd(bin, "-t", "nat", "-I", "PREROUTING", "1", "-p", "tcp", "-j", chain)

	return outputErr
}

func iptCleanup(bin string, uids []int, chain string) {
	if bin == "" {
		return
	}
	// Remove the previous v1.2 global jump as well as this version's UID-scoped
	// and desktop (root-excluding) jumps.
	deleteChainJumps(bin, uids, chain)
	_ = runCmd(bin, "-t", "nat", "-F", chain)
	_ = runCmd(bin, "-t", "nat", "-X", chain)
}

// Locally generated packets traverse OUTPUT only (PREROUTING is skipped for
// on-device flows), so the STUN/TURN bypass must live there; PREROUTING is
// kept for forwarded traffic (e.g. hotspot) where DPI chains also attach.
var callsBypassBody = []string{"-p", "udp", "-m", "multiport", "--dports", "3478,596:599", "-m", "comment", "--comment", "teleweb-calls", "-j", "RETURN"}

func setupCallsBypass(bin string) {
	if bin == "" {
		return
	}
	for _, chain := range []string{"OUTPUT", "PREROUTING"} {
		check := append([]string{"-t", "mangle", "-C", chain}, callsBypassBody...)
		if runCmd(bin, check...) == nil {
			continue
		}
		insert := append([]string{"-t", "mangle", "-I", chain, "1"}, callsBypassBody...)
		_ = runCmd(bin, insert...)
	}
}

func cleanupCallsBypass(bin string) {
	if bin == "" {
		return
	}
	for _, chain := range []string{"OUTPUT", "PREROUTING"} {
		del := append([]string{"-t", "mangle", "-D", chain}, callsBypassBody...)
		for i := 0; i < 4; i++ {
			if runCmd(bin, del...) != nil {
				break
			}
		}
	}
}

// tetherMSSBody clamps TCP MSS to PMTU for forwarded hotspot/tethering traffic,
// preventing silent packet drops on mobile carrier interfaces with MTU < 1500.
var tetherMSSBody = []string{"-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", "teleweb-mss", "-j", "TCPMSS", "--clamp-mss-to-pmtu"}

func setupTetherMSS(bin string) {
	if bin == "" {
		return
	}
	check := append([]string{"-t", "mangle", "-C", "FORWARD"}, tetherMSSBody...)
	if runCmd(bin, check...) == nil {
		return
	}
	insert := append([]string{"-t", "mangle", "-I", "FORWARD", "1"}, tetherMSSBody...)
	_ = runCmd(bin, insert...)
}

func cleanupTetherMSS(bin string) {
	if bin == "" {
		return
	}
	del := append([]string{"-t", "mangle", "-D", "FORWARD"}, tetherMSSBody...)
	for i := 0; i < 4; i++ {
		if runCmd(bin, del...) != nil {
			break
		}
	}
}

// setupIPv6FilterBlock rejects direct Telegram IPv6 traffic with a TCP reset when the
// kernel lacks IPv6 NAT support. This forces clients to immediately fall back to IPv4
// (intercepted by WSS) rather than hanging on ISP/TSPU DPI timeouts or leaking direct.
func setupIPv6FilterBlock(bin string, cidrs []string) {
	if bin == "" {
		return
	}
	for _, ch := range []string{"OUTPUT", "FORWARD"} {
		for _, cidr := range cidrs {
			if runCmd(bin, "-t", "filter", "-C", ch, "-p", "tcp", "-d", cidr, "-j", "REJECT", "--reject-with", "tcp-reset") != nil {
				if runCmd(bin, "-t", "filter", "-I", ch, "1", "-p", "tcp", "-d", cidr, "-j", "REJECT", "--reject-with", "tcp-reset") != nil {
					if runCmd(bin, "-t", "filter", "-C", ch, "-p", "tcp", "-d", cidr, "-j", "DROP") != nil {
						_ = runCmd(bin, "-t", "filter", "-I", ch, "1", "-p", "tcp", "-d", cidr, "-j", "DROP")
					}
				}
			}
		}
	}
}

func cleanupIPv6FilterBlock(bin string, cidrs []string) {
	if bin == "" {
		return
	}
	for _, ch := range []string{"OUTPUT", "FORWARD"} {
		for _, cidr := range cidrs {
			for i := 0; i < 4; i++ {
				if runCmd(bin, "-t", "filter", "-D", ch, "-p", "tcp", "-d", cidr, "-j", "REJECT", "--reject-with", "tcp-reset") != nil {
					break
				}
			}
			for i := 0; i < 4; i++ {
				if runCmd(bin, "-t", "filter", "-D", ch, "-p", "tcp", "-d", cidr, "-j", "DROP") != nil {
					break
				}
			}
		}
	}
}

func setupRules() error {
	if redirectorSupported() {
		return ensureRedirector()
	}
	if runtime.GOOS == "windows" {
		if err := redirectorUnsupportedReason(); err != nil {
			return err
		}
	}
	apps, uids := installedApps()
	if err := iptSetup(findBin("iptables"), uids, telegramV4, "TELEWEB", "IPv4"); err != nil {
		return err
	}
	if ip6tables := findBin("ip6tables"); ip6tables != "" {
		if err := iptSetup(ip6tables, uids, telegramV6, "TELEWEB", "IPv6"); err != nil {
			// Not fatal: some kernels ship without usable ip6tables NAT; IPv6
			// Telegram traffic (2001:b28::/32, 2a0a:f280::/32) then bypasses the WSS
			// transport undiagnosed. rulesHealthy deliberately ignores the
			// IPv6 family so the watchdog does not flap on such devices,
			// so block direct IPv6 to force an immediate fallback to IPv4 WSS.
			ip6RulesInstalled.Store(false)
			ip6RulesFailed.Store(true)
			setupIPv6FilterBlock(ip6tables, telegramV6)
			if strings.Contains(err.Error(), "Table does not exist") || strings.Contains(err.Error(), "can't initialize") {
				logf("redirect: kernel lacks IPv6 NAT table; blocking direct Telegram IPv6 to force instant IPv4 fallback")
			} else {
				logf("redirect: IPv6 rules failed: %v — blocked direct Telegram IPv6 to force instant IPv4 fallback", err)
			}
		} else {
			cleanupIPv6FilterBlock(ip6tables, telegramV6)
			ip6RulesInstalled.Store(true)
			ip6RulesFailed.Store(false)
		}
	} else {
		ip6RulesInstalled.Store(false)
		ip6RulesFailed.Store(false)
	}
	setupCallsBypass(findBin("iptables"))
	setupCallsBypass(findBin("ip6tables"))
	setupTetherMSS(findBin("iptables"))
	setupTetherMSS(findBin("ip6tables"))
	if len(apps) > 0 {
		logf("redirection enabled; apps: %s (+ universal package-agnostic scope)", appNames(apps))
	} else {
		logf("redirection enabled; package-agnostic universal scope=all local TCP to Telegram DC ranges")
	}
	return nil
}

func appNames(a []App) string {
	x := make([]string, 0, len(a))
	for _, v := range a {
		x = append(x, fmt.Sprintf("%s(uid=%d)", v.Pkg, v.UID))
	}
	return strings.Join(x, ", ")
}

func cleanupRules() {
	if redirectorSupported() || runtime.GOOS == "windows" {
		return
	}
	ip6RulesInstalled.Store(false)
	ip6RulesFailed.Store(false)
	cleanupIPv6FilterBlock(findBin("ip6tables"), telegramV6)
	_, uids := installedApps()
	iptCleanup(findBin("iptables"), uids, "TELEWEB")
	// Remove the previous release's IPv6 chain as well: setupRules installs
	// TELEWEB into ip6tables whenever ip6tables exists, so cleanup must not
	// leave a stale chain behind.
	iptCleanup(findBin("ip6tables"), uids, "TELEWEB")
	cleanupCallsBypass(findBin("iptables"))
	cleanupCallsBypass(findBin("ip6tables"))
	cleanupTetherMSS(findBin("iptables"))
	cleanupTetherMSS(findBin("ip6tables"))
}

func familyRulesHealthy(bin string, cidrs []string) bool {
	if bin == "" {
		return false
	}
	for _, cidr := range cidrs {
		if runCmd(bin, "-t", "nat", "-C", "TELEWEB", "-p", "tcp", "-d", cidr, "-j", "REDIRECT", "--to-ports", strconv.Itoa(defaultPort)) != nil {
			return false
		}
	}
	return runCmd(bin, "-t", "nat", "-C", "OUTPUT", "-m", "owner", "!", "--uid-owner", "0", "-j", "TELEWEB") == nil ||
		runCmd(bin, "-t", "nat", "-C", "OUTPUT", "-j", "TELEWEB") == nil
}

func rulesHealthy() bool {
	if redirectorSupported() {
		return redirectorHealthy()
	}
	return familyRulesHealthy(findBin("iptables"), telegramV4)
}

func ip6RulesHealthy() bool {
	return familyRulesHealthy(findBin("ip6tables"), telegramV6)
}

// ip6RulesFailed remembers that the ip6tables setup failed at least once, so
// the watchdog can retry it: a boot-time xtables.lock contention or a
// not-yet-ready netd used to leave Telegram IPv6 bypassing the WSS transport
// for the daemon's entire lifetime.
var (
	ip6RulesInstalled atomic.Bool
	ip6RulesFailed    atomic.Bool
	ip6LastRetry      atomic.Int64
)

const ip6RetryInterval = 5 * time.Minute

// retryFailedIPv6Rules re-attempts the ip6tables setup after a failure. It is
// rate-limited so a device without a usable ip6tables does not spawn extra
// subprocesses on every watchdog tick; the flag stays set until a retry
// succeeds.
func retryFailedIPv6Rules() {
	if !ip6RulesFailed.Load() {
		return
	}
	now := time.Now().Unix()
	if last := ip6LastRetry.Load(); last != 0 && now-last < int64(ip6RetryInterval/time.Second) {
		return
	}
	ip6LastRetry.Store(now)
	bin := findBin("ip6tables")
	if bin == "" {
		// Device has no ip6tables at all: stay quiet, the flag simply
		// remains set and nothing is retried.
		return
	}
	_, uids := installedApps()
	if err := iptSetup(bin, uids, telegramV6, "TELEWEB", "IPv6"); err != nil {
		ip6RulesInstalled.Store(false)
		setupIPv6FilterBlock(bin, telegramV6)
		if !strings.Contains(err.Error(), "Table does not exist") && !strings.Contains(err.Error(), "can't initialize") {
			logf("redirect: IPv6 rules retry failed: %v", err)
		}
		return
	}
	cleanupIPv6FilterBlock(bin, telegramV6)
	setupCallsBypass(bin)
	setupTetherMSS(bin)
	ip6RulesInstalled.Store(true)
	ip6RulesFailed.Store(false)
	logf("redirect: IPv6 rules restored on retry; Telegram IPv6 is back on the WSS transport")
}
