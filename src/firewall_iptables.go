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
// global one, the root-excluding one, the helper chain one and the per-UID ones.
// Each loop repeats until iptables reports nothing left to delete, which clears
// rules from every version this project has shipped before a new mode is installed.
func deleteChainJumps(bin string, uids []int, chain string) {
	outChain := chain + "_OUT"
	for _, target := range []string{chain, outChain} {
		for i := 0; i < 16; i++ {
			if runCmd(bin, "-t", "nat", "-D", "OUTPUT", "-j", target) != nil {
				break
			}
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
	outChain := chain + "_OUT"
	_ = runCmd(bin, "-t", "nat", "-F", outChain)
	_ = runCmd(bin, "-t", "nat", "-X", outChain)
	_ = runCmd(bin, "-t", "nat", "-F", chain)
	if err := runCmd(bin, "-t", "nat", "-N", chain); err != nil { // likely already exists
		if e := runCmd(bin, "-t", "nat", "-F", chain); e != nil {
			return fmt.Errorf("failed to create chain %s: %w", chain, err)
		}
	}

	// 1. Telegram destination redirects inside shared chain. Keep xt_owner match
	// OUT of this chain: Linux rejects PREROUTING -> chain with -EINVAL if the
	// chain contains -m owner rules.
	installed := 0
	for _, cidr := range cidrs {
		if e := runCmd(bin, "-t", "nat", "-A", chain, "-p", "tcp", "-d", cidr, "-j", "REDIRECT", "--to-ports", strconv.Itoa(defaultPort)); e != nil {
			logf("rule %s skipped: %v", cidr, e)
		} else {
			installed++
		}
	}
	if installed == 0 {
		return fmt.Errorf("%s: all %d REDIRECT rules failed for chain %s", family, len(cidrs), chain)
	}

	// 2. Universal non-root OUTPUT redirection: try negated owner match first, and
	// fall back to a dedicated OUTPUT-only helper chain with non-negated --uid-owner 0
	// if the kernel lacks xt_owner inversion.
	if err := runCmd(bin, "-t", "nat", "-I", "OUTPUT", "1", "-m", "owner", "!", "--uid-owner", "0", "-j", chain); err != nil {
		if nerr := runCmd(bin, "-t", "nat", "-N", outChain); nerr != nil {
			_ = runCmd(bin, "-t", "nat", "-F", outChain)
		}
		if uid0Err := runCmd(bin, "-t", "nat", "-A", outChain, "-m", "owner", "--uid-owner", "0", "-j", "RETURN"); uid0Err != nil {
			_ = runCmd(bin, "-t", "nat", "-F", outChain)
			_ = runCmd(bin, "-t", "nat", "-X", outChain)
			return fmt.Errorf("%s owner module unavailable (%w); refusing root-looping OUTPUT jump", family, err)
		}
		if jerr := runCmd(bin, "-t", "nat", "-A", outChain, "-j", chain); jerr != nil {
			_ = runCmd(bin, "-t", "nat", "-F", outChain)
			_ = runCmd(bin, "-t", "nat", "-X", outChain)
			return fmt.Errorf("%s OUTPUT helper jump failed: %w", family, jerr)
		}
		if oerr := runCmd(bin, "-t", "nat", "-I", "OUTPUT", "1", "-j", outChain); oerr != nil {
			_ = runCmd(bin, "-t", "nat", "-F", outChain)
			_ = runCmd(bin, "-t", "nat", "-X", outChain)
			return fmt.Errorf("%s OUTPUT jump failed: %w", family, oerr)
		}
	}

	// 3. Hotspot / Tethering redirection: forwarded inbound TCP flows from
	// Wi-Fi hotspot / USB tethering traverse PREROUTING (not OUTPUT).
	prOK := false
	if pErr := runCmd(bin, "-t", "nat", "-I", "PREROUTING", "1", "-p", "tcp", "-j", chain); pErr != nil {
		logf("redirect: %s PREROUTING jump failed (hotspot/tethering bypassed): %v", family, pErr)
	} else {
		prOK = true
	}
	if family == "IPv4" {
		ensureDir()
		if prOK {
			_ = os.WriteFile(path("ip4-prerouting-active"), []byte("1\n"), 0600)
		} else {
			_ = os.Remove(path("ip4-prerouting-active"))
		}
	}
	return nil
}

func iptCleanup(bin string, uids []int, chain string) {
	if bin == "" {
		return
	}
	deleteChainJumps(bin, uids, chain)
	outChain := chain + "_OUT"
	_ = runCmd(bin, "-t", "nat", "-F", outChain)
	_ = runCmd(bin, "-t", "nat", "-X", outChain)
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
		// Append rather than inserting at rule #1 so netd fwmark/routing rules run first.
		appendRule := append([]string{"-t", "mangle", "-A", chain}, callsBypassBody...)
		_ = runCmd(bin, appendRule...)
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

// setupIPv6FilterBlock rejects non-root direct Telegram IPv6 traffic with a TCP
// reset when the kernel lacks IPv6 NAT support. Root (uid 0) stays excluded on
// OUTPUT so the daemon's own sockets are never blocked from fallback probes.
func setupIPv6FilterBlock(bin string, cidrs []string) {
	if bin == "" {
		return
	}
	for _, cidr := range cidrs {
		// OUTPUT: prefer root-excluding filter rule, falling back if xt_owner is absent.
		outSpecs := [][]string{
			{"-p", "tcp", "-d", cidr, "-m", "owner", "!", "--uid-owner", "0", "-j", "REJECT", "--reject-with", "tcp-reset"},
			{"-p", "tcp", "-d", cidr, "-m", "owner", "!", "--uid-owner", "0", "-j", "DROP"},
			{"-p", "tcp", "-d", cidr, "-j", "REJECT", "--reject-with", "tcp-reset"},
			{"-p", "tcp", "-d", cidr, "-j", "DROP"},
		}
		for _, spec := range outSpecs {
			if runCmd(bin, append([]string{"-t", "filter", "-C", "OUTPUT"}, spec...)...) == nil {
				break
			}
			if runCmd(bin, append([]string{"-t", "filter", "-I", "OUTPUT", "1"}, spec...)...) == nil {
				break
			}
		}
		// FORWARD: tethered clients have no uid; reset or drop direct Telegram IPv6.
		if runCmd(bin, "-t", "filter", "-C", "FORWARD", "-p", "tcp", "-d", cidr, "-j", "REJECT", "--reject-with", "tcp-reset") != nil {
			if runCmd(bin, "-t", "filter", "-I", "FORWARD", "1", "-p", "tcp", "-d", cidr, "-j", "REJECT", "--reject-with", "tcp-reset") != nil {
				if runCmd(bin, "-t", "filter", "-C", "FORWARD", "-p", "tcp", "-d", cidr, "-j", "DROP") != nil {
					_ = runCmd(bin, "-t", "filter", "-I", "FORWARD", "1", "-p", "tcp", "-d", cidr, "-j", "DROP")
				}
			}
		}
	}
}

func cleanupIPv6FilterBlock(bin string, cidrs []string) {
	if bin == "" {
		return
	}
	for _, cidr := range cidrs {
		outSpecs := [][]string{
			{"-p", "tcp", "-d", cidr, "-m", "owner", "!", "--uid-owner", "0", "-j", "REJECT", "--reject-with", "tcp-reset"},
			{"-p", "tcp", "-d", cidr, "-m", "owner", "!", "--uid-owner", "0", "-j", "DROP"},
			{"-p", "tcp", "-d", cidr, "-j", "REJECT", "--reject-with", "tcp-reset"},
			{"-p", "tcp", "-d", cidr, "-j", "DROP"},
		}
		for _, spec := range outSpecs {
			for i := 0; i < 4; i++ {
				if runCmd(bin, append([]string{"-t", "filter", "-D", "OUTPUT"}, spec...)...) != nil {
					break
				}
			}
		}
		for i := 0; i < 4; i++ {
			if runCmd(bin, "-t", "filter", "-D", "FORWARD", "-p", "tcp", "-d", cidr, "-j", "REJECT", "--reject-with", "tcp-reset") != nil {
				break
			}
		}
		for i := 0; i < 4; i++ {
			if runCmd(bin, "-t", "filter", "-D", "FORWARD", "-p", "tcp", "-d", cidr, "-j", "DROP") != nil {
				break
			}
		}
	}
}

func recordIPv6RuleState(installed, failed bool) {
	ip6RulesInstalled.Store(installed)
	ip6RulesFailed.Store(failed)
	ensureDir()
	if installed {
		_ = os.WriteFile(path("ip6-nat-active"), []byte("1\n"), 0600)
	} else {
		_ = os.Remove(path("ip6-nat-active"))
	}
	if failed {
		_ = os.WriteFile(path("ip6-nat-failed"), []byte("1\n"), 0600)
	} else {
		_ = os.Remove(path("ip6-nat-failed"))
	}
}

func clearIPv6RuleState() {
	ip6RulesInstalled.Store(false)
	ip6RulesFailed.Store(false)
	_ = os.Remove(path("ip6-nat-active"))
	_ = os.Remove(path("ip6-nat-failed"))
	_ = os.Remove(path("ip4-prerouting-active"))
}

func readIPv6RuleState() (installed, failed bool) {
	installed = ip6RulesInstalled.Load()
	if !installed {
		if _, err := os.Stat(path("ip6-nat-active")); err == nil {
			installed = true
		}
	}
	failed = ip6RulesFailed.Load()
	if !failed {
		if _, err := os.Stat(path("ip6-nat-failed")); err == nil {
			failed = true
		}
	}
	return installed, failed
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
			// Not fatal: some kernels ship without usable ip6tables NAT; block
			// direct Telegram IPv6 to force immediate fallback to IPv4 WSS and
			// persist failure state so cross-process watchdog retries later.
			recordIPv6RuleState(false, true)
			setupIPv6FilterBlock(ip6tables, telegramV6)
			if strings.Contains(err.Error(), "Table does not exist") || strings.Contains(err.Error(), "can't initialize") {
				logf("redirect: kernel lacks IPv6 NAT table; blocking direct Telegram IPv6 to force instant IPv4 fallback")
			} else {
				logf("redirect: IPv6 rules failed: %v — blocked direct Telegram IPv6 to force instant IPv4 fallback", err)
			}
		} else {
			cleanupIPv6FilterBlock(ip6tables, telegramV6)
			recordIPv6RuleState(true, false)
		}
	} else {
		recordIPv6RuleState(false, false)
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
	clearIPv6RuleState()
	cleanupIPv6FilterBlock(findBin("ip6tables"), telegramV6)
	_, uids := loadCachedApps()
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
	outputOK := runCmd(bin, "-t", "nat", "-C", "OUTPUT", "-m", "owner", "!", "--uid-owner", "0", "-j", "TELEWEB") == nil ||
		(runCmd(bin, "-t", "nat", "-C", "OUTPUT", "-j", "TELEWEB_OUT") == nil && runCmd(bin, "-t", "nat", "-C", "TELEWEB_OUT", "-j", "TELEWEB") == nil) ||
		runCmd(bin, "-t", "nat", "-C", "OUTPUT", "-j", "TELEWEB") == nil
	if !outputOK {
		return false
	}
	base := strings.ToLower(filepath.Base(bin))
	if !strings.Contains(base, "ip6") {
		if _, err := os.Stat(path("ip4-prerouting-active")); err == nil {
			if runCmd(bin, "-t", "nat", "-C", "PREROUTING", "-p", "tcp", "-j", "TELEWEB") != nil {
				return false
			}
		}
	}
	return true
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
	_, failed := readIPv6RuleState()
	if !failed {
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
		recordIPv6RuleState(false, true)
		setupIPv6FilterBlock(bin, telegramV6)
		if !strings.Contains(err.Error(), "Table does not exist") && !strings.Contains(err.Error(), "can't initialize") {
			logf("redirect: IPv6 rules retry failed: %v", err)
		}
		return
	}
	cleanupIPv6FilterBlock(bin, telegramV6)
	setupCallsBypass(bin)
	setupTetherMSS(bin)
	recordIPv6RuleState(true, false)
	logf("redirect: IPv6 rules restored on retry; Telegram IPv6 is back on the WSS transport")
}
