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
	_, err := runCmdWithInput(name, "", args...)
	return err
}

func runCmdWithInput(name string, stdinData string, args ...string) ([]byte, error) {
	base := strings.ToLower(filepath.Base(name))
	base = strings.TrimSuffix(base, ".exe")
	isIptables := base == "iptables" || base == "ip6tables" ||
		strings.HasPrefix(base, "iptables-") || strings.HasPrefix(base, "ip6tables-")
	usesWait := base == "iptables" || base == "ip6tables" ||
		base == "iptables-restore" || base == "ip6tables-restore"

	cmdArgs := args
	hasW := false
	if usesWait {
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
		if stdinData != "" {
			c.Stdin = strings.NewReader(stdinData)
		}
		setCmdNoWindow(c)
		b, e := c.CombinedOutput()
		cancel()
		if e == nil {
			return b, nil
		}
		outStr := strings.TrimSpace(string(b))
		outLower := strings.ToLower(outStr)

		// Fallback if iptables/restore implementation does not support -w
		if (isIptables || usesWait) && !hasW && (strings.Contains(outLower, "unrecognized option") || strings.Contains(outLower, "unknown option") || strings.Contains(outLower, "bad option")) {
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
		return b, lastErr
	}
	return nil, lastErr
}

func findIptablesCompanion(bin, suffix string) string {
	if bin == "" {
		return ""
	}
	dir := filepath.Dir(bin)
	base := filepath.Base(bin)
	candidates := []string{}
	if strings.Contains(base, "ip6tables") {
		candidates = append(candidates, "ip6tables"+suffix)
	} else {
		candidates = append(candidates, "iptables"+suffix)
	}
	for _, cand := range candidates {
		if dir != "" && dir != "." {
			p := filepath.Join(dir, cand)
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
		if p := findBin(cand); p != "" {
			return p
		}
	}
	return ""
}

func iptSaveTable(bin, table string) (string, bool) {
	saveBin := findIptablesCompanion(bin, "-save")
	if saveBin == "" {
		return "", false
	}
	out, err := runCmdWithInput(saveBin, "", "-t", table)
	if err != nil {
		return "", false
	}
	return string(out), true
}

func iptRestoreBatch(bin, script string) error {
	restoreBin := findIptablesCompanion(bin, "-restore")
	if restoreBin == "" {
		return fmt.Errorf("missing restore binary for %s", bin)
	}
	_, err := runCmdWithInput(restoreBin, script, "--noflush")
	return err
}

func collectNatDeleteLines(natSave string, chain string) (deletes []string, hasChain bool, hasOutChain bool) {
	outChain := chain + "_OUT"
	chainDecl := ":" + chain + " "
	outChainDecl := ":" + outChain + " "
	for _, rawLine := range strings.Split(natSave, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, chainDecl) {
			hasChain = true
			continue
		}
		if strings.HasPrefix(line, outChainDecl) {
			hasOutChain = true
			continue
		}
		if !strings.HasPrefix(line, "-A ") {
			continue
		}
		if strings.HasPrefix(line, "-A OUTPUT ") || strings.HasPrefix(line, "-A PREROUTING ") {
			fields := strings.Fields(line)
			for i := 0; i < len(fields)-1; i++ {
				if fields[i] == "-j" && (fields[i+1] == chain || fields[i+1] == outChain) {
					deletes = append(deletes, "-D "+strings.TrimPrefix(line, "-A "))
					break
				}
			}
		}
	}
	return deletes, hasChain, hasOutChain
}

func buildNatSetupRestoreScript(natSave string, cidrs []string, chain string, port int) (mainScript, preroutingScript string) {
	outChain := chain + "_OUT"
	deletes, _, hasOutChain := collectNatDeleteLines(natSave, chain)
	var b strings.Builder
	b.WriteString("*nat\n")
	b.WriteString(":" + chain + " - [0:0]\n")
	for _, d := range deletes {
		b.WriteString(d)
		b.WriteByte('\n')
	}
	if hasOutChain {
		b.WriteString("-F " + outChain + "\n")
		b.WriteString("-X " + outChain + "\n")
	}
	b.WriteString("-F " + chain + "\n")
	portStr := strconv.Itoa(port)
	for _, cidr := range cidrs {
		fmt.Fprintf(&b, "-A %s -p tcp -d %s -j REDIRECT --to-ports %s\n", chain, cidr, portStr)
	}
	fmt.Fprintf(&b, "-I OUTPUT 1 -m owner ! --uid-owner 0 -j %s\n", chain)
	b.WriteString("COMMIT\n")

	pr := fmt.Sprintf("*nat\n-I PREROUTING 1 -p tcp -j %s\nCOMMIT\n", chain)
	return b.String(), pr
}

func buildNatCleanupRestoreScript(natSave, chain string) (string, bool) {
	outChain := chain + "_OUT"
	deletes, hasChain, hasOutChain := collectNatDeleteLines(natSave, chain)
	if !hasChain && !hasOutChain && len(deletes) == 0 {
		return "", false
	}
	var b strings.Builder
	b.WriteString("*nat\n")
	for _, d := range deletes {
		b.WriteString(d)
		b.WriteByte('\n')
	}
	if hasOutChain {
		b.WriteString("-F " + outChain + "\n")
		b.WriteString("-X " + outChain + "\n")
	}
	if hasChain {
		b.WriteString("-F " + chain + "\n")
		b.WriteString("-X " + chain + "\n")
	}
	b.WriteString("COMMIT\n")
	return b.String(), true
}

func collectFilterDeleteLines(filterSave string, cidrs []string) []string {
	cidrSet := make(map[string]bool, len(cidrs))
	for _, c := range cidrs {
		cidrSet[c] = true
	}
	var deletes []string
	for _, rawLine := range strings.Split(filterSave, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "-A OUTPUT ") && !strings.HasPrefix(line, "-A FORWARD ") {
			continue
		}
		fields := strings.Fields(line)
		hasTCP, hasAction, matchesCIDR := false, false, false
		for i := 0; i < len(fields); i++ {
			switch fields[i] {
			case "-p":
				if i+1 < len(fields) && fields[i+1] == "tcp" {
					hasTCP = true
				}
			case "-j":
				if i+1 < len(fields) && (fields[i+1] == "REJECT" || fields[i+1] == "DROP") {
					hasAction = true
				}
			case "-d":
				if i+1 < len(fields) && cidrSet[fields[i+1]] {
					matchesCIDR = true
				}
			}
		}
		if hasTCP && hasAction && matchesCIDR {
			deletes = append(deletes, "-D "+strings.TrimPrefix(line, "-A "))
		}
	}
	return deletes
}

func parseNatSaveHealthy(natSave string, cidrs []string, port int, checkPrerouting bool) bool {
	seenCIDR := make(map[string]bool, len(cidrs))
	portStr := strconv.Itoa(port)
	hasDirectOutput := false
	hasOutJump := false
	hasOutHelperToChain := false
	hasPrerouting := false

	for _, rawLine := range strings.Split(natSave, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "-A ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		chain := fields[1]
		switch chain {
		case "TELEWEB":
			var dst string
			hasTCP, hasRedirect, hasPort := false, false, false
			for i := 2; i < len(fields); i++ {
				switch fields[i] {
				case "-d":
					if i+1 < len(fields) {
						dst = fields[i+1]
					}
				case "-p":
					if i+1 < len(fields) && fields[i+1] == "tcp" {
						hasTCP = true
					}
				case "-j":
					if i+1 < len(fields) && fields[i+1] == "REDIRECT" {
						hasRedirect = true
					}
				case "--to-ports", "--to-port":
					if i+1 < len(fields) && fields[i+1] == portStr {
						hasPort = true
					}
				}
			}
			if dst != "" && hasTCP && hasRedirect && hasPort {
				seenCIDR[dst] = true
			}
		case "OUTPUT":
			// Ensure OUTPUT routes all non-root (universal) or helper chain traffic,
			// not only legacy per-UID jumps.
			for i := 2; i < len(fields)-1; i++ {
				if fields[i] == "-j" {
					if fields[i+1] == "TELEWEB" {
						isPerUIDOnly := false
						for j := 2; j < len(fields)-1; j++ {
							if fields[j] == "--uid-owner" && fields[j+1] != "0" {
								isPerUIDOnly = true
								break
							}
						}
						if !isPerUIDOnly {
							hasDirectOutput = true
						}
					} else if fields[i+1] == "TELEWEB_OUT" {
						hasOutJump = true
					}
				}
			}
		case "TELEWEB_OUT":
			for i := 2; i < len(fields)-1; i++ {
				if fields[i] == "-j" && fields[i+1] == "TELEWEB" {
					hasOutHelperToChain = true
				}
			}
		case "PREROUTING":
			if checkPrerouting {
				hasTCP, hasTarget := false, false
				for i := 2; i < len(fields)-1; i++ {
					if fields[i] == "-p" && fields[i+1] == "tcp" {
						hasTCP = true
					}
					if fields[i] == "-j" && fields[i+1] == "TELEWEB" {
						hasTarget = true
					}
				}
				if hasTCP && hasTarget {
					hasPrerouting = true
				}
			}
		}
	}

	for _, c := range cidrs {
		if !seenCIDR[c] {
			return false
		}
	}
	if !hasDirectOutput && !(hasOutJump && hasOutHelperToChain) {
		return false
	}
	if checkPrerouting && !hasPrerouting {
		return false
	}
	return true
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
	// Fast path: inspect current *nat via iptables-save and apply all rules in
	// one atomic iptables-restore --noflush batch (2-3 forks instead of 30+).
	// Falls back to step-by-step runCmd when restore is unavailable or the
	// kernel requires the legacy TELEWEB_OUT fallback chain.
	if natDump, ok := iptSaveTable(bin, "nat"); ok {
		mainScript, prScript := buildNatSetupRestoreScript(natDump, cidrs, chain, defaultPort)
		if err := iptRestoreBatch(bin, mainScript); err == nil {
			prOK := iptRestoreBatch(bin, prScript) == nil
			if !prOK {
				logf("redirect: %s PREROUTING jump failed (hotspot/tethering bypassed)", family)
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
	if natDump, ok := iptSaveTable(bin, "nat"); ok {
		script, needed := buildNatCleanupRestoreScript(natDump, chain)
		if !needed {
			return
		}
		if iptRestoreBatch(bin, script) == nil {
			return
		}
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
	if filterDump, ok := iptSaveTable(bin, "filter"); ok {
		deletes := collectFilterDeleteLines(filterDump, cidrs)
		if len(deletes) == 0 {
			return
		}
		if iptRestoreBatch(bin, "*filter\n"+strings.Join(deletes, "\n")+"\nCOMMIT\n") == nil {
			return
		}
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
	ip6RetryBackoffSec.Store(0)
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
	base := strings.ToLower(filepath.Base(bin))
	checkPrerouting := false
	if !strings.Contains(base, "ip6") {
		if _, err := os.Stat(path("ip4-prerouting-active")); err == nil {
			checkPrerouting = true
		}
	}
	if natDump, ok := iptSaveTable(bin, "nat"); ok {
		if parseNatSaveHealthy(natDump, cidrs, defaultPort, checkPrerouting) {
			return true
		}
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
	if checkPrerouting {
		if runCmd(bin, "-t", "nat", "-C", "PREROUTING", "-p", "tcp", "-j", "TELEWEB") != nil {
			return false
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
	ip6RulesInstalled  atomic.Bool
	ip6RulesFailed     atomic.Bool
	ip6LastRetry       atomic.Int64
	ip6RetryBackoffSec atomic.Int64
)

const (
	ip6RetryInterval    = 5 * time.Minute
	ip6RetryMaxInterval = 2 * time.Hour
)

func nextIPv6RetryBackoffSec(prevSec int64, kernelUnsupported bool) int64 {
	baseSec := int64(ip6RetryInterval / time.Second)
	if !kernelUnsupported {
		return baseSec
	}
	if prevSec < baseSec {
		prevSec = baseSec
	}
	next := prevSec * 2
	maxSec := int64(ip6RetryMaxInterval / time.Second)
	if next > maxSec {
		next = maxSec
	}
	return next
}

// retryFailedIPv6Rules re-attempts the ip6tables setup after a failure. It is
// rate-limited (backing off exponentially up to 2h when ip6table_nat is absent)
// so a device without usable ip6tables does not spawn forks every 5m forever.
func retryFailedIPv6Rules() {
	_, failed := readIPv6RuleState()
	if !failed {
		return
	}
	interval := ip6RetryBackoffSec.Load()
	if interval <= 0 {
		interval = int64(ip6RetryInterval / time.Second)
	}
	now := time.Now().Unix()
	if last := ip6LastRetry.Load(); last != 0 && now-last < interval {
		return
	}
	ip6LastRetry.Store(now)
	bin := findBin("ip6tables")
	if bin == "" {
		ip6RetryBackoffSec.Store(nextIPv6RetryBackoffSec(interval, true))
		return
	}
	_, uids := installedApps()
	if err := iptSetup(bin, uids, telegramV6, "TELEWEB", "IPv6"); err != nil {
		recordIPv6RuleState(false, true)
		setupIPv6FilterBlock(bin, telegramV6)
		unsupported := strings.Contains(err.Error(), "Table does not exist") || strings.Contains(err.Error(), "can't initialize")
		ip6RetryBackoffSec.Store(nextIPv6RetryBackoffSec(interval, unsupported))
		if !unsupported {
			logf("redirect: IPv6 rules retry failed: %v", err)
		}
		return
	}
	ip6RetryBackoffSec.Store(0)
	cleanupIPv6FilterBlock(bin, telegramV6)
	setupCallsBypass(bin)
	setupTetherMSS(bin)
	recordIPv6RuleState(true, false)
	logf("redirect: IPv6 rules restored on retry; Telegram IPv6 is back on the WSS transport")
}
