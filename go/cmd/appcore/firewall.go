package main

import (
	"fmt"
	"strings"
)

// Windows Firewall rule argument construction (pure, unit-testable on
// any OS; the netsh execution lives in engine_windows.go).
//
// History: mod12/13 added one rule per protocol under a single shared
// name with remoteip=127.0.0.1,::1, which netsh rejects as an invalid
// parameter (user mod13 log), so no rule was ever created and the log
// was flooded with the netsh usage dump. Now: distinct rule name per
// protocol, and a least-privilege-first fallback chain of variants
// tried until one adds AND verifies via `show rule`:
//
//	a program+protocol+localport+remoteip=localsubnet+profile=any
//	b program+protocol+localport+profile=any
//	c protocol+localport+remoteip=localsubnet+profile=any
//	d program+profile=any (dir=in)
//
// localsubnet is broader than loopback-only, but variants a/c are
// still scoped to this exe (a) and/or the single relay port (a, c).
// The reflected app->relay traffic is injected outbound on loopback
// (see flow.go) and may need no inbound rule at all; the rule is
// belt-and-braces so the relay accept is never firewall-blocked, and
// failure to add it must not abort capture.

const fwRuleName = "Nekoray Split Connection (appcore relay)"

// fwRuleNameFor is the per-protocol rule name; proto is "TCP"/"UDP".
func fwRuleNameFor(proto string) string { return fwRuleName + " " + proto }

// fwAllRuleNames: legacy shared name (mod<=13) plus both per-protocol
// names. All are deleted before adding and on exit so stale rules
// from a crashed run never accumulate (netsh allows duplicate names).
func fwAllRuleNames() []string {
	return []string{fwRuleName, fwRuleNameFor("TCP"), fwRuleNameFor("UDP")}
}

type fwVariant struct {
	letter string
	// args for `netsh advfirewall firewall <args...>`.
	args []string
	// verifyPort is the localport the `show rule` output must
	// mention; 0 = variant has no localport (d), skip port check.
	verifyPort uint16
}

// fwAddRuleVariants builds the fallback chain for one protocol.
// exe is the absolute appcore.exe path, port the relay port.
func fwAddRuleVariants(exe, proto string, port uint16) []fwVariant {
	name := "name=" + fwRuleNameFor(proto)
	program := "program=" + exe
	protocol := "protocol=" + proto
	localport := fmt.Sprintf("localport=%d", port)
	base := []string{"add", "rule", name, "dir=in", "action=allow"}
	mk := func(letter string, verifyPort uint16, extra ...string) fwVariant {
		args := append(append([]string{}, base...), extra...)
		args = append(args, "profile=any", "enable=yes")
		return fwVariant{letter: letter, args: args, verifyPort: verifyPort}
	}
	return []fwVariant{
		mk("a", port, program, protocol, localport, "remoteip=localsubnet"),
		mk("b", port, program, protocol, localport),
		mk("c", port, protocol, localport, "remoteip=localsubnet"),
		mk("d", 0, program),
	}
}

func fwDeleteRuleArgs(name string) []string {
	return []string{"delete", "rule", "name=" + name}
}

func fwShowRuleArgs(name string) []string {
	return []string{"show", "rule", "name=" + name}
}

// fwVerifyRuleOutput reports whether `netsh advfirewall firewall show
// rule name=<name>` output actually describes the rule: it must
// mention the rule name and, when verifyPort != 0, the relay port.
// (Rule name and port digits are literal even in localized netsh
// output; the surrounding labels are not checked.)
func fwVerifyRuleOutput(out, name string, verifyPort uint16) bool {
	if !strings.Contains(out, name) {
		return false
	}
	if verifyPort != 0 && !strings.Contains(out, fmt.Sprintf("%d", verifyPort)) {
		return false
	}
	return true
}

// trimNetshOutput reduces netsh output to its first non-empty line,
// capped at ~200 chars. A failed netsh add prints a multi-page usage
// dump; only the first line ("One or more essential parameters were
// not entered", "The parameter is incorrect", ...) is useful in logs.
func trimNetshOutput(out string) string {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if r := []rune(line); len(r) > 200 {
			return string(r[:197]) + "..."
		}
		return line
	}
	return ""
}
