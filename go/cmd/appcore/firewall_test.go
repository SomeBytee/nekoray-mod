package main

import (
	"reflect"
	"strings"
	"testing"
)

// Pure argument construction only — no netsh execution in tests.

func TestFirewallVariantArgs(t *testing.T) {
	exe := `C:\Nekoray\appcore.exe`
	name := "name=Nekoray Split Connection (appcore relay) TCP"
	want := []fwVariant{
		{"a", []string{"add", "rule", name, "dir=in", "action=allow",
			"program=" + exe, "protocol=TCP", "localport=2081",
			"remoteip=localsubnet", "profile=any", "enable=yes"}, 2081},
		{"b", []string{"add", "rule", name, "dir=in", "action=allow",
			"program=" + exe, "protocol=TCP", "localport=2081",
			"profile=any", "enable=yes"}, 2081},
		{"c", []string{"add", "rule", name, "dir=in", "action=allow",
			"protocol=TCP", "localport=2081",
			"remoteip=localsubnet", "profile=any", "enable=yes"}, 2081},
		{"d", []string{"add", "rule", name, "dir=in", "action=allow",
			"program=" + exe, "profile=any", "enable=yes"}, 0},
	}
	got := fwAddRuleVariants(exe, "TCP", 2081)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("TCP variants:\n got %+v\nwant %+v", got, want)
	}
	// UDP: distinct name, protocol and port.
	udp := fwAddRuleVariants(exe, "UDP", 2082)
	if len(udp) != 4 {
		t.Fatalf("UDP variants = %d, want 4", len(udp))
	}
	joined := strings.Join(udp[0].args, " ")
	for _, sub := range []string{
		"name=Nekoray Split Connection (appcore relay) UDP",
		"protocol=UDP", "localport=2082", "remoteip=localsubnet",
	} {
		if !strings.Contains(joined, sub) {
			t.Errorf("UDP variant a missing %q: %s", sub, joined)
		}
	}
	// Regression (mod13): remoteip=127.0.0.1,::1 is invalid in netsh
	// and must never be generated again.
	for _, v := range append(got, udp...) {
		for _, a := range v.args {
			if strings.Contains(a, "127.0.0.1") || strings.Contains(a, "::1") {
				t.Errorf("variant %s contains invalid loopback remoteip arg %q", v.letter, a)
			}
		}
	}
}

func TestFirewallRuleNamesAndDeleteShowArgs(t *testing.T) {
	wantNames := []string{
		"Nekoray Split Connection (appcore relay)",
		"Nekoray Split Connection (appcore relay) TCP",
		"Nekoray Split Connection (appcore relay) UDP",
	}
	if got := fwAllRuleNames(); !reflect.DeepEqual(got, wantNames) {
		t.Errorf("fwAllRuleNames = %v, want %v", got, wantNames)
	}
	if got, want := fwDeleteRuleArgs(wantNames[1]),
		[]string{"delete", "rule", "name=" + wantNames[1]}; !reflect.DeepEqual(got, want) {
		t.Errorf("delete args = %v, want %v", got, want)
	}
	if got, want := fwShowRuleArgs(wantNames[2]),
		[]string{"show", "rule", "name=" + wantNames[2]}; !reflect.DeepEqual(got, want) {
		t.Errorf("show args = %v, want %v", got, want)
	}
}

func TestFirewallVerifyRuleOutput(t *testing.T) {
	name := fwRuleNameFor("TCP")
	out := "Rule Name:                            " + name + "\n" +
		"Enabled:                              Yes\n" +
		"Direction:                            In\n" +
		"LocalPort:                            2081\n"
	if !fwVerifyRuleOutput(out, name, 2081) {
		t.Error("matching name+port must verify")
	}
	if fwVerifyRuleOutput(out, name, 2082) {
		t.Error("wrong port must not verify")
	}
	if fwVerifyRuleOutput(out, fwRuleNameFor("UDP"), 2081) {
		t.Error("wrong rule name must not verify")
	}
	// Variant d has no localport: name alone verifies.
	if !fwVerifyRuleOutput("Rule Name: "+name+"\nLocalPort: Any\n", name, 0) {
		t.Error("verifyPort=0 must verify on name alone")
	}
	if fwVerifyRuleOutput("No rules match the specified criteria.", name, 2081) {
		t.Error("no-match output must not verify")
	}
}

func TestTrimNetshOutput(t *testing.T) {
	usageDump := "\n\nThe parameter is incorrect.\n\nUsage: add rule name=<string> ...\n" +
		strings.Repeat("more usage\n", 50)
	if got := trimNetshOutput(usageDump); got != "The parameter is incorrect." {
		t.Errorf("trimNetshOutput = %q, want first non-empty line only", got)
	}
	if got := trimNetshOutput("  \n\n"); got != "" {
		t.Errorf("trimNetshOutput(blank) = %q, want empty", got)
	}
	long := strings.Repeat("x", 500)
	got := trimNetshOutput(long)
	if len([]rune(got)) != 200 || !strings.HasSuffix(got, "...") {
		t.Errorf("trimNetshOutput(long) len=%d suffix ok=%v, want 200 runes ending ...",
			len([]rune(got)), strings.HasSuffix(got, "..."))
	}
}
