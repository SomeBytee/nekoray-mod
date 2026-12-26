package main

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func testCfg() *config {
	cfg := &config{
		SocksAddr: "127.0.0.1:2080",
		Apps: []appCfg{
			{Entry: "game.exe", Enabled: true},
			{Entry: "chrome", Enabled: true}, // no extension -> chrome.exe
			{Entry: `D:\Games\`, Enabled: true},
			{Entry: "folder:E:/Steam", Enabled: true},
			{Entry: `C:\Tools\app.exe`, Enabled: true},
			{Entry: "disabled.exe", Enabled: false},
			{Entry: "*.exe", Enabled: true}, // wildcard ignored
		},
		ExcludeExePaths: []string{`C:\Nekoray\nekoray.exe`, "core.exe"},
	}
	if err := cfg.validate(); err != nil {
		panic(err)
	}
	return cfg
}

func TestMatching(t *testing.T) {
	m := newMatcher(testCfg())
	cases := []struct {
		path string
		want bool
	}{
		{`C:\Program Files\Game\GAME.EXE`, true},
		{`C:\x\chrome.exe`, true},
		{`d:\games\sub\deep\app.exe`, true},
		{`D:\Games2\app.exe`, false},
		{`D:\Games`, false}, // the folder itself is not an exe under it
		{`E:\Steam\steam.exe`, true},
		{`e:/steam/games/x.exe`, true},
		{`C:\Tools\app.exe`, true},
		{`C:\Other\app.exe`, false},
		{`C:\x\disabled.exe`, false},
		{`C:\Nekoray\nekoray.exe`, false},
		{`C:\anywhere\core.exe`, false}, // excluded by name
		{`C:\x\random.exe`, false},
		{"", false},
	}
	for _, c := range cases {
		if got := m.match(c.path); got != c.want {
			t.Errorf("match(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

func TestEntryParsing(t *testing.T) {
	cases := []struct {
		raw  string
		kind entryKind
		val  string
	}{
		{"game.exe", kindName, "game.exe"},
		{"game", kindName, "game.exe"},
		{`C:\Games\game.exe`, kindPath, `c:\games\game.exe`},
		{`D:\Games\`, kindFolder, `d:\games\`},
		{`D:\Games`, kindFolder, `d:\games\`},
		{"folder:D:/Games", kindFolder, `d:\games\`},
		{`"C:\My Games\game.exe"`, kindPath, `c:\my games\game.exe`},
	}
	for _, c := range cases {
		e, ok := parseEntry(c.raw)
		if !ok || e.kind != c.kind || e.value != c.val {
			t.Errorf("parseEntry(%q) = %+v ok=%v, want kind=%d val=%q", c.raw, e, ok, c.kind, c.val)
		}
	}
	if _, ok := parseEntry("*.exe"); ok {
		t.Error("wildcard entry must be rejected")
	}
}

func TestPacketRewriteV4TCP(t *testing.T) {
	pkt := buildTCP4(netip.MustParseAddr("192.168.1.5"), 12345,
		netip.MustParseAddr("93.184.216.34"), 443, tcpSYN, []byte("hello world"))
	in, ok := parsePacket(pkt)
	if !ok {
		t.Fatal("parse failed")
	}
	if !verifyChecksums(pkt, in) {
		t.Fatal("built packet checksums invalid")
	}
	rewriteAddrs(pkt, in, netip.MustParseAddr("127.0.0.1"), 12345,
		netip.MustParseAddr("127.0.0.1"), 2081)
	in2, _ := parsePacket(pkt)
	if in2.src.String() != "127.0.0.1" || in2.dstPort != 2081 || in2.srcPort != 12345 {
		t.Errorf("bad rewrite %+v", in2)
	}
	if !verifyChecksums(pkt, in2) {
		t.Error("checksums invalid after rewrite")
	}
	// Reflect back.
	rewriteAddrs(pkt, in2, netip.MustParseAddr("93.184.216.34"), 443,
		netip.MustParseAddr("192.168.1.5"), 12345)
	in3, _ := parsePacket(pkt)
	if in3.src.String() != "93.184.216.34" || !verifyChecksums(pkt, in3) {
		t.Error("reflect-back rewrite bad")
	}
}

func TestPacketRewriteV6UDP(t *testing.T) {
	pkt := buildUDP6(netip.MustParseAddr("2001:db8::5"), 5353,
		netip.MustParseAddr("2001:4860:4860::8888"), 53, []byte("dns"))
	in, ok := parsePacket(pkt)
	if !ok || in.version != 6 || in.dstPort != 53 {
		t.Fatalf("parse v6 failed ok=%v %+v", ok, in)
	}
	rewriteAddrs(pkt, in, netip.IPv6Loopback(), 5353, netip.IPv6Loopback(), 2082)
	in2, _ := parsePacket(pkt)
	if !in2.dst.IsLoopback() || !verifyChecksums(pkt, in2) {
		t.Error("v6 rewrite/checksum bad")
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	for _, p := range [][]byte{nil, {0x45}, {0x60, 1, 2}, make([]byte, 100)} {
		if _, ok := parsePacket(p); ok {
			// all-zero is version 0 -> not ok; others truncated
			t.Errorf("parsePacket(%v) unexpectedly ok", p[:min(4, len(p))])
		}
	}
}

func TestDecisionPolicy(t *testing.T) {
	cfg := testCfg()
	cases := []struct {
		dst     string
		port    uint16
		matched bool
		want    bool
	}{
		{"93.184.216.34", 443, true, true},
		{"93.184.216.34", 443, false, false},
		{"192.168.1.1", 443, true, false},
		{"192.168.1.1", 53, true, true}, // DNS LAN override
		{"10.1.2.3", 53, true, true},
		{"127.0.0.1", 53, true, false}, // local resolver
		{"127.0.0.53", 53, true, false},
		{"8.8.8.8", 53, true, true},
		{"224.0.0.251", 5353, true, false},
		{"255.255.255.255", 53, true, false},
		{"169.254.1.1", 80, true, false},
		{"100.64.1.1", 443, true, false}, // CGNAT
		{"172.16.0.1", 443, true, false},
		{"172.32.0.1", 443, true, true},
		{"127.0.0.1", 2080, true, false}, // socks itself
		{"2001:4860:4860::8888", 53, true, true},
		{"fe80::1", 53, true, true}, // DNS override even link-local
		{"fe80::1", 443, true, false},
		{"fd00::1", 443, true, false},
		{"::1", 53, true, false},
	}
	for _, c := range cases {
		got := decideRedirect(cfg, 2081, 2082, protoUDP, netip.MustParseAddr(c.dst), c.port, c.matched)
		if got != c.want {
			t.Errorf("decide(%s:%d matched=%v) = %v, want %v", c.dst, c.port, c.matched, got, c.want)
		}
	}
	// dnsThroughTunnel=false: LAN DNS direct, public DNS still tunneled.
	no := false
	cfg.DnsThroughTunnel = &no
	cfg.validate()
	if decideRedirect(cfg, 2081, 2082, protoUDP, netip.MustParseAddr("192.168.1.1"), 53, true) {
		t.Error("dnsThroughTunnel=false must keep LAN DNS direct")
	}
	if !decideRedirect(cfg, 2081, 2082, protoUDP, netip.MustParseAddr("8.8.8.8"), 53, true) {
		t.Error("public DNS should still redirect when dnsThroughTunnel=false")
	}
	// ipv6=false
	cfg2 := testCfg()
	cfg2.IPv6 = &no
	cfg2.validate()
	if decideRedirect(cfg2, 2081, 2082, protoTCP, netip.MustParseAddr("2606:4700::1"), 443, true) {
		t.Error("ipv6=false must bypass v6")
	}
}

func TestPrivateClassification(t *testing.T) {
	direct := []string{"10.0.0.1", "172.16.5.4", "192.168.0.1", "127.0.0.1",
		"169.254.0.1", "224.0.0.1", "255.255.255.255", "0.0.0.0", "100.64.0.1",
		"fd12::1", "fe80::1", "::1", "ff02::1"}
	public := []string{"8.8.8.8", "1.1.1.1", "172.32.0.1", "193.168.1.1", "2606:4700::1"}
	for _, s := range direct {
		if !isDirectDst(netip.MustParseAddr(s)) {
			t.Errorf("%s should be direct", s)
		}
	}
	for _, s := range public {
		if isDirectDst(netip.MustParseAddr(s)) {
			t.Errorf("%s should not be direct", s)
		}
	}
}

func newTestProcessor() *processor {
	cfg := testCfg()
	now := time.Now()
	return &processor{
		cfg: cfg, match: newMatcher(cfg), flows: newFlowTable(),
		relayTcpPort: 2081, relayUdpPort: 2082, v6RelayOK: true,
		excludePids: map[int]bool{999: true},
		now:         func() time.Time { return now },
		attribute: func(proto uint8, srcPort uint16, dst netip.Addr, dstPort uint16) (int, string, bool) {
			return 4242, `D:\Games\game.exe`, true
		},
	}
}

func TestProcessorRedirectAndReflect(t *testing.T) {
	pr := newTestProcessor()
	pkt := buildTCP4(netip.MustParseAddr("192.168.1.5"), 12345,
		netip.MustParseAddr("93.184.216.34"), 443, tcpSYN, nil)
	res := pr.process(pkt, true, false)
	// app->relay reflection must be OUTBOUND loopback: inbound
	// loopback injection never reaches the relay (mod13:
	// redirects=13, relayTcpAccepts=0).
	if !res.changed || !res.outbound || res.reflect != 1 {
		t.Fatalf("SYN not redirected outbound to relay: %+v", res)
	}
	in, _ := parsePacket(pkt)
	if in.dst.String() != "127.0.0.1" || in.dstPort != 2081 || in.srcPort != 12345 {
		t.Errorf("redirected packet wrong: %+v", in)
	}
	if !verifyChecksums(pkt, in) {
		t.Error("checksums bad after redirect")
	}
	// Reply from relay.
	reply := buildTCP4(netip.MustParseAddr("127.0.0.1"), 2081,
		netip.MustParseAddr("127.0.0.1"), 12345, tcpSYN|tcpACK, nil)
	res = pr.process(reply, true, true)
	if !res.changed || res.outbound || res.reflect != 2 {
		t.Fatalf("reply not reflected: %+v", res)
	}
	rin, _ := parsePacket(reply)
	if rin.src.String() != "93.184.216.34" || rin.srcPort != 443 ||
		rin.dst.String() != "192.168.1.5" || rin.dstPort != 12345 {
		t.Errorf("reflected reply wrong: %+v", rin)
	}
	if !verifyChecksums(reply, rin) {
		t.Error("checksums bad after reflect")
	}
}

func buildUDP4(src netip.Addr, srcPort uint16, dst netip.Addr, dstPort uint16, payload []byte) []byte {
	p := make([]byte, 20+8+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	p[8] = 64
	p[9] = protoUDP
	s, d := src.As4(), dst.As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	binary.BigEndian.PutUint16(p[10:12], checksum(p[:20]))
	binary.BigEndian.PutUint16(p[20:22], srcPort)
	binary.BigEndian.PutUint16(p[22:24], dstPort)
	binary.BigEndian.PutUint16(p[24:26], uint16(8+len(payload)))
	copy(p[28:], payload)
	c := l4Checksum(src, dst, protoUDP, p[20:])
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(p[26:28], c)
	return p
}

// app->relay reflection is outbound for new AND existing flows, TCP
// and UDP; relay->app stays inbound (reflect=2).
func TestProcessorReflectionOutboundTCPUDP(t *testing.T) {
	local := netip.MustParseAddr("192.168.1.5")
	orig := netip.MustParseAddr("93.184.216.34")
	cases := []struct {
		name      string
		relayPort uint16
		appPort   uint16
		newPkt    func() []byte
		nextPkt   func() []byte
		replyPkt  func() []byte
	}{
		{
			name: "tcp", relayPort: 2081, appPort: 12345,
			newPkt:  func() []byte { return buildTCP4(local, 12345, orig, 443, tcpSYN, nil) },
			nextPkt: func() []byte { return buildTCP4(local, 12345, orig, 443, tcpACK, []byte("data")) },
			replyPkt: func() []byte {
				return buildTCP4(netip.MustParseAddr("127.0.0.1"), 2081, netip.MustParseAddr("127.0.0.1"), 12345, tcpSYN|tcpACK, nil)
			},
		},
		{
			name: "udp", relayPort: 2082, appPort: 12346,
			newPkt:  func() []byte { return buildUDP4(local, 12346, orig, 443, []byte("one")) },
			nextPkt: func() []byte { return buildUDP4(local, 12346, orig, 443, []byte("two")) },
			replyPkt: func() []byte {
				return buildUDP4(netip.MustParseAddr("127.0.0.1"), 2082, netip.MustParseAddr("127.0.0.1"), 12346, []byte("back"))
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pr := newTestProcessor()
			for _, stage := range []struct {
				what string
				pkt  []byte
			}{{"new flow", c.newPkt()}, {"existing flow", c.nextPkt()}} {
				res := pr.process(stage.pkt, true, false)
				if !res.changed || !res.outbound || res.reflect != 1 {
					t.Fatalf("%s: want changed outbound reflect=1, got %+v", stage.what, res)
				}
				in, _ := parsePacket(stage.pkt)
				if in.src.String() != "127.0.0.1" || in.srcPort != c.appPort ||
					in.dst.String() != "127.0.0.1" || in.dstPort != c.relayPort {
					t.Errorf("%s: rewritten packet wrong: %+v", stage.what, in)
				}
				if !verifyChecksums(stage.pkt, in) {
					t.Errorf("%s: checksums bad after rewrite", stage.what)
				}
			}
			reply := c.replyPkt()
			res := pr.process(reply, true, true)
			if !res.changed || res.outbound || res.reflect != 2 {
				t.Fatalf("relay->app: want changed inbound reflect=2, got %+v", res)
			}
			rin, _ := parsePacket(reply)
			if rin.src != orig || rin.srcPort != 443 || rin.dst != local || rin.dstPort != c.appPort {
				t.Errorf("relay->app reflected packet wrong: %+v", rin)
			}
			if !verifyChecksums(reply, rin) {
				t.Error("relay->app checksums bad after reflect")
			}
		})
	}
}

func TestProcessorDirectCases(t *testing.T) {
	pr := newTestProcessor()
	// Mid-connection TCP (no SYN): direct even for selected app.
	pkt := buildTCP4(netip.MustParseAddr("192.168.1.5"), 12346,
		netip.MustParseAddr("93.184.216.34"), 443, tcpACK, []byte("data"))
	if res := pr.process(pkt, true, false); res.changed {
		t.Error("mid-connection packet must go direct")
	}
	// LAN dst: direct.
	pkt = buildTCP4(netip.MustParseAddr("192.168.1.5"), 12347,
		netip.MustParseAddr("192.168.1.1"), 80, tcpSYN, nil)
	if res := pr.process(pkt, true, false); res.changed {
		t.Error("LAN packet must go direct")
	}
	// Unknown owner: direct (fail-open).
	pr.attribute = func(uint8, uint16, netip.Addr, uint16) (int, string, bool) { return 0, "", false }
	pkt = buildTCP4(netip.MustParseAddr("192.168.1.5"), 12348,
		netip.MustParseAddr("93.184.216.34"), 443, tcpSYN, nil)
	if res := pr.process(pkt, true, false); res.changed {
		t.Error("unknown owner must go direct")
	}
}

func TestProcessorTCPPortCollision(t *testing.T) {
	pr := newTestProcessor()
	p1 := buildTCP4(netip.MustParseAddr("192.168.1.5"), 12345,
		netip.MustParseAddr("93.184.216.34"), 443, tcpSYN, nil)
	if res := pr.process(p1, true, false); !res.changed {
		t.Fatal("first SYN should redirect")
	}
	p2 := buildTCP4(netip.MustParseAddr("192.168.1.5"), 12345,
		netip.MustParseAddr("1.1.1.1"), 443, tcpSYN, nil)
	if res := pr.process(p2, true, false); res.changed {
		t.Error("colliding second TCP flow must fail open (direct)")
	}
}

func TestFlowPurge(t *testing.T) {
	ft := newFlowTable()
	seedFlow(ft, protoUDP, 40002, "8.8.8.8", 53)
	ft.purge(time.Now().Add(2 * time.Hour))
	if r, _ := ft.counts(); r != 0 {
		t.Errorf("expired flow not purged, redir=%d", r)
	}
	if ft.lookupRelay(protoUDP, false, 40002) != nil {
		t.Error("byRelay entry not purged")
	}
}

func TestSocksUDPCodec(t *testing.T) {
	b := socksUDPEncode(netip.MustParseAddr("8.8.8.8"), 53, []byte("query"))
	addr, port, payload, ok := socksUDPDecode(b)
	if !ok || addr.String() != "8.8.8.8" || port != 53 || string(payload) != "query" {
		t.Errorf("udp codec v4 bad: %v %d %q %v", addr, port, payload, ok)
	}
	b = socksUDPEncode(netip.MustParseAddr("2001:4860:4860::8888"), 53, []byte("q"))
	addr, port, payload, ok = socksUDPDecode(b)
	if !ok || addr.String() != "2001:4860:4860::8888" || port != 53 || string(payload) != "q" {
		t.Errorf("udp codec v6 bad: %v %d %q %v", addr, port, payload, ok)
	}
	if _, _, _, ok := socksUDPDecode([]byte{0, 0, 1, 1, 8, 8, 8, 8, 0, 53}); ok {
		t.Error("fragmented SOCKS UDP must be rejected")
	}
}

func TestSelftestChecks(t *testing.T) {
	for _, r := range selftestChecks() {
		if r.err == errSkipUDP || r.err == errSkipDriver {
			t.Logf("skipped %s: %v", r.name, r.err)
			continue
		}
		if r.err != nil {
			t.Errorf("selftest %s: %v", r.name, r.err)
		}
	}
}

func TestConfigValidation(t *testing.T) {
	cfg := &config{SocksAddr: "127.0.0.1:2080", Apps: []appCfg{{Entry: "x.exe", Enabled: true}}}
	if err := cfg.validate(); err != nil {
		t.Error(err)
	}
	if !cfg.dnsTunnel || !cfg.ipv6 {
		t.Error("defaults: dnsThroughTunnel/ipv6 must default true")
	}
	bad := &config{SocksAddr: "nonsense", Apps: cfg.Apps}
	if err := bad.validate(); err == nil {
		t.Error("bad socksAddr must fail")
	}
	none := &config{SocksAddr: "127.0.0.1:2080"}
	if err := none.validate(); err == nil {
		t.Error("no enabled apps must fail")
	}
}

func TestDnsRelayDst(t *testing.T) {
	cases := []struct {
		dst     string
		port    uint16
		want    string
		rewrote bool
	}{
		{"192.168.0.1", 53, "8.8.8.8", true},                                    // LAN router (user log)
		{"fe80::c036:73ff:fec1:38ce", 53, "2001:4860:4860::8888", true},         // link-local (user log)
		{"2a01:5ec0:7800:734b:1:0:6969:e11e", 53, "2001:4860:4860::8888", true}, // ISP v6 (user log)
		{"8.8.8.8", 53, "8.8.8.8", false},
		{"1.1.1.1", 53, "1.1.1.1", false},
		{"2001:4860:4860::8888", 53, "2001:4860:4860::8888", false},
		{"192.168.0.1", 443, "192.168.0.1", false}, // non-DNS untouched
		{"142.251.110.95", 443, "142.251.110.95", false},
	}
	for _, c := range cases {
		got, rw := dnsRelayDst(netip.MustParseAddr(c.dst), c.port)
		if got.String() != c.want || rw != c.rewrote {
			t.Errorf("dnsRelayDst(%s,%d) = %s,%v want %s,%v", c.dst, c.port, got, rw, c.want, c.rewrote)
		}
	}
}
