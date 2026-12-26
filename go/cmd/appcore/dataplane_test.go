package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// Packet-sequence simulation tests (mod15 data-plane audit): a full
// reflected TCP handshake + data + close, UDP DNS, and IPv6, verifying
// seq/ack/flags/options/checksums at every step. The relay is the
// real TCP endpoint, so seq numbers must pass through reflection
// untouched; only addresses/ports (and an oversize MSS) may change.

func tcpOptions(mss uint16) []byte {
	// MSS, NOP, WindowScale=7, NOP, NOP, SACK-permitted,
	// NOP, NOP, Timestamps TSval=0x11223344 TSecr=0x55667788.
	return []byte{
		2, 4, byte(mss >> 8), byte(mss),
		1,
		3, 3, 7,
		1, 1,
		4, 2,
		1, 1,
		8, 10, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
	}
}

func buildTCP4Full(src netip.Addr, srcPort uint16, dst netip.Addr, dstPort uint16,
	flags uint8, seq, ack uint32, window uint16, opts, payload []byte) []byte {
	hdrLen := 20 + len(opts)
	p := make([]byte, 20+hdrLen+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	p[8] = 64
	p[9] = protoTCP
	s, d := src.As4(), dst.As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	binary.BigEndian.PutUint16(p[10:12], checksum(p[:20]))
	t := p[20:]
	binary.BigEndian.PutUint16(t[0:2], srcPort)
	binary.BigEndian.PutUint16(t[2:4], dstPort)
	binary.BigEndian.PutUint32(t[4:8], seq)
	binary.BigEndian.PutUint32(t[8:12], ack)
	t[12] = byte(hdrLen/4) << 4
	t[13] = flags
	binary.BigEndian.PutUint16(t[14:16], window)
	copy(t[20:], opts)
	copy(t[hdrLen:], payload)
	binary.BigEndian.PutUint16(t[16:18], l4Checksum(4, src, dst, protoTCP, t))
	return p
}

func buildTCP6Full(src netip.Addr, srcPort uint16, dst netip.Addr, dstPort uint16,
	flags uint8, seq, ack uint32, opts, payload []byte) []byte {
	hdrLen := 20 + len(opts)
	p := make([]byte, 40+hdrLen+len(payload))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:6], uint16(hdrLen+len(payload)))
	p[6] = protoTCP
	p[7] = 64
	s, d := src.As16(), dst.As16()
	copy(p[8:24], s[:])
	copy(p[24:40], d[:])
	t := p[40:]
	binary.BigEndian.PutUint16(t[0:2], srcPort)
	binary.BigEndian.PutUint16(t[2:4], dstPort)
	binary.BigEndian.PutUint32(t[4:8], seq)
	binary.BigEndian.PutUint32(t[8:12], ack)
	t[12] = byte(hdrLen/4) << 4
	t[13] = flags
	binary.BigEndian.PutUint16(t[14:16], 65535)
	copy(t[20:], opts)
	copy(t[hdrLen:], payload)
	binary.BigEndian.PutUint16(t[16:18], l4Checksum(6, src, dst, protoTCP, t))
	return p
}

func tcpSeqAck(p []byte, in pktInfo) (seq, ack uint32, window uint16) {
	t := p[in.l4Off:]
	return binary.BigEndian.Uint32(t[4:8]), binary.BigEndian.Uint32(t[8:12]),
		binary.BigEndian.Uint16(t[14:16])
}

func tcpMSS(p []byte, in pktInfo) (uint16, bool) {
	hdrLen := int(p[in.l4Off+12]>>4) * 4
	opts := p[in.l4Off+20 : in.l4Off+hdrLen]
	for len(opts) > 0 {
		if opts[0] == 0 {
			break
		}
		if opts[0] == 1 {
			opts = opts[1:]
			continue
		}
		if len(opts) < 2 || int(opts[1]) > len(opts) {
			break
		}
		if opts[0] == 2 && opts[1] == 4 {
			return binary.BigEndian.Uint16(opts[2:4]), true
		}
		opts = opts[opts[1]:]
	}
	return 0, false
}

// Full reflected connection: app SYN (ISN A) -> relay listener;
// relay SYN-ACK (ISN R, ack A+1) -> app; data both ways; FIN/RST.
func TestReflectedTCPSequence(t *testing.T) {
	pr := newTestProcessor()
	local := netip.MustParseAddr("192.168.1.5")
	orig := netip.MustParseAddr("93.184.216.34")
	const appPort, origPort = 12345, 443
	const isnApp, isnRelay = 100000, 900000

	// 1. App SYN with loopback-sized MSS must be clamped for relay.
	syn := buildTCP4Full(local, appPort, orig, origPort, tcpSYN, isnApp, 0, 64240, tcpOptions(65495), nil)
	res := pr.process(syn, true, false)
	if !res.changed || !res.outbound || res.reflect != 1 {
		t.Fatalf("SYN not redirected: %+v", res)
	}
	in, _ := parsePacket(syn)
	if in.src.String() != "127.0.0.1" || in.dst.String() != "127.0.0.1" || in.dstPort != pr.relayTcpPort {
		t.Errorf("SYN rewrite wrong: %+v", in)
	}
	if seq, _, win := tcpSeqAck(syn, in); seq != isnApp || win != 64240 {
		t.Errorf("SYN seq/window changed: seq=%d win=%d", seq, win)
	}
	if mss, ok := tcpMSS(syn, in); !ok || mss != 1460 {
		t.Errorf("SYN MSS = %d ok=%v, want clamped 1460", mss, ok)
	}
	if !verifyChecksums(syn, in) {
		t.Error("SYN checksums invalid after reflection")
	}

	// 2. Relay SYN-ACK: seq is relay ISN, ack = app ISN+1, source
	// spoofed back to orig; loopback MSS clamped for the app.
	synAck := buildTCP4Full(netip.MustParseAddr("127.0.0.1"), pr.relayTcpPort,
		netip.MustParseAddr("127.0.0.1"), appPort, tcpSYN|tcpACK, isnRelay, isnApp+1, 65535, tcpOptions(65495), nil)
	res = pr.process(synAck, true, true)
	if !res.changed || res.outbound || res.reflect != 2 {
		t.Fatalf("SYN-ACK not reflected inbound: %+v", res)
	}
	in, _ = parsePacket(synAck)
	if in.src != orig || in.srcPort != origPort || in.dst != local || in.dstPort != appPort {
		t.Errorf("SYN-ACK reflect wrong: %+v", in)
	}
	if seq, ack, _ := tcpSeqAck(synAck, in); seq != isnRelay || ack != isnApp+1 {
		t.Errorf("SYN-ACK seq/ack changed: seq=%d ack=%d", seq, ack)
	}
	if mss, _ := tcpMSS(synAck, in); mss != 1460 {
		t.Errorf("SYN-ACK MSS = %d, want clamped 1460", mss)
	}
	if !verifyChecksums(synAck, in) {
		t.Error("SYN-ACK checksums invalid after reflection")
	}

	// 3. App ACK + data, seq continuing from app ISN.
	data := buildTCP4Full(local, appPort, orig, origPort, tcpACK|0x08, isnApp+1, isnRelay+1, 64240, nil, []byte("GET / HTTP/1.1\r\n\r\n"))
	res = pr.process(data, true, false)
	in, _ = parsePacket(data)
	if !res.changed || res.reflect != 1 || !verifyChecksums(data, in) {
		t.Errorf("app data not reflected cleanly: %+v", res)
	}
	if seq, ack, _ := tcpSeqAck(data, in); seq != isnApp+1 || ack != isnRelay+1 {
		t.Errorf("app data seq/ack changed: %d/%d", seq, ack)
	}

	// 4. Relay data back, seq continuing from relay ISN.
	reply := buildTCP4Full(netip.MustParseAddr("127.0.0.1"), pr.relayTcpPort,
		netip.MustParseAddr("127.0.0.1"), appPort, tcpACK|0x08, isnRelay+1, isnApp+19, 65535, nil, []byte("HTTP/1.1 200 OK"))
	res = pr.process(reply, true, true)
	in, _ = parsePacket(reply)
	if !res.changed || res.reflect != 2 || in.src != orig || !verifyChecksums(reply, in) {
		t.Errorf("reply data not reflected cleanly: %+v src=%s", res, in.src)
	}
	if seq, ack, _ := tcpSeqAck(reply, in); seq != isnRelay+1 || ack != isnApp+19 {
		t.Errorf("reply seq/ack changed: %d/%d", seq, ack)
	}

	// 5. FIN from app, then RST from relay: flags preserved, flow
	// expiry pulled into the 15 s grace window.
	fin := buildTCP4Full(local, appPort, orig, origPort, tcpFIN|tcpACK, isnApp+19, isnRelay+16, 64240, nil, nil)
	if res = pr.process(fin, true, false); !res.changed {
		t.Error("FIN not reflected")
	}
	e := pr.flows.lookupRelay(protoTCP, false, appPort)
	if e == nil {
		t.Fatal("flow vanished after FIN")
	}
	if exp := e.expires(); exp.After(time.Now().Add(time.Hour)) {
		t.Errorf("FIN did not start grace expiry: %v", exp)
	}
	rst := buildTCP4Full(netip.MustParseAddr("127.0.0.1"), pr.relayTcpPort,
		netip.MustParseAddr("127.0.0.1"), appPort, tcpRST|tcpACK, isnRelay+16, isnApp+20, 0, nil, nil)
	res = pr.process(rst, true, true)
	in, _ = parsePacket(rst)
	if !res.changed || in.tcpFlags&tcpRST == 0 || in.src != orig || !verifyChecksums(rst, in) {
		t.Errorf("RST not reflected cleanly: %+v flags=%x", res, in.tcpFlags)
	}
	if pr.reflectOut.Load() != 3 || pr.reflectIn.Load() != 3 {
		t.Errorf("reflect counters out=%d in=%d, want 3/3", pr.reflectOut.Load(), pr.reflectIn.Load())
	}
}

// UDP DNS: query redirected, reply source spoofed from the resolver
// the app asked (even though relayDst was rewritten to 8.8.8.8).
func TestReflectedUDPDNS(t *testing.T) {
	pr := newTestProcessor()
	local := netip.MustParseAddr("192.168.1.5")
	resolver := netip.MustParseAddr("192.168.1.1")
	query := buildDNSQuery(0x1234, "example.com", 1)
	pkt := buildUDP4(local, 53000, resolver, 53, query)
	res := pr.process(pkt, true, false)
	if !res.changed || res.reflect != 1 {
		t.Fatalf("DNS query not redirected: %+v", res)
	}
	e := pr.flows.lookupRelay(protoUDP, false, 53000)
	if e == nil || e.relayDst.String() != "8.8.8.8" || e.origDst != resolver {
		t.Fatalf("DNS flow wrong: %+v", e)
	}
	answer := buildDNSAnswer(0x1234, "example.com", netip.MustParseAddr("93.184.216.34"))
	reply := buildUDP4(netip.MustParseAddr("127.0.0.1"), pr.relayUdpPort,
		netip.MustParseAddr("127.0.0.1"), 53000, answer)
	res = pr.process(reply, true, true)
	in, _ := parsePacket(reply)
	if !res.changed || res.reflect != 2 || in.src != resolver || in.srcPort != 53 || in.dst != local {
		t.Errorf("DNS reply spoof wrong: %+v src=%s:%d", res, in.src, in.srcPort)
	}
	if !verifyChecksums(reply, in) {
		t.Error("DNS reply checksums invalid")
	}
	sum, ok := parseDNSSummary(answer)
	if !ok || sum.name != "example.com" || sum.qtype != 1 || sum.rcode != 0 ||
		sum.answers != 1 || sum.firstIP != "93.184.216.34" {
		t.Errorf("DNS summary wrong: %+v ok=%v", sum, ok)
	}
}

func buildDNSQuery(id uint16, name string, qtype uint16) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:2], id)
	binary.BigEndian.PutUint16(b[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(b[4:6], 1)
	for _, label := range splitName(name) {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, 1)
	return b
}

func buildDNSAnswer(id uint16, name string, ip netip.Addr) []byte {
	b := buildDNSQuery(id, name, 1)
	binary.BigEndian.PutUint16(b[2:4], 0x8180) // QR RD RA
	binary.BigEndian.PutUint16(b[6:8], 1)
	b = append(b, 0xc0, 0x0c) // name pointer
	b = binary.BigEndian.AppendUint16(b, 1)
	b = binary.BigEndian.AppendUint16(b, 1)
	b = binary.BigEndian.AppendUint32(b, 300)
	a := ip.As4()
	b = binary.BigEndian.AppendUint16(b, 4)
	b = append(b, a[:]...)
	return b
}

func splitName(name string) []string {
	var out []string
	start := 0
	for i := 0; i < len(name); i++ {
		if name[i] == '.' {
			out = append(out, name[start:i])
			start = i + 1
		}
	}
	return append(out, name[start:])
}

func TestDNSTruncateOversize(t *testing.T) {
	answer := buildDNSAnswer(0x2222, "example.com", netip.MustParseAddr("1.2.3.4"))
	if truncateDNSReply(answer) != nil {
		t.Error("small answer must not be truncated")
	}
	big := append(append([]byte(nil), answer...), make([]byte, 2000)...)
	trunc := truncateDNSReply(big)
	if trunc == nil || len(trunc) >= len(big) {
		t.Fatalf("oversize answer not truncated: %d bytes", len(trunc))
	}
	sum, ok := parseDNSSummary(trunc)
	if !ok || !sum.truncate || sum.answers != 0 || sum.name != "example.com" {
		t.Errorf("truncated reply wrong: %+v ok=%v", sum, ok)
	}
	if truncateDNSReply(make([]byte, 2000)) != nil {
		t.Error("unparsable payload must pass unchanged")
	}
}

// IPv6 TCP + UDP reflection, checksums, MSS clamp at 1440.
func TestReflectedIPv6(t *testing.T) {
	pr := newTestProcessor()
	local := netip.MustParseAddr("2001:db8::5")
	orig := netip.MustParseAddr("2606:4700::6810:85e5")
	syn := buildTCP6Full(local, 12346, orig, 443, tcpSYN, 5000, 0, tcpOptions(65495), nil)
	res := pr.process(syn, true, false)
	in, _ := parsePacket(syn)
	if !res.changed || res.reflect != 1 || !in.dst.IsLoopback() || in.dstPort != pr.relayTcpPort {
		t.Fatalf("v6 SYN not redirected: %+v dst=%s", res, in.dst)
	}
	if mss, _ := tcpMSS(syn, in); mss != 1440 {
		t.Errorf("v6 SYN MSS = %d, want 1440", mss)
	}
	if !verifyChecksums(syn, in) {
		t.Error("v6 SYN checksums invalid")
	}
	synAck := buildTCP6Full(netip.IPv6Loopback(), pr.relayTcpPort, netip.IPv6Loopback(), 12346,
		tcpSYN|tcpACK, 8000, 5001, tcpOptions(65495), nil)
	res = pr.process(synAck, true, true)
	in, _ = parsePacket(synAck)
	if !res.changed || res.reflect != 2 || in.src != orig || in.dst != local || !verifyChecksums(synAck, in) {
		t.Errorf("v6 SYN-ACK reflect wrong: %+v src=%s", res, in.src)
	}
	// v6 UDP DNS to link-local resolver: relayDst rewritten to
	// Google v6, reply spoofed from the link-local resolver.
	dns := buildUDP6(local, 53001, netip.MustParseAddr("fe80::1"), 53, buildDNSQuery(7, "example.com", 28))
	if res = pr.process(dns, true, false); !res.changed {
		t.Fatal("v6 DNS query not redirected")
	}
	e := pr.flows.lookupRelay(protoUDP, true, 53001)
	if e == nil || e.relayDst.String() != "2001:4860:4860::8888" {
		t.Fatalf("v6 DNS flow wrong: %+v", e)
	}
	reply := buildUDP6(netip.IPv6Loopback(), pr.relayUdpPort, netip.IPv6Loopback(), 53001,
		buildDNSAnswer(7, "example.com", netip.MustParseAddr("1.2.3.4")))
	res = pr.process(reply, true, true)
	in, _ = parsePacket(reply)
	if !res.changed || in.src.String() != "fe80::1" || in.dst != local || !verifyChecksums(reply, in) {
		t.Errorf("v6 DNS reply reflect wrong: %+v src=%s", res, in.src)
	}
}

// A v6 packet with v4-mapped addresses checksums over the 16-byte
// pseudo-header; the old code used the 4-byte form and every such
// reflected segment failed checksum at the receiver.
func TestMappedV6Checksum(t *testing.T) {
	src := netip.MustParseAddr("::ffff:192.168.1.5")
	dst := netip.MustParseAddr("::ffff:93.184.216.34")
	pkt := buildTCP6Full(src, 12347, dst, 443, tcpSYN, 1, 0, nil, nil)
	in, ok := parsePacket(pkt)
	if !ok || !verifyChecksums(pkt, in) {
		t.Fatal("mapped-v6 packet built invalid")
	}
	rewriteAddrs(pkt, in, netip.IPv6Loopback(), 12347, netip.IPv6Loopback(), 2081)
	in2, _ := parsePacket(pkt)
	if !verifyChecksums(pkt, in2) {
		t.Error("mapped-v6 rewrite checksum invalid")
	}
	rewriteAddrs(pkt, in2, dst, 443, src, 12347)
	in3, _ := parsePacket(pkt)
	if !verifyChecksums(pkt, in3) {
		t.Error("mapped-v6 reflect-back checksum invalid (pseudo-header family)")
	}
}

// UDP length shorter than IP payload: checksum covers UDP length only.
func TestUDPChecksumRespectsLength(t *testing.T) {
	local := netip.MustParseAddr("192.168.1.5")
	orig := netip.MustParseAddr("8.8.8.8")
	pkt := buildUDP4(local, 53002, orig, 53, []byte("query"))
	// Append IP-level padding beyond the UDP length.
	pkt = append(pkt, 0xde, 0xad, 0xbe, 0xef)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[10], pkt[11] = 0, 0
	binary.BigEndian.PutUint16(pkt[10:12], checksum(pkt[:20]))
	in, ok := parsePacket(pkt)
	if !ok {
		t.Fatal("padded UDP packet rejected")
	}
	rewriteAddrs(pkt, in, netip.MustParseAddr("127.0.0.1"), 53002, netip.MustParseAddr("127.0.0.1"), 2082)
	in2, _ := parsePacket(pkt)
	if !verifyChecksums(pkt, in2) {
		t.Error("padded UDP checksum invalid after rewrite")
	}
}

// Truncated TCP segment must be rejected by parse (passed unchanged),
// not panic mid-rewrite.
func TestParseRejectsTruncatedTCP(t *testing.T) {
	local := netip.MustParseAddr("192.168.1.5")
	orig := netip.MustParseAddr("93.184.216.34")
	pkt := buildTCP4(local, 12348, orig, 443, tcpSYN, nil)
	pkt = pkt[:20+10] // IP header + half a TCP header
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	if _, ok := parsePacket(pkt); ok {
		t.Error("truncated TCP segment must not parse")
	}
	pr := newTestProcessor()
	if res := pr.process(pkt, true, false); res.changed {
		t.Error("truncated TCP packet must pass unchanged")
	}
}

// FakeDNS pool destinations redirect (the mod14 breakage), they do
// not go direct.
func TestFakeIPRedirected(t *testing.T) {
	cfg := testCfg()
	for _, dst := range []string{"198.18.0.1", "198.18.23.45", "198.19.255.254"} {
		if !decideRedirect(cfg, 2081, 2082, protoTCP, netip.MustParseAddr(dst), 443, true) {
			t.Errorf("fake-ip %s must redirect, not go direct", dst)
		}
		if isDirectDst(netip.MustParseAddr(dst)) {
			t.Errorf("fake-ip %s classified direct", dst)
		}
	}
	pr := newTestProcessor()
	pkt := buildTCP4(netip.MustParseAddr("192.168.1.5"), 12349,
		netip.MustParseAddr("198.18.23.45"), 443, tcpSYN, nil)
	if res := pr.process(pkt, true, false); !res.changed {
		t.Error("fake-ip SYN not redirected by processor")
	}
}

// A direct-cached 4-tuple must not swallow a later SYN (new
// connection reusing the tuple), and an unattributed first SYN gets
// only a short direct cache so its retransmit can still redirect.
func TestDirectCacheDoesNotSwallowSYN(t *testing.T) {
	pr := newTestProcessor()
	local := netip.MustParseAddr("192.168.1.5")
	orig := netip.MustParseAddr("93.184.216.34")
	// Mid-connection packet first: cached direct.
	mid := buildTCP4(local, 12350, orig, 443, tcpACK, []byte("data"))
	if res := pr.process(mid, true, false); res.changed {
		t.Fatal("mid-connection packet must go direct")
	}
	// New SYN, same tuple: must re-decide and redirect.
	syn := buildTCP4(local, 12350, orig, 443, tcpSYN, nil)
	if res := pr.process(syn, true, false); !res.changed {
		t.Error("SYN after direct cache must re-decide and redirect")
	}
}

func TestUnknownOwnerSYNRetransmitRedirects(t *testing.T) {
	pr := newTestProcessor()
	now := time.Now()
	pr.now = func() time.Time { return now }
	known := false
	pr.attribute = func(uint8, uint16, netip.Addr, uint16) (int, string, bool) {
		if !known {
			return 0, "", false
		}
		return 4242, `D:\Games\game.exe`, true
	}
	local := netip.MustParseAddr("192.168.1.5")
	orig := netip.MustParseAddr("93.184.216.34")
	syn := buildTCP4(local, 12351, orig, 443, tcpSYN, nil)
	if res := pr.process(syn, true, false); res.changed {
		t.Fatal("unknown-owner SYN must fail open")
	}
	// Owner becomes attributable; SYN retransmit after the short
	// cache expires redirects while the app is still in SYN_SENT.
	known = true
	now = now.Add(4 * time.Second)
	syn2 := buildTCP4(local, 12351, orig, 443, tcpSYN, nil)
	if res := pr.process(syn2, true, false); !res.changed {
		t.Error("SYN retransmit after unknown-owner cache must redirect")
	}
	if pr.unknownOwner.Load() != 1 {
		t.Errorf("unknownOwner counter = %d, want 1", pr.unknownOwner.Load())
	}
}

// Relay: concurrent getAssoc for one app port dials once
// (singleflight), and association death via control-conn close
// removes it from the table promptly.
func TestAssocSingleflightAndCtrlDeath(t *testing.T) {
	cfg := testCfg()
	rel, _, cleanup, err := selftestRelaySetup(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	rk := relayKey{protoUDP, false, 40010}
	peer := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 40010}
	var wg sync.WaitGroup
	assocs := make([]*udpAssoc, 8)
	errs := make([]error, 8)
	for i := range assocs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			assocs[i], errs[i] = rel.getAssoc(rk, rel.udpConns[0], peer)
		}(i)
	}
	wg.Wait()
	for i := range assocs {
		if errs[i] != nil || assocs[i] == nil || assocs[i] != assocs[0] {
			t.Fatalf("singleflight assoc %d: %v %p vs %p", i, errs[i], assocs[i], assocs[0])
		}
	}
	if n := rel.udpAssocOK.Load(); n != 1 {
		t.Errorf("udpAssocOK = %d, want exactly 1 dial", n)
	}
	// Kill the control connection: watcher must evict the assoc.
	assocs[0].ctrl.Close()
	deadline := time.Now().Add(3 * time.Second)
	for rel.assocFast(rk) != nil {
		if time.Now().After(deadline) {
			t.Fatal("assoc not evicted after control conn death")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Relay: with upstream IPv6 marked broken, a v6 flow is RST
// immediately (app falls back to v4) instead of stalling in dial.
func TestV6BrokenFailFast(t *testing.T) {
	cfg := testCfg()
	rel, flows, cleanup, err := selftestRelaySetup(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	appPort := freeTCPPort()
	key := flowKey{protoTCP, netip.MustParseAddr("2001:db8::5"), appPort,
		netip.MustParseAddr("2606:4700::6810:85e5"), 443}
	e := &flowEntry{key: key, origSrc: key.src, origDst: key.dst, relayDst: key.dst}
	e.setExpires(time.Now().Add(time.Hour))
	flows.mu.Lock()
	flows.redir[key] = e
	flows.byRelay[relayKey{protoTCP, false, appPort}] = e // peer seen as v4 loopback below
	flows.mu.Unlock()
	rel.v6BrokenUntil.Store(time.Now().Add(time.Minute).UnixNano())

	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(appPort)},
		Timeout: 3 * time.Second}
	c, err := d.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", rel.tcpPort))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	_, err = c.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("expected RST/EOF for broken-v6 flow")
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("v6 fail-fast took %s, want immediate", time.Since(start))
	}
	if rel.socksFail.Load() != 1 {
		t.Errorf("socksFail = %d, want 1", rel.socksFail.Load())
	}
}
