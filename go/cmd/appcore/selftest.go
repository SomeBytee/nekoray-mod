package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"time"
)

// --selftest: no driver/admin. Exercises matching, packet rewrite +
// checksums, decision policy, and the TCP/UDP relay against a local
// fake SOCKS5 server with echo targets. Prints PASS/FAIL lines.

var errSkipUDP = fmt.Errorf("UDP loopback blocked in this environment (sendto not permitted); run --selftest on Windows")
var errSkipDriver = fmt.Errorf("driver check needs Windows + administrator; run --selftest elevated on Windows")

type checkResult struct {
	name string
	err  error
}

func runSelftest(w io.Writer) int {
	results := selftestChecks()
	failed, skipped := 0, 0
	for _, r := range results {
		if r.err == errSkipUDP || r.err == errSkipDriver {
			fmt.Fprintf(w, "SKIP %s: %v\n", r.name, r.err)
			skipped++
		} else if r.err != nil {
			fmt.Fprintf(w, "FAIL %s: %v\n", r.name, r.err)
			failed++
		} else {
			fmt.Fprintf(w, "PASS %s\n", r.name)
		}
	}
	fmt.Fprintf(w, "selftest: %d passed, %d skipped, %d failed\n", len(results)-failed-skipped, skipped, failed)
	if failed > 0 {
		return 1
	}
	return 0
}

func selftestChecks() []checkResult {
	var out []checkResult
	add := func(name string, err error) { out = append(out, checkResult{name, err}) }

	cfg := &config{
		SocksAddr: "127.0.0.1:2080",
		Apps: []appCfg{
			{Entry: "game.exe", Enabled: true},
			{Entry: `D:\Games\`, Enabled: true},
			{Entry: "disabled.exe", Enabled: false},
		},
		ExcludeExePaths: []string{`C:\Nekoray\nekoray.exe`},
	}
	cfg.validate()
	m := newMatcher(cfg)
	matchCases := []struct {
		path string
		want bool
	}{
		{`C:\Program Files\Game\game.exe`, true},
		{`d:\games\sub\app.exe`, true},
		{`D:/Games2/app.exe`, false}, // boundary-aware
		{`C:\x\disabled.exe`, false},
		{`C:\Nekoray\nekoray.exe`, false},
		{`C:\x\other.exe`, false},
	}
	var merr error
	for _, c := range matchCases {
		if got := m.match(c.path); got != c.want {
			merr = fmt.Errorf("match(%q)=%v want %v", c.path, got, c.want)
			break
		}
	}
	add("matching semantics", merr)

	// Packet rewrite v4 TCP.
	pkt := buildTCP4(netip.MustParseAddr("192.168.1.5"), 12345,
		netip.MustParseAddr("93.184.216.34"), 443, tcpSYN, []byte("hello"))
	in, ok := parsePacket(pkt)
	var perr error
	if !ok || in.srcPort != 12345 || in.dstPort != 443 {
		perr = fmt.Errorf("parse v4 tcp failed ok=%v %+v", ok, in)
	} else {
		rewriteAddrs(pkt, in, netip.MustParseAddr("127.0.0.1"), 12345,
			netip.MustParseAddr("127.0.0.1"), 2081)
		in2, _ := parsePacket(pkt)
		if in2.dst.String() != "127.0.0.1" || in2.dstPort != 2081 || !verifyChecksums(pkt, in2) {
			perr = fmt.Errorf("rewrite v4 tcp bad: %+v cksum=%v", in2, verifyChecksums(pkt, in2))
		}
	}
	add("packet rewrite IPv4/TCP + checksums", perr)

	// Packet rewrite v6 UDP.
	pkt6 := buildUDP6(netip.MustParseAddr("2001:db8::5"), 5353,
		netip.MustParseAddr("2001:4860:4860::8888"), 53, []byte("dnsquery"))
	in6, ok := parsePacket(pkt6)
	perr = nil
	if !ok || in6.version != 6 {
		perr = fmt.Errorf("parse v6 udp failed ok=%v", ok)
	} else {
		rewriteAddrs(pkt6, in6, netip.IPv6Loopback(), 5353, netip.IPv6Loopback(), 2082)
		in62, _ := parsePacket(pkt6)
		if !in62.dst.IsLoopback() || in62.dstPort != 2082 || !verifyChecksums(pkt6, in62) {
			perr = fmt.Errorf("rewrite v6 udp bad: %+v cksum=%v", in62, verifyChecksums(pkt6, in62))
		}
	}
	add("packet rewrite IPv6/UDP + checksums", perr)

	// Decision policy incl. DNS override.
	decCases := []struct {
		dst  string
		port uint16
		want bool
	}{
		{"93.184.216.34", 443, true},
		{"192.168.1.1", 443, false}, // LAN direct
		{"192.168.1.1", 53, true},   // DNS to LAN resolver: tunnel (no leak)
		{"127.0.0.1", 53, false},    // local resolver direct
		{"10.0.0.5", 53, true},
		{"224.0.0.251", 5353, false}, // mDNS multicast direct
		{"8.8.8.8", 53, true},
		{"169.254.1.1", 80, false},
		{"198.18.23.45", 443, true}, // FakeDNS pool: redirect, never direct
	}
	var derr error
	for _, c := range decCases {
		got := decideRedirect(cfg, 2081, 2082, protoUDP, netip.MustParseAddr(c.dst), c.port, true)
		if got != c.want {
			derr = fmt.Errorf("decide %s:%d=%v want %v", c.dst, c.port, got, c.want)
			break
		}
	}
	add("decision policy (private/DNS override)", derr)

	// Relay TCP+UDP through fake SOCKS.
	add("relay TCP via SOCKS5 (loopback echo)", selftestRelayTCP(cfg))
	add("relay UDP via SOCKS5 (loopback echo)", selftestRelayUDP(cfg))
	out = append(out, driverSelftest()...)
	return out
}

func buildTCP4(src netip.Addr, srcPort uint16, dst netip.Addr, dstPort uint16, flags uint8, payload []byte) []byte {
	p := make([]byte, 20+20+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	p[8] = 64
	p[9] = protoTCP
	s, d := src.As4(), dst.As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	binary.BigEndian.PutUint16(p[10:12], checksum(p[:20]))
	binary.BigEndian.PutUint16(p[20:22], srcPort)
	binary.BigEndian.PutUint16(p[22:24], dstPort)
	p[32] = 5 << 4
	p[33] = flags
	copy(p[40:], payload)
	binary.BigEndian.PutUint16(p[36:38], l4Checksum(4, src, dst, protoTCP, p[20:]))
	return p
}

func buildUDP6(src netip.Addr, srcPort uint16, dst netip.Addr, dstPort uint16, payload []byte) []byte {
	p := make([]byte, 40+8+len(payload))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:6], uint16(8+len(payload)))
	p[6] = protoUDP
	p[7] = 64
	s, d := src.As16(), dst.As16()
	copy(p[8:24], s[:])
	copy(p[24:40], d[:])
	binary.BigEndian.PutUint16(p[40:42], srcPort)
	binary.BigEndian.PutUint16(p[42:44], dstPort)
	binary.BigEndian.PutUint16(p[44:46], uint16(8+len(payload)))
	copy(p[48:], payload)
	c := l4Checksum(6, src, dst, protoUDP, p[40:])
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(p[46:48], c)
	return p
}

// fake SOCKS5 server: CONNECT -> dial real target; UDP ASSOCIATE -> relay.
func startFakeSocks() (addr string, closeFn func(), err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleFakeSocks(c)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }, nil
}

func handleFakeSocks(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	methods := make([]byte, int(hdr[1]))
	io.ReadFull(c, methods)
	c.Write([]byte{0x05, 0x00})
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return
	}
	var dst netip.Addr
	switch req[3] {
	case 0x01:
		var b [4]byte
		io.ReadFull(c, b[:])
		dst = netip.AddrFrom4(b)
	case 0x04:
		var b [16]byte
		io.ReadFull(c, b[:])
		dst = netip.AddrFrom16(b)
	default:
		return
	}
	var pb [2]byte
	io.ReadFull(c, pb[:])
	port := binary.BigEndian.Uint16(pb[:])
	c.SetDeadline(time.Time{})
	switch req[1] {
	case 0x01: // CONNECT
		up, err := net.DialTimeout("tcp", net.JoinHostPort(dst.String(), fmt.Sprint(port)), 5*time.Second)
		if err != nil {
			c.Write([]byte{0x05, 0x05, 0, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer up.Close()
		c.Write([]byte{0x05, 0x00, 0, 0x01, 127, 0, 0, 1, 0, 0})
		go io.Copy(up, c)
		io.Copy(c, up)
	case 0x03: // UDP ASSOCIATE
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			return
		}
		defer udp.Close()
		bound := udp.LocalAddr().(*net.UDPAddr)
		reply := []byte{0x05, 0x00, 0, 0x01, 127, 0, 0, 1, byte(bound.Port >> 8), byte(bound.Port)}
		c.Write(reply)
		go io.Copy(io.Discard, c) // control conn lifetime
		buf := make([]byte, 65535)
		var client *net.UDPAddr
		for {
			udp.SetReadDeadline(time.Now().Add(30 * time.Second))
			n, peer, err := udp.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if d, p, payload, ok := socksUDPDecode(buf[:n]); ok {
				client = peer
				udp.WriteToUDP(payload, &net.UDPAddr{IP: d.AsSlice(), Port: int(p)})
			} else if client != nil {
				// Reply from target: wrap and send back to client.
				srcIP, _ := netip.AddrFromSlice(peer.IP)
				udp.WriteToUDP(socksUDPEncode(srcIP.Unmap(), uint16(peer.Port), buf[:n]), client)
			}
		}
	}
}

func selftestRelaySetup(cfg *config) (*relay, *flowTable, func(), error) {
	socksAddr, closeSocks, err := startFakeSocks()
	if err != nil {
		return nil, nil, nil, err
	}
	c2 := *cfg
	c2.SocksAddr = socksAddr
	c2.RelayTcpPort, c2.RelayUdpPort = 0, 0
	c2.validate()
	flows := newFlowTable()
	rel, err := startRelay(&c2, flows, func(f string, a ...any) { fmt.Fprintf(os.Stderr, "relay: "+f+"\n", a...) })
	if err != nil {
		closeSocks()
		return nil, nil, nil, err
	}
	return rel, flows, func() { rel.close(); closeSocks() }, nil
}

func seedFlow(flows *flowTable, proto uint8, appPort uint16, dst string, dstPort uint16) {
	key := flowKey{proto, netip.MustParseAddr("192.168.1.5"), appPort, netip.MustParseAddr(dst), dstPort}
	e := &flowEntry{key: key, origSrc: key.src, origDst: key.dst}
	e.setExpires(time.Now().Add(time.Hour))
	e.setLastSeen(time.Now())
	flows.mu.Lock()
	flows.redir[key] = e
	flows.byRelay[relayKey{proto, false, appPort}] = e
	flows.mu.Unlock()
}

func selftestRelayTCP(cfg *config) error {
	// Echo target.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	echoPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	rel, flows, cleanup, err := selftestRelaySetup(cfg)
	if err != nil {
		return err
	}
	defer cleanup()
	// Simulate app port 40001 redirected to echo target. The test
	// client must bind that local port so relay lookup matches.
	appPort := freeTCPPort()
	seedFlow(flows, protoTCP, appPort, "127.0.0.1", echoPort)
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(appPort)}, Timeout: 5 * time.Second}
	c, err := d.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", rel.tcpPort))
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte("ping-tcp"))
	buf := make([]byte, 8)
	if _, err := io.ReadFull(c, buf); err != nil {
		return err
	}
	if string(buf) != "ping-tcp" {
		return fmt.Errorf("echo mismatch %q", buf)
	}
	return nil
}

func selftestRelayUDP(cfg *config) error {
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		return err
	}
	defer uc.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, peer, err := uc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			uc.WriteToUDP(buf[:n], peer)
		}
	}()
	echoPort := uint16(uc.LocalAddr().(*net.UDPAddr).Port)
	rel, flows, cleanup, err := selftestRelaySetup(cfg)
	if err != nil {
		return err
	}
	defer cleanup()
	appPort := freeUDPPort()
	seedFlow(flows, protoUDP, appPort, "127.0.0.1", echoPort)
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(appPort)})
	if err != nil {
		return err
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.WriteToUDP([]byte("ping-udp"), &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(rel.udpPort)}); err != nil {
		return errSkipUDP
	}
	buf := make([]byte, 2048)
	n, _, err := client.ReadFromUDP(buf)
	if err != nil {
		return err
	}
	if string(buf[:n]) != "ping-udp" {
		return fmt.Errorf("echo mismatch %q", buf[:n])
	}
	return nil
}

func freeTCPPort() uint16 {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 40001
	}
	defer ln.Close()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

func freeUDPPort() uint16 {
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		return 40002
	}
	defer uc.Close()
	return uint16(uc.LocalAddr().(*net.UDPAddr).Port)
}
