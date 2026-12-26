package main

import (
	"encoding/binary"
	"net/netip"
)

// Minimal IPv4/IPv6 + TCP/UDP parsing and reflection-NAT rewriting.
// All functions fail soft: unparsable packets are reported !ok and the
// caller reinjects them unchanged (fail-open).

const (
	protoTCP = 6
	protoUDP = 17
)

type pktInfo struct {
	version  int // 4 or 6
	proto    uint8
	src      netip.Addr
	dst      netip.Addr
	srcPort  uint16
	dstPort  uint16
	ipHdrLen int
	l4Off    int // offset of TCP/UDP header
	tcpFlags uint8
	fragment bool
}

const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpACK = 0x10
)

func parsePacket(p []byte) (pktInfo, bool) {
	var in pktInfo
	if len(p) < 1 {
		return in, false
	}
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 {
			return in, false
		}
		in.version = 4
		in.ipHdrLen = int(p[0]&0x0f) * 4
		if in.ipHdrLen < 20 || len(p) < in.ipHdrLen {
			return in, false
		}
		total := int(binary.BigEndian.Uint16(p[2:4]))
		if total < in.ipHdrLen || total > len(p) {
			// Tolerate capture padding only if total is sane & <= len.
			return in, false
		}
		fragOff := binary.BigEndian.Uint16(p[6:8])
		in.fragment = fragOff&0x2000 != 0 || fragOff&0x1fff != 0
		in.proto = p[9]
		in.src = netip.AddrFrom4([4]byte(p[12:16]))
		in.dst = netip.AddrFrom4([4]byte(p[16:20]))
		in.l4Off = in.ipHdrLen
	case 6:
		if len(p) < 40 {
			return in, false
		}
		in.version = 6
		in.ipHdrLen = 40
		in.proto = p[6]
		in.src = netip.AddrFrom16([16]byte(p[8:24]))
		in.dst = netip.AddrFrom16([16]byte(p[24:40]))
		in.l4Off = 40
		// Walk a bounded chain of extension headers we can skip.
		walked := false
		for i := 0; i < 8 && !walked; i++ {
			switch in.proto {
			case 0, 43, 60: // hop-by-hop, routing, dest opts
				if len(p) < in.l4Off+2 {
					return in, false
				}
				next := p[in.l4Off]
				hlen := (int(p[in.l4Off+1]) + 1) * 8
				in.l4Off += hlen
				in.proto = next
				if len(p) < in.l4Off {
					return in, false
				}
			case 44: // fragment
				in.fragment = true
				return in, true // ports unreliable; caller passes through
			default:
				walked = true
			}
		}
		if !walked {
			return in, false
		}
	default:
		return in, false
	}
	if in.fragment {
		return in, true
	}
	if in.proto != protoTCP && in.proto != protoUDP {
		return in, true // parsed IP, not TCP/UDP: caller passes through
	}
	if len(p) < in.l4Off+4 {
		return in, false
	}
	// Validate the L4 segment length now: rewriteAddrs writes the
	// checksum at a fixed offset inside the segment, so a truncated
	// TCP/UDP header must be rejected here (passed unchanged) rather
	// than panicking mid-rewrite and reinjecting a half-rewritten
	// packet (mod15 audit).
	segLen := l4Len(p, in)
	in.srcPort = binary.BigEndian.Uint16(p[in.l4Off:])
	in.dstPort = binary.BigEndian.Uint16(p[in.l4Off+2:])
	if in.proto == protoTCP {
		if segLen < 20 {
			return in, false
		}
		hdrLen := int(p[in.l4Off+12]>>4) * 4
		if hdrLen < 20 || hdrLen > segLen {
			return in, false
		}
		in.tcpFlags = p[in.l4Off+13]
	} else { // UDP
		if segLen < 8 {
			return in, false
		}
		udpLen := int(binary.BigEndian.Uint16(p[in.l4Off+4:]))
		if udpLen < 8 || udpLen > segLen {
			return in, false
		}
	}
	return in, true
}

// isDirectDst: destinations that must never be tunneled (LAN etc.).
func isDirectDst(dst netip.Addr) bool {
	dst = dst.Unmap()
	if !dst.IsValid() || dst.IsUnspecified() || dst.IsLoopback() ||
		dst.IsMulticast() || dst.IsLinkLocalUnicast() || dst.IsLinkLocalMulticast() ||
		dst.IsPrivate() { // RFC1918 + ULA fc00::/7 (CGNAT checked below)
		return true
	}
	if dst.Is4() {
		b := dst.As4()
		if b == [4]byte{255, 255, 255, 255} { // broadcast
			return true
		}
		if b[0] == 0 || b[0] >= 240 { // "this host" / reserved class E
			return true
		}
		if b[0] == 192 && b[1] == 0 && b[2] == 0 { // 192.0.0.0/24 special
			return true
		}
		// 198.18.0.0/15 is NOT direct: it is the FakeDNS/FakeIP pool
		// (v2ray fakedns default, sing-box fakeip default) and
		// Nekoray enables FakeDNS by default. The private core
		// answers selected-app DNS with fake IPs from this pool;
		// treating them as direct sent the app's connection to a
		// fake address out the real interface, where it blackholes
		// (mod14 user log: DNS replies logged, apps never worked).
		// Redirected to the relay instead, the private core's
		// fakedns/TLS/QUIC sniffing restores the domain. Real
		// benchmarking-range destinations are vanishingly rare and
		// tunneling them is harmless.
		if b[0] == 100 && b[1]&0xc0 == 64 { // 100.64.0.0/10 CGNAT shared space
			return true
		}
	}
	return false
}

// dnsRelayDst: effective SOCKS destination for a port-53 flow.
// LAN/ISP resolvers (192.168.0.1, fe80::..., ISP-delegated v6) are
// unreachable from the far end of the tunnel, so DNS to them hangs
// forever (mod12 real-Windows log). Rewrite every resolver except
// well-known public ones to Google Public DNS; replies are still
// spoofed from the original resolver address by the flow table.
var publicResolvers = map[string]bool{
	"8.8.8.8": true, "8.8.4.4": true,
	"1.1.1.1": true, "1.0.0.1": true,
	"9.9.9.9": true, "149.112.112.112": true,
	"2001:4860:4860::8888": true, "2001:4860:4860::8844": true,
	"2606:4700:4700::1111": true, "2606:4700:4700::1001": true,
	"2620:fe::fe": true, "2620:fe::9": true,
}

func dnsRelayDst(dst netip.Addr, dstPort uint16) (netip.Addr, bool) {
	dst = dst.Unmap()
	if dstPort != 53 || publicResolvers[dst.String()] {
		return dst, false
	}
	if dst.Is6() {
		return netip.MustParseAddr("2001:4860:4860::8888"), true
	}
	return netip.AddrFrom4([4]byte{8, 8, 8, 8}), true
}

// decideRedirect is the pure policy for a NEW flow whose owner is known.
// matched = owner exe is a selected app and not excluded.
func decideRedirect(cfg *config, relayTcpPort, relayUdpPort uint16,
	proto uint8, dst netip.Addr, dstPort uint16, matched bool) bool {
	dst = dst.Unmap()
	if !matched {
		return false
	}
	if dst.IsLoopback() || dst.IsUnspecified() {
		return false // incl. DNS to 127.0.0.1:53 (local resolver stays direct)
	}
	if dst == cfg.socksIP && dstPort == cfg.socksPort {
		return false // never capture our own SOCKS hop
	}
	if dstPort == relayTcpPort && proto == protoTCP && dst.IsLoopback() {
		return false
	}
	if dstPort == relayUdpPort && proto == protoUDP && dst.IsLoopback() {
		return false
	}
	if dst.Is6() && !cfg.ipv6 {
		return false
	}
	// DNS override: port 53 to a LAN/private resolver must still go
	// through the tunnel, otherwise the selected app leaks DNS to the
	// LAN resolver. Loopback resolver handled above; multicast/broadcast
	// DNS is not a thing (mDNS is 5353) and stays direct.
	if dstPort == 53 && cfg.dnsTunnel {
		if dst.IsMulticast() {
			return false
		}
		if dst.Is4() && dst.As4() == [4]byte{255, 255, 255, 255} {
			return false
		}
		return true
	}
	if isDirectDst(dst) {
		return false
	}
	return true
}

func loopbackFor(version int) netip.Addr {
	if version == 6 {
		return netip.IPv6Loopback()
	}
	return netip.AddrFrom4([4]byte{127, 0, 0, 1})
}

// rewriteAddrs rewrites src/dst addr+port in place and recalculates
// IP (v4) and TCP/UDP checksums. p must have parsed ok as TCP/UDP.
func rewriteAddrs(p []byte, in pktInfo, newSrc netip.Addr, newSrcPort uint16,
	newDst netip.Addr, newDstPort uint16) {
	if in.version == 4 {
		s := newSrc.Unmap().As4()
		d := newDst.Unmap().As4()
		copy(p[12:16], s[:])
		copy(p[16:20], d[:])
		p[10], p[11] = 0, 0
		binary.BigEndian.PutUint16(p[10:12], checksum(p[:in.ipHdrLen]))
	} else {
		s := newSrc.As16()
		d := newDst.As16()
		copy(p[8:24], s[:])
		copy(p[24:40], d[:])
	}
	binary.BigEndian.PutUint16(p[in.l4Off:], newSrcPort)
	binary.BigEndian.PutUint16(p[in.l4Off+2:], newDstPort)
	// L4 checksum over pseudo-header + segment (to end of IP payload).
	segLen := l4Len(p, in)
	seg := p[in.l4Off : in.l4Off+segLen]
	ckOff := 16 // TCP
	if in.proto == protoUDP {
		ckOff = 6
	}
	seg[ckOff], seg[ckOff+1] = 0, 0
	c := l4Checksum(in.version, newSrc, newDst, in.proto, seg)
	if in.proto == protoUDP && c == 0 {
		c = 0xffff // 0 means "no checksum" in UDP; avoid emitting it
	}
	binary.BigEndian.PutUint16(seg[ckOff:], c)
}

func l4Len(p []byte, in pktInfo) int {
	var segLen int
	if in.version == 4 {
		total := int(binary.BigEndian.Uint16(p[2:4]))
		if total > len(p) {
			total = len(p)
		}
		segLen = total - in.l4Off
	} else {
		payload := int(binary.BigEndian.Uint16(p[4:6]))
		end := 40 + payload
		if payload == 0 || end > len(p) { // jumbogram / padding: use capture len
			end = len(p)
		}
		if end < in.l4Off {
			return 0
		}
		segLen = end - in.l4Off
	}
	if segLen < 0 {
		return 0
	}
	// UDP: the checksum (and the receiver) cover only the UDP length,
	// which may be shorter than the IP payload (trailing padding).
	// Checksumming the padding too produces a segment the receiving
	// stack drops as corrupt.
	if in.proto == protoUDP && segLen >= 8 && len(p) >= in.l4Off+8 {
		if udpLen := int(binary.BigEndian.Uint16(p[in.l4Off+4:])); udpLen >= 8 && udpLen < segLen {
			segLen = udpLen
		}
	}
	return segLen
}

func checksum(b []byte) uint16 {
	return ^fold(sumWords(0, b))
}

func sumWords(sum uint32, b []byte) uint32 {
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	return sum
}

func fold(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(sum)
}

// l4Checksum: the pseudo-header family follows the PACKET version,
// not the address form. A v6 packet carrying v4-mapped addresses
// (::ffff:a.b.c.d) still checksums over 16-byte pseudo-header
// addresses; using the 4-byte form there made every reflected
// mapped-v6 segment fail checksum at the receiver (mod15 audit).
func l4Checksum(version int, src, dst netip.Addr, proto uint8, seg []byte) uint16 {
	var sum uint32
	if version == 4 {
		s := src.Unmap().As4()
		d := dst.Unmap().As4()
		sum = sumWords(sum, s[:])
		sum = sumWords(sum, d[:])
	} else {
		s := src.As16()
		d := dst.As16()
		sum = sumWords(sum, s[:])
		sum = sumWords(sum, d[:])
	}
	sum += uint32(proto)
	sum += uint32(len(seg))
	sum = sumWords(sum, seg)
	return ^fold(sum)
}

// verifyChecksums is used by tests/selftest.
func verifyChecksums(p []byte, in pktInfo) bool {
	if in.version == 4 {
		if fold(sumWords(0, p[:in.ipHdrLen])) != 0xffff {
			return false
		}
	}
	seg := p[in.l4Off : in.l4Off+l4Len(p, in)]
	if in.proto == protoUDP && seg[6] == 0 && seg[7] == 0 {
		return in.version == 4 // zero UDP checksum legal only for v4
	}
	return l4Checksum(in.version, in.src, in.dst, in.proto, seg) == 0
}

// clampMSS caps the TCP MSS option of a SYN/SYN-ACK segment at
// maxMSS, in place. Reflection NAT otherwise leaks loopback MSS
// values across the boundary: the relay listener's SYN-ACK advertises
// the loopback MSS (~65495), inviting the app to emit segments far
// larger than the real interface MTU, and the app's SYN MSS (sized
// for its egress interface, possibly a large-MTU VPN adapter) lets
// the relay emit oversize segments that are then injected inbound on
// the physical interface, where oversize inbound packets may be
// dropped. Clamping both directions to a plain Ethernet MSS keeps
// every reflected segment within any real interface MTU; the stream
// is copied through SOCKS anyway, so nothing is lost. Caller must
// recompute checksums after clamping (rewriteAddrs does). Returns
// true if the option was changed. Non-SYN or malformed options are
// left untouched.
func clampMSS(p []byte, in pktInfo, maxMSS uint16) bool {
	if in.proto != protoTCP || in.tcpFlags&tcpSYN == 0 {
		return false
	}
	segLen := l4Len(p, in)
	if segLen < 20 || len(p) < in.l4Off+segLen {
		return false
	}
	hdrLen := int(p[in.l4Off+12]>>4) * 4
	if hdrLen < 20 || hdrLen > segLen {
		return false
	}
	opts := p[in.l4Off+20 : in.l4Off+hdrLen]
	for len(opts) > 0 {
		switch opts[0] {
		case 0: // end of options
			return false
		case 1: // NOP
			opts = opts[1:]
			continue
		}
		if len(opts) < 2 {
			return false
		}
		olen := int(opts[1])
		if olen < 2 || olen > len(opts) {
			return false
		}
		if opts[0] == 2 && olen == 4 { // MSS
			if mss := binary.BigEndian.Uint16(opts[2:4]); mss > maxMSS {
				binary.BigEndian.PutUint16(opts[2:4], maxMSS)
				return true
			}
			return false
		}
		opts = opts[olen:]
	}
	return false
}

// maxReflectedMSS is the MSS clamp for reflected SYN segments.
func maxReflectedMSS(version int) uint16 {
	if version == 6 {
		return 1440 // 1500 - 40 (v6) - 20 (TCP)
	}
	return 1460 // 1500 - 20 (v4) - 20 (TCP)
}

// isFakeIPDst reports whether dst is in the FakeDNS/FakeIP pool
// (198.18.0.0/15); used for a one-time diagnostic log line.
func isFakeIPDst(dst netip.Addr) bool {
	dst = dst.Unmap()
	if !dst.Is4() {
		return false
	}
	b := dst.As4()
	return b[0] == 198 && (b[1]&0xfe) == 18
}
