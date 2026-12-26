package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
)

// Minimal DNS response inspection for the relay (mod15 audit).
//
// Two jobs:
//  1. Diagnostic summary of the first few DNS replies (qname/qtype/
//     rcode/answer count/first address). The mod14 log proved replies
//     were written toward the app but not what was in them; a fake-IP
//     answer (198.18.x.x) or an error rcode is exactly the kind of
//     thing that makes "counters OK, app broken" diagnosable.
//  2. Truncation: the private core's dns-out fetches answers over
//     TCP, so a reply can exceed the size the app advertised via
//     EDNS (commonly 1232) or the classic 512. Handing the app an
//     oversize UDP datagram risks socket-buffer truncation
//     (WSAEMSGSIZE) and a resolver that just retries. Returning a
//     proper TC=1 question-only response instead makes the app
//     retry over TCP/53, which is redirected and answered through
//     the same dns-out path.

// dnsReplyMaxUDP is the largest DNS response payload handed back
// over UDP; larger answers are truncated with TC=1 (see above).
const dnsReplyMaxUDP = 1232

type dnsSummary struct {
	name     string
	qtype    uint16
	rcode    uint8
	answers  int
	firstIP  string // first A/AAAA answer, "" if none
	truncate bool   // TC bit set in the response
}

// parseDNSName reads a (possibly compressed) DNS name at off.
// Returns the dotted name and the offset just past the name at its
// original location. Bounded against compression loops.
func parseDNSName(b []byte, off int) (string, int, bool) {
	var labels []string
	next := -1
	for jumps := 0; ; jumps++ {
		if jumps > 16 || off >= len(b) {
			return "", 0, false
		}
		l := int(b[off])
		switch {
		case l == 0:
			if next < 0 {
				next = off + 1
			}
			return strings.Join(labels, "."), next, true
		case l&0xc0 == 0xc0: // compression pointer
			if off+1 >= len(b) {
				return "", 0, false
			}
			if next < 0 {
				next = off + 2
			}
			off = int(binary.BigEndian.Uint16(b[off:]) & 0x3fff)
		case l&0xc0 == 0:
			if off+1+l > len(b) {
				return "", 0, false
			}
			labels = append(labels, string(b[off+1:off+1+l]))
			off += 1 + l
		default:
			return "", 0, false
		}
	}
}

// dnsQuestionEnd returns the offset just past the question section,
// or -1 if the message does not parse as header + questions.
func dnsQuestionEnd(b []byte) int {
	if len(b) < 12 {
		return -1
	}
	qd := int(binary.BigEndian.Uint16(b[4:6]))
	off := 12
	for i := 0; i < qd; i++ {
		_, next, ok := parseDNSName(b, off)
		if !ok || next+4 > len(b) {
			return -1
		}
		off = next + 4 // qtype + qclass
	}
	return off
}

func parseDNSSummary(b []byte) (dnsSummary, bool) {
	var s dnsSummary
	if len(b) < 12 {
		return s, false
	}
	flags := binary.BigEndian.Uint16(b[2:4])
	if flags&0x8000 == 0 {
		return s, false // not a response
	}
	s.rcode = uint8(flags & 0x000f)
	s.truncate = flags&0x0200 != 0
	s.answers = int(binary.BigEndian.Uint16(b[6:8]))
	qd := int(binary.BigEndian.Uint16(b[4:6]))
	off := 12
	for i := 0; i < qd; i++ {
		name, next, ok := parseDNSName(b, off)
		if !ok || next+4 > len(b) {
			return s, false
		}
		if i == 0 {
			s.name = name
			s.qtype = binary.BigEndian.Uint16(b[next:])
		}
		off = next + 4
	}
	// Walk answers looking for the first A/AAAA record.
	for i := 0; i < s.answers; i++ {
		_, next, ok := parseDNSName(b, off)
		if !ok || next+10 > len(b) {
			break
		}
		rtype := binary.BigEndian.Uint16(b[next:])
		rdlen := int(binary.BigEndian.Uint16(b[next+8:]))
		rdata := next + 10
		if rdata+rdlen > len(b) {
			break
		}
		if s.firstIP == "" {
			switch {
			case rtype == 1 && rdlen == 4:
				s.firstIP = netip.AddrFrom4([4]byte(b[rdata:])).String()
			case rtype == 28 && rdlen == 16:
				s.firstIP = netip.AddrFrom16([16]byte(b[rdata:])).String()
			}
		}
		off = rdata + rdlen
	}
	return s, true
}

func (s dnsSummary) String() string {
	extra := ""
	if s.firstIP != "" {
		extra = " first=" + s.firstIP
	}
	if s.truncate {
		extra += " TC"
	}
	return fmt.Sprintf("%s type=%d rcode=%d answers=%d%s",
		s.name, s.qtype, s.rcode, s.answers, extra)
}

// truncateDNSReply returns a TC=1, question-only copy of a DNS
// response that is too large for UDP delivery to the app, or nil if
// the payload is small enough or does not parse (caller then sends
// the original unchanged).
func truncateDNSReply(b []byte) []byte {
	if len(b) <= dnsReplyMaxUDP || len(b) < 12 {
		return nil
	}
	if binary.BigEndian.Uint16(b[2:4])&0x8000 == 0 {
		return nil // not a response
	}
	if binary.BigEndian.Uint16(b[4:6]) == 0 {
		return nil // no question to keep
	}
	end := dnsQuestionEnd(b)
	if end < 0 {
		return nil
	}
	out := append([]byte(nil), b[:end]...)
	flags := binary.BigEndian.Uint16(out[2:4]) | 0x0200 // TC=1
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[6:8], 0)   // ancount
	binary.BigEndian.PutUint16(out[8:10], 0)  // nscount
	binary.BigEndian.PutUint16(out[10:12], 0) // arcount (drops OPT too)
	return out
}
