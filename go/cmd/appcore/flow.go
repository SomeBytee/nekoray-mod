package main

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Flow tables + the packet decision/rewrite processor. Pure logic
// (attribution is injected) so it is unit-testable on Linux.
//
// Reflection NAT:
//   app -> orig        outbound, src=localIP:appPort dst=origIP:origPort
//   rewritten          outbound loopback, src=127.0.0.1:appPort dst=127.0.0.1:relayPort
//                      (local relay accepts; peer port = appPort = lookup key)
//   relay -> app       outbound loopback, src=127.0.0.1:relayPort dst=127.0.0.1:appPort
//   rewritten          inbound,  src=origIP:origPort dst=localIP:appPort
// The app->relay leg MUST be reinjected outbound: a loopback proxy
// packet (src=dst=127.0.0.1, or ::1) injected inbound is never
// delivered to the relay listener (WinDivert issue #82's working
// loopback redirector injects outbound; mod13 log: redirects=13,
// relayTcpAccepts=0 with inbound injection). The relay->app leg stays
// inbound — its rewritten destination is the app's real local address,
// so it must arrive as a received packet from origIP.
// Reinjected packets carry WinDivert's Impostor flag and the capture
// filter excludes impostor packets, so rewritten packets are not
// captured again. The app->relay packet is doubly excluded even
// without the impostor flag: the engine sets its loopback flag (the
// filter's outbound clause requires !loopback) and its source port is
// appPort, not the relay port (the filter's loopback clause requires
// SrcPort == relayPort).

type flowKey struct {
	proto   uint8
	src     netip.Addr
	srcPort uint16
	dst     netip.Addr
	dstPort uint16
}

// relayKey is what the local relay can see: peer (loopback) port + proto
// + family. A second TCP flow reusing the same local port to a different
// destination while the first is active cannot be told apart at the
// relay, so it fails open (direct). UDP updates to the latest
// destination (sequential DNS queries from one socket keep working;
// simultaneous different destinations from one UDP socket are a
// documented limitation).
type relayKey struct {
	proto   uint8
	is6     bool
	srcPort uint16
}

type flowEntry struct {
	key      flowKey
	origSrc  netip.Addr
	origDst  netip.Addr
	relayDst netip.Addr // effective SOCKS dest (DNS rewrite); reply spoof uses origDst
	expires  time.Time  // zero = no idle expiry (established TCP)
	lastSeen time.Time
}

type flowTable struct {
	mu        sync.Mutex
	redir     map[flowKey]*flowEntry
	byRelay   map[relayKey]*flowEntry
	direct    map[flowKey]time.Time
	udpIdle   time.Duration
	directTTL time.Duration
}

func newFlowTable() *flowTable {
	return &flowTable{
		redir:     map[flowKey]*flowEntry{},
		byRelay:   map[relayKey]*flowEntry{},
		direct:    map[flowKey]time.Time{},
		udpIdle:   180 * time.Second,
		directTTL: 60 * time.Second,
	}
}

func (t *flowTable) lookupRelay(proto uint8, is6 bool, appPort uint16) *flowEntry {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.byRelay[relayKey{proto, is6, appPort}]
	if e == nil {
		return nil
	}
	cp := *e
	return &cp
}

func (t *flowTable) purge(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, e := range t.redir {
		if !e.expires.IsZero() && now.After(e.expires) {
			delete(t.redir, k)
			rk := relayKey{e.key.proto, e.origDst.Is6(), e.key.srcPort}
			if t.byRelay[rk] == e {
				delete(t.byRelay, rk)
			}
		}
	}
	for k, exp := range t.direct {
		if now.After(exp) {
			delete(t.direct, k)
		}
	}
}

func (t *flowTable) counts() (redir, direct int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.redir), len(t.direct)
}

// processor decides/rewrite packets. attribute returns (pid, exePath,
// known) for the owner of (proto, srcPort); called only for new flows.
type processor struct {
	cfg          *config
	match        *matcher
	flows        *flowTable
	relayTcpPort uint16
	relayUdpPort uint16
	v6RelayOK    bool
	excludePids  map[int]bool
	attribute    func(proto uint8, srcPort uint16, dst netip.Addr, dstPort uint16) (pid int, exePath string, known bool)
	// internalPort reports local ports owned by appcore itself (SOCKS
	// UDP association sockets); replies to them must not be reflected.
	internalPort func(proto uint8, port uint16) bool
	redirects    atomic.Int64
	dnsLogged    sync.Map // orig resolver string -> bool, log rewrite once each
	now          func() time.Time
	logf         func(format string, args ...any)
}

type pktResult struct {
	outbound bool // direction to reinject with
	changed  bool
	// reflect: 0 = keep interface, 1 = inject outbound on loopback
	// interface (app -> relay; outbound is mandatory for loopback
	// delivery to the relay, see header comment), 2 = inject inbound
	// on the interface owning origSrc (relay -> app).
	reflect int
	origSrc netip.Addr
}

// process handles one captured packet in place (p may be modified).
// meta: outbound/loopback flags from WinDivert. Any doubt -> unchanged
// with original direction (fail-open).
func (pr *processor) process(p []byte, outbound, loopback bool) pktResult {
	res := pktResult{outbound: outbound}
	in, ok := parsePacket(p)
	if !ok || in.fragment || (in.proto != protoTCP && in.proto != protoUDP) {
		return res
	}
	now := pr.now()
	relayPort := pr.relayTcpPort
	if in.proto == protoUDP {
		relayPort = pr.relayUdpPort
	}

	// Relay -> app (loopback, from relay port): reflect src back to orig.
	if loopback {
		if !in.src.IsLoopback() || in.srcPort != relayPort {
			return res
		}
		if pr.internalPort != nil && pr.internalPort(in.proto, in.dstPort) {
			return res
		}
		e := pr.flows.lookupRelay(in.proto, in.dst.Is6(), in.dstPort)
		if e == nil {
			return res // unknown: reinject unchanged, stack drops it
		}
		rewriteAddrs(p, in, e.origDst, e.key.dstPort, e.origSrc, e.key.srcPort)
		pr.touch(e, now, in)
		return pktResult{outbound: false, changed: true, reflect: 2, origSrc: e.origSrc}
	}
	if !outbound {
		return res // inbound from network: not our business
	}

	key := flowKey{in.proto, in.src.Unmap(), in.srcPort, in.dst.Unmap(), in.dstPort}
	pr.flows.mu.Lock()
	if e := pr.flows.redir[key]; e != nil {
		pr.flows.mu.Unlock()
		lb := loopbackFor(in.version)
		rewriteAddrs(p, in, lb, in.srcPort, lb, relayPort)
		pr.touch(e, now, in)
		return pktResult{outbound: true, changed: true, reflect: 1} // outbound: loopback->relay delivery requires it
	}
	if exp, seen := pr.flows.direct[key]; seen && now.Before(exp) {
		// Slide UDP direct cache; TCP direct flows re-decide after TTL
		// (non-SYN then, so still direct) which bounds port-reuse risk.
		if in.proto == protoUDP {
			pr.flows.direct[key] = now.Add(pr.flows.directTTL)
		}
		pr.flows.mu.Unlock()
		return res
	}
	pr.flows.mu.Unlock()

	// New flow.
	if in.proto == protoTCP && (in.tcpFlags&tcpSYN == 0 || in.tcpFlags&tcpACK != 0) {
		// Mid-connection (existed before appcore started) or SYN-ACK:
		// redirecting now would break it. Direct.
		pr.cacheDirect(key, now)
		return res
	}
	if in.version == 6 && !pr.v6RelayOK {
		pr.cacheDirect(key, now)
		return res
	}
	pid, exePath, known := pr.attribute(in.proto, in.srcPort, in.dst, in.dstPort)
	if !known || pr.excludePids[pid] {
		// Unknown owner: fail open, but only briefly cache UDP so a
		// later datagram can still be attributed and redirected.
		ttl := pr.flows.directTTL
		if in.proto == protoUDP {
			ttl = 3 * time.Second
		}
		pr.cacheDirectTTL(key, now, ttl)
		if !known && pr.logf != nil {
			pr.logf("no owner for %s local port %d -> %s:%d, direct (fail-open)",
				protoName(in.proto), in.srcPort, in.dst, in.dstPort)
		}
		return res
	}
	matched := pr.match.match(exePath)
	if !decideRedirect(pr.cfg, pr.relayTcpPort, pr.relayUdpPort, in.proto, in.dst, in.dstPort, matched) {
		pr.cacheDirect(key, now)
		return res
	}
	// Redirect: register flow, checking relay-key collision.
	relayDst, dnsRewritten := dnsRelayDst(in.dst, in.dstPort)
	e := &flowEntry{key: key, origSrc: in.src.Unmap(), origDst: in.dst.Unmap(), relayDst: relayDst, lastSeen: now}
	if dnsRewritten && pr.logf != nil {
		if _, seen := pr.dnsLogged.LoadOrStore(in.dst.String(), true); !seen {
			pr.logf("dns rewrite: resolver %s unreachable via tunnel, using %s:53 (replies spoofed from %s)", in.dst, relayDst, in.dst)
		}
	}
	if in.proto == protoUDP {
		e.expires = now.Add(pr.flows.udpIdle)
	} else {
		e.expires = now.Add(24 * time.Hour) // idle cap; refreshed per packet
	}
	rk := relayKey{in.proto, in.dst.Is6(), in.srcPort}
	pr.flows.mu.Lock()
	if old := pr.flows.byRelay[rk]; old != nil && old.key != key {
		if in.proto == protoTCP {
			pr.flows.mu.Unlock()
			pr.cacheDirect(key, now)
			if pr.logf != nil {
				pr.logf("tcp local port %d already redirected to %s:%d; %s:%d direct (port collision)",
					in.srcPort, old.origDst, old.key.dstPort, in.dst, in.dstPort)
			}
			return res
		}
		// UDP: latest destination wins (see relayKey comment).
		delete(pr.flows.redir, old.key)
		if pr.logf != nil {
			pr.logf("udp local port %d destination changed %s:%d -> %s:%d (latest wins)",
				in.srcPort, old.origDst, old.key.dstPort, in.dst, in.dstPort)
		}
	}
	pr.flows.redir[key] = e
	pr.flows.byRelay[rk] = e
	delete(pr.flows.direct, key)
	pr.flows.mu.Unlock()
	pr.redirects.Add(1)
	if pr.logf != nil {
		pr.logf("redirect %s %s:%d -> %s:%d via socks (pid %d)", protoName(in.proto),
			in.src, in.srcPort, in.dst, in.dstPort, pid)
	}
	lb := loopbackFor(in.version)
	rewriteAddrs(p, in, lb, in.srcPort, lb, relayPort)
	return pktResult{outbound: true, changed: true, reflect: 1} // outbound: loopback->relay delivery requires it
}

func (pr *processor) touch(e *flowEntry, now time.Time, in pktInfo) {
	pr.flows.mu.Lock()
	defer pr.flows.mu.Unlock()
	cur := pr.flows.redir[e.key]
	if cur == nil {
		return
	}
	cur.lastSeen = now
	if cur.key.proto == protoUDP {
		cur.expires = now.Add(pr.flows.udpIdle)
	} else if cur.expires.IsZero() || cur.expires.After(now.Add(time.Hour)) {
		cur.expires = now.Add(24 * time.Hour)
	}
	if in.proto == protoTCP && in.tcpFlags&(tcpFIN|tcpRST) != 0 {
		// Grace period for final ACKs, then purge frees the relay key.
		cur.expires = now.Add(15 * time.Second)
	}
}

func (pr *processor) cacheDirect(key flowKey, now time.Time) {
	pr.cacheDirectTTL(key, now, pr.flows.directTTL)
}

func (pr *processor) cacheDirectTTL(key flowKey, now time.Time, ttl time.Duration) {
	pr.flows.mu.Lock()
	if len(pr.flows.direct) > 100000 { // bound memory under port scans
		pr.flows.direct = map[flowKey]time.Time{}
	}
	pr.flows.direct[key] = now.Add(ttl)
	pr.flows.mu.Unlock()
}

func protoName(p uint8) string {
	if p == protoTCP {
		return "tcp"
	}
	return "udp"
}
