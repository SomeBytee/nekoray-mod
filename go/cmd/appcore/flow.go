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

// flowEntry: key/origSrc/origDst/relayDst are immutable after
// insertion, so lookupRelay can hand out the pointer itself (no
// copy). The two mutable timestamps are atomic unix-nanos so the
// packet loop's per-packet touch() needs no lock (mod15); purge
// reads expires the same way.
type flowEntry struct {
	key      flowKey
	origSrc  netip.Addr
	origDst  netip.Addr
	relayDst netip.Addr // effective SOCKS dest (DNS rewrite); reply spoof uses origDst
	// expiresNano: idle expiry, 0 = none. lastSeenNano: last packet.
	expiresNano  atomic.Int64
	lastSeenNano atomic.Int64
}

func (e *flowEntry) setExpires(t time.Time)  { e.expiresNano.Store(t.UnixNano()) }
func (e *flowEntry) setLastSeen(t time.Time) { e.lastSeenNano.Store(t.UnixNano()) }
func (e *flowEntry) expires() time.Time {
	if n := e.expiresNano.Load(); n != 0 {
		return time.Unix(0, n)
	}
	return time.Time{}
}
func (e *flowEntry) lastSeen() time.Time {
	if n := e.lastSeenNano.Load(); n != 0 {
		return time.Unix(0, n)
	}
	return time.Time{}
}

type flowTable struct {
	// RWMutex: the packet loop and relay goroutines only read on
	// the hot path (known-flow lookup); writes are new-flow setup,
	// direct-cache inserts, and the 30 s purge.
	mu        sync.RWMutex
	redir     map[flowKey]*flowEntry
	byRelay   map[relayKey]*flowEntry
	direct    map[flowKey]directEntry
	udpIdle   time.Duration
	directTTL time.Duration
}

// directEntry is a cached "go direct" decision. slide=false marks
// the short unknown-owner UDP cache: it must expire on schedule so
// a later datagram retries attribution, not slide out to the full
// directTTL on the second datagram (mod15; the old unconditional
// slide defeated the 3 s retry cache).
type directEntry struct {
	exp   time.Time
	slide bool
}

func newFlowTable() *flowTable {
	return &flowTable{
		redir:     map[flowKey]*flowEntry{},
		byRelay:   map[relayKey]*flowEntry{},
		direct:    map[flowKey]directEntry{},
		udpIdle:   180 * time.Second,
		directTTL: 60 * time.Second,
	}
}

// lookupRelay returns the live entry (immutable fields + atomic
// timestamps, see flowEntry), never a copy.
func (t *flowTable) lookupRelay(proto uint8, is6 bool, appPort uint16) *flowEntry {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.byRelay[relayKey{proto, is6, appPort}]
}

func (t *flowTable) purge(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, e := range t.redir {
		if exp := e.expires(); !exp.IsZero() && now.After(exp) {
			delete(t.redir, k)
			rk := relayKey{e.key.proto, e.origDst.Is6(), e.key.srcPort}
			if t.byRelay[rk] == e {
				delete(t.byRelay, rk)
			}
		}
	}
	for k, de := range t.direct {
		if now.After(de.exp) {
			delete(t.direct, k)
		}
	}
}

func (t *flowTable) counts() (redir, direct int) {
	t.mu.RLock()
	defer t.mu.RUnlock()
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
	redirects    atomic.Int64
	// Data-plane counters for the stats line (mod15 audit): packets
	// actually reflected each way, unknown-owner decisions, and
	// WinDivertSend failures (incremented by the engine). Relay
	// accept/SOCKS counters alone proved nothing about delivery.
	reflectOut   atomic.Int64
	reflectIn    atomic.Int64
	unknownOwner atomic.Int64
	sendErrs     atomic.Int64
	fakeLogged   atomic.Bool
	dnsLogged    sync.Map // orig resolver string -> bool, log rewrite once each
	now          func() time.Time
	// clockNano is a cached wall clock (unix nanos) refreshed by an
	// engine ticker, so process() need not call time.Now per packet
	// (mod15). 0 = unset, fall back to now() (tests). Staleness is
	// bounded by the ticker interval (200 ms), far below every TTL
	// it feeds (3 s shortest).
	clockNano atomic.Int64
	logf      func(format string, args ...any)
}

func (pr *processor) nowTime() time.Time {
	if n := pr.clockNano.Load(); n != 0 {
		return time.Unix(0, n)
	}
	return pr.now()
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
	now := pr.nowTime()
	relayPort := pr.relayTcpPort
	if in.proto == protoUDP {
		relayPort = pr.relayUdpPort
	}

	// Relay -> app (loopback, from relay port): reflect src back to orig.
	if loopback {
		if !in.src.IsLoopback() || in.srcPort != relayPort {
			return res
		}
		// NOTE (mod15 audit): there used to be an "internal port"
		// exemption here for appcore's own SOCKS UDP association
		// sockets. It could only misfire: core->assoc replies have
		// SrcPort == socksPort and are never captured (the filter
		// requires SrcPort == relayPort), while a relay->app reply
		// whose appPort happened to equal some association socket's
		// local port was passed unreflected and lost. Removed.
		e := pr.flows.lookupRelay(in.proto, in.dst.Is6(), in.dstPort)
		if e == nil {
			return res // unknown: reinject unchanged, stack drops it
		}
		clampMSS(p, in, maxReflectedMSS(in.version)) // SYN-ACK: no loopback MSS to the app
		rewriteAddrs(p, in, e.origDst, e.key.dstPort, e.origSrc, e.key.srcPort)
		pr.touch(e, now, in)
		pr.reflectIn.Add(1)
		return pktResult{outbound: false, changed: true, reflect: 2, origSrc: e.origSrc}
	}
	if !outbound {
		return res // inbound from network: not our business
	}

	key := flowKey{in.proto, in.src.Unmap(), in.srcPort, in.dst.Unmap(), in.dstPort}
	// Hot path: read-lock lookup only. Known flows (redirected or
	// direct) do no attribution and no logging.
	pr.flows.mu.RLock()
	if e := pr.flows.redir[key]; e != nil {
		pr.flows.mu.RUnlock()
		lb := loopbackFor(in.version)
		clampMSS(p, in, maxReflectedMSS(in.version)) // SYN retransmit
		rewriteAddrs(p, in, lb, in.srcPort, lb, relayPort)
		pr.touch(e, now, in)
		pr.reflectOut.Add(1)
		return pktResult{outbound: true, changed: true, reflect: 1} // outbound: loopback->relay delivery requires it
	}
	// A TCP SYN is a NEW connection attempt even if this 4-tuple was
	// cached direct before (mid-connection packet of a previous
	// connection, unknown owner at first SYN, port collision since
	// resolved...). Never let the direct cache swallow it: fall
	// through and re-decide. SYN retransmits of a genuinely direct
	// connection re-decide to direct again; attribution is a socket
	// -table map hit in the common case, and retransmits are rare.
	isNewSYN := in.proto == protoTCP && in.tcpFlags&tcpSYN != 0 && in.tcpFlags&tcpACK == 0
	if de, seen := pr.flows.direct[key]; seen && now.Before(de.exp) && !isNewSYN {
		// Slide the UDP direct cache, but only once half its TTL has
		// burned — a map write under the write lock per datagram is
		// exactly what the fast path must not do (mod15). Short
		// unknown-owner entries never slide (directEntry). TCP
		// direct flows re-decide after TTL (non-SYN then, so still
		// direct), which bounds port-reuse risk.
		slide := in.proto == protoUDP && de.slide && de.exp.Sub(now) < pr.flows.directTTL/2
		pr.flows.mu.RUnlock()
		if slide {
			pr.flows.mu.Lock()
			if cur, ok := pr.flows.direct[key]; ok && cur.slide && now.Before(cur.exp) {
				pr.flows.direct[key] = directEntry{now.Add(pr.flows.directTTL), true}
			}
			pr.flows.mu.Unlock()
		}
		return res
	}
	pr.flows.mu.RUnlock()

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
	if !known || exePath == "" || pr.excludePids[pid] {
		// Unknown owner (or owner known but exe path unreadable):
		// fail open, but cache only briefly and never slide, for
		// BOTH protocols. The old code cached an unattributed TCP
		// SYN direct for the full 60 s directTTL, so one attribution
		// race at connect() time sent the whole connection direct
		// (blackholed on a filtered network) even though the owner
		// was attributable milliseconds later. With a 3 s cache a
		// SYN retransmit re-decides and can still be redirected
		// while the app is in SYN_SENT; UDP retries likewise.
		// Excluded PIDs (ourselves/parent) are a stable decision
		// and keep the long cache.
		ttl, slide := pr.flows.directTTL, true
		if !pr.excludePids[pid] {
			ttl, slide = 3*time.Second, false
			pr.unknownOwner.Add(1)
		}
		pr.cacheDirectTTL(key, now, ttl, slide)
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
	e := &flowEntry{key: key, origSrc: in.src.Unmap(), origDst: in.dst.Unmap(), relayDst: relayDst}
	e.setLastSeen(now)
	if dnsRewritten && pr.logf != nil {
		if _, seen := pr.dnsLogged.LoadOrStore(in.dst.String(), true); !seen {
			pr.logf("dns rewrite: resolver %s unreachable via tunnel, using %s:53 (replies spoofed from %s)", in.dst, relayDst, in.dst)
		}
	}
	if in.proto == protoUDP {
		e.setExpires(now.Add(pr.flows.udpIdle))
	} else {
		e.setExpires(now.Add(24 * time.Hour)) // idle cap; refreshed by touch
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
	// Sampled (mod15): first 20 redirects, then every 100th. A DNS
	// burst alone is dozens of flows; the 15 s stats line carries
	// the true total. Gate before formatting.
	if n := pr.redirects.Add(1); pr.logf != nil && shouldLogSample(n, 20, 100) {
		pr.logf("redirect %s %s:%d -> %s:%d via socks (pid %d)", protoName(in.proto),
			in.src, in.srcPort, in.dst, in.dstPort, pid)
	}
	if isFakeIPDst(in.dst) && pr.logf != nil && pr.fakeLogged.CompareAndSwap(false, true) {
		pr.logf("fake-ip destination %s:%d redirected via relay (FakeDNS pool 198.18.0.0/15; private core sniffing restores the domain)", in.dst, in.dstPort)
	}
	lb := loopbackFor(in.version)
	clampMSS(p, in, maxReflectedMSS(in.version)) // app SYN: cap relay's segment size
	rewriteAddrs(p, in, lb, in.srcPort, lb, relayPort)
	pr.reflectOut.Add(1)
	return pktResult{outbound: true, changed: true, reflect: 1} // outbound: loopback->relay delivery requires it
}

// touch refreshes a redirected flow's idle expiry. Lock-free and
// throttled (mod15): called per packet in both directions, it used
// to take flows.mu and rewrite both timestamps every time. Now the
// common case is one atomic load — if lastSeen is under a second
// old, nothing changes (expiry margins are 180 s / 24 h). FIN/RST
// always applies immediately: the 15 s grace must start at the
// close, not up to a throttle window later. Touching an entry that
// has since been purged/replaced is harmless (atomics on a dead
// entry), so no map re-check is needed.
func (pr *processor) touch(e *flowEntry, now time.Time, in pktInfo) {
	nowNano := now.UnixNano()
	if in.proto == protoTCP && in.tcpFlags&(tcpFIN|tcpRST) != 0 {
		e.lastSeenNano.Store(nowNano)
		// Grace period for final ACKs, then purge frees the relay key.
		e.setExpires(now.Add(15 * time.Second))
		return
	}
	last := e.lastSeenNano.Load()
	if nowNano-last < int64(time.Second) {
		return
	}
	if !e.lastSeenNano.CompareAndSwap(last, nowNano) {
		return // another packet refreshed first
	}
	if e.key.proto == protoUDP {
		e.setExpires(now.Add(pr.flows.udpIdle))
	} else if exp := e.expires(); exp.IsZero() || exp.After(now.Add(time.Hour)) {
		// Refresh the 24 h idle cap — unless expiry is already near
		// (FIN/RST grace), which must not be extended back out.
		e.setExpires(now.Add(24 * time.Hour))
	}
}

// decideOwners resolves owner PIDs to an attribution verdict. One
// owner: that PID + its exe path. Several owners sharing a port
// (shared UDP socket): redirect only if every owner matches,
// otherwise known-but-unmatched (empty path -> direct, fail-open).
// No owners: unknown. Pure, so the Windows attributor's policy is
// unit-testable on Linux.
func decideOwners(pids []int, exePath func(int) string, match *matcher) (pid int, path string, known bool) {
	switch {
	case len(pids) == 0:
		return 0, "", false
	case len(pids) == 1:
		return pids[0], exePath(pids[0]), true
	}
	allMatch := true
	var firstPath string
	for _, p := range pids {
		ep := exePath(p)
		if firstPath == "" {
			firstPath = ep
		}
		if !match.match(ep) {
			allMatch = false
		}
	}
	if allMatch {
		return pids[0], firstPath, true
	}
	return pids[0], "", true // known but unmatched -> direct
}

func (pr *processor) cacheDirect(key flowKey, now time.Time) {
	pr.cacheDirectTTL(key, now, pr.flows.directTTL, true)
}

func (pr *processor) cacheDirectTTL(key flowKey, now time.Time, ttl time.Duration, slide bool) {
	pr.flows.mu.Lock()
	if len(pr.flows.direct) > 100000 { // bound memory under port scans
		pr.flows.direct = map[flowKey]directEntry{}
	}
	pr.flows.direct[key] = directEntry{now.Add(ttl), slide}
	pr.flows.mu.Unlock()
}

func protoName(p uint8) string {
	if p == protoTCP {
		return "tcp"
	}
	return "udp"
}
