package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// SOCKS5 client (RFC 1928, no-auth or user/pass) + local TCP/UDP relay
// that terminates redirected flows and forwards them through SOCKS.

func socksHandshake(c net.Conn, user, pass string) error {
	methods := []byte{0x00}
	if user != "" {
		methods = append(methods, 0x02)
	}
	if _, err := c.Write(append([]byte{0x05, byte(len(methods))}, methods...)); err != nil {
		return err
	}
	var resp [2]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		return err
	}
	if resp[0] != 0x05 {
		return fmt.Errorf("socks: bad version %d", resp[0])
	}
	switch resp[1] {
	case 0x00:
		return nil
	case 0x02:
		if user == "" {
			return errors.New("socks: server requires user/pass, none configured")
		}
		if len(user) > 255 || len(pass) > 255 {
			return errors.New("socks: user/pass too long")
		}
		buf := []byte{0x01, byte(len(user))}
		buf = append(buf, user...)
		buf = append(buf, byte(len(pass)))
		buf = append(buf, pass...)
		if _, err := c.Write(buf); err != nil {
			return err
		}
		if _, err := io.ReadFull(c, resp[:]); err != nil {
			return err
		}
		if resp[1] != 0x00 {
			return errors.New("socks: user/pass rejected")
		}
		return nil
	default:
		return fmt.Errorf("socks: no acceptable auth method (%d)", resp[1])
	}
}

func socksAddrBytes(dst netip.Addr, port uint16) []byte {
	dst = dst.Unmap()
	var b []byte
	if dst.Is4() {
		a := dst.As4()
		b = append([]byte{0x01}, a[:]...)
	} else {
		a := dst.As16()
		b = append([]byte{0x04}, a[:]...)
	}
	return binary.BigEndian.AppendUint16(b, port)
}

// socksRequest sends CONNECT (cmd=1) or UDP ASSOCIATE (cmd=3) and
// returns the bound address from the reply.
func socksRequest(c net.Conn, cmd byte, dst netip.Addr, port uint16) (netip.AddrPort, error) {
	req := append([]byte{0x05, cmd, 0x00}, socksAddrBytes(dst, port)...)
	if _, err := c.Write(req); err != nil {
		return netip.AddrPort{}, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return netip.AddrPort{}, err
	}
	if hdr[0] != 0x05 {
		return netip.AddrPort{}, fmt.Errorf("socks: bad reply version %d", hdr[0])
	}
	if hdr[1] != 0x00 {
		return netip.AddrPort{}, fmt.Errorf("socks: request failed, reply code %d", hdr[1])
	}
	var addr netip.Addr
	switch hdr[3] {
	case 0x01:
		var b [4]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return netip.AddrPort{}, err
		}
		addr = netip.AddrFrom4(b)
	case 0x04:
		var b [16]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return netip.AddrPort{}, err
		}
		addr = netip.AddrFrom16(b)
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return netip.AddrPort{}, err
		}
		name := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(c, name); err != nil {
			return netip.AddrPort{}, err
		}
		ips, err := net.LookupIP(string(name))
		if err != nil || len(ips) == 0 {
			return netip.AddrPort{}, fmt.Errorf("socks: bound domain %q unresolvable", name)
		}
		addr, _ = netip.AddrFromSlice(ips[0])
	default:
		return netip.AddrPort{}, fmt.Errorf("socks: bad reply addr type %d", hdr[3])
	}
	var pb [2]byte
	if _, err := io.ReadFull(c, pb[:]); err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(addr.Unmap(), binary.BigEndian.Uint16(pb[:])), nil
}

type socksClient struct {
	addr string
	user string
	pass string
}

func (s *socksClient) dialTCP(dst netip.Addr, port uint16, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	c, err := d.Dial("tcp", s.addr)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(timeout))
	if err := socksHandshake(c, s.user, s.pass); err != nil {
		c.Close()
		return nil, err
	}
	if _, err := socksRequest(c, 0x01, dst, port); err != nil {
		c.Close()
		return nil, err
	}
	c.SetDeadline(time.Time{})
	return c, nil
}

// check verifies the SOCKS server answers a handshake (startup gate).
func (s *socksClient) check(timeout time.Duration) error {
	d := net.Dialer{Timeout: timeout}
	c, err := d.Dial("tcp", s.addr)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	return socksHandshake(c, s.user, s.pass)
}

type udpAssoc struct {
	ctrl      net.Conn // TCP control; association dies with it
	udp       *net.UDPConn
	relayDst  *net.UDPAddr // SOCKS UDP relay endpoint
	lastSeen  time.Time
	closeOnce sync.Once
}

func (s *socksClient) dialUDPAssoc(timeout time.Duration) (*udpAssoc, error) {
	d := net.Dialer{Timeout: timeout}
	c, err := d.Dial("tcp", s.addr)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(timeout))
	if err := socksHandshake(c, s.user, s.pass); err != nil {
		c.Close()
		return nil, err
	}
	bound, err := socksRequest(c, 0x03, netip.AddrFrom4([4]byte{}), 0)
	if err != nil {
		c.Close()
		return nil, err
	}
	c.SetDeadline(time.Time{})
	// Bound addr may be 0.0.0.0:port: use SOCKS host with that port.
	relayIP := bound.Addr()
	if relayIP.IsUnspecified() {
		host, _, _ := net.SplitHostPort(s.addr)
		if ip, err := netip.ParseAddr(host); err == nil {
			relayIP = ip
		}
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		c.Close()
		return nil, err
	}
	// Prefer a v6-capable socket when relay is v6.
	if relayIP.Is6() {
		udp.Close()
		udp, err = net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6zero})
		if err != nil {
			c.Close()
			return nil, err
		}
	}
	return &udpAssoc{
		ctrl:     c,
		udp:      udp,
		relayDst: &net.UDPAddr{IP: relayIP.AsSlice(), Port: int(bound.Port())},
		lastSeen: time.Now(),
	}, nil
}

func (a *udpAssoc) close() {
	a.closeOnce.Do(func() {
		a.udp.Close()
		a.ctrl.Close()
	})
}

// socksUDPEncode wraps payload in a SOCKS5 UDP header for dst.
func socksUDPEncode(dst netip.Addr, port uint16, payload []byte) []byte {
	b := []byte{0, 0, 0}
	b = append(b, socksAddrBytes(dst, port)...)
	return append(b, payload...)
}

func socksUDPDecode(b []byte) (netip.Addr, uint16, []byte, bool) {
	if len(b) < 4 || b[0] != 0 || b[1] != 0 || b[2] != 0 { // RSV + FRAG must be 0
		return netip.Addr{}, 0, nil, false
	}
	off := 3
	var addr netip.Addr
	switch b[off] {
	case 0x01:
		if len(b) < off+1+4+2 {
			return netip.Addr{}, 0, nil, false
		}
		addr = netip.AddrFrom4([4]byte(b[off+1 : off+5]))
		off += 5
	case 0x04:
		if len(b) < off+1+16+2 {
			return netip.Addr{}, 0, nil, false
		}
		addr = netip.AddrFrom16([16]byte(b[off+1 : off+17]))
		off += 17
	default:
		return netip.Addr{}, 0, nil, false // domain form: not expected for replies
	}
	port := binary.BigEndian.Uint16(b[off:])
	return addr.Unmap(), port, b[off+2:], true
}

// ---- local relay ----

type relay struct {
	cfg       *config
	flows     *flowTable
	socks     *socksClient
	logf      func(format string, args ...any)
	tcpPort   uint16
	udpPort   uint16
	v6OK      bool
	listeners []net.Listener
	udpConns  []*net.UDPConn
	mu        sync.Mutex
	assocs    map[relayKey]*udpAssoc
	// pending singleflights in-progress UDP association dials so a
	// burst of datagrams for one app port dials SOCKS once, and the
	// dial never runs on the UDP receive loop (mod15 audit: the old
	// synchronous getAssoc blocked every other UDP flow for the
	// whole SOCKS handshake, up to the 10 s timeout if the private
	// core was wedged).
	pending map[relayKey]*assocCall
	// v6BrokenUntil (unix nano): upstream SOCKS connect to a v6
	// destination failed recently, so new v6 TCP flows are RST
	// immediately instead of stalling in the dial. The relay
	// SYN-ACKs before the upstream exists, which defeats Happy
	// Eyeballs: Chrome sees v6 "connected" and waits out the dial
	// timeout instead of falling back to v4 (mod12 log: repeated
	// v6 TCP attempts). Failing fast restores the fallback.
	v6BrokenUntil  atomic.Int64
	tcpBytesUp     atomic.Int64 // app -> upstream, copied by relay
	tcpBytesDown   atomic.Int64 // upstream -> app, written to relay socket
	dnsLogged      atomic.Int64 // DNS reply summaries logged so far
	udpSlowWaiters atomic.Int64
	// decisive-logging counters (mod13): prove relay reached / socks ok
	tcpAccepts atomic.Int64
	socksOK    atomic.Int64
	socksFail  atomic.Int64
	udpAssocOK atomic.Int64
	udpReplies atomic.Int64
	// tcpFirstRx counts flows that have received their first reply
	// chunk (incremented once per flow, not per chunk).
	tcpFirstRx atomic.Int64
	done       chan struct{}
	closeOnce  sync.Once
}

func startRelay(cfg *config, flows *flowTable, logf func(string, ...any)) (*relay, error) {
	r := &relay{
		cfg: cfg, flows: flows, logf: logf,
		socks:   &socksClient{addr: cfg.SocksAddr, user: cfg.SocksUser, pass: cfg.SocksPass},
		assocs:  map[relayKey]*udpAssoc{},
		pending: map[relayKey]*assocCall{},
		done:    make(chan struct{}),
	}
	ln4, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", cfg.RelayTcpPort))
	if err != nil {
		return nil, fmt.Errorf("relay tcp listen: %w", err)
	}
	r.tcpPort = uint16(ln4.Addr().(*net.TCPAddr).Port)
	r.listeners = append(r.listeners, ln4)
	udp4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: cfg.RelayUdpPort})
	if err != nil {
		r.close()
		return nil, fmt.Errorf("relay udp listen: %w", err)
	}
	r.udpPort = uint16(udp4.LocalAddr().(*net.UDPAddr).Port)
	r.udpConns = append(r.udpConns, udp4)
	if cfg.ipv6 {
		ln6, err6 := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", r.tcpPort))
		udp6, err6u := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("::1"), Port: int(r.udpPort)})
		if err6 == nil && err6u == nil {
			r.listeners = append(r.listeners, ln6)
			r.udpConns = append(r.udpConns, udp6)
			r.v6OK = true
		} else {
			if ln6 != nil {
				ln6.Close()
			}
			if udp6 != nil {
				udp6.Close()
			}
			logf("WARNING: IPv6 relay listen failed (%v / %v); IPv6 app traffic will go direct", err6, err6u)
		}
	}
	for _, ln := range r.listeners {
		go r.acceptLoop(ln)
	}
	for _, uc := range r.udpConns {
		go r.udpLoop(uc)
	}
	go r.assocJanitor()
	return r, nil
}

func (r *relay) close() {
	r.closeOnce.Do(func() {
		close(r.done)
		for _, ln := range r.listeners {
			ln.Close()
		}
		for _, uc := range r.udpConns {
			uc.Close()
		}
		r.mu.Lock()
		for k, a := range r.assocs {
			a.close()
			delete(r.assocs, k)
		}
		r.mu.Unlock()
	})
}

// resetConn closes with RST (linger 0) so a failed SOCKS connect
// fails the app's connect() fast instead of hanging it.
func resetConn(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetLinger(0)
	}
	c.Close()
}

// claimFirstRxLog reports whether this flow's first-reply-chunk
// line should be logged: only the first 5 flows overall.
func (r *relay) claimFirstRxLog() bool {
	return r.tcpFirstRx.Add(1) <= 5
}

func (r *relay) acceptLoop(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go r.handleTCP(c)
	}
}

func (r *relay) handleTCP(c net.Conn) {
	defer c.Close()
	peer, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return
	}
	is6 := peer.IP.To4() == nil
	var e *flowEntry
	for i := 0; i < 20; i++ { // flow is registered before SYN rewrite; brief retry anyway
		e = r.flows.lookupRelay(protoTCP, is6, uint16(peer.Port))
		if e != nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if e == nil {
		r.logf("relay tcp: no flow for peer port %d, closing (RST)", peer.Port)
		resetConn(c)
		return
	}
	nAccept := r.tcpAccepts.Add(1)
	dst := e.relayDst
	if !dst.IsValid() {
		dst = e.origDst
	}
	if dst.Is6() && time.Now().UnixNano() < r.v6BrokenUntil.Load() {
		r.socksFail.Add(1)
		if shouldLogSample(nAccept, 5, 500) {
			r.logf("relay tcp: upstream IPv6 broken recently; RST v6 flow to %s:%d immediately so the app falls back to IPv4", dst, e.key.dstPort)
		}
		resetConn(c)
		return
	}
	start := time.Now()
	up, err := r.socks.dialTCP(dst, e.key.dstPort, 5*time.Second)
	if err != nil {
		r.socksFail.Add(1)
		if dst.Is6() {
			r.v6BrokenUntil.Store(time.Now().Add(2 * time.Minute).UnixNano())
		}
		r.logf("relay tcp: socks connect %s:%d failed: %v (RST to app, fail fast)", dst, e.key.dstPort, err)
		resetConn(c)
		return
	}
	if dst.Is6() {
		r.v6BrokenUntil.Store(0)
	}
	r.socksOK.Add(1)
	if shouldLogSample(nAccept, 5, 500) {
		r.logf("relay tcp: accepted app port %d, socks connect %s:%d OK (#%d)", peer.Port, dst, e.key.dstPort, nAccept)
	}
	defer up.Close()
	done := make(chan struct{}, 2)
	var bytesUp, bytesDown atomic.Int64
	go func() {
		n, _ := io.Copy(up, c)
		bytesUp.Store(n)
		r.tcpBytesUp.Add(n)
		if tc, ok := up.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		buf := make([]byte, 32*1024)
		loggedFirstRx := false // true first chunk of THIS flow only
		for {
			n, err := up.Read(buf)
			if n > 0 {
				// mod15: this used to log per chunk until a global
				// count of 20 — one busy flow filled the log with
				// "first reply bytes" lines. Now: first chunk per
				// flow, and only for the first 5 flows overall
				// (decisive proof replies flow; stats carry totals).
				if !loggedFirstRx {
					loggedFirstRx = true
					if r.claimFirstRxLog() {
						r.logf("relay tcp: first reply bytes from %s:%d to app port %d (%d bytes)", dst, e.key.dstPort, peer.Port, n)
					}
				}
				if _, werr := c.Write(buf[:n]); werr != nil {
					break
				}
				bytesDown.Add(int64(n))
				r.tcpBytesDown.Add(int64(n))
			}
			if err != nil {
				break
			}
		}
		if tc, ok := c.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	// Give the other direction a short grace, then tear down.
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	if shouldLogSample(nAccept, 5, 500) {
		r.logf("relay tcp: flow app port %d -> %s:%d closed: up=%d down=%d bytes in %s",
			peer.Port, dst, e.key.dstPort, bytesUp.Load(), bytesDown.Load(),
			time.Since(start).Round(time.Millisecond))
	}
}

func (r *relay) udpLoop(uc *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, peer, err := uc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		payload := append([]byte(nil), buf[:n]...)
		is6 := peer.IP.To4() == nil
		e := r.flows.lookupRelay(protoUDP, is6, uint16(peer.Port))
		if e == nil {
			continue
		}
		rk := relayKey{protoUDP, is6, uint16(peer.Port)}
		dst := e.relayDst
		if !dst.IsValid() {
			dst = e.origDst
		}
		// Fast path: association already up, write inline. Slow
		// path: dial in a goroutine (singleflight per app port) so
		// a slow/wedged private core cannot stall every other UDP
		// flow queued on this socket (mod15 audit).
		if assoc := r.assocFast(rk); assoc != nil {
			r.writeAssoc(assoc, dst, e.key.dstPort, payload)
			continue
		}
		if r.udpSlowWaiters.Add(1) > 512 {
			// Association dial wedged and datagrams piling up:
			// drop rather than accumulate goroutines/payloads.
			r.udpSlowWaiters.Add(-1)
			continue
		}
		go func() {
			defer r.udpSlowWaiters.Add(-1)
			assoc, err := r.getAssoc(rk, uc, peer)
			if err != nil {
				r.logf("relay udp: socks associate failed: %v", err)
				return
			}
			r.writeAssoc(assoc, dst, e.key.dstPort, payload)
		}()
	}
}

func (r *relay) writeAssoc(assoc *udpAssoc, dst netip.Addr, dstPort uint16, payload []byte) {
	if _, err := assoc.udp.WriteToUDP(socksUDPEncode(dst, dstPort, payload), assoc.relayDst); err != nil {
		r.logf("relay udp: write to socks relay failed: %v", err)
	}
}

// assocFast returns the live association for rk, or nil.
func (r *relay) assocFast(rk relayKey) *udpAssoc {
	r.mu.Lock()
	defer r.mu.Unlock()
	if a := r.assocs[rk]; a != nil {
		a.lastSeen = time.Now()
		return a
	}
	return nil
}

type assocCall struct {
	done  chan struct{}
	assoc *udpAssoc
	err   error
}

// getAssoc returns the association for rk, dialing it if needed.
// Concurrent callers for the same rk share one dial (singleflight);
// callers for other ports are unaffected.
func (r *relay) getAssoc(rk relayKey, replyConn *net.UDPConn, peer *net.UDPAddr) (*udpAssoc, error) {
	r.mu.Lock()
	if a := r.assocs[rk]; a != nil {
		a.lastSeen = time.Now()
		r.mu.Unlock()
		return a, nil
	}
	if call := r.pending[rk]; call != nil {
		r.mu.Unlock()
		<-call.done
		return call.assoc, call.err
	}
	call := &assocCall{done: make(chan struct{})}
	r.pending[rk] = call
	r.mu.Unlock()

	a, err := r.socks.dialUDPAssoc(5 * time.Second)
	if err == nil {
		if n := r.udpAssocOK.Add(1); shouldLogSample(n, 5, 500) {
			r.logf("relay udp: socks associate OK (#%d) relay=%s", n, a.relayDst)
		}
	}
	r.mu.Lock()
	delete(r.pending, rk)
	if err == nil {
		if old := r.assocs[rk]; old != nil {
			// Janitor/another path installed one meanwhile (cannot
			// normally happen under singleflight); keep the old.
			a.close()
			a = old
		} else {
			r.assocs[rk] = a
			go r.assocReplyLoop(rk, a, replyConn, peer)
			go r.assocCtrlWatch(rk, a)
		}
	}
	call.assoc, call.err = a, err
	close(call.done)
	r.mu.Unlock()
	return a, err
}

// assocCtrlWatch drops the association as soon as its SOCKS control
// connection dies (private core restart/crash). Without it the
// association looked alive until the 180 s janitor pass while the
// core silently discarded its datagrams (mod15 audit).
func (r *relay) assocCtrlWatch(rk relayKey, a *udpAssoc) {
	var b [1]byte
	for {
		if _, err := a.ctrl.Read(b[:]); err != nil {
			break
		}
	}
	r.mu.Lock()
	if r.assocs[rk] == a {
		delete(r.assocs, rk)
	}
	r.mu.Unlock()
	a.close() // also unblocks assocReplyLoop
}

func (r *relay) assocReplyLoop(rk relayKey, a *udpAssoc, replyConn *net.UDPConn, peer *net.UDPAddr) {
	buf := make([]byte, 65535)
	for {
		n, _, err := a.udp.ReadFromUDP(buf)
		if err != nil {
			return
		}
		_, _, payload, ok := socksUDPDecode(buf[:n])
		if !ok {
			continue
		}
		r.mu.Lock()
		a.lastSeen = time.Now()
		r.mu.Unlock()
		// DNS replies get a content summary for the first few
		// (fake-IP answers / error rcodes are otherwise invisible)
		// and TC truncation if oversize for UDP (dns.go).
		if e := r.flows.lookupRelay(protoUDP, rk.is6, rk.srcPort); e != nil && e.key.dstPort == 53 {
			if shouldLogSample(r.dnsLogged.Add(1), 10, 500) {
				if sum, ok := parseDNSSummary(payload); ok {
					r.logf("relay udp: dns reply to app port %d: %s (%d bytes)", peer.Port, sum, len(payload))
				}
			}
			if trunc := truncateDNSReply(payload); trunc != nil {
				r.logf("relay udp: dns reply to app port %d oversize (%d bytes); sent TC truncation, app should retry over TCP", peer.Port, len(payload))
				payload = trunc
			}
		}
		// Reply from relay port to app port; packet layer reflects
		// the source back to the original destination.
		if n := r.udpReplies.Add(1); shouldLogSample(n, 5, 500) {
			r.logf("relay udp: reply #%d to app port %d (%d bytes)", n, peer.Port, len(payload))
		}
		if _, err := replyConn.WriteToUDP(payload, peer); err != nil {
			r.logf("relay udp: write reply to app port %d failed: %v", peer.Port, err)
		}
	}
}

func (r *relay) assocJanitor() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-r.done:
			return
		case now := <-t.C:
			r.mu.Lock()
			for k, a := range r.assocs {
				if now.Sub(a.lastSeen) > 180*time.Second {
					a.close()
					delete(r.assocs, k)
				}
			}
			r.mu.Unlock()
		}
	}
}
