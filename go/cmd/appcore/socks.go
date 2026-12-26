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
	ctrl     net.Conn // TCP control; association dies with it
	udp      *net.UDPConn
	relayDst *net.UDPAddr // SOCKS UDP relay endpoint
	lastSeen time.Time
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
	a.udp.Close()
	a.ctrl.Close()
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
	// decisive-logging counters (mod13): prove relay reached / socks ok
	tcpAccepts atomic.Int64
	socksOK    atomic.Int64
	socksFail  atomic.Int64
	udpAssocOK atomic.Int64
	udpReplies atomic.Int64
	tcpFirstRx atomic.Int64
	done       chan struct{}
	closeOnce  sync.Once
}

func startRelay(cfg *config, flows *flowTable, logf func(string, ...any)) (*relay, error) {
	r := &relay{
		cfg: cfg, flows: flows, logf: logf,
		socks:  &socksClient{addr: cfg.SocksAddr, user: cfg.SocksUser, pass: cfg.SocksPass},
		assocs: map[relayKey]*udpAssoc{},
		done:   make(chan struct{}),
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

// isInternalPort: local UDP ports of SOCKS association sockets.
func (r *relay) isInternalPort(proto uint8, port uint16) bool {
	if proto != protoUDP {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, a := range r.assocs {
		if uint16(a.udp.LocalAddr().(*net.UDPAddr).Port) == port {
			return true
		}
	}
	return false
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
	up, err := r.socks.dialTCP(dst, e.key.dstPort, 8*time.Second)
	if err != nil {
		r.socksFail.Add(1)
		r.logf("relay tcp: socks connect %s:%d failed: %v (RST to app, fail fast)", dst, e.key.dstPort, err)
		resetConn(c)
		return
	}
	r.socksOK.Add(1)
	if nAccept <= 20 || nAccept%50 == 0 {
		r.logf("relay tcp: accepted app port %d, socks connect %s:%d OK (#%d)", peer.Port, dst, e.key.dstPort, nAccept)
	}
	defer up.Close()
	done := make(chan struct{}, 2)
	pump := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		done <- struct{}{}
	}
	go pump(up, c)
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := up.Read(buf)
			if n > 0 {
				if r.tcpFirstRx.Add(1) <= 20 {
					r.logf("relay tcp: first reply bytes from %s:%d to app port %d (%d bytes)", dst, e.key.dstPort, peer.Port, n)
				}
				if _, werr := c.Write(buf[:n]); werr != nil {
					break
				}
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
		assoc, err := r.getAssoc(rk, uc, peer)
		if err != nil {
			r.logf("relay udp: socks associate failed: %v", err)
			continue
		}
		dst := e.relayDst
		if !dst.IsValid() {
			dst = e.origDst
		}
		if _, err := assoc.udp.WriteToUDP(socksUDPEncode(dst, e.key.dstPort, payload), assoc.relayDst); err != nil {
			r.logf("relay udp: write to socks relay failed: %v", err)
		}
	}
}

func (r *relay) getAssoc(rk relayKey, replyConn *net.UDPConn, peer *net.UDPAddr) (*udpAssoc, error) {
	r.mu.Lock()
	if a := r.assocs[rk]; a != nil {
		a.lastSeen = time.Now()
		r.mu.Unlock()
		return a, nil
	}
	r.mu.Unlock()
	a, err := r.socks.dialUDPAssoc(10 * time.Second)
	if err != nil {
		return nil, err
	}
	if n := r.udpAssocOK.Add(1); n <= 20 || n%50 == 0 {
		r.logf("relay udp: socks associate OK (#%d) relay=%s", n, a.relayDst)
	}
	r.mu.Lock()
	if old := r.assocs[rk]; old != nil {
		r.mu.Unlock()
		a.close()
		return old, nil
	}
	r.assocs[rk] = a
	r.mu.Unlock()
	go r.assocReplyLoop(rk, a, replyConn, peer)
	return a, nil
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
		// Reply from relay port to app port; packet layer reflects
		// the source back to the original destination.
		if n := r.udpReplies.Add(1); n <= 20 || n%100 == 0 {
			r.logf("relay udp: reply #%d to app port %d (%d bytes)", n, peer.Port, len(payload))
		}
		replyConn.WriteToUDP(payload, peer)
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
