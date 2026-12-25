package main

// simpleBind is a minimal conn.Bind: one dual-stack UDP socket, no
// sendmmsg/recvmmsg/GSO batching. Reasons to own the bind instead of
// conn.NewDefaultBind():
//   - stock Linux bind uses WriteBatch(sendmmsg) with no EPERM fallback
//     (fails in seccomp sandboxes; observed in this prototype test);
//   - hook for WARP "reserved" bytes (bytes 1..3 of the WG header),
//     which neither wireguard-go nor amneziawg-go expose;
//   - hook for endpoint re-resolution / socket protection later.
// Cost: per-packet syscalls. Fine for a proxy core; keep NewDefaultBind()
// (WinRingBind on Windows) as an option if throughput matters.

import (
	"errors"
	"net"
	"net/netip"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

type simpleEndpoint struct{ dst netip.AddrPort }

func (e *simpleEndpoint) ClearSrc()           {}
func (e *simpleEndpoint) SrcToString() string { return "" }
func (e *simpleEndpoint) DstToString() string { return e.dst.String() }
func (e *simpleEndpoint) DstIP() netip.Addr   { return e.dst.Addr() }
func (e *simpleEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (e *simpleEndpoint) DstToBytes() []byte {
	b := e.dst.Addr().As16()
	out := append([]byte{}, b[:]...)
	return append(out, byte(e.dst.Port()>>8), byte(e.dst.Port()))
}

type simpleBind struct {
	mu       sync.Mutex
	sock     *net.UDPConn
	reserved [3]byte // WARP reserved; zero = off. Plain WG only (AWG H/S shift header).
}

func (b *simpleBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sock != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	sock, err := net.ListenUDP("udp", &net.UDPAddr{Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	b.sock = sock
	recv := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, addr, err := sock.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		eps[0] = &simpleEndpoint{dst: addr}
		return 1, nil
	}
	return []conn.ReceiveFunc{recv}, uint16(sock.LocalAddr().(*net.UDPAddr).Port), nil
}

func (b *simpleBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sock == nil {
		return nil
	}
	err := b.sock.Close()
	b.sock = nil
	return err
}

func (b *simpleBind) SetMark(uint32) error { return nil } // no SO_MARK; Windows has none anyway
func (b *simpleBind) BatchSize() int       { return 1 }

func (b *simpleBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ua, err := net.ResolveUDPAddr("udp", s) // hostname: system DNS, resolved once
	if err != nil {
		return nil, err
	}
	ap := ua.AddrPort()
	if ap.Addr().Is4In6() {
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return &simpleEndpoint{dst: ap}, nil
}

func (b *simpleBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	dst, ok := ep.(*simpleEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	sock := b.sock
	b.mu.Unlock()
	if sock == nil {
		return errors.New("bind closed")
	}
	for _, buf := range bufs {
		if b.reserved != [3]byte{} && len(buf) > 3 {
			cp := append([]byte{}, buf...)
			copy(cp[1:4], b.reserved[:])
			buf = cp
		}
		if _, err := sock.WriteToUDPAddrPort(buf, dst.dst); err != nil {
			return err
		}
	}
	return nil
}
