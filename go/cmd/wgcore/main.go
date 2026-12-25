// wgcore: SOCKS5 -> userspace WireGuard/AmneziaWG (netstack, no TUN, no admin).
// Nekoray external-core model like sshcore:  wgcore -c config.json
//
//	{
//	  "listen": "127.0.0.1:2082",
//	  "privateKey": "<base64 32B>", "address": ["10.8.0.2/32","fd00::2/128"],
//	  "dns": ["1.1.1.1"], "mtu": 1280, "listenPort": 0,
//	  "peers": [{"publicKey":"<b64>","presharedKey":"<b64?>",
//	             "endpoint":"host:51820","allowedIPs":["0.0.0.0/0","::/0"],
//	             "persistentKeepalive":"25" /* or "22-30" AWG3 range */}],
//	  "awg": {"jc":4,"jmin":40,"jmax":70,"s1":15,"s2":18,"s3":20,"s4":12,
//	          "h1":"100000-100500","h2":"200000","h3":"300000","h4":"400000",
//	          "i1":"<b 0xc0ffee><r 12>","headerProtectionKey":"<b64?>",
//	          "contentPaddingAddition":"0-32","randomTrailers":false,"disableCookies":false}
//	}
//
// Plain WireGuard = omit "awg" entirely (engine defaults H=1..4, S=0).
package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

type peer struct {
	PublicKey           string   `json:"publicKey"`
	PresharedKey        string   `json:"presharedKey,omitempty"`
	Endpoint            string   `json:"endpoint,omitempty"`
	AllowedIPs          []string `json:"allowedIPs"`
	PersistentKeepalive string   `json:"persistentKeepalive,omitempty"` // "25" or "22-30"
}

type awg struct {
	Jc                     int    `json:"jc,omitempty"`
	Jmin                   int    `json:"jmin,omitempty"`
	Jmax                   int    `json:"jmax,omitempty"`
	S1                     int    `json:"s1,omitempty"`
	S2                     int    `json:"s2,omitempty"`
	S3                     int    `json:"s3,omitempty"`
	S4                     int    `json:"s4,omitempty"`
	H1                     string `json:"h1,omitempty"`
	H2                     string `json:"h2,omitempty"`
	H3                     string `json:"h3,omitempty"`
	H4                     string `json:"h4,omitempty"`
	I1                     string `json:"i1,omitempty"`
	I2                     string `json:"i2,omitempty"`
	I3                     string `json:"i3,omitempty"`
	I4                     string `json:"i4,omitempty"`
	I5                     string `json:"i5,omitempty"`
	HeaderProtectionKey    string `json:"headerProtectionKey,omitempty"` // base64
	ContentPaddingAddition string `json:"contentPaddingAddition,omitempty"`
	RandomTrailers         bool   `json:"randomTrailers,omitempty"`
	DisableCookies         bool   `json:"disableCookies,omitempty"`
	RekeyAfterTime         string `json:"rekeyAfterTime,omitempty"`
	RekeyTimeout           string `json:"rekeyTimeout,omitempty"`
	RejectAfterTime        string `json:"rejectAfterTime,omitempty"`
	KeepaliveTimeout       string `json:"keepaliveTimeout,omitempty"`
	MaxHandshakeAttempts   string `json:"maxHandshakeAttempts,omitempty"`
}

type config struct {
	Listen     string   `json:"listen"`
	PrivateKey string   `json:"privateKey"`
	Address    []string `json:"address"` // CIDRs; prefix stripped for netstack
	DNS        []string `json:"dns,omitempty"`
	MTU        int      `json:"mtu,omitempty"`
	ListenPort int      `json:"listenPort,omitempty"`
	Peers      []peer   `json:"peers"`
	AWG        *awg     `json:"awg,omitempty"`
	Reserved   string   `json:"reserved,omitempty"` // WARP reserved bytes "1,2,3" or "1-2-3"
}

func keyHex(b64 string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(b) != 32 {
		return "", fmt.Errorf("key must be base64 32 bytes: %v", err)
	}
	return hex.EncodeToString(b), nil // UAPI wants hex, .conf wants base64
}

// buildUAPI renders the ipc/UAPI set-string. Device keys first, then per-peer
// blocks (public_key starts a peer; following keys apply to it).
func (c *config) buildUAPI() (string, error) {
	var b strings.Builder
	priv, err := keyHex(c.PrivateKey)
	if err != nil {
		return "", err
	}
	fmt.Fprintf(&b, "private_key=%s\n", priv)
	if c.ListenPort != 0 {
		fmt.Fprintf(&b, "listen_port=%d\n", c.ListenPort)
	}
	if a := c.AWG; a != nil {
		ints := []struct {
			k string
			v int
		}{{"jc", a.Jc}, {"jmin", a.Jmin}, {"jmax", a.Jmax},
			{"s1", a.S1}, {"s2", a.S2}, {"s3", a.S3}, {"s4", a.S4}}
		for _, kv := range ints {
			if kv.v != 0 {
				fmt.Fprintf(&b, "%s=%d\n", kv.k, kv.v)
			}
		}
		strs := []struct{ k, v string }{{"h1", a.H1}, {"h2", a.H2}, {"h3", a.H3}, {"h4", a.H4},
			{"i1", a.I1}, {"i2", a.I2}, {"i3", a.I3}, {"i4", a.I4}, {"i5", a.I5},
			{"content_padding_addition", a.ContentPaddingAddition},
			{"rekey_after_time", a.RekeyAfterTime}, {"rekey_timeout", a.RekeyTimeout},
			{"reject_after_time", a.RejectAfterTime}, {"keepalive_timeout", a.KeepaliveTimeout},
			{"max_handshake_attempts", a.MaxHandshakeAttempts}}
		for _, kv := range strs {
			if kv.v != "" {
				fmt.Fprintf(&b, "%s=%s\n", kv.k, kv.v)
			}
		}
		if a.HeaderProtectionKey != "" {
			h, err := keyHex(a.HeaderProtectionKey)
			if err != nil {
				return "", err
			}
			fmt.Fprintf(&b, "header_protection_key=%s\n", h)
		}
		if a.RandomTrailers {
			b.WriteString("random_trailers=1\n")
		}
		if a.DisableCookies {
			b.WriteString("disable_cookies=1\n")
		}
	}
	for _, p := range c.Peers {
		pub, err := keyHex(p.PublicKey)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "public_key=%s\n", pub)
		if p.PresharedKey != "" {
			psk, err := keyHex(p.PresharedKey)
			if err != nil {
				return "", err
			}
			fmt.Fprintf(&b, "preshared_key=%s\n", psk)
		}
		if p.Endpoint != "" {
			fmt.Fprintf(&b, "endpoint=%s\n", p.Endpoint)
		} // hostname resolved once, system DNS
		for _, ip := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", ip)
		} // singular, one per line
		if p.PersistentKeepalive != "" {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%s\n", p.PersistentKeepalive)
		}
	}
	return b.String(), nil
}

type core struct {
	dev  *device.Device
	tnet *netstack.Net
	cfg  *config
}

func startCore(c *config) (*core, error) {
	bind := &simpleBind{}
	if c.Reserved != "" {
		parts := strings.FieldsFunc(c.Reserved, func(r rune) bool { return r == ',' || r == '-' || r == ' ' })
		if len(parts) == 3 {
			for i, p := range parts {
				if v, err := strconv.Atoi(p); err == nil && v >= 0 && v <= 255 {
					bind.reserved[i] = byte(v)
				}
			}
		}
	}
	return startCoreBind(c, bind)
}

func startCoreBind(c *config, bind conn.Bind) (*core, error) {
	var addrs, dns []netip.Addr
	for _, s := range c.Address {
		if p, err := netip.ParsePrefix(s); err == nil {
			addrs = append(addrs, p.Addr())
		} else if a, err := netip.ParseAddr(s); err == nil {
			addrs = append(addrs, a)
		} else {
			return nil, fmt.Errorf("address %q", s)
		}
	}
	if len(c.DNS) == 0 {
		c.DNS = []string{"1.1.1.1", "8.8.8.8"} // domain dials need in-tunnel DNS
	}
	for _, s := range c.DNS {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("dns %q (IP only)", s)
		}
		dns = append(dns, a)
	}
	mtu := c.MTU
	if mtu == 0 {
		mtu = 1280
	}
	tunDev, tnet, err := netstack.CreateNetTUN(addrs, dns, mtu)
	if err != nil {
		return nil, err
	}
	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelError, "wgcore: "))
	uapi, err := c.buildUAPI()
	if err != nil {
		return nil, err
	}
	if err := dev.IpcSet(uapi); err != nil {
		return nil, fmt.Errorf("IpcSet: %w", err)
	}
	if err := dev.Up(); err != nil {
		return nil, err
	}
	return &core{dev, tnet, c}, nil
}

// --- SOCKS5 (no-auth; CONNECT tcp + UDP ASSOCIATE, both via netstack) ---

func readAddr(r io.Reader, atyp byte) (host string, port uint16, err error) {
	switch atyp {
	case 1:
		b := make([]byte, 4)
		_, err = io.ReadFull(r, b)
		host = net.IP(b).String()
	case 4:
		b := make([]byte, 16)
		_, err = io.ReadFull(r, b)
		host = net.IP(b).String()
	case 3:
		var l [1]byte
		_, err = io.ReadFull(r, l[:])
		if err == nil {
			b := make([]byte, l[0])
			_, err = io.ReadFull(r, b)
			host = string(b)
		}
	default:
		err = errors.New("bad atyp")
	}
	if err != nil {
		return
	}
	var pb [2]byte
	_, err = io.ReadFull(r, pb[:])
	port = binary.BigEndian.Uint16(pb[:])
	return
}

func socksReply(w io.Writer, rep byte, bind net.Addr) {
	ip := net.IPv4(0, 0, 0, 0)
	port := 0
	if ta, ok := bind.(*net.TCPAddr); ok {
		ip, port = ta.IP, ta.Port
	}
	if ua, ok := bind.(*net.UDPAddr); ok {
		ip, port = ua.IP, ua.Port
	}
	if ip4 := ip.To4(); ip4 != nil {
		w.Write(append([]byte{5, rep, 0, 1}, append(ip4, byte(port>>8), byte(port))...))
	} else {
		w.Write(append([]byte{5, rep, 0, 4}, append(ip.To16(), byte(port>>8), byte(port))...))
	}
}

func (co *core) serveSOCKS(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go co.handleSOCKS(c)
	}
}

func (co *core) handleSOCKS(c net.Conn) {
	defer c.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 5 {
		return
	}
	io.ReadFull(c, make([]byte, hdr[1]))
	c.Write([]byte{5, 0})
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	host, port, err := readAddr(c, req[3])
	if err != nil {
		return
	}
	switch req[1] {
	case 1: // CONNECT: domain resolved inside tunnel by tnet.DialContext (dns= from config)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		dst, err := co.tnet.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
		if err != nil {
			socksReply(c, 5, nil)
			log.Printf("dial %s:%d: %v", host, port, err)
			return
		}
		defer dst.Close()
		socksReply(c, 0, nil)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); io.Copy(dst, c); dst.Close() }()
		go func() { defer wg.Done(); io.Copy(c, dst); c.Close() }()
		wg.Wait()
	case 3: // UDP ASSOCIATE
		co.udpAssociate(c)
	default:
		socksReply(c, 7, nil)
	}
}

func (co *core) udpAssociate(ctrl net.Conn) {
	ua, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		return
	}
	relay, err := net.ListenUDP("udp", ua)
	if err != nil {
		return
	}
	defer relay.Close()
	socksReply(ctrl, 0, relay.LocalAddr())
	go io.Copy(io.Discard, ctrl) // association lives as long as TCP ctrl; close relay on EOF
	// (simplified: relay read deadline below ends it; production: close on ctrl EOF)
	var client *net.UDPAddr
	buf := make([]byte, 65535)
	for {
		relay.SetReadDeadline(time.Now().Add(2 * time.Minute))
		n, src, err := relay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 10 || buf[2] != 0 {
			continue
		} // RSV, FRAG must be 0
		host, port, err := readAddr(strings.NewReader(string(buf[4:n])), buf[3])
		if err != nil {
			continue
		}
		hdrLen := n - 0 // recompute below via consumed bytes
		_ = hdrLen
		// header size: 4 + addr + 2
		off := 4
		switch buf[3] {
		case 1:
			off += 4
		case 4:
			off += 16
		case 3:
			off += 1 + int(buf[4])
		}
		off += 2
		if off > n {
			continue
		}
		client = src
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		dst, err := co.tnet.DialContext(ctx, "udp", net.JoinHostPort(host, strconv.Itoa(int(port))))
		cancel()
		if err != nil {
			continue
		}
		dst.Write(buf[off:n])
		go func(dst net.Conn, src *net.UDPAddr, atyp byte, host string, port uint16) {
			defer dst.Close()
			b := make([]byte, 65535)
			for {
				dst.SetReadDeadline(time.Now().Add(30 * time.Second))
				m, err := dst.Read(b)
				if err != nil {
					return
				}
				var pkt []byte
				if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
					pkt = append([]byte{0, 0, 0, 1}, ip.To4()...)
				} else if ip != nil {
					pkt = append([]byte{0, 0, 0, 4}, ip.To16()...)
				} else {
					pkt = append([]byte{0, 0, 0, 3, byte(len(host))}, host...)
				}
				pkt = append(pkt, byte(port>>8), byte(port))
				relay.WriteToUDP(append(pkt, b[:m]...), src)
			}
		}(dst, client, buf[3], host, port)
	}
}

// warmupHandshake initiates the WireGuard handshake immediately at
// startup instead of waiting for the first SOCKS dial. WireGuard is
// lazy: nothing is sent until a data packet needs the tunnel, so a
// cold profile's first test/download had to absorb junk packets
// (AmneziaWG) + handshake (5 s retransmit timer) + in-tunnel DNS
// inside a short test budget and failed, while the already-running
// profile tested fine. Sending one DNS query through the netstack
// triggers the handshake now; retries cover a lost first initiation.
// Harmless if the DNS server is outside allowedIPs (packet is
// dropped by cryptokey routing and warmup just gives up).
func warmupHandshake(co *core) bool {
	if len(co.cfg.DNS) == 0 {
		return false
	}
	dnsIP := co.cfg.DNS[0]
	// minimal DNS query: A example.com, RD set
	query := []byte{
		0x6e, 0x6b, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
		0x00, 0x01, 0x00, 0x01,
	}
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, err := co.tnet.DialContext(ctx, "udp", net.JoinHostPort(dnsIP, "53"))
		cancel()
		if err == nil {
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err = conn.Write(query); err == nil {
				buf := make([]byte, 512)
				if _, err = conn.Read(buf); err == nil {
					conn.Close()
					log.Printf("wgcore handshake warmup ok (dns %s)", dnsIP)
					return true
				}
			}
			conn.Close()
		}
		time.Sleep(700 * time.Millisecond)
	}
	log.Printf("wgcore handshake warmup: no DNS reply via %s (tunnel may still work on first dial)", dnsIP)
	return false
}

func main() {
	cfgPath := flag.String("c", "", "config.json")
	flag.Parse()
	data, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	var cfg config
	if err := json.Unmarshal(data, &cfg); err != nil {
		log.Fatal(err)
	}
	co, err := startCore(&cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer co.dev.Close()
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("wgcore socks5 on %s mtu=%d awg=%v", cfg.Listen, cfg.MTU, cfg.AWG != nil)
	go warmupHandshake(co) // mod8: handshake now, not on first test packet
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		<-sig
		ln.Close()
	}()
	log.Fatal(co.serveSOCKS(ln))
}
