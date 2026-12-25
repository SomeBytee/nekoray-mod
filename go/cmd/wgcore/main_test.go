package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"os"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	"golang.org/x/crypto/curve25519"
)

func genKey(t *testing.T) (priv, pub string) {
	t.Helper()
	var k [32]byte
	rand.Read(k[:])
	k[0] &= 248
	k[31] &= 127
	k[31] |= 64
	p, err := curve25519.X25519(k[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k[:]), base64.StdEncoding.EncodeToString(p)
}

func freeUDPPort(t *testing.T) int {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// two netstack endpoints on loopback; HTTP + UDP echo + fake DNS on server side,
// client reached only through SOCKS5. Runs plain WG and AWG 2.0/3.x params.
func TestLoopback(t *testing.T) {
	awgParams := &awg{Jc: 4, Jmin: 40, Jmax: 70, S1: 15, S2: 18, S3: 20, S4: 12,
		H1: "100000-100500", H2: "200000-200500", H3: "300000-300500", H4: "400000-400500",
		I1: "<b 0xc0ffee><r 12>", I2: "<rd 10>"}
	hpKey, _ := genKey(t)
	awg3 := &awg{Jc: 4, Jmin: 40, Jmax: 70, S1: 15, S2: 18, S3: 20, S4: 12,
		H1: "1", H2: "2", H3: "3", H4: "4", I1: "<b 0xc0ffee><r 12>",
		HeaderProtectionKey: hpKey, ContentPaddingAddition: "0-32",
		RandomTrailers: true, DisableCookies: true}
	for _, tc := range []struct {
		name string
		awg  *awg
	}{
		{"plain-wireguard", nil}, {"amneziawg2", awgParams}, {"amneziawg3.1", awg3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sPriv, sPub := genKey(t)
			cPriv, cPub := genKey(t)
			sPort := 1 // ChannelBind endpoint id; real UDP port if env set
			binds := bindtest.NewChannelBinds()
			if os.Getenv("WGCORE_UDP_TEST") == "1" {
				sPort = freeUDPPort(t)
				binds[0], binds[1] = &simpleBind{}, &simpleBind{}
			}
			server, err := startCoreBind(&config{
				PrivateKey: sPriv, Address: []string{"10.0.0.1/32", "fd00::1/128"}, MTU: 1280,
				ListenPort: sPort, AWG: tc.awg,
				Peers: []peer{{PublicKey: cPub, AllowedIPs: []string{"10.0.0.2/32", "fd00::2/128"}}},
			}, binds[1])
			if err != nil {
				t.Fatal("server:", err)
			}
			defer server.dev.Close()

			ln, err := server.tnet.ListenTCP(&net.TCPAddr{Port: 80})
			if err != nil {
				t.Fatal(err)
			}
			go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, "hello-through-wg")
			}))
			// UDP echo on 10.0.0.1:9999
			udpLn, err := server.tnet.ListenUDP(&net.UDPAddr{Port: 9999})
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				b := make([]byte, 2048)
				for {
					n, src, e := udpLn.ReadFrom(b)
					if e != nil {
						return
					}
					udpLn.WriteTo(b[:n], src)
				}
			}()
			// fake DNS on 10.0.0.1:53 answering test.local -> 10.0.0.1
			dnsLn, err := server.tnet.ListenUDP(&net.UDPAddr{Port: 53})
			if err != nil {
				t.Fatal(err)
			}
			go fakeDNS(dnsLn)

			client, err := startCoreBind(&config{
				PrivateKey: cPriv, Address: []string{"10.0.0.2/32", "fd00::2/128"},
				DNS: []string{"10.0.0.1"}, MTU: 1280, AWG: tc.awg,
				Peers: []peer{{PublicKey: sPub, Endpoint: fmt.Sprintf("127.0.0.1:%d", sPort),
					AllowedIPs: []string{"0.0.0.0/0", "::/0"}, PersistentKeepalive: "5"}},
			}, binds[0])
			if err != nil {
				t.Fatal("client:", err)
			}
			defer client.dev.Close()

			// mod8: cold-start warmup must establish the handshake
			// on its own (this is what URL/speed tests rely on when
			// the profile was not connected before).
			if !warmupHandshake(client) {
				t.Fatal("warmupHandshake did not complete from cold start")
			}
			t.Log("warmup handshake OK")

			socksLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer socksLn.Close()
			go client.serveSOCKS(socksLn)
			socksAddr := socksLn.Addr().String()

			// HTTP by IP, by domain (DNS inside tunnel), and IPv6
			for _, url := range []string{"http://10.0.0.1/", "http://test.local/", "http://[fd00::1]/"} {
				body := httpViaSocks(t, socksAddr, url)
				if body != "hello-through-wg" {
					t.Fatalf("%s body=%q", url, body)
				}
				t.Log(url, "OK")
			}
			// UDP through tunnel (netstack dial -> echo)
			uc, err := client.tnet.DialUDP(nil, &net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 9999})
			if err != nil {
				t.Fatal(err)
			}
			uc.Write([]byte("ping-udp"))
			uc.SetReadDeadline(time.Now().Add(5 * time.Second))
			ub := make([]byte, 64)
			un, err := uc.Read(ub)
			if err != nil || string(ub[:un]) != "ping-udp" {
				t.Fatalf("udp tunnel echo %q %v", ub[:un], err)
			}
			uc.Close()
			t.Log("udp through tunnel OK")
			// SOCKS UDP ASSOCIATE: relay uses unconnected UDP sendto, which this
			// sandbox blocks (EPERM); assert only in real-UDP mode.
			if os.Getenv("WGCORE_UDP_TEST") == "1" {
				if got := udpViaSocks(t, socksAddr, "10.0.0.1", 9999, "ping-udp"); got != "ping-udp" {
					t.Fatalf("socks udp echo=%q", got)
				}
				t.Log("socks udp associate OK")
			}
			if st, err := client.dev.IpcGet(); err == nil {
				for _, line := range []string{"last_handshake_time_sec", "rx_bytes", "tx_bytes", "jc=", "h1="} {
					t.Logf("ipcget contains %s: %v", line, contains(st, line))
				}
			}
		})
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}

func fakeDNS(c interface {
	ReadFrom([]byte) (int, net.Addr, error)
	WriteTo([]byte, net.Addr) (int, error)
}) {
	b := make([]byte, 512)
	for {
		n, src, err := c.ReadFrom(b)
		if err != nil {
			return
		}
		q := b[:n]
		// find end of QNAME
		i := 12
		for i < n && q[i] != 0 {
			i += int(q[i]) + 1
		}
		i += 5 // null + qtype + qclass
		if i > n {
			continue
		}
		resp := []byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}
		resp = append(resp, q[12:i]...)
		resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 1)
		c.WriteTo(resp, src)
	}
}

func socksDial(t *testing.T, socks, host string, port uint16) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", socks, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte{5, 1, 0})
	buf := make([]byte, 2)
	io.ReadFull(c, buf)
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], port)
	req = append(req, pb[:]...)
	c.Write(req)
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		t.Fatal(err)
	}
	if head[1] != 0 {
		t.Fatalf("socks rep=%d", head[1])
	}
	switch head[3] {
	case 1:
		io.ReadFull(c, make([]byte, 6))
	case 4:
		io.ReadFull(c, make([]byte, 18))
	case 3:
		l := make([]byte, 1)
		io.ReadFull(c, l)
		io.ReadFull(c, make([]byte, int(l[0])+2))
	}
	return c
}

func httpViaSocks(t *testing.T, socks, url string) string {
	t.Helper()
	// parse host/port crudely
	hostport := url[len("http://"):]
	hostport = hostport[:len(hostport)-1]
	host, port := hostport, uint16(80)
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		host = h
		fmt.Sscan(p, &port)
	}
	host = trimBrackets(host)
	var lastErr error
	for attempt := 0; attempt < 20; attempt++ {
		httpBody = "" // handshake may need a moment
		func() {
			defer func() { _ = recover() }()
			c := socksDial(t, socks, host, port)
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			fmt.Fprintf(c, "GET / HTTP/1.0\r\nHost: %s\r\n\r\n", host)
			b, err := io.ReadAll(c)
			if err != nil {
				lastErr = err
				return
			}
			s := string(b)
			if idx := indexOf(s, "\r\n\r\n"); idx >= 0 {
				lastErr = nil
				httpBody = s[idx+4:]
				return
			}
			lastErr = fmt.Errorf("bad http %q", s)
		}()
		if lastErr == nil && httpBody != "" {
			return httpBody
		}
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatalf("http %s: %v", url, lastErr)
	return ""
}

var httpBody string

func trimBrackets(s string) string {
	if len(s) > 1 && s[0] == '[' {
		return s[1 : len(s)-1]
	}
	return s
}
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func udpViaSocks(t *testing.T, socks, host string, port uint16, payload string) string {
	t.Helper()
	ctrl, err := net.DialTimeout("tcp", socks, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	ctrl.Write([]byte{5, 1, 0})
	io.ReadFull(ctrl, make([]byte, 2))
	ctrl.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	head := make([]byte, 10)
	if _, err := io.ReadFull(ctrl, head); err != nil {
		t.Fatal(err)
	}
	if head[1] != 0 {
		t.Fatalf("udp assoc rep=%d", head[1])
	}
	relay := &net.UDPAddr{IP: net.IP(head[4:8]), Port: int(binary.BigEndian.Uint16(head[8:10]))}
	uc, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	pkt := []byte{0, 0, 0, 1}
	pkt = append(pkt, net.ParseIP(host).To4()...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], port)
	pkt = append(pkt, pb[:]...)
	uc.Write(append(pkt, payload...))
	uc.SetReadDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 2048)
	n, err := uc.Read(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(b[10:n])
}
