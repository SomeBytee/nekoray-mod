package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// startTestSSHServer runs a minimal SSH server that accepts password and/or
// publickey auth and handles direct-tcpip channels by dialing the target.
func startTestSSHServer(t *testing.T, password string, authorizedKey ssh.PublicKey) (addr string, hostFingerprint string) {
	t.Helper()

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	hostFingerprint = ssh.FingerprintSHA256(hostSigner.PublicKey())

	serverConfig := &ssh.ServerConfig{
		PasswordCallback: func(meta ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if meta.User() == "tester" && string(pass) == password {
				return nil, nil
			}
			return nil, fmt.Errorf("bad password")
		},
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if authorizedKey != nil && string(key.Marshal()) == string(authorizedKey.Marshal()) {
				return nil, nil
			}
			return nil, fmt.Errorf("bad key")
		},
	}
	serverConfig.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSSHConn(conn, serverConfig)
		}
	}()
	return ln.Addr().String(), hostFingerprint
}

func handleSSHConn(nConn net.Conn, config *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(nConn, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for chReq := range chans {
		if chReq.ChannelType() != "direct-tcpip" {
			chReq.Reject(ssh.UnknownChannelType, "only direct-tcpip")
			continue
		}
		var payload struct {
			Host       string
			Port       uint32
			OriginHost string
			OriginPort uint32
		}
		if err := ssh.Unmarshal(chReq.ExtraData(), &payload); err != nil {
			chReq.Reject(ssh.ConnectionFailed, "bad payload")
			continue
		}
		target := net.JoinHostPort(payload.Host, fmt.Sprint(payload.Port))
		remote, err := net.Dial("tcp", target)
		if err != nil {
			chReq.Reject(ssh.ConnectionFailed, err.Error())
			continue
		}
		channel, requests, err := chReq.Accept()
		if err != nil {
			remote.Close()
			continue
		}
		go ssh.DiscardRequests(requests)
		go func() {
			io.Copy(remote, channel)
			remote.Close()
		}()
		go func() {
			io.Copy(channel, remote)
			channel.Close()
		}()
	}
}

func startEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				io.Copy(conn, conn)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func socksConnect(t *testing.T, socksAddr, target string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial socks: %v", err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil || reply[0] != 0x05 || reply[1] != 0x00 {
		t.Fatalf("socks greeting reply %v err %v", reply, err)
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatal(err)
	}
	var port int
	fmt.Sscan(portStr, &port)
	ip := net.ParseIP(host).To4()
	req := []byte{0x05, 0x01, 0x00, 0x01}
	req = append(req, ip...)
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(port))
	req = append(req, portBytes[:]...)
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 10)
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("read socks reply: %v", err)
	}
	if resp[1] != 0x00 {
		t.Fatalf("socks connect failed, rep=%d", resp[1])
	}
	conn.SetDeadline(time.Time{})
	return conn
}

func echoRoundtrip(t *testing.T, conn net.Conn, msg string) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetDeadline(time.Time{})
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != msg {
		t.Fatalf("echo mismatch: got %q want %q", buf, msg)
	}
}

func TestSSHCorePasswordAndFingerprint(t *testing.T) {
	echoAddr := startEchoServer(t)
	sshAddr, fingerprint := startTestSSHServer(t, "s3cret", nil)
	socksAddr := freeAddr(t)
	forwardAddr := freeAddr(t)

	cfg := &config{
		Listen:             socksAddr,
		Server:             sshAddr,
		Username:           "tester",
		Password:           "s3cret",
		HostKeyFingerprint: fingerprint,
		LocalForwards:      []localForward{{Listen: forwardAddr, Target: echoAddr}},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go serve(ctx, cfg)
	time.Sleep(200 * time.Millisecond)

	// SOCKS5 through SSH to echo server
	conn := socksConnect(t, socksAddr, echoAddr)
	echoRoundtrip(t, conn, "hello-ssh-socks")
	conn.Close()

	// local forward through SSH
	fconn, err := net.DialTimeout("tcp", forwardAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	echoRoundtrip(t, fconn, "hello-ssh-forward")
	fconn.Close()
}

func TestSSHCorePrivateKeyAuth(t *testing.T) {
	echoAddr := startEchoServer(t)

	_, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientSigner, err := ssh.NewSignerFromKey(clientPriv)
	if err != nil {
		t.Fatal(err)
	}
	sshAddr, fingerprint := startTestSSHServer(t, "unused", clientSigner.PublicKey())
	socksAddr := freeAddr(t)

	pemBytes, err := ssh.MarshalPrivateKey(clientPriv, "")
	if err != nil {
		t.Fatal(err)
	}

	cfg := &config{
		Listen:             socksAddr,
		Server:             sshAddr,
		Username:           "tester",
		PrivateKey:         string(pem.EncodeToMemory(pemBytes)),
		HostKeyFingerprint: fingerprint,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go serve(ctx, cfg)
	time.Sleep(200 * time.Millisecond)

	conn := socksConnect(t, socksAddr, echoAddr)
	echoRoundtrip(t, conn, "hello-ssh-key")
	conn.Close()
}

func TestSSHCoreWrongFingerprintRejected(t *testing.T) {
	echoAddr := startEchoServer(t)
	sshAddr, _ := startTestSSHServer(t, "s3cret", nil)
	socksAddr := freeAddr(t)

	cfg := &config{
		Listen:             socksAddr,
		Server:             sshAddr,
		Username:           "tester",
		Password:           "s3cret",
		HostKeyFingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go serve(ctx, cfg)
	time.Sleep(200 * time.Millisecond)

	conn, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	conn.Write([]byte{0x05, 0x01, 0x00})
	reply := make([]byte, 2)
	io.ReadFull(conn, reply)
	host, portStr, _ := net.SplitHostPort(echoAddr)
	var port int
	fmt.Sscan(portStr, &port)
	req := []byte{0x05, 0x01, 0x00, 0x01}
	req = append(req, net.ParseIP(host).To4()...)
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(port))
	req = append(req, portBytes[:]...)
	conn.Write(req)
	resp := make([]byte, 10)
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("read socks reply: %v", err)
	}
	if resp[1] == 0x00 {
		t.Fatal("expected SOCKS failure with wrong host key fingerprint")
	}
}
