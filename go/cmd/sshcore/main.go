// sshcore is a tiny external core for Nekoray 2.28-mod1.
//
// It listens as a SOCKS5 proxy and forwards every TCP connection through an
// SSH server (direct-tcpip), like the dynamic forwarding in Bitvise.
// Nekoray starts it with: sshcore -c config.json
//
// Config example:
//
//	{
//	  "listen": "127.0.0.1:2081",
//	  "server": "127.0.0.1:12345",          // mapping inbound -> real SSH server
//	  "username": "user",
//	  "password": "secret",                  // and/or privateKey
//	  "privateKey": "C:/Users/you/.ssh/id_ed25519",  // path or PEM text
//	  "privateKeyPassphrase": "",
//	  "hostKeyFingerprint": "SHA256:....",   // optional but recommended
//	  "insecureIgnoreHostKey": false,
//	  "localForwards": [{"listen": "127.0.0.1:8080", "target": "example.com:80"}]
//	}
//
// UDP ASSOCIATE is not supported (SSH has no UDP forwarding) and is refused.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

type localForward struct {
	Listen string `json:"listen"`
	Target string `json:"target"`
}

type config struct {
	Listen                string         `json:"listen"`
	Server                string         `json:"server"`
	Username              string         `json:"username"`
	Password              string         `json:"password"`
	PrivateKey            string         `json:"privateKey"`
	PrivateKeyPassphrase  string         `json:"privateKeyPassphrase"`
	HostKeyFingerprint    string         `json:"hostKeyFingerprint"`
	InsecureIgnoreHostKey bool           `json:"insecureIgnoreHostKey"`
	LocalForwards         []localForward `json:"localForwards"`
}

func loadConfig(path string) (*config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.Listen == "" {
		return nil, errors.New("config: listen is empty")
	}
	if cfg.Server == "" {
		return nil, errors.New("config: server is empty")
	}
	if cfg.Username == "" {
		return nil, errors.New("config: username is empty")
	}
	return &cfg, nil
}

// --- SSH client management (lazy connect, keepalive, reconnect on drop) ---

type sshManager struct {
	cfg *config

	mu     sync.Mutex
	client *ssh.Client
}

func (m *sshManager) authMethods() ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if strings.TrimSpace(m.cfg.PrivateKey) != "" {
		keyData, err := readPrivateKey(m.cfg.PrivateKey)
		if err != nil {
			return nil, err
		}
		var signer ssh.Signer
		if m.cfg.PrivateKeyPassphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(keyData, []byte(m.cfg.PrivateKeyPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(keyData)
		}
		if err != nil {
			return nil, fmt.Errorf("parse private key: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if m.cfg.Password != "" {
		methods = append(methods, ssh.Password(m.cfg.Password))
		// many servers only offer keyboard-interactive for password login
		methods = append(methods, ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range answers {
				answers[i] = m.cfg.Password
			}
			return answers, nil
		}))
	}
	if len(methods) == 0 {
		return nil, errors.New("no password or private key configured")
	}
	return methods, nil
}

func readPrivateKey(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "PRIVATE KEY") {
		return []byte(value), nil
	}
	path := value
	if strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(home, path[2:])
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key file %q: %w", path, err)
	}
	return data, nil
}

func (m *sshManager) hostKeyCallback() ssh.HostKeyCallback {
	expected := strings.TrimSpace(m.cfg.HostKeyFingerprint)
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		fingerprint := ssh.FingerprintSHA256(key)
		if expected != "" {
			if fingerprintMatches(expected, key) {
				return nil
			}
			return fmt.Errorf("host key fingerprint mismatch: got %s, expected %s", fingerprint, expected)
		}
		if m.cfg.InsecureIgnoreHostKey {
			log.Printf("sshcore: host key check disabled, server key is %s", fingerprint)
			return nil
		}
		// No fingerprint configured: accept, but show it in the log so the
		// user can pin it in the profile (Host key fingerprint field).
		log.Printf("sshcore: WARNING no host key fingerprint set, accepting server key %s (pin it in the SSH profile to verify)", fingerprint)
		return nil
	}
}

// fingerprintMatches accepts "SHA256:base64" (ssh-keygen style) and also
// colon-separated hex SHA256 of the marshaled host key.
func fingerprintMatches(expected string, key ssh.PublicKey) bool {
	expected = strings.TrimSpace(expected)
	if strings.EqualFold(expected, ssh.FingerprintSHA256(key)) {
		return true
	}
	// base64 with padding differences
	trim := func(s string) string { return strings.TrimRight(strings.TrimPrefix(s, "SHA256:"), "=") }
	if strings.HasPrefix(expected, "SHA256:") && trim(expected) == trim(ssh.FingerprintSHA256(key)) {
		return true
	}
	sum := sha256.Sum256(key.Marshal())
	hexColon := strings.ToUpper(hex.EncodeToString(sum[:]))
	var parts []string
	for i := 0; i+2 <= len(hexColon); i += 2 {
		parts = append(parts, hexColon[i:i+2])
	}
	return strings.EqualFold(expected, strings.Join(parts, ":"))
}

func (m *sshManager) dialSSH() (*ssh.Client, error) {
	methods, err := m.authMethods()
	if err != nil {
		return nil, err
	}
	clientConfig := &ssh.ClientConfig{
		User:            m.cfg.Username,
		Auth:            methods,
		HostKeyCallback: m.hostKeyCallback(),
		Timeout:         15 * time.Second,
	}
	client, err := ssh.Dial("tcp", m.cfg.Server, clientConfig)
	if err != nil {
		return nil, err
	}
	log.Printf("sshcore: connected to SSH server %s as %s", m.cfg.Server, m.cfg.Username)
	go m.keepalive(client)
	return client, nil
}

func (m *sshManager) keepalive(client *ssh.Client) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		m.mu.Lock()
		current := m.client == client
		m.mu.Unlock()
		if !current {
			return
		}
		if _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
			log.Printf("sshcore: keepalive failed, will reconnect on next connection: %v", err)
			m.drop(client)
			return
		}
	}
}

func (m *sshManager) drop(client *ssh.Client) {
	m.mu.Lock()
	if m.client == client {
		m.client = nil
	}
	m.mu.Unlock()
	client.Close()
}

func (m *sshManager) getClient() (*ssh.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.client != nil {
		return m.client, nil
	}
	client, err := m.dialSSH()
	if err != nil {
		return nil, err
	}
	m.client = client
	return client, nil
}

// Dial opens a TCP connection to target through the SSH server,
// reconnecting once if the cached SSH connection has dropped.
func (m *sshManager) Dial(target string) (net.Conn, error) {
	client, err := m.getClient()
	if err != nil {
		return nil, err
	}
	conn, err := client.Dial("tcp", target)
	if err == nil {
		return conn, nil
	}
	// stale connection: drop it and retry once with a fresh SSH session
	m.drop(client)
	client, err2 := m.getClient()
	if err2 != nil {
		return nil, err2
	}
	return client.Dial("tcp", target)
}

// --- SOCKS5 server (CONNECT only) ---

func serveSOCKS(ctx context.Context, ln net.Listener, manager *sshManager) error {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go handleSOCKS(conn, manager)
	}
}

func handleSOCKS(conn net.Conn, manager *sshManager) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))

	// greeting: VER, NMETHODS, METHODS...
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return
	}
	if header[0] != 0x05 {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	// no-auth only (this listener is local, Nekoray routes to it)
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	if req[0] != 0x05 {
		return
	}
	cmd, atyp := req[1], req[3]

	var host string
	switch atyp {
	case 0x01: // IPv4
		addr := make([]byte, 4)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return
		}
		host = net.IP(addr).String()
	case 0x03: // domain
		lenByte := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenByte); err != nil {
			return
		}
		addr := make([]byte, int(lenByte[0]))
		if _, err := io.ReadFull(conn, addr); err != nil {
			return
		}
		host = string(addr)
	case 0x04: // IPv6
		addr := make([]byte, 16)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return
		}
		host = net.IP(addr).String()
	default:
		writeSOCKSReply(conn, 0x08) // address type not supported
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBytes); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBytes)

	if cmd != 0x01 { // only CONNECT; UDP ASSOCIATE / BIND are refused honestly
		writeSOCKSReply(conn, 0x07) // command not supported
		return
	}

	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	remote, err := manager.Dial(target)
	if err != nil {
		log.Printf("sshcore: dial %s failed: %v", target, err)
		writeSOCKSReply(conn, 0x05) // connection refused
		return
	}
	defer remote.Close()

	if err := writeSOCKSReply(conn, 0x00); err != nil {
		return
	}
	conn.SetDeadline(time.Time{})
	pipe(conn, remote)
}

func writeSOCKSReply(conn net.Conn, rep byte) error {
	// VER, REP, RSV, ATYP=IPv4, BND.ADDR=0.0.0.0, BND.PORT=0
	_, err := conn.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	return err
}

func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	copyFn := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyFn(a, b)
	go copyFn(b, a)
	<-done
	a.Close()
	b.Close()
	<-done
}

// --- local port forwards ---

func serveForward(ctx context.Context, ln net.Listener, target string, manager *sshManager) {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			remote, err := manager.Dial(target)
			if err != nil {
				log.Printf("sshcore: forward dial %s failed: %v", target, err)
				return
			}
			defer remote.Close()
			pipe(conn, remote)
		}(conn)
	}
}

func serve(ctx context.Context, cfg *config) error {
	manager := &sshManager{cfg: cfg}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.Listen, err)
	}
	log.Printf("sshcore: SOCKS5 listening on %s, SSH server %s (user %s)", cfg.Listen, cfg.Server, cfg.Username)

	for _, fwd := range cfg.LocalForwards {
		fln, err := net.Listen("tcp", fwd.Listen)
		if err != nil {
			ln.Close()
			return fmt.Errorf("local forward listen %s: %w", fwd.Listen, err)
		}
		log.Printf("sshcore: local forward %s -> %s (via SSH)", fwd.Listen, fwd.Target)
		go serveForward(ctx, fln, fwd.Target, manager)
	}

	return serveSOCKS(ctx, ln, manager)
}

func main() {
	log.SetFlags(log.LstdFlags)
	configPath := flag.String("c", "", "config file path")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("sshcore 1.0 (Nekoray 2.28-mod1)")
		return
	}
	if *configPath == "" {
		log.Fatalf("usage: sshcore -c config.json")
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		log.Fatalf("sshcore: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := serve(ctx, cfg); err != nil {
		log.Fatalf("sshcore: %v", err)
	}
}
