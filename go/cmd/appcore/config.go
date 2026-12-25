package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// Config JSON written by the Nekoray GUI and passed as:
//
//	appcore.exe -config <file>
//
// See README.md for the full schema.
type appCfg struct {
	Entry   string `json:"entry"`
	Enabled bool   `json:"enabled"`
}

type config struct {
	SocksAddr        string   `json:"socksAddr"` // "127.0.0.1:2080" private profile SOCKS5
	SocksUser        string   `json:"socksUser,omitempty"`
	SocksPass        string   `json:"socksPass,omitempty"`
	RelayTcpPort     int      `json:"relayTcpPort,omitempty"` // 0 = auto
	RelayUdpPort     int      `json:"relayUdpPort,omitempty"` // 0 = auto
	Apps             []appCfg `json:"apps"`
	ExcludeExePaths  []string `json:"excludeExePaths,omitempty"`
	ExcludePids      []int    `json:"excludePids,omitempty"`
	LogFile          string   `json:"logFile,omitempty"`
	ParentPid        int      `json:"parentPid,omitempty"`        // watchdog: exit if it dies; 0 = none
	DnsThroughTunnel *bool    `json:"dnsThroughTunnel,omitempty"` // default true
	IPv6             *bool    `json:"ipv6,omitempty"`             // default true
	StopFile         string   `json:"stopFile,omitempty"`         // poll; appears -> clean exit 0
	StatusFile       string   `json:"statusFile,omitempty"`       // starting/ready/error:/stopped

	// resolved at load
	socksIP   netip.Addr
	socksPort uint16
	dnsTunnel bool
	ipv6      bool
}

func loadConfig(path string) (*config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c config
	dec := json.NewDecoder(strings.NewReader(string(b)))
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *config) validate() error {
	c.dnsTunnel = c.DnsThroughTunnel == nil || *c.DnsThroughTunnel
	c.ipv6 = c.IPv6 == nil || *c.IPv6
	if c.SocksAddr == "" {
		return fmt.Errorf("socksAddr is required")
	}
	host, portStr, err := net.SplitHostPort(c.SocksAddr)
	if err != nil {
		return fmt.Errorf("socksAddr %q: %w", c.SocksAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("socksAddr %q: bad port", c.SocksAddr)
	}
	c.socksPort = uint16(port)
	if ip, err := netip.ParseAddr(host); err == nil {
		c.socksIP = ip.Unmap()
	} else {
		ips, err := net.LookupIP(host)
		if err != nil || len(ips) == 0 {
			return fmt.Errorf("socksAddr host %q does not resolve", host)
		}
		c.socksIP, _ = netip.AddrFromSlice(ips[0])
		c.socksIP = c.socksIP.Unmap()
		// Dial the resolved IP so exclusion checks and dialing agree.
		c.SocksAddr = net.JoinHostPort(c.socksIP.String(), portStr)
	}
	for _, p := range []int{c.RelayTcpPort, c.RelayUdpPort} {
		if p < 0 || p > 65535 {
			return fmt.Errorf("relay port %d out of range", p)
		}
	}
	enabled := 0
	for _, a := range c.Apps {
		if a.Enabled {
			enabled++
		}
	}
	if enabled == 0 {
		return fmt.Errorf("no enabled apps in config")
	}
	return nil
}
