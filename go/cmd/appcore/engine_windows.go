//go:build windows

package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// WinDivert 2.2.2 via dynamic loading (no cgo). DLL + WinDivert64.sys
// must sit beside appcore.exe (parent packaging bundles them).

const (
	wdLayerNetwork     = 0
	wdLayerSocket      = 3
	wdFlagSniff        = 0x0001
	wdFlagRecvOnly     = 0x0004 // mandatory on SOCKET layer (docs/socketdump)
	wdParamQueueLength = 0
	wdParamQueueTime   = 1
	wdParamQueueSize   = 2
	wdShutdownBoth     = 0x3
	invalidHandle      = ^uintptr(0)
)

// NETWORK queue sizing. Length/size stay generous so bursts don't
// drop; QueueTime drops 4000 -> 1000 ms (mod15): it bounds how long
// the driver holds a packet waiting for us, and 4 s of held
// system-wide traffic is a visible hang whenever the loop stalls.
// The loop now starts immediately after the handle opens and never
// sleeps/blocks on logging, so 1 s is ample headroom.
const (
	wdQueueLength = 8192
	wdQueueTimeMs = 1000
	wdQueueSize   = 16 * 1024 * 1024
)

// Socket layer: RECV_ONLY is mandatory (WinDivert docs: "must be
// opened with WINDIVERT_FLAG_RECV_ONLY"; official socketdump uses
// SNIFF|RECV_ONLY). Without it WinDivertOpen fails with
// ERROR_INVALID_PARAMETER (87) — the mod11 real-Windows bug.
const socketFilter = "(tcp and (event == CONNECT or event == CLOSE)) or (udp and (event == BIND or event == CONNECT or event == CLOSE))"

func networkFilter(tcpPort, udpPort uint16) string {
	return fmt.Sprintf("!impostor and ((outbound and !loopback and (tcp or udp)) or (loopback and ((tcp and tcp.SrcPort == %d) or (udp and udp.SrcPort == %d))))",
		tcpPort, udpPort)
}

type wdAddr [80]byte // WINDIVERT_ADDRESS

func (a *wdAddr) flags() uint32 { return binary.LittleEndian.Uint32(a[8:12]) }
func (a *wdAddr) setFlags(f uint32) {
	binary.LittleEndian.PutUint32(a[8:12], f)
}
func (a *wdAddr) outbound() bool { return a.flags()&(1<<17) != 0 }
func (a *wdAddr) loopback() bool { return a.flags()&(1<<18) != 0 }
func (a *wdAddr) event() uint8   { return uint8(a.flags() >> 8) }
func (a *wdAddr) setOutbound(v bool) {
	f := a.flags()
	if v {
		f |= 1 << 17
	} else {
		f &^= 1 << 17
	}
	a.setFlags(f)
}
func (a *wdAddr) setLoopback(v bool) {
	f := a.flags()
	if v {
		f |= 1 << 18
	} else {
		f &^= 1 << 18
	}
	a.setFlags(f)
}
func (a *wdAddr) markChecksumsValid() {
	a.setFlags(a.flags() | (1 << 21) | (1 << 22) | (1 << 23))
}
func (a *wdAddr) setIfIdx(idx uint32) {
	binary.LittleEndian.PutUint32(a[16:20], idx)
	binary.LittleEndian.PutUint32(a[20:24], 0)
}

// SOCKET-layer data (offset 16): EndpointId, ParentEndpointId,
// ProcessId@32, LocalAddr[4]@36, RemoteAddr[4]@52, LocalPort@68,
// RemotePort@70, Protocol@72. Ports are host byte order.
func (a *wdAddr) socketPID() uint32 { return binary.LittleEndian.Uint32(a[32:36]) }
func (a *wdAddr) socketLocalPort() uint16 {
	return binary.LittleEndian.Uint16(a[68:70])
}
func (a *wdAddr) socketProto() uint8 { return a[72] }
func (a *wdAddr) ipv6() bool         { return a.flags()&(1<<20) != 0 }

type winDivert struct {
	dll      *syscall.LazyDLL
	open     *syscall.LazyProc
	recv     *syscall.LazyProc
	send     *syscall.LazyProc
	closeP   *syscall.LazyProc
	shutdown *syscall.LazyProc
	setParam *syscall.LazyProc
}

func loadWinDivert(dir string) (*winDivert, int, error) {
	dllPath := filepath.Join(dir, "WinDivert.dll")
	sysPath := filepath.Join(dir, "WinDivert64.sys")
	for _, p := range []string{dllPath, sysPath} {
		if _, err := os.Stat(p); err != nil {
			return nil, 3, fmt.Errorf("%s missing beside appcore.exe (expected in %s); reinstall/repair the Nekoray bundle", filepath.Base(p), dir)
		}
	}
	dll := syscall.NewLazyDLL(dllPath)
	w := &winDivert{
		dll:  dll,
		open: dll.NewProc("WinDivertOpen"), recv: dll.NewProc("WinDivertRecv"),
		send: dll.NewProc("WinDivertSend"), closeP: dll.NewProc("WinDivertClose"),
		shutdown: dll.NewProc("WinDivertShutdown"), setParam: dll.NewProc("WinDivertSetParam"),
	}
	if err := dll.Load(); err != nil {
		return nil, 3, fmt.Errorf("load WinDivert.dll: %w", err)
	}
	return w, 0, nil
}

func (w *winDivert) Open(filter string, layer int32, priority int16, flags uint64) (uintptr, error) {
	fp, err := syscall.BytePtrFromString(filter)
	if err != nil {
		return invalidHandle, err
	}
	h, _, errno := w.open.Call(uintptr(unsafe.Pointer(fp)), uintptr(layer),
		uintptr(priority), uintptr(flags))
	if h == invalidHandle {
		return h, errno
	}
	return h, nil
}

func (w *winDivert) Recv(h uintptr, buf []byte, addr *wdAddr) (int, error) {
	var n uint32
	r, _, errno := w.recv.Call(h, uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(addr)))
	if r == 0 {
		return 0, errno
	}
	return int(n), nil
}

func (w *winDivert) Send(h uintptr, buf []byte, addr *wdAddr) error {
	var n uint32
	r, _, errno := w.send.Call(h, uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(addr)))
	if r == 0 {
		return errno
	}
	return nil
}

func (w *winDivert) Close(h uintptr) {
	if h != invalidHandle {
		w.closeP.Call(h)
	}
}

func (w *winDivert) Shutdown(h uintptr) {
	if h != invalidHandle {
		w.shutdown.Call(h, wdShutdownBoth)
	}
}

func (w *winDivert) SetParam(h uintptr, param int32, value uint64) {
	w.setParam.Call(h, uintptr(param), uintptr(value))
}

// driverSelftest opens+closes both real handles with the real
// filters/flags (no capture loop), so --selftest elevated verifies
// the exact WinDivertOpen calls App Mode makes.
func driverSelftest() []checkResult {
	if !isAdmin() {
		return []checkResult{
			{"WinDivert SOCKET open (sniff|recv_only)", errSkipDriver},
			{"WinDivert NETWORK open + SetParam", errSkipDriver},
		}
	}
	wd, _, err := loadWinDivert(exeDir())
	if err != nil {
		return []checkResult{
			{"WinDivert SOCKET open (sniff|recv_only)", err},
			{"WinDivert NETWORK open + SetParam", err},
		}
	}
	var out []checkResult
	h, err := wd.Open(socketFilter, wdLayerSocket, 0, wdFlagSniff|wdFlagRecvOnly)
	if err != nil {
		out = append(out, checkResult{"WinDivert SOCKET open (sniff|recv_only)",
			fmt.Errorf("WinDivertOpen(SOCKET) failed: %s", describeOpenError(err))})
	} else {
		wd.Close(h)
		out = append(out, checkResult{"WinDivert SOCKET open (sniff|recv_only)", nil})
	}
	h, err = wd.Open(networkFilter(freeTCPPort(), freeUDPPort()), wdLayerNetwork, 0, 0)
	if err != nil {
		out = append(out, checkResult{"WinDivert NETWORK open + SetParam",
			fmt.Errorf("WinDivertOpen(NETWORK) failed: %s", describeOpenError(err))})
	} else {
		wd.SetParam(h, wdParamQueueLength, wdQueueLength)
		wd.SetParam(h, wdParamQueueTime, wdQueueTimeMs)
		wd.SetParam(h, wdParamQueueSize, wdQueueSize)
		wd.Close(h)
		out = append(out, checkResult{"WinDivert NETWORK open + SetParam", nil})
	}
	return out
}

func isAdmin() bool {
	shell32 := syscall.NewLazyDLL("shell32.dll")
	r, _, _ := shell32.NewProc("IsUserAnAdmin").Call()
	return r != 0
}

// bfeRunning: (known, running). Only a definitive "stopped" is fatal.
func bfeRunning() (bool, bool) {
	advapi := syscall.NewLazyDLL("advapi32.dll")
	scm, _, _ := advapi.NewProc("OpenSCManagerW").Call(0, 0, 0x0001) // SC_MANAGER_CONNECT
	if scm == 0 {
		return false, false
	}
	defer advapi.NewProc("CloseServiceHandle").Call(scm)
	name, _ := syscall.UTF16PtrFromString("BFE")
	svc, _, _ := advapi.NewProc("OpenServiceW").Call(scm, uintptr(unsafe.Pointer(name)), 0x0004) // SERVICE_QUERY_STATUS
	if svc == 0 {
		return false, false
	}
	defer advapi.NewProc("CloseServiceHandle").Call(svc)
	var status [7]uint32 // SERVICE_STATUS; dwCurrentState is [1]
	r, _, _ := advapi.NewProc("QueryServiceStatus").Call(svc, uintptr(unsafe.Pointer(&status[0])))
	if r == 0 {
		return false, false
	}
	return true, status[1] == 4 // SERVICE_RUNNING
}

func processAlive(pid int) bool {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	h, _, errno := kernel32.NewProc("OpenProcess").Call(0x1000, 0, uintptr(pid)) // QUERY_LIMITED_INFORMATION
	if h == 0 {
		// Access denied means it exists; invalid parameter means it doesn't.
		return errno == syscall.Errno(5)
	}
	defer kernel32.NewProc("CloseHandle").Call(h)
	var code uint32
	r, _, _ := kernel32.NewProc("GetExitCodeProcess").Call(h, uintptr(unsafe.Pointer(&code)))
	if r == 0 {
		return true
	}
	return code == 259 // STILL_ACTIVE
}

func processImagePath(pid int) string {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	h, _, _ := kernel32.NewProc("OpenProcess").Call(0x1000, 0, uintptr(pid))
	if h == 0 {
		return ""
	}
	defer kernel32.NewProc("CloseHandle").Call(h)
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r, _, _ := kernel32.NewProc("QueryFullProcessImageNameW").Call(h, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:size])
}

// ---- process attribution ----

type sockKey struct {
	proto uint8
	is6   bool
	port  uint16
}

type attributor struct {
	mu       sync.Mutex
	sockets  map[sockKey]sockEntry
	exeCache map[int]exeEntry
	tables   map[tableKey]tableEntry
	// forced: last forced owner-table refresh per table (rate limit
	// for the unknown-owner path, see attribute).
	forced map[tableKey]time.Time
	lg     *logger
}
type sockEntry struct {
	pid  int
	seen time.Time
}
type exeEntry struct {
	path string
	exp  time.Time
}
type tableKey struct {
	proto uint8
	is6   bool
}
type tableEntry struct {
	rows []ownerRow
	at   time.Time
}
type ownerRow struct {
	localPort  uint16
	remoteAddr netip.Addr
	remotePort uint16
	pid        int
}

func newAttributor(lg *logger) *attributor {
	return &attributor{
		sockets: map[sockKey]sockEntry{}, exeCache: map[int]exeEntry{},
		tables: map[tableKey]tableEntry{}, forced: map[tableKey]time.Time{}, lg: lg,
	}
}

func (a *attributor) socketEvent(event uint8, proto uint8, is6 bool, localPort uint16, pid uint32) {
	if proto != protoTCP && proto != protoUDP {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	k := sockKey{proto, is6, localPort}
	switch event {
	case 3, 4: // bind, connect
		if localPort != 0 && pid != 0 {
			a.sockets[k] = sockEntry{int(pid), time.Now()}
		}
	case 7: // close
		if e, ok := a.sockets[k]; ok && e.pid == int(pid) {
			delete(a.sockets, k)
		}
	}
	if len(a.sockets) > 50000 {
		a.sockets = map[sockKey]sockEntry{}
	}
}

func (a *attributor) exePath(pid int) string {
	a.mu.Lock()
	if e, ok := a.exeCache[pid]; ok && time.Now().Before(e.exp) {
		a.mu.Unlock()
		return e.path
	}
	a.mu.Unlock()
	p := processImagePath(pid)
	a.mu.Lock()
	a.exeCache[pid] = exeEntry{p, time.Now().Add(60 * time.Second)}
	a.mu.Unlock()
	return p
}

// ownerPids via iphlpapi GetExtendedTcp/UdpTable (OWNER_PID), cached
// 200 ms. force bypasses the cache for a fresh table — used once on
// the unknown-owner path, where the cached table may predate the
// connect() by up to 200 ms — but forced refreshes are rate-limited
// to one per 10 ms per table so a burst of unknown flows cannot
// turn the packet loop into a table-query loop.
func (a *attributor) ownerPids(proto uint8, is6 bool, localPort uint16,
	dst netip.Addr, dstPort uint16, force bool) []int {
	tk := tableKey{proto, is6}
	a.mu.Lock()
	ent, ok := a.tables[tk]
	stale := !ok || time.Since(ent.at) > 200*time.Millisecond
	if force && !stale && time.Since(a.forced[tk]) > 10*time.Millisecond {
		stale = true
	}
	a.mu.Unlock()
	if stale {
		rows := queryOwnerTable(proto, is6)
		ent = tableEntry{rows, time.Now()}
		a.mu.Lock()
		a.tables[tk] = ent
		a.forced[tk] = ent.at
		a.mu.Unlock()
	}
	var exact, any []int
	seen := map[int]bool{}
	for _, r := range ent.rows {
		if r.localPort != localPort || r.pid == 0 {
			continue
		}
		if proto == protoTCP && r.remotePort == dstPort && r.remoteAddr.Unmap() == dst.Unmap() {
			if !seen[r.pid] {
				exact = append(exact, r.pid)
				seen[r.pid] = true
			}
		} else if !seen[r.pid] {
			any = append(any, r.pid)
			seen[r.pid] = true
		}
	}
	if len(exact) > 0 {
		return exact
	}
	return any
}

func queryOwnerTable(proto uint8, is6 bool) []ownerRow {
	iphlp := syscall.NewLazyDLL("iphlpapi.dll")
	var proc *syscall.LazyProc
	var class uint32
	af := uint32(2) // AF_INET
	if is6 {
		af = 23 // AF_INET6
	}
	if proto == protoTCP {
		proc = iphlp.NewProc("GetExtendedTcpTable")
		class = 5 // TCP_TABLE_OWNER_PID_ALL
	} else {
		proc = iphlp.NewProc("GetExtendedUdpTable")
		class = 1 // UDP_TABLE_OWNER_PID
	}
	var size uint32
	proc.Call(0, uintptr(unsafe.Pointer(&size)), 0, uintptr(af), uintptr(class), 0)
	if size == 0 {
		return nil
	}
	buf := make([]byte, size)
	r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)), 0, uintptr(af), uintptr(class), 0)
	if r != 0 { // ERROR_SUCCESS = 0; may need bigger buffer once
		buf = make([]byte, size)
		r, _, _ = proc.Call(uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)), 0, uintptr(af), uintptr(class), 0)
		if r != 0 {
			return nil
		}
	}
	if len(buf) < 4 {
		return nil
	}
	num := int(binary.LittleEndian.Uint32(buf[0:4]))
	rowSize := map[[2]bool]int{{true, false}: 24, {true, true}: 56, {false, false}: 12, {false, true}: 28}[[2]bool{proto == protoTCP, is6}]
	rows := make([]ownerRow, 0, num)
	ntohs := func(v uint32) uint16 { return binary.BigEndian.Uint16([]byte{byte(v), byte(v >> 8)}) }
	// dwLocalPort: port in network byte order in the low 16 bits.
	portOf := func(off int) uint16 {
		v := binary.LittleEndian.Uint32(buf[off:])
		return uint16(v>>8) | uint16(v<<8)
	}
	_ = ntohs
	for i := 0; i < num; i++ {
		off := 4 + i*rowSize
		if off+rowSize > len(buf) {
			break
		}
		var row ownerRow
		switch {
		case proto == protoTCP && !is6:
			// state, localAddr, localPort, remoteAddr, remotePort, pid
			row.localPort = portOf(off + 8)
			row.remoteAddr = netip.AddrFrom4([4]byte(buf[off+12 : off+16]))
			row.remotePort = portOf(off + 16)
			row.pid = int(binary.LittleEndian.Uint32(buf[off+20:]))
		case proto == protoTCP && is6:
			// localAddr16, scope, localPort, remoteAddr16, scope, remotePort, state, pid
			row.localPort = portOf(off + 20)
			row.remoteAddr = netip.AddrFrom16([16]byte(buf[off+24 : off+40]))
			row.remotePort = portOf(off + 44)
			row.pid = int(binary.LittleEndian.Uint32(buf[off+52:]))
		case proto == protoUDP && !is6:
			row.localPort = portOf(off + 4)
			row.pid = int(binary.LittleEndian.Uint32(buf[off+8:]))
		case proto == protoUDP && is6:
			row.localPort = portOf(off + 20)
			row.pid = int(binary.LittleEndian.Uint32(buf[off+24:]))
		}
		rows = append(rows, row)
	}
	return rows
}

// attribute implements processor.attribute. Ambiguous shared ports:
// redirect only if every owner matches; otherwise direct (fail-open,
// see decideOwners).
//
// mod15: NO sleeps. This runs in the packet loop, so the old
// 5 ms x2 retry on unknown owner stalled every queued packet
// system-wide. The socket-event table either knows the owner or it
// doesn't; on a miss we do one forced-fresh owner-table query (the
// cached table can predate the connect() — that, not event lag, is
// the usual miss, and a fresh GetExtendedTcpTable already contains
// the SYN_SENT entry). Still unknown => fail-open direct; UDP gets
// only a 3 s direct cache (flow.go) so a later datagram retries.
func (a *attributor) attribute(match *matcher) func(uint8, uint16, netip.Addr, uint16) (int, string, bool) {
	return func(proto uint8, srcPort uint16, dst netip.Addr, dstPort uint16) (int, string, bool) {
		var pids []int
		a.mu.Lock()
		if e, ok := a.sockets[sockKey{proto, dst.Is6(), srcPort}]; ok && time.Since(e.seen) < 180*time.Second {
			pids = []int{e.pid}
		}
		a.mu.Unlock()
		if len(pids) == 0 {
			pids = a.ownerPids(proto, dst.Is6(), srcPort, dst, dstPort, false)
		}
		if len(pids) == 0 {
			pids = a.ownerPids(proto, dst.Is6(), srcPort, dst, dstPort, true)
		}
		return decideOwners(pids, a.exePath, match)
	}
}

// ---- interface indices for reflection injection ----

func loopbackIfIdx() uint32 {
	ifs, err := net.Interfaces()
	if err != nil {
		return 0
	}
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagLoopback != 0 {
			return uint32(ifc.Index)
		}
	}
	return 0
}

func ifIdxForAddr(ip netip.Addr) uint32 {
	ifs, err := net.Interfaces()
	if err != nil {
		return 0
	}
	for _, ifc := range ifs {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				if got, ok := netip.AddrFromSlice(ipnet.IP); ok && got.Unmap() == ip.Unmap() {
					return uint32(ifc.Index)
				}
			}
		}
	}
	return 0
}

func describeOpenError(err error) string {
	if errno, ok := err.(syscall.Errno); ok {
		switch errno {
		case 5:
			return "access denied (not administrator, or driver blocked by policy)"
		case 2:
			return "WinDivert64.sys not found next to WinDivert.dll"
		case 87:
			return "invalid filter/parameter (internal error, please report)"
		case 1060:
			return "a required service does not exist (Base Filtering Engine?)"
		case 1275:
			return "driver blocked from loading (Windows driver blocklist / HVCI?)"
		case 577:
			return "driver signature could not be verified"
		case 1058:
			return "a required service is disabled (Base Filtering Engine?)"
		}
		return fmt.Sprintf("Win32 error %d", int(errno))
	}
	return err.Error()
}

// Belt-and-braces inbound allow rule for the relay, removed on exit.
// Reflected app->relay traffic is injected OUTBOUND on loopback
// (flow.go; inbound loopback injection never reaches the relay), so
// it may need no inbound rule at all — but if Windows Firewall /
// security software classifies the relay accept as inbound, this
// scoped rule (this exe + relay port, see firewall.go variant chain)
// keeps it from being blocked. Best-effort: failure is logged
// distinctly and capture still starts. Argument construction is in
// firewall.go (pure, unit-tested); this is only the netsh execution.

// fwNetsh runs `netsh advfirewall firewall <args...>` and returns its
// combined output. On failure the error carries only the first
// non-empty output line (trimNetshOutput), never the usage dump.
func fwNetsh(args ...string) (string, error) {
	cmd := exec.Command("netsh", append([]string{"advfirewall", "firewall"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if first := trimNetshOutput(string(out)); first != "" {
			return string(out), fmt.Errorf("%v: %s", err, first)
		}
		return string(out), err
	}
	return string(out), nil
}

// deleteAllFirewallRules deletes the legacy shared name and both
// per-protocol names, returning one trimmed error per name that
// failed for a reason other than "no such rule" (the normal case for
// the legacy name, and for all names if adding failed).
func deleteAllFirewallRules() []error {
	var errs []error
	for _, name := range fwAllRuleNames() {
		if _, err := fwNetsh(fwDeleteRuleArgs(name)...); err != nil {
			if strings.Contains(err.Error(), "No rules match") {
				continue
			}
			errs = append(errs, fmt.Errorf("delete %q: %w", name, err))
		}
	}
	return errs
}

// addFirewallRules tries the variant chain (firewall.go) per protocol
// until a rule adds AND verifies via `show rule`. Returns true only
// if both TCP and UDP rules are in place.
func addFirewallRules(rel *relay, lg *logger) bool {
	exe, err := os.Executable()
	if err != nil {
		lg.logf("firewall: ERROR cannot resolve exe path: %v", err)
		return false
	}
	// Clear stale rules from a crashed previous run first (legacy
	// shared name + both per-protocol names). Errors ignored: a
	// missing rule is the expected case.
	deleteAllFirewallRules()
	ok := true
	for _, r := range []struct {
		proto string
		port  uint16
	}{{"TCP", rel.tcpPort}, {"UDP", rel.udpPort}} {
		name := fwRuleNameFor(r.proto)
		var lastErr error
		added := false
		for _, v := range fwAddRuleVariants(exe, r.proto, r.port) {
			if _, err := fwNetsh(v.args...); err != nil {
				lastErr = err
				lg.logf("firewall: variant %s add %s inbound rule (relay port %d) failed: %v; trying next variant", v.letter, r.proto, r.port, err)
				continue
			}
			out, err := fwNetsh(fwShowRuleArgs(name)...)
			if err != nil || !fwVerifyRuleOutput(out, name, v.verifyPort) {
				// Added but not verifiable: remove it so the next
				// variant does not stack a duplicate-named rule.
				fwNetsh(fwDeleteRuleArgs(name)...)
				if err != nil {
					lastErr = fmt.Errorf("variant %s added but show rule failed: %w", v.letter, err)
				} else {
					lastErr = fmt.Errorf("variant %s added but show rule output did not mention %q/port %d: %s",
						v.letter, name, v.verifyPort, trimNetshOutput(out))
				}
				lg.logf("firewall: %v; trying next variant", lastErr)
				continue
			}
			lg.logf("firewall: inbound allow rule added+verified (%s relay port %d, variant %s, name %q)", r.proto, r.port, v.letter, name)
			added = true
			break
		}
		if !added {
			ok = false
			lg.logf("firewall: ERROR add %s inbound rule for relay port %d FAILED (all variants a-d), last error: %v", r.proto, r.port, lastErr)
		}
	}
	return ok
}

func removeFirewallRules(lg *logger) {
	if errs := deleteAllFirewallRules(); len(errs) > 0 {
		for _, err := range errs {
			lg.logf("firewall: remove rule failed: %v", err)
		}
	} else {
		lg.logf("firewall: inbound allow rules removed")
	}
}

func runEngine(cfg *config, proc *processor, rel *relay, lg *logger,
	stop <-chan struct{}, onReady func()) (int, error) {
	if !isAdmin() {
		return 4, fmt.Errorf("appcore must run as administrator (WinDivert driver); the GUI should launch it elevated")
	}
	if known, running := bfeRunning(); known && !running {
		return 5, fmt.Errorf("Windows Base Filtering Engine (BFE) service is not running; start it (services.msc) and retry")
	}
	wd, code, err := loadWinDivert(exeDir())
	if err != nil {
		return code, err
	}
	// Defense in depth: never capture ourselves by path either.
	if exe, err := os.Executable(); err == nil {
		if e, ok := parseEntry(exe); ok {
			proc.match.exclude = append(proc.match.exclude, e)
		}
	}
	attr := newAttributor(lg)
	proc.attribute = attr.attribute(proc.match)
	// Rate-limit the unknown-owner log line.
	var lastUnknownLog time.Time
	var logMu sync.Mutex
	origLogf := proc.logf
	proc.logf = func(format string, args ...any) {
		if strings.HasPrefix(format, "no owner") {
			logMu.Lock()
			if time.Since(lastUnknownLog) < 5*time.Second {
				logMu.Unlock()
				return
			}
			lastUnknownLog = time.Now()
			logMu.Unlock()
		}
		origLogf(format, args...)
	}

	// Startup order is a correctness/perf issue (mod15). The moment
	// the NETWORK handle opens, every outbound TCP/UDP packet on the
	// system queues in the driver until our Recv loop reinjects it.
	// mod14 opened it BEFORE addFirewallRules, whose netsh add+show
	// x2 takes ~300 ms — a system-wide network hang on every start
	// (user log: handles open .294, ready .581). So: everything slow
	// first (socket sniff handle — sniff-only, queues nothing — and
	// its goroutine, firewall rules; relay ports are already known),
	// NETWORK handle LAST, Recv loop immediately after.
	sockHandle, err := wd.Open(socketFilter, wdLayerSocket, 0, wdFlagSniff|wdFlagRecvOnly)
	if err != nil {
		return 5, fmt.Errorf("WinDivertOpen(SOCKET) failed: %s", describeOpenError(err))
	}
	defer wd.Close(sockHandle)
	// Socket-layer sniffing for process attribution. Starts now so
	// events during the firewall setup below are already recorded
	// when capture begins.
	go func() {
		buf := make([]byte, 2048)
		for {
			var addr wdAddr
			_, err := wd.Recv(sockHandle, buf, &addr)
			if err != nil {
				return
			}
			attr.socketEvent(addr.event(), addr.socketProto(), addr.ipv6(), addr.socketLocalPort(), addr.socketPID())
		}
	}()

	if !addFirewallRules(rel, lg) {
		// Do not abort: reflected app->relay traffic is outbound
		// loopback and may work without an inbound rule.
		lg.logf("firewall: WARNING inbound allow rule setup failed (see ERROR above); reflected traffic may be blocked — allow appcore.exe in Windows Firewall if apps hang. Continuing capture (outbound loopback may work without the rule).")
	}
	defer removeFirewallRules(lg)

	lbIdx := loopbackIfIdx()
	// Cached clock for the packet loop (flow.go clockNano).
	proc.clockNano.Store(time.Now().UnixNano())
	go func() {
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-t.C:
				proc.clockNano.Store(now.UnixNano())
			}
		}
	}()

	filter := networkFilter(rel.tcpPort, rel.udpPort)
	netHandle, err := wd.Open(filter, wdLayerNetwork, 0, 0)
	if err != nil {
		return 5, fmt.Errorf("WinDivertOpen(NETWORK) failed: %s", describeOpenError(err))
	}
	defer wd.Close(netHandle)
	wd.SetParam(netHandle, wdParamQueueLength, wdQueueLength)
	wd.SetParam(netHandle, wdParamQueueTime, wdQueueTimeMs)
	wd.SetParam(netHandle, wdParamQueueSize, wdQueueSize)
	lg.logf("WinDivert handles open, filter: %s", filter)
	// Shutdown watcher: unblock Recv. If stop already fired during
	// firewall setup, this shuts the handles down immediately.
	go func() {
		<-stop
		wd.Shutdown(netHandle)
		wd.Shutdown(sockHandle)
	}()
	onReady() // loop below starts immediately; nothing slow after this
	// Decisive stats: if redirects happen but relay accepts stay 0,
	// reflected packets are being blocked before the relay.
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				redir := proc.redirects.Load()
				if redir == 0 {
					continue
				}
				lg.logf("stats: redirects=%d relayTcpAccepts=%d socksOK=%d socksFail=%d udpAssocOK=%d udpReplies=%d reflectOut=%d reflectIn=%d tcpBytesUp=%d tcpBytesDown=%d unknownOwner=%d sendErrs=%d",
					redir, rel.tcpAccepts.Load(), rel.socksOK.Load(), rel.socksFail.Load(),
					rel.udpAssocOK.Load(), rel.udpReplies.Load(),
					proc.reflectOut.Load(), proc.reflectIn.Load(),
					rel.tcpBytesUp.Load(), rel.tcpBytesDown.Load(),
					proc.unknownOwner.Load(), proc.sendErrs.Load())
				if rel.tcpAccepts.Load() == 0 && rel.udpAssocOK.Load() == 0 {
					lg.logf("WARNING: flows redirected but none reached the relay — reflected outbound-loopback packets likely blocked before the relay (Windows Firewall / security software). Check the firewall rule above.")
				}
			}
		}
	}()

	// Interface-index cache for reflect=2 injection, with TTL: the
	// old cache kept a 0 (not found) forever, so if the address was
	// not enumerated at first lookup (VPN adapter still coming up,
	// DHCP/privacy-address rotation) every reflected packet for
	// that source was injected inbound on the loopback interface
	// with the loopback flag cleared and silently dropped by the
	// stack (mod15 audit). Retry failed lookups after 1 s, refresh
	// good ones after 30 s, and warn (sampled) while unresolved.
	type ifIdxEntry struct {
		idx uint32
		at  time.Time
	}
	ifIdxCache := map[netip.Addr]ifIdxEntry{}
	var ifIdxMisses int64
	buf := make([]byte, 70000)
	// Sampled error logging (mod15): a persistent Send failure is
	// per-packet and must not flood the log or slow the loop.
	var recvErrs, sendErrs, panics int64
	for {
		var addr wdAddr
		n, err := wd.Recv(netHandle, buf, &addr)
		if err != nil {
			select {
			case <-stop:
				return 0, nil
			default:
			}
			// Transient recv errors: keep going (fail-open means the
			// driver queues/drops, we must not die and strand flows).
			recvErrs++
			if shouldLogSample(recvErrs, 5, 500) {
				lg.logf("WinDivertRecv error: %s (continuing, #%d)", describeOpenError(err), recvErrs)
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		pkt := buf[:n]
		res := func() (r pktResult) {
			defer func() {
				if rec := recover(); rec != nil {
					panics++
					if shouldLogSample(panics, 5, 500) {
						lg.logf("packet handler panic recovered: %v (packet passed unchanged, #%d)", rec, panics)
					}
					r = pktResult{outbound: addr.outbound()}
				}
			}()
			return proc.process(pkt, addr.outbound(), addr.loopback())
		}()
		if res.changed {
			addr.setOutbound(res.outbound)
			addr.markChecksumsValid()
			switch res.reflect {
			case 1:
				// app->relay: outbound (res.outbound, set above) on
				// the loopback interface. Outbound is mandatory for
				// loopback delivery to the relay (flow.go header);
				// impostor flag + loopback flag + SrcPort=appPort
				// keep it out of the capture filter.
				addr.setLoopback(true)
				if lbIdx != 0 {
					addr.setIfIdx(lbIdx)
				}
			case 2:
				addr.setLoopback(false)
				ent, ok := ifIdxCache[res.origSrc]
				ttl := 30 * time.Second
				if ent.idx == 0 {
					ttl = time.Second
				}
				if !ok || time.Since(ent.at) > ttl {
					ent = ifIdxEntry{ifIdxForAddr(res.origSrc), time.Now()}
					ifIdxCache[res.origSrc] = ent
					if ent.idx == 0 {
						ifIdxMisses++
						if shouldLogSample(ifIdxMisses, 3, 500) {
							lg.logf("WARNING: no interface owns %s; reflected packet injected without interface index and may be dropped by the stack (#%d)", res.origSrc, ifIdxMisses)
						}
					}
				}
				if ent.idx != 0 {
					addr.setIfIdx(ent.idx)
				}
			}
		}
		if err := wd.Send(netHandle, pkt, &addr); err != nil {
			// Reinject failed: packet is dropped by us. Sampled log;
			// never crash or stall the loop.
			sendErrs++
			proc.sendErrs.Store(sendErrs)
			if shouldLogSample(sendErrs, 5, 500) {
				lg.logf("WinDivertSend error: %s (#%d)", describeOpenError(err), sendErrs)
			}
		}
	}
}
