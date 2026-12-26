package main

import (
	"bytes"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// mod15 perf fixes: async sampled logging, lock-free throttled
// touch, cached clock, attribution policy without sleeps.

func TestShouldLogSample(t *testing.T) {
	cases := []struct {
		n, first, every int64
		want            bool
	}{
		{1, 20, 100, true}, {20, 20, 100, true}, {21, 20, 100, false},
		{99, 20, 100, false}, {100, 20, 100, true}, {200, 20, 100, true},
		{5, 5, 500, true}, {6, 5, 500, false}, {500, 5, 500, true},
		{501, 5, 500, false}, {1000, 5, 500, true},
		{1, 0, 0, false}, {10, 5, 0, false},
	}
	for _, c := range cases {
		if got := shouldLogSample(c.n, c.first, c.every); got != c.want {
			t.Errorf("shouldLogSample(%d,%d,%d) = %v, want %v", c.n, c.first, c.every, got, c.want)
		}
	}
}

func TestAsyncLoggerOrderAndFlush(t *testing.T) {
	var buf bytes.Buffer
	lg := newLogger(&buf)
	for i := 0; i < 100; i++ {
		lg.logf("line %d", i)
	}
	lg.close()
	out := buf.String()
	if strings.Count(out, "\n") != 100 {
		t.Fatalf("want 100 lines after close-flush, got %d", strings.Count(out, "\n"))
	}
	prev := -1
	for i := 0; i < 100; i++ {
		idx := strings.Index(out, fmt.Sprintf("line %d\n", i))
		if idx < 0 || idx < prev {
			t.Fatalf("line %d missing or out of order", i)
		}
		prev = idx
	}
	if !strings.Contains(out, "appcore: line 0\n") {
		t.Errorf("line format changed: %q", out[:min(80, len(out))])
	}
	// logf after close: counted no-op, no panic.
	lg.logf("too late")
	if lg.dropped.Load() != 1 {
		t.Errorf("dropped = %d, want 1", lg.dropped.Load())
	}
	lg.close() // idempotent
}

// blockingWriter blocks every Write until released.
type blockingWriter struct {
	release chan struct{}
	mu      sync.Mutex
	buf     bytes.Buffer
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	<-w.release
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func TestAsyncLoggerDropsInsteadOfBlocking(t *testing.T) {
	w := &blockingWriter{release: make(chan struct{})}
	lg := newLoggerSize(w, 4)
	lg.flushTimeout = 50 * time.Millisecond
	// Writer takes 1 line and blocks; buffer holds 4; the rest drop.
	// logf must return promptly for all of them (packet-loop safety).
	done := make(chan struct{})
	go func() {
		for i := 0; i < 100; i++ {
			lg.logf("flood %d", i)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("logf blocked on a wedged writer")
	}
	if lg.dropped.Load() == 0 {
		t.Fatal("expected dropped lines with a wedged writer")
	}
	// close must not hang on the wedged writer either.
	closed := make(chan struct{})
	go func() { lg.close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("logger close hung on wedged writer")
	}
	close(w.release) // let the writer goroutine drain and exit
	deadline := time.Now().Add(2 * time.Second)
	for {
		w.mu.Lock()
		s := w.buf.String()
		w.mu.Unlock()
		if strings.Contains(s, "dropped") && strings.Contains(s, "async buffer full") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("drop report not written, got %q", s)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestAsyncLoggerConcurrent(t *testing.T) {
	var buf bytes.Buffer
	lg := newLogger(&buf)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				lg.logf("g%d line %d", g, i)
			}
		}(g)
	}
	wg.Wait()
	lg.close()
	if got := strings.Count(buf.String(), "\n"); got != 400 {
		t.Errorf("want 400 lines, got %d (dropped=%d)", got, lg.dropped.Load())
	}
}

func TestClaimFirstRxLogCap(t *testing.T) {
	r := &relay{}
	for i := 1; i <= 10; i++ {
		want := i <= 5
		if got := r.claimFirstRxLog(); got != want {
			t.Errorf("claim #%d = %v, want %v", i, got, want)
		}
	}
}

// Redirect log: first 20, then every 100th — 250 redirects = 22 lines.
func TestRedirectLogSampling(t *testing.T) {
	pr := newTestProcessor()
	lines := 0
	pr.logf = func(format string, args ...any) {
		if strings.HasPrefix(format, "redirect ") {
			lines++
		}
	}
	local := netip.MustParseAddr("192.168.1.5")
	orig := netip.MustParseAddr("93.184.216.34")
	for i := 0; i < 250; i++ {
		pkt := buildTCP4(local, uint16(20000+i), orig, 443, tcpSYN, nil)
		if res := pr.process(pkt, true, false); !res.changed {
			t.Fatalf("flow %d not redirected", i)
		}
	}
	if pr.redirects.Load() != 250 {
		t.Fatalf("redirects = %d, want 250", pr.redirects.Load())
	}
	if lines != 22 {
		t.Errorf("redirect log lines = %d, want 22 (20 + #100 + #200)", lines)
	}
}

func TestTouchThrottledAndFIN(t *testing.T) {
	pr := newTestProcessor()
	t0 := time.Unix(1_700_000_000, 0)
	e := &flowEntry{key: flowKey{proto: protoTCP}}
	e.setLastSeen(t0)
	e.setExpires(t0.Add(24 * time.Hour))
	ack := pktInfo{proto: protoTCP, tcpFlags: tcpACK}

	// Within the 1 s throttle window: nothing moves.
	pr.touch(e, t0.Add(500*time.Millisecond), ack)
	if !e.lastSeen().Equal(t0) || !e.expires().Equal(t0.Add(24*time.Hour)) {
		t.Errorf("touch inside throttle window mutated entry: lastSeen=%v expires=%v",
			e.lastSeen(), e.expires())
	}
	// After the window: refresh.
	pr.touch(e, t0.Add(2*time.Second), ack)
	if !e.lastSeen().Equal(t0.Add(2*time.Second)) ||
		!e.expires().Equal(t0.Add(2*time.Second+24*time.Hour)) {
		t.Errorf("touch after window did not refresh: lastSeen=%v expires=%v",
			e.lastSeen(), e.expires())
	}
	// FIN applies immediately, even inside the throttle window.
	fin := pktInfo{proto: protoTCP, tcpFlags: tcpFIN | tcpACK}
	pr.touch(e, t0.Add(2500*time.Millisecond), fin)
	if want := t0.Add(2500*time.Millisecond + 15*time.Second); !e.expires().Equal(want) {
		t.Errorf("FIN grace expires = %v, want %v", e.expires(), want)
	}
	// A later ACK must not extend the FIN grace back to 24 h.
	pr.touch(e, t0.Add(5*time.Second), ack)
	if want := t0.Add(2500*time.Millisecond + 15*time.Second); !e.expires().Equal(want) {
		t.Errorf("ACK extended FIN grace: expires = %v, want %v", e.expires(), want)
	}
	// UDP: expiry slides by udpIdle, also throttled.
	u := &flowEntry{key: flowKey{proto: protoUDP}}
	u.setLastSeen(t0)
	u.setExpires(t0.Add(pr.flows.udpIdle))
	pr.touch(u, t0.Add(500*time.Millisecond), pktInfo{proto: protoUDP})
	if !u.expires().Equal(t0.Add(pr.flows.udpIdle)) {
		t.Errorf("UDP touch inside window slid expiry to %v", u.expires())
	}
	pr.touch(u, t0.Add(3*time.Second), pktInfo{proto: protoUDP})
	if want := t0.Add(3*time.Second + pr.flows.udpIdle); !u.expires().Equal(want) {
		t.Errorf("UDP expiry = %v, want %v", u.expires(), want)
	}
}

// Known-flow packets (both directions) must not move expiry inside
// the throttle window; direct UDP cache slides only when half-burned.
func TestProcessHotPathThrottling(t *testing.T) {
	pr := newTestProcessor()
	base := time.Unix(1_700_000_000, 0)
	now := base
	pr.now = func() time.Time { return now }
	local := netip.MustParseAddr("192.168.1.5")
	orig := netip.MustParseAddr("93.184.216.34")

	pkt := buildTCP4(local, 12345, orig, 443, tcpSYN, nil)
	if res := pr.process(pkt, true, false); !res.changed {
		t.Fatal("SYN not redirected")
	}
	e := pr.flows.lookupRelay(protoTCP, false, 12345)
	if e == nil {
		t.Fatal("flow not registered")
	}
	// lookupRelay hands out the live entry, not a copy.
	if pr.flows.lookupRelay(protoTCP, false, 12345) != e {
		t.Error("lookupRelay returned a copy, want live entry pointer")
	}
	exp0 := e.expires()
	now = base.Add(500 * time.Millisecond)
	for i := 0; i < 10; i++ {
		p := buildTCP4(local, 12345, orig, 443, tcpACK, []byte("data"))
		if res := pr.process(p, true, false); !res.changed {
			t.Fatal("known flow packet not redirected")
		}
		r := buildTCP4(netip.MustParseAddr("127.0.0.1"), 2081,
			netip.MustParseAddr("127.0.0.1"), 12345, tcpACK, []byte("back"))
		if res := pr.process(r, true, true); !res.changed {
			t.Fatal("relay reply not reflected")
		}
	}
	if !e.expires().Equal(exp0) {
		t.Errorf("hot-path packets moved expiry inside throttle window: %v -> %v", exp0, e.expires())
	}

	// Direct UDP: unknown owner -> 3 s cache. Slide only when <half left.
	pr.attribute = func(uint8, uint16, netip.Addr, uint16) (int, string, bool) { return 0, "", false }
	now = base
	d := buildUDP4(local, 40000, orig, 443, []byte("x"))
	if res := pr.process(d, true, false); res.changed {
		t.Fatal("unknown-owner UDP must go direct")
	}
	key := flowKey{protoUDP, local, 40000, orig, 443}
	pr.flows.mu.RLock()
	expD := pr.flows.direct[key].exp
	pr.flows.mu.RUnlock()
	if !expD.Equal(base.Add(3 * time.Second)) {
		t.Fatalf("direct UDP expiry = %v, want %v", expD, base.Add(3*time.Second))
	}
	now = base.Add(500 * time.Millisecond) // short cache never slides
	d = buildUDP4(local, 40000, orig, 443, []byte("x"))
	pr.process(d, true, false)
	pr.flows.mu.RLock()
	if got := pr.flows.direct[key].exp; !got.Equal(expD) {
		t.Errorf("short unknown-owner cache slid: %v -> %v", expD, got)
	}
	pr.flows.mu.RUnlock()
	// Full-TTL (sliding) entry: slide threshold is directTTL/2 = 30 s.
	pr.flows.mu.Lock()
	pr.flows.direct[key] = directEntry{base.Add(60 * time.Second), true}
	pr.flows.mu.Unlock()
	now = base.Add(10 * time.Second) // 50 s left: no slide
	d = buildUDP4(local, 40000, orig, 443, []byte("x"))
	pr.process(d, true, false)
	pr.flows.mu.RLock()
	if got := pr.flows.direct[key].exp; !got.Equal(base.Add(60 * time.Second)) {
		t.Errorf("full-TTL direct expiry slid early: %v", got)
	}
	pr.flows.mu.RUnlock()
	now = base.Add(40 * time.Second) // 20 s left < 30 s: slide to now+60
	d = buildUDP4(local, 40000, orig, 443, []byte("x"))
	pr.process(d, true, false)
	pr.flows.mu.RLock()
	if got, want := pr.flows.direct[key].exp, base.Add(100*time.Second); !got.Equal(want) {
		t.Errorf("direct expiry after slide = %v, want %v", got, want)
	}
	pr.flows.mu.RUnlock()
}

// Unknown-owner UDP: cached direct 3 s (no slide), then the next
// datagram re-attributes — and redirects once the owner is known.
func TestUnknownOwnerUDPRetriesAfterShortCache(t *testing.T) {
	pr := newTestProcessor()
	base := time.Unix(1_700_000_000, 0)
	now := base
	pr.now = func() time.Time { return now }
	calls := 0
	pr.attribute = func(uint8, uint16, netip.Addr, uint16) (int, string, bool) {
		calls++
		if calls == 1 {
			return 0, "", false
		}
		return 4242, `D:\Games\game.exe`, true
	}
	local := netip.MustParseAddr("192.168.1.5")
	orig := netip.MustParseAddr("93.184.216.34")
	d := buildUDP4(local, 40001, orig, 443, []byte("x"))
	if res := pr.process(d, true, false); res.changed {
		t.Fatal("unknown owner must go direct")
	}
	now = base.Add(time.Second)
	d = buildUDP4(local, 40001, orig, 443, []byte("x"))
	if res := pr.process(d, true, false); res.changed {
		t.Fatal("inside 3 s cache must stay direct")
	}
	if calls != 1 {
		t.Fatalf("attribute calls inside cache = %d, want 1", calls)
	}
	now = base.Add(4 * time.Second)
	d = buildUDP4(local, 40001, orig, 443, []byte("x"))
	if res := pr.process(d, true, false); !res.changed {
		t.Fatal("after short cache, known selected owner must redirect")
	}
	if calls != 2 {
		t.Fatalf("attribute calls = %d, want 2", calls)
	}
}

// Cached clock: when clockNano is set, process() uses it, not now().
func TestCachedClock(t *testing.T) {
	pr := newTestProcessor()
	cached := time.Unix(1_700_000_000, 0)
	pr.now = func() time.Time { return cached.Add(999 * time.Hour) }
	pr.clockNano.Store(cached.UnixNano())
	if got := pr.nowTime(); !got.Equal(cached) {
		t.Fatalf("nowTime = %v, want cached %v", got, cached)
	}
	pkt := buildTCP4(netip.MustParseAddr("192.168.1.5"), 12345,
		netip.MustParseAddr("93.184.216.34"), 443, tcpSYN, nil)
	if res := pr.process(pkt, true, false); !res.changed {
		t.Fatal("SYN not redirected")
	}
	e := pr.flows.lookupRelay(protoTCP, false, 12345)
	if want := cached.Add(24 * time.Hour); !e.expires().Equal(want) {
		t.Errorf("flow expiry = %v, want %v (cached clock)", e.expires(), want)
	}
}

func TestDecideOwners(t *testing.T) {
	m := newMatcher(testCfg())
	paths := map[int]string{
		1: `D:\Games\game.exe`,  // matched
		2: `C:\x\random.exe`,    // unmatched
		3: `E:\Steam\steam.exe`, // matched (folder)
	}
	exePath := func(pid int) string { return paths[pid] }
	cases := []struct {
		pids      []int
		wantPid   int
		wantPath  string
		wantKnown bool
	}{
		{nil, 0, "", false},
		{[]int{1}, 1, paths[1], true},
		{[]int{2}, 2, paths[2], true}, // single owner: path decides upstream
		{[]int{1, 3}, 1, paths[1], true},
		{[]int{1, 2}, 1, "", true}, // ambiguous, not all match -> direct
		{[]int{2, 1}, 2, "", true},
	}
	for _, c := range cases {
		pid, path, known := decideOwners(c.pids, exePath, m)
		if pid != c.wantPid || path != c.wantPath || known != c.wantKnown {
			t.Errorf("decideOwners(%v) = (%d,%q,%v), want (%d,%q,%v)",
				c.pids, pid, path, known, c.wantPid, c.wantPath, c.wantKnown)
		}
	}
}
