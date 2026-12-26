package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// appcore: Nekoray App Mode engine (mod10). See README.md.
//
// Exit codes:
//   0 clean shutdown (stopFile, parent exit, Ctrl+C/console close)
//   2 usage / config error
//   3 WinDivert.dll / WinDivert64.sys missing beside exe
//   4 not running as administrator
//   5 WinDivertOpen failed (driver/BFE blocked etc.)
//   6 relay listen failed
//   7 SOCKS server unreachable at startup
//   8 other fatal error
//   1 selftest failure (--selftest only)

const version = "appcore 1.0.0 (nekoray 2.28-mod15 App Mode)"

// logger is asynchronous (mod15): logf formats the line and does a
// non-blocking enqueue; a single writer goroutine owns the actual
// writes (stderr pipe + log file) in enqueue order. The packet loop
// must never stall on a full pipe or a slow GUI log consumer — when
// the buffer is full, lines are dropped and counted, and the count
// is reported by the writer on close. Callers that log per-event
// additionally sample (shouldLogSample) so they don't even format
// suppressed lines.
type logger struct {
	mu        sync.RWMutex // guards closed; writer never takes it
	closed    bool
	ch        chan string
	done      chan struct{} // writer goroutine finished (buffer drained)
	dropped   atomic.Int64
	closeOnce sync.Once
	// flushTimeout bounds close()'s drain wait: if the stderr pipe
	// consumer is wedged, exit must not hang on logging.
	flushTimeout time.Duration
}

const logBufferLines = 1024

func newLogger(w io.Writer) *logger { return newLoggerSize(w, logBufferLines) }

func newLoggerSize(w io.Writer, bufLines int) *logger {
	l := &logger{ch: make(chan string, bufLines), done: make(chan struct{}),
		flushTimeout: 2 * time.Second}
	go func() {
		defer close(l.done)
		for line := range l.ch {
			io.WriteString(w, line)
		}
		if n := l.dropped.Load(); n > 0 {
			fmt.Fprintf(w, "%s appcore: log: dropped %d line(s) (async buffer full)\n",
				time.Now().Format("2006-01-02 15:04:05.000"), n)
		}
	}()
	return l
}

func (l *logger) logf(format string, args ...any) {
	line := fmt.Sprintf("%s appcore: %s\n", time.Now().Format("2006-01-02 15:04:05.000"),
		fmt.Sprintf(format, args...))
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.closed {
		l.dropped.Add(1)
		return
	}
	select {
	case l.ch <- line:
	default:
		l.dropped.Add(1)
	}
}

// close stops accepting lines and drains the buffer (bounded by
// flushTimeout so a wedged pipe consumer cannot hang exit; the
// process is exiting anyway). Safe via defer on every exit path;
// logf after close is a counted no-op (relay goroutines may outlive
// it briefly).
func (l *logger) close() {
	l.closeOnce.Do(func() {
		l.mu.Lock()
		l.closed = true
		close(l.ch)
		l.mu.Unlock()
		select {
		case <-l.done:
		case <-time.After(l.flushTimeout):
		}
	})
}

// shouldLogSample gates per-event log lines: the first `first`
// events (n is the 1-based event count) always log, then every
// `every`-th. Check before formatting so suppressed events cost
// only the counter increment.
func shouldLogSample(n, first, every int64) bool {
	return n <= first || (every > 0 && n%every == 0)
}

func writeStatus(path, content string) {
	if path == "" {
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content+"\n"), 0o644); err != nil {
		// Fall back to direct write.
		os.WriteFile(path, []byte(content+"\n"), 0o644)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(path)
		os.Rename(tmp, path)
	}
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("appcore", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config JSON")
	fs.StringVar(cfgPath, "c", "", "path to config JSON (alias)")
	selftest := fs.Bool("selftest", false, "run built-in checks (no driver/admin needed)")
	showVersion := fs.Bool("version", false, "print version")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Println(version)
		return 0
	}
	if *selftest {
		return runSelftest(os.Stdout)
	}
	if *cfgPath == "" {
		fmt.Fprintln(os.Stderr, "usage: appcore.exe -config <file> | --selftest | --version")
		return 2
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "appcore: config: %v\n", err)
		// Best effort: still report via statusFile if present in raw JSON.
		if b, rerr := os.ReadFile(*cfgPath); rerr == nil {
			var partial struct {
				StatusFile string `json:"statusFile"`
			}
			if json.Unmarshal(b, &partial) == nil && partial.StatusFile != "" {
				writeStatus(partial.StatusFile, "error: config: "+err.Error())
			}
		}
		return 2
	}
	writeStatus(cfg.StatusFile, "starting")

	logW := io.Writer(os.Stderr)
	if cfg.LogFile != "" {
		if f, err := os.OpenFile(cfg.LogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
			defer f.Close()
			logW = io.MultiWriter(os.Stderr, f)
		} else {
			fmt.Fprintf(os.Stderr, "appcore: cannot open logFile %s: %v (continuing, stderr only)\n", cfg.LogFile, err)
		}
	}
	lg := newLogger(logW)
	defer lg.close() // registered after the log-file close: flushes first
	lg.logf("%s starting, socks=%s apps=%d parentPid=%d", version, cfg.SocksAddr, len(cfg.Apps), cfg.ParentPid)
	if cfg.ParentPid > 0 && !processAlive(cfg.ParentPid) {
		lg.logf("parent pid %d already gone, exiting", cfg.ParentPid)
		writeStatus(cfg.StatusFile, "stopped")
		return 0
	}

	flows := newFlowTable()
	rel, err := startRelay(cfg, flows, lg.logf)
	if err != nil {
		lg.logf("FATAL: %v", err)
		writeStatus(cfg.StatusFile, "error: "+err.Error())
		return 6
	}
	defer rel.close()
	lg.logf("relay listening tcp=127.0.0.1:%d udp=127.0.0.1:%d ipv6=%v", rel.tcpPort, rel.udpPort, rel.v6OK)

	// Startup gate: SOCKS must answer, else redirected apps would
	// blackhole. Retry briefly in case the profile core is starting.
	socks := &socksClient{addr: cfg.SocksAddr, user: cfg.SocksUser, pass: cfg.SocksPass}
	deadline := time.Now().Add(10 * time.Second)
	for {
		err = socks.check(2 * time.Second)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			msg := fmt.Sprintf("SOCKS server %s unreachable: %v", cfg.SocksAddr, err)
			lg.logf("FATAL: %s", msg)
			writeStatus(cfg.StatusFile, "error: "+msg)
			return 7
		}
		time.Sleep(500 * time.Millisecond)
	}
	lg.logf("socks %s OK", cfg.SocksAddr)

	stop := make(chan struct{})
	var stopOnce sync.Once
	requestStop := func(reason string) {
		stopOnce.Do(func() {
			lg.logf("shutdown requested: %s", reason)
			close(stop)
		})
	}
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		if s, ok := <-sigCh; ok {
			requestStop("signal " + s.String())
		}
	}()
	if cfg.StopFile != "" {
		go func() {
			t := time.NewTicker(300 * time.Millisecond)
			defer t.Stop()
			for {
				select {
				case <-stop:
					return
				case <-t.C:
					if _, err := os.Stat(cfg.StopFile); err == nil {
						requestStop("stopFile appeared")
						return
					}
				}
			}
		}()
	}
	if cfg.ParentPid > 0 {
		go func() {
			t := time.NewTicker(1 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-stop:
					return
				case <-t.C:
					if !processAlive(cfg.ParentPid) {
						requestStop(fmt.Sprintf("parent pid %d exited", cfg.ParentPid))
						return
					}
				}
			}
		}()
	}
	go func() { // flow purge
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-t.C:
				flows.purge(now)
			}
		}
	}()

	proc := &processor{
		cfg: cfg, match: newMatcher(cfg), flows: flows,
		relayTcpPort: rel.tcpPort, relayUdpPort: rel.udpPort,
		v6RelayOK:   rel.v6OK,
		excludePids: map[int]bool{os.Getpid(): true},
		now:         time.Now,
		logf:        lg.logf,
	}
	if cfg.ParentPid > 0 {
		proc.excludePids[cfg.ParentPid] = true
	}
	for _, p := range cfg.ExcludePids {
		proc.excludePids[p] = true
	}

	code, err := runEngine(cfg, proc, rel, lg, stop, func() {
		writeStatus(cfg.StatusFile, "ready")
		lg.logf("ready")
	})
	if err != nil {
		lg.logf("FATAL: %v", err)
		writeStatus(cfg.StatusFile, "error: "+err.Error())
		return code
	}
	lg.logf("stopped cleanly")
	writeStatus(cfg.StatusFile, "stopped")
	return 0
}

func exeDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(exe)
}
