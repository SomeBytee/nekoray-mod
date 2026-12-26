# appcore — Nekoray 2.28-mod10 App Mode engine

Per-app TCP+UDP+DNS tunneling without a TUN adapter or routes, in the
style of Netch ProcessMode. Only the selected apps' traffic is
redirected (WinDivert packet reflection NAT) to a local relay, which
forwards it through a SOCKS5 server (the GUI's private profile
instance). Everything else — other apps, LAN, system proxy, an
existing VPN — is untouched. Fail-open everywhere: any doubt about a
packet or its owner means "reinject unchanged" (direct), never
blackhole.

`appcore.exe` must run **elevated** (WinDivert driver) and expects
`WinDivert.dll` + `WinDivert64.sys` **beside the exe** (bundled by
Nekoray packaging; not in this source directory).

## CLI

```
appcore.exe -config <file.json>   run (also -c)
appcore.exe --selftest            built-in checks, no driver/admin needed
appcore.exe --version
```

### Exit codes

| code | meaning |
|---|---|
| 0 | clean shutdown (stopFile, parent exit, Ctrl+C / console close) |
| 1 | `--selftest` failure |
| 2 | usage / config error |
| 3 | `WinDivert.dll` / `WinDivert64.sys` missing beside exe, or DLL load failed |
| 4 | not running as administrator |
| 5 | WinDivertOpen failed (BFE stopped, driver blocked/signature, …) |
| 6 | relay listen failed (relay port taken) |
| 7 | SOCKS server unreachable at startup (after ~10 s of retries) |
| 8 | other fatal error (incl. non-Windows build run without `--selftest`) |

## Config JSON

Written by the GUI; pass its absolute path with `-config`.

```json
{
  "socksAddr": "127.0.0.1:2080",
  "socksUser": "",
  "socksPass": "",
  "relayTcpPort": 0,
  "relayUdpPort": 0,
  "apps": [
    {"entry": "game.exe", "enabled": true},
    {"entry": "D:\\Games\\", "enabled": true},
    {"entry": "folder:E:\\Steam", "enabled": false}
  ],
  "excludeExePaths": ["C:\\Nekoray\\nekoray.exe", "C:\\Nekoray\\xray.exe"],
  "excludePids": [],
  "logFile": "C:\\Nekoray\\config\\appcore.log",
  "parentPid": 1234,
  "dnsThroughTunnel": true,
  "ipv6": true,
  "stopFile": "C:\\Nekoray\\config\\appcore.stop",
  "statusFile": "C:\\Nekoray\\config\\appcore.status"
}
```

| field | meaning |
|---|---|
| `socksAddr` | **required.** SOCKS5 of the private profile instance. |
| `socksUser`/`socksPass` | optional SOCKS5 user/pass auth. |
| `relayTcpPort`/`relayUdpPort` | local relay ports on 127.0.0.1 (+[::1]); `0`/omitted = auto-pick. Must not equal the SOCKS TCP port. |
| `apps` | selected apps; at least one `enabled:true` required. Entry syntax = GUI app routing: exe name (`game.exe`, bare `game` → `game.exe`), absolute exe path, or folder (`D:\Games\`, `folder:D:\Games`, extensionless absolute path) incl. subfolders. Case-insensitive, `/`==`\`, boundary-aware, no wildcards. Disabled entries never match. |
| `excludeExePaths` | same entry syntax; wins over `apps`. GUI must list `nekoray.exe` + every core exe here. appcore also always excludes itself and `parentPid`. |
| `excludePids` | extra PIDs never captured. |
| `logFile` | optional; appended, timestamped. Always also logs to stderr. Logging is asynchronous (buffered writer goroutine, drop-counted if the consumer wedges) and per-event lines are sampled, so logging never stalls capture or floods the GUI — see Performance. |
| `parentPid` | watchdog: exit cleanly when this PID dies. `0`/omitted = none. If already dead at startup, exit 0 immediately. |
| `dnsThroughTunnel` | default `true`. See DNS below. |
| `ipv6` | default `true`. `false` = IPv6 app traffic goes direct (never blackholed). |
| `stopFile` | polled every ~300 ms; if it **appears**, clean shutdown, exit 0. (For a non-elevated GUI that cannot kill the elevated appcore.) GUI must delete any stale stopFile before launching. |
| `statusFile` | written atomically-ish (tmp+rename): `starting` at launch, `ready` once relay is listening, SOCKS answered, firewall rules are in, and both WinDivert handles are open with the packet loop starting; `error: <message>` on fatal startup failure (including config errors when the field is present); `stopped` on clean exit. GUI waits for `ready`/`error:` with a timeout. |

## How it works

1. Relay listens on `127.0.0.1:relayTcpPort` (TCP) /
   `127.0.0.1:relayUdpPort` (UDP), plus `[::1]` on the same ports if
   IPv6 is enabled (if that bind fails, IPv6 goes direct and a warning
   is logged). SOCKS reachability is verified before capture starts —
   if SOCKS is dead, appcore exits 7 instead of blackholing apps.
   Startup order matters: the temporary firewall rules (netsh,
   ~300 ms) are added **before** the NETWORK handle opens — from
   that moment every outbound packet queues in the driver until
   the packet loop reinjects it, so the handle opens last and the
   loop starts immediately (mod15; opening it first hung the whole
   system's networking for the netsh duration on every start).
2. Two WinDivert handles:
   - **SOCKET layer, sniff** — bind/connect/close events give
     `(protocol, family, localPort) → PID` for process attribution.
     Fallback/cross-check: `GetExtendedTcpTable`/`GetExtendedUdpTable`
     (OWNER_PID) at decision time; PID → exe path via
     `QueryFullProcessImageName`. Unknown or ambiguous owner
     (shared UDP port owned by several processes where not all match)
     ⇒ direct (fail-open; unknown-owner UDP is cached direct for
     only 3 s, non-sliding, so a later datagram retries attribution).
     Attribution never sleeps in the packet loop: socket table, else
     owner table, else one forced-fresh owner-table query, else
     direct.
   - **NETWORK layer, divert**, filter:
     `!impostor and ((outbound and !loopback and (tcp or udp)) or (loopback and ((tcp and tcp.SrcPort == <relayTcp>) or (udp and udp.SrcPort == <relayUdp>))))`
     Reinjected packets are impostor-flagged and never recaptured.
3. Decision on the first packet of a flow (TCP SYN without ACK, or
   first UDP datagram): selected app + public destination ⇒ redirect;
   anything else ⇒ direct, cached by flow tuple (TCP 60 s, UDP 60 s
   sliding) so per-packet cost for direct traffic is one map lookup +
   reinject. Mid-connection TCP (no SYN — connection existed before
   App Mode started) always goes direct: existing connections are not
   hijacked and not broken.
4. Reflection NAT for redirected flows:
   `app → orig` is rewritten to `127.0.0.1:appPort → 127.0.0.1:relayPort`
   and reinjected **outbound** on the loopback interface — outbound is
   mandatory, an inbound-injected loopback packet never reaches the
   relay listener (WinDivert issue #82; mod13 log: redirects happened,
   relay accepts stayed 0). The relay accepts, looks up the original
   destination by peer port, and dials it via SOCKS5 CONNECT (TCP) or
   a per-flow SOCKS5 UDP ASSOCIATE (UDP). Relay replies are captured
   on loopback and reflected back: source rewritten to the original
   destination, reinjected inbound on the interface owning the app's
   original source address. IP/TCP/UDP checksums are recalculated in
   appcore. IPv6 works the same way via `::1`. As belt-and-braces,
   appcore also adds a temporary inbound Windows Firewall allow rule
   per protocol (`Nekoray Split Connection (appcore relay) TCP`/`UDP`,
   scoped to the exe + relay port, least-privilege variant chain with
   `show rule` verification; removed on exit) so the relay accept is
   never firewall-blocked; if adding it fails, capture still starts
   and the log says to allow `appcore.exe` in Windows Firewall.
5. Direct destinations (never tunneled, even for selected apps):
   loopback, private RFC1918, CGNAT 100.64/10, ULA, link-local,
   multicast, broadcast, unspecified, reserved ranges (but NOT the 198.18.0.0/15 FakeDNS pool,
   which redirects so sniffing can restore the domain) —
   plus the SOCKS endpoint itself, relay ports, excluded PIDs/paths.
   **DNS exception:** with `dnsThroughTunnel:true` (default), UDP/TCP
   port 53 to a LAN/private resolver is still tunneled to that resolver
   IP through SOCKS, otherwise the app would leak DNS to the LAN
   resolver. DNS to a loopback resolver (127.0.0.1:53, ::1:53) stays
   direct — that's a local resolver (e.g. the core's own), not a leak.
   With `dnsThroughTunnel:false`, LAN DNS goes direct and only public
   DNS is tunneled. mDNS (5353, multicast) always stays direct.

Shutdown: stopFile, parent death, Ctrl+C/console close, or SIGTERM ⇒
WinDivert handles are shut down/closed (driver unloads when the last
handle closes), relay closes, the temporary firewall rules are
deleted, status `stopped`, exit 0. No persistent
system changes: no routes, no adapter, no registry. (WinDivert itself
registers its driver service on first use; that's upstream behavior.)
Redirected connections that are open at shutdown will drop.

## Known limits

- **Performance:** the NETWORK filter captures all outbound TCP/UDP
  (redirected flows' data packets must be captured to rewrite them,
  and WinDivert filters can't enumerate dynamic flow ports). Direct
  and redirected known flows take a fast path (read-lock tuple-cache
  hit → reinject; no attribution, no logging, lock-free throttled
  expiry refresh, cached clock) in a single packet-loop thread.
  Expect a small CPU/latency cost on very high packet rates; queue
  is 8192 packets / 1 s / 16 MB. Logging is async + sampled
  (redirects: first 20 then every 100th; relay accept / UDP
  associate / UDP reply: first 5 then every 500th; TCP first-reply:
  first chunk per flow, first 5 flows) — the 15 s `stats:` line
  carries the true totals.
- **ICMP** is not captured: ping/traceroute from selected apps goes
  direct, and ICMP errors for tunneled UDP aren't delivered (apps see
  a timeout instead of port-unreachable).
- **Existing connections** (started before App Mode) stay direct until
  they reconnect.
- **Local-port collision:** if a second TCP flow reuses the same local
  port to a different destination while the first redirected flow is
  active, the second goes direct (the relay could not tell them
  apart). For UDP, the latest destination from a socket wins —
  sequential DNS queries from one socket work; simultaneous traffic
  to several destinations from one UDP socket may get replies
  attributed to the latest destination.
- **Fragments / exotic IPv6 extension headers** pass through direct.
- Apps that bind to a specific non-loopback source address, raw
  sockets, or already-proxied traffic (system proxy) may bypass or
  double-proxy; App Mode is meant to run with the profile instance
  private (not as system proxy for the same apps).
- Socket-layer attribution assumes WinDivert reports local ports in
  host byte order (per upstream docs); the iphlpapi fallback covers
  cases where the socket table has no entry.
- Not yet verified on real Windows by the author of this engine
  (Linux unit tests + Windows cross-compile only; the UDP relay
  selftest is skipped in the build sandbox because it blocks UDP
  sendto — run `appcore.exe --selftest` on Windows, all 6 checks
  should PASS there).

## WinDivert bundle (parent packaging)

Official WinDivert **2.2.2-A** from
<https://reqrypt.org/download/WinDivert-2.2.2-A.zip>
(downloaded to `dl/WinDivert-2.2.2-A.zip` in the mod workspace;
binaries are **not** committed in this source dir).

| file | size | SHA-256 |
|---|---|---|
| `WinDivert-2.2.2-A.zip` | 405137 | `63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15` |
| `x64/WinDivert.dll` | 47616 | `c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2` |
| `x64/WinDivert64.sys` | 94144 | `8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2` |
| `LICENSE` | 61349 | `14a0cb5214d536e4fdae6aa3f5696f981eeda106cd026e9794bba489ee79d628` |

Bundle beside `appcore.exe`: `WinDivert.dll`, `WinDivert64.sys`, and
the WinDivert `LICENSE` (dual LGPLv3/GPLv2, your choice — ship the
license text). Exports verified with objdump; appcore dynamically
loads `WinDivertOpen/Recv/Send/Close/Shutdown/SetParam`.

## Build

No dependencies, no cgo. Go ≥ 1.23:

```
cd nekoray/go/cmd/appcore
go test ./...            # Linux or Windows
go vet ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o appcore.exe .
```

## GUI integration checklist

1. Start the private profile instance first; note its SOCKS port.
2. Delete stale `stopFile`; write config JSON (absolute paths);
   `excludeExePaths` = nekoray.exe + all core exes; `parentPid` =
   GUI pid.
3. Launch `appcore.exe -config <file>` **elevated** (UAC). Working
   directory doesn't matter; DLL/sys are loaded from beside the exe.
4. Wait for `statusFile` = `ready` (suggest ~15 s timeout: SOCKS
   retries alone can take ~10 s) or `error: …` / process exit with the
   codes above; show the error text to the user.
5. Stop: create `stopFile` (works unelevated), wait for exit/`stopped`
   (~2 s), then delete stop/status files. Killing is a fallback only;
   parent exit also stops it via the watchdog.
6. On profile/app-list change: stop + relaunch with a fresh config
   (no live reload).
