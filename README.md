# Nekoray 2.28-mod60 — Windows x64 (portable) PRE-RELEASE

> **mod60 PRE-RELEASE:** From mod58 ground (mod59 BUG, deleted — do not use; its Rescue checkbox is removed, SNI/QUIC rescue always on as mod57/58). Server-pin fix kept, narrowed: `fakedns`/dns.servers resolvers no longer mistaken for proxy server hostname. **Staged DNS, never both:** adapter DNS switch (127.0.0.1/::1 local listener) is attempted first with A+AAAA public-answer self-test; engine DNS Proxy starts only as fallback if the switch fails — failure leaves Split+SNI working, adapter DNS untouched, never dead DNS. Bound IPv4/IPv6 families (even with no original servers) are switched, verified with retries, drift-checked on Apply, and restored exactly (DHCP where original). Routed apps get **real public IPs only** via dns-out through the pinned Split config: private/poisoned (10.10.34.35)/fake answers stripped or SERVFAIL, HTTPS/SVCB hints suppressed, listener queues browser bursts (512 forwards, no 64-cap SERVFAIL). Test: Start Split, `ipconfig /all` DNS 127.0.0.1 (+::1), restart Brave/Chromium once, Twitch icons, AdGuard silent for routed, Direct unchanged. **Latest/stable/perfect = mod53 ⭐ PERFECT BUILD** (only perfect build).
>

> **mod57 PRE-RELEASE:** mandatory SNI/Host sniff-override
> for routed TCP + QUIC block. Mod56 fake-IP could not be
> attributed through Dnscache, so Twitch stayed broken with
> custom adapter DNS. Proxifier "Resolve hostnames through
> proxy" works by sending the hostname, not the poisoned IP
> (10.10.34.35 / IPv6 form). Mod57 does the same in Split:
> routed TCP dest IP is ignored, SNI/Host hostname is dialed
> through the Split config (sniff destOverride, routeOnly
> false, remote DoH re-resolve). QUIC UDP/443 on TCP-routed
> entries + base is blocked so browsers fall back to TCP
> SNI rescue; Discord voice UDP non-443 untouched, Direct
> untouched. Connection log marks `sni-rescue=hostname-dial`,
> QUIC blocks log as blocked. Dom checkbox now full
> "Domains" label visible. **Latest/stable/perfect =
> mod53 ⭐ PERFECT BUILD** (only perfect build).
>
> **mod56 PRE-RELEASE:** Proxifier-style **fake-IP** Split
> DNS + faster Apply. mod55 worked and Apply was faster,
> but Twitch avatars stayed broken with custom adapter DNS
> (185.154.155.160): a real answer tunneled through the
> config still lets the resolver's answer decide the CDN
> address. Proxifier's "Resolve hostnames through proxy"
> fixes it with fake IPs, so mod56 does the same on top of
> the mod55 adapter-DNS listener: a query the listener can
> attribute to a **routed app** (source port -> process)
> gets a **fake A 198.18.0.0/15 / AAAA 2001:db8::/32**
> (TTL 60, HTTPS/SVCB NODATA); the app connects to the
> fake IP, the relay rewrites the SOCKS5 TCP/UDP dest back
> to the **original hostname**, and the private core dials
> **by name through the pinned Split config** — the
> adapter/AdGuard answer never decides anything.
> **Direct/unlisted apps keep the original adapter
> resolver untouched** (real answer, no tunnel, no fake).
> **Dnscache queries cannot be attributed**: Everything
> off = mod55 real answer via dns-out; Everything routed
> on = fake. The Split server hostname is pinned first
> and **never faked**; localhost/LAN names stay original.
> The fake map persists across live Apply and is cleared
> on Stop after adapter restore + cache flush. Honest
> limits: an app that only uses Dnscache gets real tunnel
> answers with Everything off; **browser Secure DNS/DoH
> bypasses fake-IP** (turn it off in the browser if icons
> stay broken, and restart the browser to drop its cache);
> non-A/AAAA types still tunnel real. **Faster Apply:**
> incremental engine-log polling (only appended bytes),
> Win32 adapter snapshot (no PowerShell), in-process
> DnsFlushResolverCache, cached engine-file hash, shorter
> polls, `[apply-timing]` per stage in `logs/app-*.log`.
> **mod56 PRE-RELEASE; Latest/stable/perfect =
> mod53 ⭐ PERFECT BUILD** (only perfect build); mod56 is
> a pre-release on top of mod55 until tested on Windows.
>
> **mod55 PRE-RELEASE:** continuous redacted logs + stronger
> Split DNS (adapter switch). Testing mod54 showed Chromium
> routed but Dnscache queries still reaching the custom
> adapter DNS (AdGuard) and Twitch icons broken, so mod55
> stops trusting per-app DNS capture: while Split runs with
> any routed entry, adapter DNS is temporarily pointed at a
> **local private-core DNS listener** (127.0.0.1:53, plus
> ::1:53 when available) that forwards through the pinned
> Split config's dns-out (resolver 1.1.1.1), so Dnscache
> queries cannot escape to adapter/AdGuard. Safety order:
> server hostname **pinned first** (pin failure = no switch,
> no bootstrap loop), private core + engine running, local
> listener bound, **self-test query answered through the
> tunnel**, only then is the **exact original adapter DNS
> snapshotted** (static lists in order, or DHCP mode, per
> adapter and per IPv4/IPv6) and switched with an elevated
> netsh script (UAC may prompt). Stop / live Apply to
> no-routed / program exit restores the **exact original**
> and verifies it; a persisted snapshot + crash marker make
> the **next program start restore it** if the previous
> session crashed or was killed. If the pin, listener bind
> (port 53 busy), self-test, or UAC fails, adapter DNS is
> left untouched, the log says so loudly, and the mod54
> ProxiFyre DNS Proxy remains the fallback. Direct/unlisted
> traffic itself stays direct; only its conventional DNS
> goes through the tunnel listener while Split runs (global
> Dnscache cannot be attributed per app).
>
> **Logs:** a `logs/` folder beside the exe with daily,
> size-rotated (10 MiB, keep 14 per channel) timestamped
> files — `app-*.log` (events: Start/Stop Split/System
> Proxy/VPN, Apply/Discard with pending list + result/
> timeout, adapter DNS before/during/after-restore),
> `core-*.log` (main core + Split core + ProxiFyre engine
> output), `connections-*.log` (app/rule, domain/IP,
> TCP/UDP, routed/direct, matched rule, DNS decision, plus
> every local-listener DNS query), `settings-snapshot.json`
> and `split-snapshot.txt` (rows in priority order, modes,
> Dom, domain rules, groups, Everything, effective rules,
> config name/protocol only). Snapshots are taken on
> program start, Split start, and Apply. **Passwords,
> tokens, UUIDs, keys, share links and subscription URLs
> are redacted and never logged** (the external-core
> environment is no longer logged at all). Crash markers:
> a session marker while running, a clean-exit marker on
> exit; an unclean previous shutdown is detected and
> logged. **Program menu + Split panel: Open logs folder /
> Export diagnostics ZIP** (recent redacted logs +
> snapshots zipped in the program folder, path shown).
> Honest limits: the core connection list has no owning
> process, omits dns-out/direct entries, and caps at 100,
> so very short connections can be missed and unattributed
> ones say so; the local listener logs every DNS query it
> answers. **Fast Apply:** config switch no longer builds/
> pins twice (the validate build repeated system-DNS + DoH
> pinning, then the real generation did it again); pins are
> cached 10 minutes, system DNS is bounded at 3 s, DoH
> endpoints race in parallel (2.5 s total, was serial
> 3×4 s), no DNS-cache flush on live-Apply engine restarts
> while adapter DNS already points at the listener, and
> every Apply logs per-stage timing (`[apply-timing]` in
> `logs/app-*.log`: pin, daemon, generation, engine
> restart, adapter DNS) so a slow Applying… names its
> stage. **mod55 PRE-RELEASE; Latest/stable/perfect =
> mod53 ⭐ PERFECT BUILD**; mod55 is a pre-release on top
> of mod54 until tested on Windows.
>


> **mod54 PRE-RELEASE:** Split DNS finally reaches the
> tunnel with Everything off. Diagnosis: the engine `dns`
> section was only emitted for 🌍 Everything, but Windows
> conventional DNS is sent by **Dnscache (svchost.exe)**,
> not by Chrome — so a routed Chrome's queries escaped
> per-app capture to the adapter resolver (AdGuard
> 185.154.155.160), whose poisoned/filtered answer broke
> Twitch icons before any connection existed for SNI
> rescue. Fix: **ProxiFyre DNS Proxy whenever any routed
> entry exists** (enabled Full/TCP-only/UDP-only app/folder,
> Everything in a routed mode, or a Direct entry with a
> routed domain rule), through a **dedicated DNS-only rule**
> (`nekoray-split-dns`, matches no real program, captures
> no traffic — not a catch-all, not svchost) to the private
> core's base inbound → **dns-out through the pinned Split
> config** (resolver 1.1.1.1). Server-hostname pinning is
> hardened: system-DNS failure or a poisoned-looking
> (loopback/private) answer falls back to **IP-literal DoH**
> (8.8.8.8/1.1.1.1/8.8.4.4) before giving up, so custom
> adapter DNS cannot silently disable the DNS Proxy; only
> if both fail does it stay off for the session (no
> bootstrap loop, clear log). The **Windows DNS cache is
> flushed on Start** (`ipconfig /flushdns`, after the
> engine is live) so stale poisoned answers are dropped —
> restart the browser too if its own cache keeps stale
> icons. **Honest scope:** engine DNS policy is global and
> Dnscache queries cannot be attributed per app, so while
> any routed entry exists, Direct/unlisted programs'
> conventional DNS queries may also be tunneled; their
> traffic itself stays direct/untouched, and Everything
> OFF still captures no unlisted traffic (mod50 traffic
> behavior). No routed entry (all Direct/disabled) = no
> DNS Proxy, exactly mod50. **Latest/stable/perfect =
> mod53 ⭐ PERFECT BUILD**; mod54 was a pre-release
> on top of mod53 until tested.
>

> **mod53 — Latest/stable + ⭐ PERFECT BUILD:** Split bootstrap loop fixed —
> Everything TCP+UDP (and TCP-only) works with UDP on.
> The Split config's server hostname (e.g. a VMess
> server) is now **pre-resolved via system/adapter DNS
> before capture starts and pinned to that IP** in the
> private Split core (proxy + per-entry copies + chain
> hops + mapping inbounds; direct external-core
> endpoints too), keeping SNI/Host names exactly as
> configured, refreshed on every Start / live Apply.
> Before, captured DNS went dns-out → proxy outbound →
> lookup of that same server hostname → captured again:
> "no such host" forever, nothing routed until UDP was
> unticked. Only the server hostname itself uses
> adapter DNS for bootstrap; routed traffic still
> re-resolves through the tunnel. If the server
> hostname cannot be pre-resolved, the log says so
> clearly and the Everything DNS tunnel stays off for
> that session (no loop; TCP routing + hostname rescue
> still work). **Everything TCP-only now also tunnels
> conventional DNS itself** (only DNS — other UDP stays
> direct), so a poisoned adapter answer (127.0.0.1/
> private) for a routed CDN/avatar domain (Twitch
> icons) never reaches the app; routed apps with
> Everything off keep the sniffed-hostname/SNI
> re-resolve rescue (TCP included, before any
> loopback/LAN direct rule), and external Xray cores
> re-resolve destination hostnames via IP-literal DoH
> through the tunnel instead of adapter DNS.
> **Latest/stable/perfect = mod53 ⭐ PERFECT BUILD**;
> mod53 is a pre-release on top of mod52 until tested.
>
> **mod52 PRE-RELEASE:** Split priority simplified (mod51's
> global group never took effect wherever placed). Simply:
> a global domain group **below** an app/folder row can
> **never** touch it, even if that row is Direct (mod51's
> Direct exception removed). A group **above** a row can
> control its matched domains **only** if that program is
> not using its own domains — its **Dom** toggle is OFF, or
> its row is Direct. Example: Chromium Dom OFF + Direct
> with a group above it — the group's matched domains go
> through the Split config, everything else stays direct.
> Dom ON + routed (TCP/UDP) = the app's own domains
> control it, groups above are ignored for it; per-app
> rules still beat group rules where both apply. The
> Everything works alongside listed rules (capture/chain
> now use stable core slots, not list position — reordering
> or adding rules no longer sends Everything traffic to
> the wrong slot). Routed traffic never resolves via
> adapter DNS: sniffed hostname (SNI/Host/QUIC override)
> re-resolves through the Split config even when adapter
> DNS returned a filtered 127.0.0.1/private answer (CDN/
> avatar domains included), captured port-53/DoH goes
> through the tunnel, and only Direct decisions use
> adapter DNS. 🌍 Everything ON + TCP+UDP also tunnels
> conventional DNS itself (engine DNS Proxy via the
> Everything rule, resolver 1.1.1.1, Windows DNS Client
> included) — no AdGuard/adapter query, no real IP; in
> that mode Direct listed apps' DNS is tunneled too
> (Dnscache cannot be attributed per app), traffic stays
> direct. Everything OFF: no DNS capture, exactly mod50
> for unselected/Direct.
> bottom 🌍 Everything else catch-all: it ignores programs
> with an active/enabled own rule; a listed rule that is
> OFF/disabled is treated as not there, so Everything
> controls/routes that program; Everything OFF completely
> = not there, exactly mod50 behavior. Guidance (? per
> rule + Routing summary), tooltips and pending text
> updated to match. Nothing else changed from mod51.
> **Latest/stable/perfect = mod53 ⭐ PERFECT BUILD**;
> mod52 is a pre-release on top of mod51 until tested.

> **mod51 PRE-RELEASE:** Split fixes + priority. **Fixed-width
> speed column** — rows no longer push left/right as speeds
> change. **Copy selected / Copy all** in the domain/IP manager
> (Ctrl+C too; one pattern per line, paste into another rule's
> Domains… box and press Enter — patterns only, set the mode
> there). **List order is priority now:** a global domain group
> only affects app rows BELOW it; an app above keeps full
> control of itself (its own domains / Dom off / row mode),
> unless that app is Direct — then a group below can still
> route its matched domains. Per-app domains still beat
> global. Dragging rows is a pending change (Apply). New
> bottom row **🌍 Everything else (catch-all, lowest
> priority)**: always last, cannot move up or be removed.
> Off (default) = unlisted programs untouched, exactly as
> before. On: unlisted programs follow its TCP/UDP/Direct +
> Domains… rules through the Split config. 

> **mod50 PRE-RELEASE:** Split rows: **Dom** on/off per row
> (domain rules saved but ignored when off, live via Apply),
> drag rows to organize (visual order only, persisted),
> ✎ rename any rule/group (full path in Domains/details),
> **?** per rule explaining its routing live, global
> **? Routing summary** below Start/Stop with complete
> summary of all rules (pending vs applied), and click the
> rule icon to change it — pick from running processes,
> browse a file, or reset to default (persisted).
> 
>
> **mod49 PRE-RELEASE:** Global domain group rows no longer
> have TCP/UDP/Direct checkboxes — only Enable + Domains…;
> each domain inside carries its own TCP/UDP/Direct. A
> Direct group over Direct domains wedged Apply forever
> (effective no-op); that state is now impossible. Old
> group modes migrate once into their domains (intersection)
> and groups re-save name-only. Apply audit: every
> completion path unlocks (incl. Split leaving Running
> mid-apply), Discard is never greyed by the queue, no-op
> applies complete instantly, 20 s watchdog remains.
> 
>
> **mod48 PRE-RELEASE:** Update-cache management in the
> Downgrade picker (total size, Delete cached version, Clear
> cache — confirm first, installed version/config untouched).
> Crash fix (dump 2026-12-29): Domains button refreshed a
> list item deleted while the modal manager was open
> (fillApps on Discard) — rows now looked up by text, stale
> items never dereferenced. Stuck-Apply fix: no-op applies
> (e.g. global group cap) complete the queue instead of
> locking on Applying… forever, plus a 20 s watchdog that
> unlocks Apply/Discard (panel or manager) if the worker
> hangs. 
>
> **mod47 PRE-RELEASE:** Split UI fixes. Domain/IP manager
> has its own **Apply/Discard** (no back-and-forth to the
> panel) and **Import preset** domain sets (YouTube, Twitch,
> Discord, Google, Microsoft/Xbox, Steam, GitHub, Telegram,
> Spotify, Netflix — duplicates skipped, manual rules kept).
> Panel **Apply/Discard + pending summary moved to the top**,
> always visible. Panel and manager layouts shrink/grow with
> the window (no scrolling to reach controls) and remember
> their window size. 
>
> **mod46 PRE-RELEASE:** Live-edit isolation fix + staged
> Apply. Changing one rule switches only that entry's slot
> to the new generation; untouched entries keep their exact
> old generation/targets (live and new connections), and old
> generations are only torn down at zero live connections —
> no more Chatterino reconnects when editing Chrome/Discord.
> Edits now pend: **Apply** (greyed until pending) shows the
> pending change list, **Discard** reverts; config selector +
> HTTP ping first, then Apply. Apply is queued/locked
> (Applying… → Rule changed!). 

> **mod45 PRE-RELEASE:** Live Split editing while Split is
> active — TCP/UDP/Direct, domain/IP add/remove/edit/toggle
> (per-app + global groups), app/folder/group add/remove/
> enable/disable and config change apply without Stop/Start.
> One change at a time: controls lock, **Applying…** then
> **Rule changed!**; failure restores the previous rule.
> Existing connections finish on the previous rule, new
> connections use the new one; other rules untouched.
> Honest limit: adding a brand-new app/folder (or toggling
> child-process routing) restarts only the ProxiFyre engine
> (no hot reload), which can briefly interrupt captured
> connections; every other edit is generation-switched
> behind a relay with no drop. A second live edit ends the
> previous generation's drain.


> **mod44 PRE-RELEASE:** Split panel back to compact layout;
> domain/IP rules via per-app **Domains…** button and named
> global domain groups in the Apps list. Program menu:
> **Open program folder**. (mod43: Split domain/IP rules —
> global + per-app/folder lists, wildcard `*.example.com`,
> [enable][TCP][UDP][Direct] per row, Direct checkbox on app
> rows too (greys TCP/UDP). Per-app rules beat global, global
> beats the app mode: Chrome Direct + `*.filtered.com` routed
> tunnels only that domain; a Direct domain inside a tunneled
> app stays direct on your system/adapter DNS. DNS follows
> the final decision per connection (direct = system DNS,
> routed = re-resolved through the Split config). No domain
> rules = mod42 exactly.
>
> **⚠ BUG — mod38, mod39, mod40: do not download/test.**
> mod41 = mod37 base exactly (VPN/Split/System
> Proxy untouched) + glow only for a higher Latest stable
> release + update ZIP cache: every downloaded release ZIP is
> kept in `config/update-cache/`, so downgrading back needs no
> re-download (💾 cached marker in Downgrade version).
>
> **⚠ BUG — mod26, mod27, mod28: do not download/test.**
> The DNS changes in mod26–mod28 broke Split connection.
> (**Latest/stable/perfect = mod53 ⭐ PERFECT BUILD**.) Every new build is a
> **pre-release** until tested and promoted to latest.
>
> **⚠ BUG — mod23: do not download/test.** Split connection
> fails to start ("could not allocate local ports") and the
> bottom Split speed is missing. Fixed in mod24.
>
> **mod42 (2026-12-29)** — System Proxy, VPN mode
> (Microsoft Store/Xbox login error still appears, accepted
> for now), Split tunnel, all config types work.
> **Latest/stable/perfect = mod53 ⭐ PERFECT BUILD.**

| Release | Status |
|---|---|
| mod60 | PRE-RELEASE (staged adapter DNS, real public answers, mod59 deleted) |
| mod58 | PRE-RELEASE (adapter DNS robust, fake-IP off) |
| mod57 | PRE-RELEASE (SNI rescue + QUIC block) |
| mod56 | PRE-RELEASE (fake-IP Split DNS + faster Apply) |
| mod55 | PRE-RELEASE (continuous logs + adapter DNS switch) |
| mod54 | PRE-RELEASE (Split DNS Proxy for any routed entry) |
| mod53 | ⭐ PERFECT BUILD — Latest/stable (Split bootstrap pin) |
| mod44 | stable (Split UI correction + domain groups) |
| mod49 | PRE-RELEASE (domain groups: no group TCP/UDP/Direct, Apply audit) |
| mod48 | PRE-RELEASE (update-cache clear, Apply crash/stuck fixes) |
| mod47 | PRE-RELEASE (Split UI: manager Apply/Discard, presets, top Apply, shrinkable) |
| mod46 | PRE-RELEASE (live-edit isolation + staged Apply) |
| mod45 | PRE-RELEASE (live Split editing, queued) |
| mod43 | PRE-RELEASE (Split domain/IP rules) |
| mod42 | stable (checkable IP/Domain routing lists) |
| mod41 | stable (mod37 base + glow Latest-only + update ZIP cache) |
| mod40 | ⚠ BUG (pre-release) |
| mod39 | ⚠ BUG (pre-release) |
| mod38 | ⚠ BUG (pre-release, VPN DNS deadlock) |
| mod37 | stable |
| mod36 | stable (VPN TUN adapter DNS 8.8.8.8) |
| mod35 | PRE-RELEASE (games fix for external configs) |
| mod34 | PRE-RELEASE (VPN reverted to mod30) |
| mod33 | stable (identical to mod31, CI fixed) |
| mod32 | PRE-RELEASE (Split = mod30) |
| mod31 | user-tested OK locally (CI failed only, no release) |
| mod30 | stable |
| mod29 | PRE-RELEASE |
| mod26–mod28 | ⚠ BUG (pre-release) |
| mod25 | stable ground |
| mod24, mod22–mod17 | stable |
| mod23, mod16–mod10 | ⚠ BUG (pre-release) |
| mod18 | stable |

Our modded build of Nekoray 2.28, kept exactly as the original
looks and works, with modern protocol support and UI/routing
improvements added on top. Existing profiles and saved settings
are preserved. Unsigned exe; SmartScreen may warn.

**Download:** see the [Releases](../../releases) page for the
Windows ZIP (`nekoray-2.28-mod41-windows64.zip`, tag `2.28-mod41`, pre-release until tested).
Extract fresh and copy your old `config` folder over. Verify the
ZIP against the release's `SHA256SUMS.txt` (the CI-built ZIP hash
is published there; it differs from any locally built copy).

New in mod39 (PRE-RELEASE): **VPN DNS deadlock fix.**
Mod38 BUG (user log 2026-12-28): sidecar DNS 8.8.8.8 detour
nekoray-socks looped the main core's own DNS queries through
itself (protocol=dns matched nekoray_core.exe), deadlocking
VPN alone / +Split / +System Proxy and HTTP ping. Fix: in
`res/vpn/sing-box-vpn.json`, a process_name rule for all
bundled cores (nekoray_core, nekobox_core, hysteria2, xray,
xray-legacy, wgcore, sshcore, dnstt-client, slipstream-client,
ovpncore, nekoray; with/without .exe) -> direct now sits
BEFORE the protocol=dns rule, so cores resolve direct on the
underlying connection while app DNS still goes through the
selected profile to 8.8.8.8. Mod38 marked BUG (also in the
Downgrade picker / update channel).
**Plus: VPN sidecar core upgraded to latest sing-box
1.14.11** (official SagerNet windows-amd64, hash-verified),
bundled as its own `singbox_core.exe` (+ `libcronet.dll`,
`LICENSE-sing-box.txt`) used ONLY for VPN TUN mode. The main
and Split-private cores (`nekoray_core.exe` /
`nekobox_core.exe`) are unchanged -- their config format is
not migrated, so nothing else can break from the upgrade.
Sidecar config migrated to the new format (TUN `address`
array, DNS server `type: udp` 8.8.8.8 detour via profile,
`hijack-dns` action, sniff action, reject actions, Split
folder rules as `process_path_regex`) and validated with
sing-box 1.14.11 `check` on generated variants (base,
IPv6/strict/gVisor, auth, Split chain, final direct).
A pre-mod39 `vpn/sing-box-vpn.json` override is old-format:
it is detected, logged as a warning and ignored (bundled
template used) instead of crashing the new core. Missing
`singbox_core.exe` or exit within 10s logs a clear [VPN]
error. ZIP is larger (new core ~74 MB exe). Everything else
unchanged from mod38. Latest/stable stays mod36.

New in mod38 (⚠ BUG, do not download/test): **VPN sidecar DNS via profile.** Log proof on mod37: hijack worked but underlying resolver returned poisoned answers (catalog.gamepass.com -> resolver itself), Store still failed. One change: sidecar DNS server is now 8.8.8.8 detour nekoray-socks (through the selected profile, real answers, no FakeDNS), protocol dns rule kept. Everything else unchanged from mod37.

New in mod37: **VPN sidecar DNS hijack,
direct.** One change only: the VPN TUN sidecar template
(`res/vpn/sing-box-vpn.json`) gains a `protocol: dns` route
rule to `dns-out`, which resolves through the existing
`dns-direct` server (`underlying://0.0.0.0`, detour direct --
the adapter resolver, NOT remote DNS through the proxy SOCKS
like the mod31 attempt that broke VPN). App DNS entering the
TUN is now answered directly instead of being proxied to the
server (which cannot reach a LAN resolver). Target:
Microsoft Store / Xbox login `0x800704cf` in VPN mode, still
present on mod36 with TUN adapter DNS 8.8.8.8 confirmed.
Everything else unchanged from mod36.

New in mod36: **VPN TUN adapter gets its own
DNS.** While VPN mode is on, the `nekoray-tun` adapter is set
to DNS 8.8.8.8 + 8.8.4.4 (elevated netsh, validate=no; one UAC
prompt if Nekoray is not admin -- declining only logs a
`[VPN] dns` warning, VPN keeps running). Previous adapter DNS
is snapshotted and restored on VPN stop/exit and after a
crash. Target: Microsoft Store / Xbox login `0x800704cf` in
VPN mode (adapter had no DNS, system queries went to the LAN
resolver through the tunnel). Nothing else in VPN changed
(mod30/mod34 behaviour otherwise); Split/games unchanged.

New in mod35 (PRE-RELEASE): **Games compatibility now works
for every config type.** VAL 59 with System Proxy on Hysteria2
(fine on VMess) happened because the Riot bypass list missed
hosts (riotgames.net, valorant.com, leagueoflegends.com,
riotcdn.com, ...), so those calls exited through the selected
config and Riot's login queue rejected that exit. The bypass
list is expanded (apex + wildcard) and the main core now also
routes Riot domains/processes direct and resolves them via
direct DNS, internal and external (Hysteria2/WG/AWG) profiles
alike. Split-selected apps still use the Split profile; VPN
unchanged from mod30/mod34. Restart Riot Client after updating.

New in mod34 (PRE-RELEASE): **VPN mode reverted byte-identical
to mod30** (ConfigBuilder + sing-box-vpn.json template;
mod31 VPN TUN changes removed — they broke VPN alone and
with Split). Everything else is mod33: Split capture-sniff,
games compatibility, delete group, update channel, ZIP
cleanup. Microsoft Store/login in VPN mode is back to
mod30 behaviour.

New in mod33 (Latest; identical to mod31, which the user tested OK — mod31 only failed CI, fixed in ci/build_release.sh):
- **Split stays in its territory**: no global DNS capture.
  Non-selected apps and direct DNS are never touched;
  selected apps resolve through the Split config via
  capture-then-sniff in the private core (Discord TCP/UDP/
  both). Honest limit: if your adapter DNS returns
  NXDOMAIN/no answer for a name, there is no connection to
  rescue; UDP-only keeps TCP direct by design.
- **Update channel**: choose Latest stable or Latest
  pre-release in Update app (remembered; glow respects it).
  Downloaded update ZIP is deleted after successful install.
- **Games compatibility (Riot/Valorant)** checkbox, default
  on beside Microsoft services: Riot platform domains
  bypass System Proxy (VAL 59), exact restore.
- **Delete group** in the group tab right-click menu.
- ~~VPN Microsoft Store/login changes~~ reverted in mod34.
- **Releases**: clean aligned titles; BUG builds are
  pre-releases; frozen thin-shell workflow + `ci/` scripts.

New in mod30:
- **Update app asks how to connect**: "Through Nekoray
  proxy" (the profile connected inside Nekoray) or
  "Direct (no proxy)" (your own internet, no proxy at
  all). The choice covers the check, SHA256SUMS and the
  ZIP download, is remembered for next time (default:
  Through Nekoray proxy), and Cancel does nothing. If no
  profile is connected, Through Nekoray proxy is disabled.
  Downgrade version asks the same way. Split/DNS are
  unchanged from mod25 (stable ground).

New in mod29 (PRE-RELEASE, untested):
- **Split/DNS restored exactly to mod25** (stable ground).
  The mod26 respect-system-DNS and mod28 global-DNS-removal
  changes are reverted; mod27 update glow is kept.
- **mod26, mod27, mod28 marked BUG** in Downgrade picker.
- Every build is a pre-release until tested on Windows and
  promoted to latest by the maintainer.

New in mod28:
- **Split no longer captures DNS globally.** ProxiFyre's DNS
  Proxy mode is global (every process, including Windows'
  central resolver) and there is no per-app DNS mode, so
  while Split ran, EVERY app's DNS resolved through the
  Split config (own AdGuard showed the tunnel exit as client
  for unrelated apps). The global DNS mode is removed
  entirely: generated engine config never contains a dns
  section, the old "Route DNS through tunnel" checkbox is
  gone (old setting migrated off), and conventional DNS
  stays direct on your adapter/system resolver for selected
  and unselected apps alike (AdGuard client = your home IP).
  Only the selected apps' traffic uses the Split config.
  Honest limit: port 53 bypasses per-app rules, so a selected
  app's own DNS also stays direct on your resolver (use your
  own AdGuard / encrypted DNS if that matters); DNS reaching
  Split via the main chain (System Proxy/VPN) still honors
  Respect system DNS.

New in mod27:
- **Update app button glows when an update is available.**
  Nekoray now silently checks GitHub for a newer release
  shortly after startup and every 6 hours (same proxy/TLS
  settings as the manual check; failures are silent, no
  dialog). When a newer version exists, **"Update
  available!"** appears above the Update app button and the
  button gently glows, smoothly fading through soft random
  colours (teal/violet/amber/rose/blue/mint, ~2.6 s per
  colour — no flashing). Clicking it runs the usual Update
  app flow; up to date = no label, no glow. The label space
  is always reserved so the top row never shifts.

New in mod26:
- **Split DNS respects your system DNS.** With "Route DNS
  through tunnel" on, mod16-mod25 forced every DNS query to
  1.1.1.1 (ProxiFyre serverOverride + private-core hijack), so
  a user's own adapter DNS (e.g. AdGuard Home) never saw or
  logged lookups while Split ran, and explicit nslookup servers
  were ignored. New sub-option **"Respect system DNS" (default
  on)**: queries still go through the Split tunnel (no leak),
  but to the DNS server Windows/the app asked — adapter DNS or
  explicit nslookup server — so AdGuard sees/logs them (client
  shown is the tunnel exit). If adapter DNS is a LAN/router
  address (unreachable through the tunnel) or none is detected,
  1.1.1.1 is used automatically and logged. Turn the option off
  for the old always-1.1.1.1 behavior. (mod28 removed that
  global DNS capture entirely — see above.)

New in mod25:
- **Reality configs fixed.** Plain VLESS/Trojan/VMess Reality
  (security=reality, pbk/sid) on tcp/ws/grpc/httpupgrade/xhttp
  was routed to the internal V2Ray 5.3.0 core, which has no
  Reality support at all: it dropped pbk/sid/spx/flow and dialed
  plain TLS, so Reality servers dropped the connection (EOF,
  HTTP Unavailable) while the same configs worked in v2rayN.
  Now every Reality profile runs on the bundled Xray external
  core through the usual mapping, so routing, TUN/VPN, System
  Proxy, Split chain, stats, ping and speed test keep working.
  Reality config/export carries no allowInsecure (authentication
  is pbk/sid/sni/fingerprint), fingerprint defaults to chrome
  and is kept on import for every transport, headerType=none is
  omitted. Note Xray Reality itself only supports RAW (tcp),
  XHTTP and gRPC transports.

New in mod24:
- **Split start fixed (mod23 ⚠ BUG).** mod23 required 65
  consecutive free local ports from a random ephemeral base;
  on Windows that range is fragmented by in-use sockets and
  excluded/reserved port ranges, so Split failed with "could
  not allocate local ports". Now the span is entries+9 (6
  entries = 15 ports), allocation bind-tests a deterministic
  scan below the ephemeral range, avoids the main
  SOCKS/HTTP/core ports, retries, and logs the exact reason
  on failure. Per-entry speed attribution (mod23) is kept.
- **Bottom Split speed always visible** next to Proxy/Direct
  in the status bar, including while Split is off or failed
  (0.00 B/s). It is never removed.
- Downgrade version picker marks mod23 ⚠ BUG.

New in mod23 (⚠ BUG — do not download/test):
- **Split per-app speeds fixed.** In mod22 every per-entry row
  showed 0.00 B/s and all traffic was "unattributed" (total was
  correct): ProxiFyre itself dials the private SOCKS, so the
  private core only ever saw ProxiFyre.exe as the connection
  owner and the per-entry process rules never matched. Now each
  enabled entry gets its own private inbound port and its own
  ProxiFyre rule to that port (exact exe wins over folder for
  overlapping entries like steam.exe / cef / Steam folder), and
  the main-core/VPN chain uses per-entry outbounds to the entry
  ports — so Steam/Discord/etc rows show their real down/up
  speed and total since Split start, child processes included.
  Unattributed is now only DNS-proxy/ping/base-port traffic.

New in mod22:
- **"Don't refresh main connection on Split start/stop"
  option (default OFF; changing it requires restarting
  Nekoray).** Normally starting/stopping Split reloads the
  main connection, dropping existing main connections. With
  this on, a permanent Split chain + private instance are set
  up at program start (private instance runs a direct config
  while Split is off, so chained apps go direct), and Split
  start/stop — and editing apps/config/options while Split
  runs, which now applies automatically — never reloads the
  main connection or the VPN sidecar. Profile switches / VPN
  toggles rebuild the chain from the then-current entries.
  The checkbox is in the Split panel; the panel says when a
  restart is needed to apply a change. Default off = exactly
  the mod18–mod21 behavior.
- **Split speeds, real numbers only.** Each enabled app/folder
  row in the Split panel shows live ↓/↑ speed and Σ total
  since Split start; the panel bottom shows the Split total
  (↓/↑/Σ since start, kept as "last run" after Stop), and the
  main window status bar gains a `Split: …↑ …↓` line while
  Split runs. Counted by the private core itself (per-entry
  duplicate outbounds + process rules, polled ~1/s), nothing
  estimated. Honest limit: traffic the private core cannot
  attribute to an entry — e.g. chained from the main core via
  System Proxy / VPN TUN, where the owning process it sees is
  the main core, plus DNS-hijack traffic — lands in an
  "unattributed" bucket (shown next to the total when
  nonzero). Per-entry numbers are a lower bound per entry;
  the total (entries + unattributed) is the real Split total.
- **Split panel layout:** Start/Stop button at the **top** of
  the panel with a status dot (green running / red stopped)
  and status text beside it, always reachable without
  scrolling; the long explanation moved behind the **?** help
  button (same help as the top bar). Panel fits without
  scrolling on first open; a remembered size still wins.
- All mod18 features retained (Split + System
  Proxy chain, normal exe, proxifyre/ folder + Download
  engine, Install/Uninstall driver, release guard), plus
  mod19 per-entry [TCP]/[UDP], mod20 Downgrade version and
  mod21 VPN-toggle auto-restart.

New in mod21:
- **VPN Mode toggle while a profile is running just works.**
  External-core profiles (Hysteria2, WireGuard/AmneziaWG,
  DNSTT, Slipstream, OpenVPN, SSH, Xray, Naive) no longer
  refuse with "Current server is incompatible with VPN.
  Please stop the server first..." — toggling VPN Mode on or
  off automatically restarts the current profile in the new
  mode (loopback mapping inbound in VPN mode; Hysteria2 port
  hopping and DNSTT DoH/DoT stay direct with the TUN sidecar
  bypassing the external-core process). No config switching
  dance. System Proxy and Split connection state are kept,
  remember-profile/VPN state is saved only on success, and a
  failed restart/sidecar rolls back to the previous mode
  with the profile running again (see the [VPN] log lines).

New in mod20:
- **Downgrade version**: small hyperlink exactly below the
  **Update app** button. Click it to list **all releases** from
  the GitHub repo (version, date, size; current version
  marked, BUG mod10–mod16
  warned in red) and pick any of them — older or newer. The
  chosen ZIP downloads with the same total/downloaded/
  remaining MB + speed/ETA dialog as Update app, SHA-256 is
  verified against the release SHA256SUMS.txt when present,
  then it replaces the current version preserving `config/`
  and `proxifyre/` and relaunches. Picking the current
  version or a BUG version asks for explicit confirmation.
  No network / API errors are reported, nothing is changed.

New in mod19:
- Per-app Split protocol choice: each app/folder row in Split
  connection has **[TCP] [UDP] checkboxes** (both ticked by
  default, next to its enable checkbox). Ticked protocol goes
  through the chosen Split config; unticked is completely
  direct on your own internet, even with System Proxy / VPN
  on. **Both ticked = Full tunnel** (default, unchanged, like
  Netch). **TCP only = Proxy-style** like System Proxy /
  Proxifier (Discord handled through your config, voice
  direct). **UDP only** = voice/game UDP through your config,
  TCP direct. **Neither = direct/excluded** (stays listed,
  nothing captured). Child-process option applies to all.
  DNS stays global: Route DNS through tunnel on (default) =
  all DNS via the Split config whatever the checkboxes say
  (voice/game UDP still follows its checkbox); off = all DNS
  direct, including UDP-only apps' DNS. Existing entries load
  both-ticked; mode stored per entry (disabled keeps mode).
  Applies on next Start if Split is running; restart the app
  for existing connections.
- All mod18 features kept: Split + System
  Proxy chain, normal exe, proxifyre/ folder + Download
  engine, Install/Uninstall driver, release guard.

New in mod18:
- Split connection + System Proxy conflict fixed. Apps that use
  the Windows system proxy themselves (Chrome, Discord) connect
  to the main connection on loopback, where the ProxiFyre driver
  never sees them; mod16/17 then sent them direct in the main
  core, so Discord would not open and Chrome ignored Split.
  Now the main connection chains split apps to the private Split
  instance (highest-precedence process rules -> split-socks
  outbound, both cores + external VPN TUN sidecar), so they
  still exit through the chosen Split config. Wins over app
  Proxy/Direct/Block lists (incl. Discord in Direct), Microsoft
  rules, domain/IP/DNS and custom rules. Start: private instance
  first, then main reloads with the chain; Stop: chain removed
  and main reloaded first, then the engine stops. Split off =
  routing exactly as before. Log: "[Split] Split apps chained
  to Split connection in main connection".
- tools/release_guard.py added: pre-push checks (binary patch
  with flag PNGs, normal-size exe/no embedded payload,
  proxifyre/ folder or CI download-engine warning, ndisrd.sys
  never bundled, no linked .b64 resources). Dead
  res/appmode.qrc + res/appmode/*.b64 removed from the repo.
- All mod17 features kept: normal exe (no embedded payload),
  plain proxifyre/ folder + Download engine, Install/Uninstall
  driver, child/DNS/LAN options, async start, update dialog
  MB/speed, Install update from ZIP.

New in mod17:
- nekoray.exe is a normal GUI exe again: the ProxiFyre engine is
  NOT embedded in it anymore. mod16 embedded the payload
  (base64) and Windows Defender flagged nekoray.exe
  (Trojan:Script/Wacatac.H!ml) — do not download/test mod16.
  The engine ships as a plain proxifyre/ folder beside
  nekoray.exe in the ZIP (official ProxiFyre v2.12.0 files,
  AGPL-3.0 LICENSE + NOTICE included). If the folder is
  missing/incomplete, "Download engine" in Split connection
  downloads the official ProxiFyre ZIP once (~1.8 MB),
  verifies pinned size + SHA-256, and installs it.
- All mod16 features kept: ProxiFyre Split connection
  (user-confirmed working incl. Discord voice), child-process /
  DNS / LAN options, Install/Uninstall driver (official signed
  driver + VC runtime downloaded on install, verified, never
  bundled), conflict avoidance (main System Proxy/VPN excludes
  split apps while Split is active), async start, update dialog
  MB/speed, Install update from ZIP.

New in mod16 — BUG (Defender flags nekoray.exe, do not download/test):
- Split connection engine switched to ProxiFyre (Windows Packet
  Filter NDIS driver, transparent TCP+UDP SOCKS5 per-app, no TUN,
  no injection) — user-confirmed working incl. Discord voice.
  WinDivert/appcore removed from this build (separate WinDivert
  track continues in its own repo)
- Panel options: also route child processes, route DNS through
  tunnel, keep LAN direct; driver status + Install/Uninstall
  driver buttons (official signed driver + VC runtime downloaded
  on install, hash + Authenticode verified, never bundled)
- ProxiFyre payload embedded in nekoray.exe — this is what
  Defender flagged; removed in mod17, see above
- Conflict avoidance: while Split is active, main System Proxy /
  VPN routing automatically excludes enabled split apps/folders
  (direct process rules, restored on stop, log line shown)
- All mod15 features kept: async Split start, update dialog
  MB/speed, Install update from ZIP

New in mod15 — BUG (Split connection broken, do not download/test):
- Split connection start no longer hangs the GUI or system:
  async start/stop state machine (no UI-thread waits, Stop
  during Starting cancels cleanly, panel/dot/status always
  reflect the real state), capture opens only after relay +
  SOCKS + firewall are ready, sampled/async logging, batched
  GUI log lines, faster packet hot path
- FakeDNS fake-IP blackhole fixed (apps got 198.18.x.x answers
  sent direct); real DNS in private instance, MSS/checksum/UDP/
  IPv6 data-plane fixes
- Update app download dialog: total/downloaded/remaining MB,
  speed, %, ETA; verify/extract off the GUI thread
- Program menu "Install update from ZIP...": install any
  Nekoray ZIP (upgrade or downgrade) over the current install,
  config/ preserved, completeness checked first

New in mod14 — BUG (Split connection broken, do not download/test):
- Split connection reflection fix: app->relay packets reinjected
  outbound on loopback (inbound loopback injection never reached
  the relay); firewall inbound rule fallback chain with netsh
  verification and one-line errors
- Status text under Split connection button: "Split connection
  active" / "Splitting not active" / starting

New in mod13 — BUG (Split connection broken, do not download/test):
- Split connection (renamed from App selection) data-plane fix:
  inbound firewall rule for reflected relay packets, DNS
  resolver rewrite to 8.8.8.8 through the tunnel, decisive
  logging, fast RST on SOCKS failure
- Split connection status dot (green/red), "?" help, HTTP ping
  of the selected config inside the panel
- Running processes... picker in Split connection and Routing
  Settings app lists

New in mod12 — BUG (Split connection broken, do not download/test):
- App Mode start fix: WinDivert SOCKET layer opened with
  RECV_ONLY as required (mod11 failed ERROR_INVALID_PARAMETER)
- Stale appcore.exe auto-replaced by pinned embedded build
- appcore --selftest elevated verifies driver handles

New in mod11 — BUG (Split connection broken, do not download/test):
- New groups default to "manually column width" checked (dragged
  column widths remembered per group; existing groups unchanged)
- App Mode engine embedded in nekoray.exe: appcore + WinDivert
  extract automatically (SHA-256 verified) if missing next to
  the exe, so every build/ZIP is complete; Update app aborts
  before replacing anything if the update ZIP lacks nekoray.exe

New in mod10 — BUG (Split connection broken, do not download/test):
- **App selection (App Mode)**: per-app full tunnel like Netch
  Process Mode — only listed apps/folders (TCP, UDP and DNS) go
  through a chosen existing config, alongside System Proxy / VPN
  mode / main connection; no TUN adapter, no route changes
  (WinDivert capture driver, admin approval on Start)

New in mod9:
- Right-click a group tab: **Open subscription link in browser**,
  **Update subscription**, and **Edit group...** for that group
  (selected tab does not change; Open/Update greyed for local
  groups; only http/https links are opened)

New in mod8:
- HTTP (URL) test and download/upload speed test now work for
  WireGuard/AmneziaWG profiles that are **not** connected
  (cold-start handshake warmup + test retries; same treatment for
  DNSTT/Slipstream/OpenVPN)
- **Update app** button in the top bar: checks this repo's latest
  release, downloads with progress + SHA-256 verification, and
  replaces the current install in place, keeping your `config`
  folder, then restarts

## What's added over stock 2.28

**Protocols** (import from clipboard, file, or subscription):
Hysteria2, XHTTP (VLESS/Trojan/VMess, incl. Reality), HTTPUpgrade,
mKCP, VLESS encryption, SSH tunnels, WireGuard, AmneziaWG,
DNSTT, Slipstream, OpenVPN (userspace, no driver/admin needed).
Newly added configs default to allowInsecure ON unless the link
explicitly says `insecure=0`.

**Routing & proxying:**
- Proxifier compatibility: forced sniffing (TLS/HTTP/QUIC/FakeDNS)
  so every profile works through Proxifier, incl. Amnezia configs
- App routing by exe name, exe path, or whole folder (subfolders
  included), with Proxy / Direct / Block lists, per-entry
  enable/disable checkboxes and multi-select remove
- Microsoft Store & Microsoft services routing option under
  System Proxy (loopback exemption + WinHTTP, exact restore)
- Subscription update fully replaces the group in panel order

**Defaults & UI:**
- HTTP listen port on, blacksoft theme, ignore subscription TLS
  errors, V2Ray core, skip TLS cert check, remote DNS `8.8.8.8`,
  DNS routing on, VPN System/MTU 1500, FakeDNS on,
  remember last profile on (fresh installs)
- Per-profile download/upload speed test
- "Update app" self-update button and "Update current
  subscription group" button in the top bar, "+" add-group button
  next to the tabs, double-click a tab for group settings, right-click a tab
  to open its subscription link in the browser / update / edit
- Flag emoji render as real flags in profile names
- Duplicate a config with its domain replaced by the resolved IP,
  plus a domain/IP swap button in the editor
- Settings dialogs resize much smaller with scrolling,
  OK/Cancel pinned, size remembered per dialog

## Source

This repository is the mod9 source tree (text files). Binary
assets (flag/icon PNGs) and the upstream GitHub workflow file are
carried encoded in
[`patches/nekoray-2.28-mod9.patch`](patches/nekoray-2.28-mod9.patch),
which applies to the pristine upstream 2.28 tree and reproduces
this source exactly. Build instructions: [`REBUILD.md`](REBUILD.md).

Based on [MatsuriDayo/nekoray](https://github.com/MatsuriDayo/nekoray)
tag 2.28. Licensed under GPL-3.0 — see [`LICENSE`](LICENSE).
