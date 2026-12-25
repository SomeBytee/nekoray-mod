# Nekoray 2.28-mod7 (Windows x64, portable)

Original **Nekoray 2.28** (2023-05-03), kept as it was, with
mod1–mod6 features plus mod7 UI improvements: app-routing entry
management (checkbox enable/disable + remove), a "+" add-group
button next to the group tabs, double-click a tab for group
settings, and resizable/scrollable settings dialogs. Existing
profiles and saved settings are preserved. Unsigned exe;
SmartScreen may warn.

Extract fresh and copy your `config` folder over. mod7 replaces
only `nekoray.exe` (and this README) — **all cores are
byte-identical to mod6**, so mod7 GUI + mod6 cores is exactly the
shipped combination; do not mix with mod5 or older cores (folder
app rules need the mod6 sing-box core).

## 1. App-routing entry management (Routing Settings)

The three app lists (Proxy / Direct / Block apps) are now proper
selection lists instead of text boxes:

- Every added entry — exe name (`chrome.exe`), exe path
  (`C:\Games\game.exe`) or folder (`D:\Games\`) — is a row with a
  **checkbox**. Checked = rule active. Unchecked = entry stays in
  the list, dimmed, but produces **no rule** in either core.
  Folder rows show a folder icon, exe rows a file icon.
- Select one or many rows (Ctrl/Shift click) and press
  **Remove selected** (or the Delete key) to delete them for good.
- Adding still works three ways: type/paste into the small input
  under a list and press **Add** or Enter (pasting many lines adds
  many entries), **Browse exe...** (multi-select), or
  **Browse folder...**. New entries start checked. Duplicates in
  the same list are skipped with a note under the lists
  (`D:\Games\`, `d:/games` and `folder:D:\Games` count as the same
  entry; re-adding a disabled entry re-enables it).
- Toggling/removing + OK behaves like any other routing change
  (same restart prompt/behavior as before). Precedence and folder
  semantics from mod5/mod6 are unchanged.

Settings format: the same three keys as mod5/mod6
(`app_proxy_process`, `app_direct_process`, `app_block_process`),
one entry per line. A disabled entry is stored as a comment line:

```
chrome.exe
#disabled: firefox.exe
D:\Games\
```

Migration: mod5/mod6 lists load as all-enabled entries. Downgrade:
mod5/mod6 read the same keys, treat `#disabled:` lines as plain
comments (they already skip `#` lines when generating rules), and
keep applying the enabled entries — nothing breaks, disabled
entries just show as inert comment lines in the old text boxes.
Plain comments/blank lines from old lists are dropped on the
first mod7 save (they were never rules).

## 2. "+" button next to the group tabs

A small **+** button sits immediately after the last group tab and
moves with the tabs as groups are added/renamed. If tabs overflow
the window width, it clamps to the right edge so it never scrolls
away. Clicking it opens the same Add Group dialog as
Preferences → Groups → Add (name, Basic/Subscription + URL); the
new group becomes the selected tab. Tooltip: "Add group".

## 3. Double-click a group tab = group settings

Double-clicking a group tab opens that group's settings (name,
subscription URL, archive, column width — the same dialog as
Manage Groups → Edit), for the tab you double-clicked, not just
the selected one. Single click still only selects; tab
drag-reorder and flag-icon tabs are unaffected. After OK, the tab
label/icon and the Update-subscription button state refresh
immediately (e.g. URL added/removed). Cancel changes nothing.

## 4. Resizable, scrollable settings dialogs

Basic Settings, Routing Settings, VPN Settings, Hotkey Settings,
Manage Groups, Edit Group, the profile editor and first-setup are
no longer giant fixed-size dialogs:

- Drag any edge/corner to resize, down to **420×320**. When the
  dialog is smaller than its content, the content area **scrolls**
  (vertical; horizontal only where a wide section truly needs it,
  e.g. the three app-routing columns). **OK/Cancel stay pinned**
  at the bottom, always visible.
- Layout is compact: group boxes hug their content and rows align
  to the top instead of stretching into huge empty areas. Default
  opening size is capped (max 1100×620, and to your screen), so
  dialogs fit a 1366×768 screen fully.
- Resizing larger works too; lists/text areas grow.
- Each dialog **remembers its size** in
  `config/dialog-sizes.ini` next to your other config.
- No settings behavior changed: same fields, same save/load.

---

# Nekoray 2.28-mod6 (Windows x64, portable)

Original **Nekoray 2.28** (2023-05-03), kept as it was, with mod1–mod5
features plus four mod6 changes: a proper theme UI fix, folder
(Netch-style) app routing, a subscription-update crash fix, and
an Update-subscription button fix. Existing profiles and saved settings are
preserved. Unsigned exe; SmartScreen may warn.

Extract fresh and copy your `config` folder over. mod6 replaces
`nekoray.exe`, `nekoray_core.exe` and `nekobox_core.exe` — **do not
mix the mod6 GUI with mod5 cores**: folder rules need the mod6
sing-box core (`process_path_prefix`), and the V2Ray core is rebuilt
with the mod6 version string.

## 1. Theme UI fix (toolbar labels clipped under non-System themes)

Symptom (mod5, real Windows): System theme fine; selecting blacksoft
(or flatgray/lightblue) clipped the top toolbar labels
(Program/Preferences/Server/...) at the button bottom edge again,
despite the mod5 minimum-height fix.

Root cause, measured: the bundled QSS themes set
`.QPushButton,.QToolButton{padding:5px;min-height:15px}`, and Qt's
stylesheet polish writes that QSS `min-height` into each widget,
wiping the minimum height set in code on a **live theme switch**
(measured 67px → 27px switching System → blacksoft, → 0 switching
back). The button then shrinks to its stylesheet size hint, whose
content box is too short for icon + label once Windows font metrics
apply, so the label is cut off.

Fix, all themes (System, flatgray, lightblue, blacksoft, Fusion and
other QStyleFactory styles):

- Corrective QSS appended **after** every theme gives the six
  top-bar buttons a content box that always fits icon + label with
  slack (`padding:4px 8px; min-height:56px` in `res/neko.css`).
- Under the bundled QSS themes only, push buttons / checkboxes /
  tabs / table headers / group boxes get the same kind of slack.
  Theme colors and borders are untouched.
- The main window re-applies font-scaled minimum sizes and forces
  relayout after every style/font change, so live switching in
  Basic Settings → Style relayouts correctly in both directions.
- `ThemeManager` now sets the stylesheet exactly once per apply
  (theme + corrective + neko.css last); previously neko.css was
  appended again on every call.

Verified by Wine/Xvfb screenshots of the main window in System,
flatgray, lightblue, blacksoft and Fusion, a live System → blacksoft
switch through Basic Settings, and Basic/Routing dialogs under
blacksoft: labels fully inside buttons with margin, flags single,
checkboxes/tabs/headers/log clean. Wine fonts differ from Windows,
so sizing uses generous slack beyond measured metrics; final
confirmation is your Windows screenshot.

## 2. Folder rules in app routing (like Netch)

**Routing Settings → "App routing (direct apps by exe or folder)"**:
each Proxy/Direct/Block list now also accepts a **folder**. Anything
launched from that folder, **including subfolders**, matches that
action — e.g. put `D:\Games\` in Proxy apps and every game under it
goes through the proxy, `C:\Program Files\Steam\` in Direct apps,
etc. Each list has **Browse exe...** and **Browse folder...**
buttons.

Entry forms (same three lists as mod5, so mod5 settings load
unchanged; one entry per line, `#` = comment):

- exe name: `chrome.exe`
- exe path: `C:\Games\game.exe`
- folder: `D:\Games\` (trailing slash, what Browse folder writes),
  `folder:D:\Games`, or a path whose last component has no
  extension (`D:\Games`). A folder with a dot in its name
  (`D:\Games.v2`) needs the trailing slash or `folder:` prefix.
  Note: a mod5 exe-path entry **without** an extension is now read
  as a folder.

Matching: case-insensitive, `/` and `\` equivalent, trailing slash
optional, boundary-aware (`D:\Games\` never matches
`D:\Games2\app.exe`). No wildcards (logged and ignored). Relative
paths cannot match a running process and are logged.

Precedence, most specific wins: **exact exe path > longer folder >
shorter folder > exe name**; within the same kind, block > direct >
proxy. So `D:\Games\tool.exe` in Direct beats `D:\Games\` in Proxy,
and `D:\Games\sub\` beats `D:\Games\`. App rules still run before
domain/IP rules, in both cores, for every profile type.

How it works: V2Ray mode emits an attrs prefix expression
(`process_path.startswith("d:\\games\\")`) against the mod5
process lookup; sing-box mode uses a new `process_path_prefix`
route rule in the patched core (also available to DNS rules).
Same honest limits as mod5 app routing: the app must connect
through Nekoray (System Proxy / Proxifier / VPN mode); apps that
ignore system proxy need VPN mode; elevated/SYSTEM apps may not be
identifiable unless Nekoray runs as admin.

Test it: add `D:\Games\` (your folder) to Block apps, start a
profile with System Proxy on, launch a browser/app from that folder
→ it cannot connect; move the folder to Direct → it shows your
direct IP; remove it → normal proxying. A subfolder app must match,
a sibling folder (`D:\Games2\`) must not.

## 3. Crash fix (subscription/config update, c0000005)

From the provided minidump: fault in `Qt5Widgets.dll+0x3f816` =
`QWidget::adjustSize()` called on a **null widget** (read at
address 8), reached from a `QTimer` timeout through a queued
`runOnUiThread` lambda. The lambda was the item-refresh callback in
`ProxyItem`/`GroupItem`, which ended with
`dynamic_cast<QWidget*>(parent())->adjustSize()` — during a
subscription update the item widget can be removed/reparented
before the queued lambda runs, so `parent()` is null (or the widget
itself already deleted; the old `runOnUiThread` timer was not bound
to the widget's lifetime at all). The injected RTSSHooks64.dll /
BvWinFsp.dll in the dump are not implicated: no frame in either.

Fixes:

- `runOnUiThread(callback, context)` now binds the timer connection
  to the context object; if the widget/dialog is destroyed first,
  Qt drops the callback instead of running it on a dangling `this`.
- `parent()` null-guarded in both item widgets.
- Subscription updates are single-flight across all entry points
  (button, manage-groups, clipboard/file): concurrent updates
  previously mutated the profile database from several worker
  threads while the UI read it.
- Update finish callbacks now run on the UI thread (they touch UI
  and chain the next group update; before they ran on the worker).

Stress-tested under Wine: 6 consecutive full-replace updates of a
26-profile flag-name subscription with tab switching between/during
updates — no crash, panel order kept. Real-Windows confirmation
still needed; if it ever crashes again, send the new dump.

## 4. Update subscription button tracks the selected tab

The button's enabled state was only recomputed in
`refresh_status()`, which tab switching never calls (and the
traffic-loop path returns early) — so switching to a subscription
group left it greyed out. It now refreshes on tab switch, group
show/load/edit and startup restore, always based on the
**currently selected tab's group**: enabled whenever that group has
a subscription URL, greyed only when it truly has none. Clicking
updates that same selected-tab group. Verified under Wine with a
subscription + a local group: greyed on Local, enabled immediately
on switching to the subscription tab.


## Tests (mod6)

- `test/mod6_harness.cpp`: 20/20 (folder entry variants, normalized
  generated rules in both cores, precedence order, mod5-entry
  compatibility).
- Core unit tests: sing-box `process_path_prefix` matching
  (inside/subfolder/sibling-prefix/case/slash) and V2Ray Starlark
  `startswith` folder expression — both pass.
- Regression: mod5 44/44, mod4 66/66, mod3 87/87, mod1 84/84.
- Wine/Xvfb screenshots per theme + live switch + dialogs (above).
- Wine stress: 6x full-replace subscription updates (26 flag-name
  profiles) with tab switching; button greyed/enabled per tab.
- Not tested on real Windows: theme rendering with Windows fonts,
  folder matching against real processes. Please confirm both.

---

# Nekoray 2.28-mod5 (Windows x64, portable)

Original **Nekoray 2.28** (2023-05-03), kept as it was, with mod1–mod4
features (Hysteria2, XHTTP, SSH, WireGuard, AmneziaWG, DNSTT,
Slipstream, OpenVPN, allowInsecure-by-default, Proxifier sniffing,
predefined defaults, speed test, flags, domain/IP swap) plus the five
mod5 changes below. Existing profiles and saved settings are preserved,
except subscription update now fully replaces a subscription group
(change 5, as requested). Unsigned exe; SmartScreen may warn.

Extract fresh and copy your `config` folder over. Note mod5 also
replaces `nekoray_core.exe` and `nekobox_core.exe` (small process-routing
patches, change 3) — do not mix mod5 GUI with mod4 cores for app
routing.

## 1. UI fixes

- Top toolbar buttons (Program/Preferences/Server/Ads/Document/Update):
  labels under the icons were clipped at the button bottom edge under
  the blacksoft theme (stylesheet box model left ~3px slack, Windows
  font metrics ate it). Buttons now get an explicit font-scaled minimum
  height; labels fully fit at any theme/DPI.
- Flag names ("Server 🇳🇱 Netherlands") double-rendered: the table
  item's own text was painted under the transparent flag rich-text
  label. Now exactly one rendering, vertically centered; the real name
  is kept for search (Ctrl+F), sort, tooltip and share links. Stored
  names unchanged.

## 2. Real ping reverted completely

The mod4 "real ping" (ICMP/TCP latency shown next to HTTP ping) is
removed entirely — it was slow/hanggy. Test Result is back to HTTP
latency plus speed-test results. TCP Ping / URL Test group actions are
the original core-side tests again, with no per-profile ICMP/DoH step.
Old profiles containing a `real_ping` field load fine; the field is
ignored and dropped on next save.

## 3. App routing (direct apps by exe) — Routing Settings

New **Routing Settings → "App routing (direct apps by exe)"** section
with three lists: **Proxy apps / Direct apps / Block apps**. One exe
name (`chrome.exe`) or full path (`C:\Games\game.exe`) per line,
`#` = comment, "Browse exe..." button per list. Case-insensitive; a
name without extension also matches `name.exe`. No wildcards (neither
core supports them for process matching; such entries are logged and
ignored).

App rules run **before domain/IP rules** (block → direct → proxy), in
both cores, for every profile type including external cores. They are
global settings (shared by V2Ray and sing-box modes, not per routing
preset).

How it works / honest limits:

- The app must connect **through Nekoray**: System Proxy mode,
  Proxifier pointed at Nekoray, or VPN (TUN) mode. In System Proxy
  mode an app that ignores the system proxy and connects directly
  cannot be captured — use VPN mode for those.
- Process identification is by the local socket owner. If another
  local proxy forwards into Nekoray, that proxy's exe is what matches.
  Elevated/SYSTEM processes may not be identifiable unless Nekoray
  runs as admin; unmatched traffic falls through to normal rules.
- Exe-name matching collides for same-named exes; use the full path
  to disambiguate.
- The pinned V2Ray 5.3.0 core had no process routing at all, so
  `nekoray_core.exe` carries a small patch (attrs `process_name` /
  `process_path` resolved from the connection source port; lookup only
  runs when app rules exist). `nekobox_core.exe` (sing-box) already
  supported `process_name`/`process_path`; it is patched for
  case-insensitive matching and Win32 (not NT device) paths. Patches
  are in the source under `patches/`. Exported configs with app rules
  need these patched cores.
- The separate VPN Settings process list (TUN whitelist/bypass) is
  unchanged and independent.

Test it: put `chrome.exe` in Direct apps, everything else proxy
(default outbound proxy), enable System Proxy, start a profile, check
your IP in Chrome (direct) vs another browser (proxy). Then move it to
Block apps and confirm Chrome cannot connect.

## 4. Microsoft Store & services option

New checkbox **"Microsoft Store & services"** directly below
**System Proxy**. It appears when System Proxy is checked, is
**checked by default**, and can be unchecked. The choice is remembered.

Microsoft services ignore the normal (WinINET) system proxy: the Store
app is a UWP AppContainer that cannot connect to 127.0.0.1, and
Windows Update / BITS / Delivery Optimization / Store Install Service
run as SYSTEM using the machine WinHTTP proxy. So while System Proxy
is on and this option is checked, Nekoray applies, in one elevated
script (**administrator/UAC approval is requested when toggling**):

1. Loopback exemption (`CheckNetIsolation LoopbackExempt -a`) for
   installed non-framework `Microsoft.*` packages (Store, purchase,
   App Installer/winget, account broker, Xbox identity, ...).
2. Machine WinHTTP proxy (`netsh winhttp set proxy` + `set advproxy`)
   pointing at Nekoray's HTTP inbound (`127.0.0.1:<httpPort>`),
   bypass only `<local>;localhost;127.0.0.1`.

Plus Microsoft-domain routing rules (Store catalog/purchase/licensing,
Windows Update/Delivery Optimization, activation, Microsoft account,
push, Xbox; ~30 suffixes incl. `mp.microsoft.com`,
`windowsupdate.com`, `delivery.mp.microsoft.com`, `sls.microsoft.com`,
`login.live.com`) are injected into the generated config ahead of user
domain/IP rules whenever the option is on, so a bypass-style preset
cannot send them direct. Toggling the checkbox restarts the running
profile so the rules take effect immediately.

Restore: unchecking the option, turning System Proxy off, exiting, or
logoff/shutdown removes **only the loopback exemptions Nekoray added**
(never a blanket clear) and restores the previous WinHTTP proxy/bypass
exactly (saved in settings, so restore also works after a crash — it
is retried on next start). If UAC is declined, System Proxy keeps
working and the log says exactly what did not apply. If inbound
authentication is enabled, WinHTTP/loopback are skipped with a log
warning (Windows services cannot authenticate).

Honest limits: this needs real-Windows confirmation (Store install,
Windows Update download). Delivery Optimization peer-to-peer traffic
bypasses any proxy by design; some Microsoft traffic ignores proxy
settings entirely — VPN/TUN mode is the only capture-everything mode.
Loopback exemption lets those Microsoft apps reach all localhost
listeners, not just Nekoray's port. Services may need a restart (or
reboot) to pick up WinHTTP changes; Nekoray does not restart services.
Scripts and log are written next to the config as
`ms-services-apply.bat` / `ms-services-restore.bat` / `ms-services.log`
for inspection.

Test it: enable System Proxy (approve UAC), open Microsoft Store,
search and install a free app; run Windows Update check/download.
Then uncheck the option (approve UAC) and confirm
`netsh winhttp show proxy` in CMD is back to your previous value
(usually "Direct access").

## 5. Subscription update = full replace in panel order

Updating a subscription group (button, menu, group dialog, auto-update
— all paths) now **completely removes every config in the group and
lists them again in the exact order the panel returns, even if
unchanged**. Duplicates in the panel stay as listed. No more
"Change of Khodam: Nothing" merge that kept old order.

- Group settings (URL, name, column widths, archive) are preserved.
- If the running profile was in the group, it is stopped, rematched to
  its fresh copy (exact config match, tolerant of rename and
  domain/IP swap), and restarted; System Proxy/VPN mode stay as they
  were. If it vanished from the panel, it stays stopped and the log
  says so. The remembered last profile is rematched the same way.
- Chain profiles referencing replaced profiles are remapped by
  identity.
- Fresh entries have no latency/traffic/speed results (complete
  removal, as requested).
- Safety: if the panel response contains no valid profiles, nothing
  is deleted and the log says the existing profiles were kept.
- Manual (non-subscription) groups are untouched. The old
  "Clear servers before updating" setting no longer gates anything.

Log example: `Change of Khodam: removed 15 old profile(s), added 15
profile(s) in panel order.`

## Tests

- mod5 harness 44/44: app/MS generated-config rules in both cores
  (order, inbound constraint, wildcard drop, MS DNS), Microsoft
  script building + WinHTTP/loopback parsing, subscription
  full-replace against a local panel (order incl. duplicate, unchanged
  re-list with fresh ids, running rematch/restart, group settings
  preserved, empty response keeps profiles), old `real_ping` profile
  compatibility.
- Regression: mod4 harness 66/66 (72 minus 6 removed real-ping
  checks), mod3 87/87, mod1 84/84.
- Core patches: Linux end-to-end with the patched V2Ray core (attrs
  process rules evaluate, graceful no-match), sing-box case-insensitive
  matching harness, Windows cores cross-compiled; actual Windows
  process lookup needs your machine.
- GUI launched under Wine/Xvfb with blacksoft + a flag profile:
  toolbar labels fully inside buttons, single flag rendering, HTTP-only
  test result. (Wine prefix fonts are garbled; layout/flag verified,
  text rendering needs real Windows.)
- Not tested here: real Windows, Proxifier, Microsoft Store/WinHTTP/
  loopback behavior, Windows process lookup. Please confirm those.

---

# Nekoray 2.28-mod4 (Windows x64, portable)

This is the original **Nekoray 2.28** (2023-05-03), kept as it was, with
mod1–mod3 protocol support (Hysteria2, XHTTP, SSH, WireGuard, AmneziaWG,
DNSTT, Slipstream, OpenVPN, allowInsecure-by-default) plus the eight mod4
features below. The GUI, routing, TUN, DNS, profile database and both
original cores are unchanged except for these specific features.
Existing profiles and saved settings are **not** overwritten.

## 1. Proxifier compatibility (sniffing always on)

New toggle **Routing Settings → "Proxifier compatibility (force
sniffing)"**, ON by default.

When it is on, every local inbound Nekoray generates — SOCKS, HTTP and
TUN, in both the V2Ray and sing-box cores — gets sniffing with
**destination override** for TLS, HTTP, QUIC and FakeDNS
(v2ray: `destOverride: ["fakedns","http","tls","quic"]`,
`routeOnly: false`; sing-box: `sniff: true`,
`sniff_override_destination: true`). This applies to **every profile
type**, including external-core profiles (AmneziaWG, WireGuard, Hysteria2,
SSH, OpenVPN, DNSTT, Slipstream, Xray): traffic from Proxifier enters the
main core's SOCKS/HTTP inbound, the sniffed SNI/Host/FakeDNS domain
replaces the IP destination, and only then is it routed to the external
core, which receives and resolves the domain.

This fixes the Amnezia case: before, if sniffing was off (or
routing-only), Proxifier's resolved-IP connections reached the external
core as bare IPs and failed or bypassed domain routing.

Notes:

- Point Proxifier at Nekoray's SOCKS port (default 2080) or HTTP port
  (default 2081). SOCKS5 with "Resolve hostnames through proxy" is best;
  if Proxifier resolves locally and sends IPs, sniffing recovers the
  domain from TLS SNI / HTTP Host / QUIC / FakeDNS where present.
- Plain TCP to a bare IP with no SNI/Host cannot be sniffed — nothing
  can recover a domain that is not in the traffic.
- If you turn the toggle OFF and set sniffing to DISABLE, Nekoray
  respects that and logs a clear warning that Proxifier may fail.
- sing-box mode now also serves the HTTP inbound port (before it was
  silently ignored in sing-box mode), with sniffing.
- FakeDNS: the bundled old sing-box has no fakeip DNS server, so in
  sing-box mode FakeDNS itself does nothing; sniffing destination
  override still works. The default V2Ray core has full FakeDNS.
- Proxifier itself was not tested here (no Windows/Proxifier in the
  build environment). Generated configs were verified in the harness,
  and a loopback test (SOCKS connect to a FakeDNS-range IP + HTTP Host
  header through a sniffing inbound reaching a local target by domain)
  passed with the bundled Xray-family core.

## 2. Predefined defaults (fresh installs)

A **fresh config folder** now starts with:

| Setting | Default |
|---|---|
| Core (first-setup dialog) | **V2Ray** (pre-selected, Enter confirms) |
| Theme | **blacksoft** |
| HTTP listen port | **enabled, 2081** (SOCKS 2080) |
| Ignore TLS errors on subscription update | **ON** |
| Skip TLS certificate authentication (allowInsecure) | **ON** |
| Remote DNS | **8.8.8.8** (exactly this, shown in Routing Settings) |
| DNS routing | **ON** |
| VPN implementation | **System** |
| VPN MTU | **1500** |
| FakeDNS | **ON** |
| Sniffing mode | **For destination** (+ Proxifier compatibility ON) |
| Remember last profile | **ON** |

Remote DNS `8.8.8.8` is plain UDP DNS; both cores accept it as-is in
their generated DNS config (verified in the harness). If you want DoH
instead, type e.g. `https://8.8.8.8/dns-query` in Routing Settings.

**Copying your old config folder keeps your old settings** — defaults
only apply to a fresh folder, nothing saved is silently overwritten.
To get the new defaults: start once from a fresh folder (rename the old
`config` folder), or set the values above manually in Basic / Routing /
VPN settings. One exception: "Proxifier compatibility" is a new setting,
so it defaults ON even with an old config folder.

## 3. Remember last profile

ON by default (Program menu → "Remember last proxy"). On startup the
last started profile is restarted, including external-core profiles, and
System Proxy / VPN mode are restored if they were on. Manually stopping
the profile before closing clears the remembered profile.

## 4. Per-profile download/upload speed test

Right-click a profile → **Current Select → "Speed test: download" /
"Speed test: upload" / "Speed test: download + upload"**.

- Works for every profile type, including external cores.
- Measures real throughput through the profile against Cloudflare's
  speed endpoint (`speed.cloudflare.com/__down` 10 MB,
  `__up` 5 MB), 30 s timeout per direction, progress dialog with
  Cancel, progress and result in the log.
- If the profile is not the running one, it is started temporarily and
  your previous running profile/state is restored afterwards. Note this
  briefly switches your live connection (system proxy/VPN included).
- Result is saved on the profile and shown in the Test Result column,
  e.g. `↓ 85.2 Mbps ↑ 40.1 Mbps`; hover shows the test date/time.
  Testing one direction keeps the other direction's previous result.
- The endpoint is a public Cloudflare service; if it is blocked on your
  network the test fails cleanly in the log and old results stay.

## 5. Update subscription button

New **"Update subscription"** button in the top bar, next to the VPN
Mode / System Proxy checkboxes. It updates the current group's
subscription (same path as the menu entry), with progress/result in the
log. It is greyed out when the current group has no subscription URL.

## 6. Flag emoji rendering

Profile names like "🇳🇱 Netherlands" now show a real flag image in the
profile list (and group tabs / chain editor), instead of letters —
Windows' emoji font has no flag glyphs. 252 flag PNGs (Twemoji,
CC-BY 4.0, see `res/flags/LICENSE.txt` in the source) are embedded in
the exe. Stored names, search, sorting and share links are unchanged;
unknown codes are left as text.

## 7. Real ping next to HTTP ping

The TCP-ping and URL-test actions now also measure **real ping** to the
server itself: ICMP echo on Windows (`IcmpSendEcho`), falling back to
TCP-connect timing to server:port when ICMP is blocked/unavailable.
The Test Result column shows e.g. `HTTP 123 ms · Ping 45 ms`.
Failure shows `Ping -`, never 0. For UDP-only protocols (WireGuard,
Hysteria, DNSTT resolver, …) this still measures path latency to the
host. Some servers/firewalls drop ICMP and the TCP fallback port may be
closed for UDP services — then it honestly shows `-`.

## 8. Duplicate with IP + domain/IP swap

- Right-click a profile → **Current Select → "Duplicate with IP
  address"**: copies the profile, resolves its server domain, and puts
  the IP in the copy. The original domain and all resolved IPs are
  stored in the copy. TLS/Reality/Hysteria SNI and WS/HTTP/XHTTP host
  headers are set to the original domain if they were empty, so the IP
  copy still connects. OpenVPN `remote` is rewritten too (with
  `verify-x509-name` kept). DNSTT/Slipstream are skipped with a log
  message — their tunnel domain is the DNS delegation and must stay a
  domain. Chain/custom profiles are skipped the same way.
- In any profile editor there is now a **"Swap: Domain / IP 1/3"**
  button next to the Address field. Clicking cycles
  domain → IP1 → IP2 → … → domain, like changing plates. First click
  resolves and caches the IPs in the profile (persisted in its JSON;
  old profiles without these fields load fine). Click OK to save.
- Resolution is **DoH first** (8.8.8.8, dns.google, Cloudflare, 1.1.1.1;
  A + AAAA), with system DNS only as fallback, because system DNS may
  lie in censored networks. The log says which resolver answered.
  Async with timeouts — the UI does not freeze.
- The existing "Resolve domain to IP" menu action now uses the same
  DoH-first resolver, remembers domain+IPs for swap-back, and works for
  Hysteria2/SSH/Naive too.
- Subscription refresh can overwrite edited/duplicated profiles in a
  subscription group — that is the existing behavior for all edits.
  Duplicate into a manual group if you want it to survive updates.

## Tests / honest limits

- mod4 harness: 72/72 checks (defaults, sniffing in generated
  v2ray/sing-box configs for internal + external AWG profiles, HTTP/TUN
  inbounds, FakeDNS on/off, flag conversion incl. invalid codes and HTML
  escaping, DoH parsing, swap state machine + SNI preservation + JSON
  roundtrip, speed math, real-ping TCP fallback).
- Regression: mod3 harness 87/87, mod1 harness 84/84.
- GUI cross-compiled (Qt 5.15.2 MinGW) and launched under Wine; it
  stayed running and showed the first-setup dialog with V2Ray
  pre-selected. **Not tested on real Windows or with real Proxifier.**
- Speed endpoint and ICMP behavior depend on your network/server;
  see notes in sections 4 and 7.

---

# Nekoray 2.28-mod3 (Windows x64, portable)

This is the original **Nekoray 2.28** (2023-05-03), kept exactly as it was,
with only new protocol support added. Nothing was redesigned.

mod3 adds **WireGuard, AmneziaWG, DNSTT, Slipstream and OpenVPN**, import
from clipboard / files / subscriptions for everything, and
**allowInsecure enabled by default** on every configuration being added.
mod1 (Hysteria2, XHTTP, SSH) and the mod2 subscription-TLS fix are included
unchanged.

## What stayed unchanged

- Same GUI, same routing, same TUN mode, same DNS, same profile database.
- Same two original cores: `nekoray_core.exe` (v2ray) and
  `nekobox_core.exe` (sing-box). They were **not** upgraded or replaced.
- All old profiles and old links work exactly as before. Your old config
  folder can be used as-is; new profile types are only added.

## allowInsecure is ON by default now

Every configuration you **add** — new profile, clipboard, file or
subscription import — gets allow-insecure **enabled** by default, for all
protocol types that have such an option (VLESS/Trojan/VMess TLS, Hysteria
v1/v2, Naive, SSH host-key, OpenVPN, Slipstream cert). If an imported
link/config explicitly says `insecure=0` / `allowInsecure=false`, that is
respected. Profiles you already saved keep their stored value; nothing old
is silently flipped. To turn it off for one profile, open the profile
editor and uncheck "Allow insecure".

The global Basic Settings option "Skip TLS certificate authentication by
default (allowInsecure)" now also applies to the external cores
(Hysteria2, Xray, SSH, Naive, OpenVPN, Slipstream), not only to the
internal cores — before, it tended to not work for those.

Xray note: new Xray (v26.2+) removed the `allowInsecure` option entirely.
So a TLS profile with allow-insecure on and no certificate pin now runs on
the bundled **legacy Xray v26.1.23** (`xray-legacy.exe`, the newest Xray
that still supports allowInsecure, with XHTTP/Reality/VLESS-encryption).
That makes self-signed XHTTP/TLS servers actually connect, which is what
allowInsecure is for. All other Xray profiles stay on the current
`xray.exe` v26.12.22. Trade-off: the legacy core is older; it is only used
for profiles where you asked for insecure TLS anyway. If you put a `pcs=`
certificate pin in the link, the current Xray is used instead.

## How to import (all protocols)

- **Clipboard:** copy a link *or a whole config text* (WireGuard/AmneziaWG
  `.conf`, `.ovpn`, JSON, Clash YAML) and use "Add profile from clipboard".
- **Files:** new menu entry **Server → Add profile(s) from file**
  (multi-select). Format is detected by content, not only extension:
  `.conf`, `.ovpn`, `.json`, `.yaml`, `.yml`, `.txt`, base64 text.
  The profile name comes from the file name if the config has none.
  For `.ovpn` files, referenced `ca`/`cert`/`key`/`tls-auth`/`tls-crypt`
  files next to the config are inlined automatically.
- **Subscriptions:** subscription bodies (raw or base64) now also
  understand the new link types below, pasted `.conf`/`.ovpn` config
  blocks, sing-box JSON WireGuard outbounds, and Clash/Mihomo YAML
  `wireguard` (incl. `amnezia-wg-option`), `dnstt`, `slipstream` and
  `openvpn` entries.
- **Manual:** the new-profile list now also has `wireguard`, `amneziawg`,
  `dnstt`, `slipstream`, `openvpn`, each with a normal editor dialog.

## New protocols in mod3

All of them run through Nekoray's existing "external core" mechanism, so
routing, TUN mode, system proxy and chains keep working. The extra cores
are bundled next to `nekoray.exe` and found automatically (Basic Settings
→ Extra Core can still override their paths; empty = bundled).

### 1. WireGuard

- New profile type **WireGuard**, bundled core `wgcore.exe` written for
  this mod (userspace WireGuard via amneziawg-go netstack — **no admin,
  no TUN driver**; SOCKS5 TCP+UDP inside the tunnel, DNS from the config
  resolved inside the tunnel).
- Import: `.conf` file/clipboard text, `wireguard://` / `wg://` links
  (query style, Throne style, Shadowrocket style, and base64-of-conf),
  Clash YAML, sing-box JSON.
- Example link:
  `wireguard://<privateKey>@wg.example.com:51820?publickey=<peerPublicKey>&address=10.0.0.2/32&dns=1.1.1.1#MyWG`
- Fields: private/peer/preshared keys, address (v4+v6), DNS, allowed IPs,
  MTU, persistent keepalive (0 = 25 s default, good behind NAT), reserved
  bytes (WARP).

### 2. AmneziaWG

- New profile type **AmneziaWG**, same `wgcore.exe` (it is an
  AmneziaWG engine; plain WireGuard is the same engine without the
  obfuscation parameters). Userspace, no admin/driver.
- Supports AWG 1.0/1.5/2.0 (`Jc/Jmin/Jmax/S1/S2/S3/S4/H1-H4` incl. ranges,
  `I1-I5`) and 3.x (`HeaderProtectionKey`, `ContentPaddingAddition`,
  `RandomTrailers`, `DisableCookies`, rekey timers).
- Import: `.conf` with AWG parameters, `amneziawg://` / `awg://` links,
  Amnezia app `vpn://` links, Clash YAML with `amnezia-wg-option`.
  Any AWG parameter in a config/link makes it an AmneziaWG profile
  automatically.

### 3. DNSTT

- New profile type **DNSTT**, bundled `dnstt-client.exe` built from the
  official DNSTT source (v1.20260501.0, CC0).
- Fields: tunnel domain, server public key (64 hex), resolver
  (UDP DNS / DoH URL / DoT), optional SOCKS backend username/password.
- Example links (both styles work):
  - `dnstt://<pubkey-hex>@t.example.com:53?dns=8.8.8.8#MyDNSTT`
  - `dnstt://t.example.com?pubkey=<pubkey-hex>&resolver=8.8.8.8:53&type=udp#MyDNSTT`
  - `dnst://t.example.com/dnstt/socks?pubkey=<pubkey-hex>&dns=8.8.8.8#MyDNSTT`
- Important: DNSTT is a plain TCP forwarder through DNS. The **server
  side must forward to a SOCKS server** (that is the standard DNSTT
  deployment, e.g. dnstt-server upstream = a SOCKS proxy on the server).
  TCP only, no UDP. One resolver per profile (upstream limit) — duplicate
  the profile to try another resolver. DoH/DoT resolvers connect directly
  (they need the real resolver name for TLS), so those profiles work as
  the main profile, not inside a chain.

### 4. Slipstream

- New profile type **Slipstream**, bundled `slipstream-client.exe`
  (slipstream-rust client; see provenance note below).
- Fields: tunnel domain, resolver(s), authoritative mode, congestion
  control (`bbr`/`dcubic`), keep-alive, optional server cert pin
  (empty = self-signed accepted, i.e. allow-insecure), optional SOCKS
  backend username/password.
- Example links:
  - `slipstream://s.example.com:53?dns=8.8.8.8,1.1.1.1#MySlip`
  - `dnst://s.example.com/slipstream/socks?dns=8.8.8.8#MySlip`
- Same server-side note as DNSTT: the Slipstream server must forward to
  a SOCKS server. TCP only. When the profile runs through Nekoray's
  routing/chain, the first resolver is used (extra resolvers would bypass
  routing).

### 5. OpenVPN

- New profile type **OpenVPN** with a raw `.ovpn` config editor plus
  username/password fields. Bundled core `ovpncore.exe` is the official
  sing-box 1.14.11 with its `openvpn-client` endpoint, renamed.
- This is a **userspace** OpenVPN client: **no admin rights, no driver,
  no route/DNS changes on Windows**, and it coexists with Nekoray's TUN
  mode and system proxy. (The official `openvpn.exe` cannot do this: it
  needs an installed driver + admin, and would fight Nekoray's routing.)
- Import: `.ovpn` file (inline `<ca>/<cert>/<key>/<tls-auth>/<tls-crypt>`
  blocks and referenced files), pasted `.ovpn` text, subscription config
  blocks, `openvpn://<base64 config>#name` links.
- Supported config options include multiple `remote`s, `proto udp/tcp`,
  `auth-user-pass` (inline or the editor fields), `cipher`,
  `data-ciphers`, `auth`, `compress`/`comp-lzo`, `tls-auth`/`tls-crypt`/
  `tls-crypt-v2` + `key-direction`, `verify-x509-name`,
  `remote-cert-tls/eku`, `reneg-sec`, `ping`, `mssfix`, `fragment`,
  static-key (`secret`) mode. Pushed DNS resolvers are used for name
  resolution inside the tunnel. Scripts (`up`/`down`/`plugin`) are never
  executed. `dev tap` is rejected with a clear error (only `dev tun`).
- allow-insecure (default on) relaxes the server-certificate purpose/name
  and legacy-crypto checks; the CA from your config still pins the server.

### From mod1 (unchanged)

- **Hysteria2** (`hy2://` links, obfs, port hopping — port-hopping
  profiles work as main profile, not inside a chain), **XHTTP** /
  HTTPUpgrade / mKCP / VLESS encryption via bundled Xray, **SSH** tunnel
  (`ssh://` links, password/key auth, host-key pinning; TCP only).
  TUIC v5 / AnyTLS are still not added.

## Bundled files and versions (new/changed in mod3)

| File | What | Version / source |
|---|---|---|
| `nekoray.exe` | GUI, modified 2.28 | 2.28-mod3, tag 2.28 (commit `0b10200`) + included patch; MinGW-w64 GCC 13 + Qt 5.15.2 |
| `wgcore.exe` | WireGuard/AmneziaWG SOCKS core | new, written for this mod (source in `go/cmd/wgcore/`), Go 1.25, engine `github.com/amnezia-vpn/amneziawg-go/v3` v3.1.20261221 (MIT) |
| `dnstt-client.exe` | DNSTT client | built from official source `bamsoftware.com/git/dnstt.git` tag **v1.20260501.0** (CC0), Go 1.23.4, static |
| `slipstream-client.exe` | Slipstream client | slipstream-rust client, prebuilt Windows amd64 from the `AliRezaBeigy/slipstream-rust-deploy` release `42e3e75` (Apache-2.0 upstream `Mygod/slipstream-rust`; upstream Windows build is MSVC-only and the repo is archived, so no official Windows binary exists). Imports only Windows system DLLs + `vcruntime140.dll` (bundled). You can replace it via Basic Settings → Extra Core |
| `ovpncore.exe` | OpenVPN client core | official **sing-box v1.14.11** Windows amd64 release (GPL-3.0), renamed; release ZIP SHA-256 `8cccfc8e6c8f1fe5c52095f62140b86c0b507a94b94010db4281b7dec7c27405`. Only the exe is bundled (its `libcronet.dll` is only for NaiveProxy, not needed here) |
| `xray-legacy.exe` | legacy Xray for allowInsecure TLS | official **Xray-core v26.1.23** Windows 64 release (MPL-2.0); ZIP SHA-256 `4a5e110939e2ab80f82c5605e92f16b7dc0f62b8e703f8635f81695bcdb9aa26` |

Everything else (original cores, Hysteria2 v2.14.1, Xray v26.12.22,
sshcore, Qt/OpenSSL DLLs, geo data) is exactly as in mod2.

## SHA-256 (new/changed files)

```
a5cc7a43dd5997055b6551921db0ae3ae7bc6bef99385714937ab95f900ea540  nekoray.exe
47aaa3073c53ba213401ff53e444683901eba706b014a903e8f16891be70402c  wgcore.exe
57393d4b9101961a0f3da6d7f59b01569adf68be61c172ae2f89465ffc9e02fd  dnstt-client.exe
63988d9566ad3d7ceead07a5b75bbc9e62ed71a15056afeca9650e432330dbea  slipstream-client.exe
221a7ecb4e3caa723f77976ed4e085d625f54d776d1425492aeef4a90cb814d6  ovpncore.exe
ad8b3c1d3b71620497d6cb7f2603272bad97f2d38bd9ace381b6c4ddbe098416  xray-legacy.exe
```

ZIP hashes are in `SHA256SUMS.txt` next to this README in the dist folder.

## Testing status (honest)

Done on Linux/Wine, 2026-12-25:

- GUI compiles for Windows x64; all bundled Windows cores launch under
  Wine (`--help`/`version`).
- Headless harness with the real GUI parsing/config code: **87/87 mod3
  checks** (WG/AWG conf + links + Clash + sing-box JSON + Amnezia
  `vpn://`, DNSTT/Slipstream wild link formats, OpenVPN config + generated
  sing-box config, subscription bodies raw/base64, allowInsecure
  default-on and explicit-off, legacy-Xray selection) and **84/84 mod1
  regression checks**.
- WireGuard/AmneziaWG: wgcore unit tests pass — two netstack endpoints,
  SOCKS5 CONNECT to HTTP by IPv4, by domain (DNS inside tunnel) and by
  IPv6, for plain WG, AWG 2.0 and AWG 3.1 parameters. Note: this build
  sandbox blocks UDP sockets, so the test uses in-process channel binds
  instead of real UDP; the real-UDP path is the same code but needs your
  Windows test.
- OpenVPN: end-to-end loopback over TCP — sing-box OpenVPN server +
  client config in exactly the shape Nekoray generates, real HTTP through
  the SOCKS port. Generated config also passes `sing-box check`.
- XHTTP self-signed: local Xray VLESS+XHTTP+TLS server with a self-signed
  certificate, client config generated by the GUI (allow-insecure on →
  legacy Xray), real HTTP through SOCKS succeeded.
- DNSTT/Slipstream: clients built/downloaded and launch; loopback
  end-to-end could not run in this sandbox because UDP sending is blocked
  here. Their local listen/forward behaviour is upstream-standard, but
  please treat the first real-server test as yours to confirm.
- mod2 was confirmed "working great" by the user on Windows. mod3 itself
  has not yet run on a real Windows PC. The EXEs are unsigned;
  SmartScreen may warn. If something fails, the log tab shows the
  external core's own error — send that text (hide keys/passwords).

## Source and rebuild

Next to this README in the dist folder:

- `nekoray-2.28-mod3.patch` — complete diff against tag 2.28.
- `nekoray-2.28-mod3-source.zip` — full modified source tree.
- `REBUILD.md` — exact toolchains and commands.
