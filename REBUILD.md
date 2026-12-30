# Rebuild instructions — Nekoray 2.28-mod7 (mod1 + §8 + §9 + §10 + §11 + §12 + §13)

Everything below is exactly what was used on 2026-12-25 on Ubuntu 24.04
(x86-64, cross-compiling for Windows x64). The same source also builds
with the upstream MSVC/Qt flow on Windows; only the cross-compile
specifics are listed here.

## 1. Source

```bash
git clone https://github.com/MatsuriDayo/nekoray.git
cd nekoray
git checkout 2.28            # commit 0b10200
git submodule update --init  # 3rdparty/QHotkey, 3rdparty/qjs
git apply ../nekoray-2.28-mod7.patch
```

(Or just unzip `nekoray-2.28-mod7-source.zip`, which is the same tree
with the patch already applied, submodules included.)

## 2. Original Go cores (unchanged code)

Toolchain: Go **1.20.14** (the version era of 2.28; `go.mod` says 1.20).

Sibling repos are pinned by `libs/get_source.sh`. Note: two upstream
repos have moved since 2023, so fetch the pinned commits by SHA:

```bash
# in the parent folder of nekoray/
git clone --no-checkout https://github.com/MatsuriDayo/sing-box-extra.git
git -C sing-box-extra checkout ae31f9f1f745c88fc9430ad5903116536e88bab4
for spec in \
  "sing-box  https://github.com/MatsuriDayo/sing-box.git  6a21c618413c25c026953ce754c0ddfb1187c426" \
  "sing-dns  https://github.com/SagerNet/sing-dns.git     63790a1843f8255ef4eae2e35e072c37ba8b72d1" \
  "libneko   https://github.com/MatsuriDayo/libneko.git   9d7e3f3a79d170452e08c2ca926dcd8c4f9ff061" \
  "v2ray-core https://github.com/MatsuriDayo/v2ray-core.git 8134d3cc23aa6b8e2a056887addf22d7d22bd969"
do
  set -- $spec
  git clone --no-checkout "$2" "$1"
  git -C "$1" checkout "$3" || { git -C "$1" fetch origin "$3" && git -C "$1" checkout "$3"; }
done
```

(MatsuriDayo/sing-dns no longer exists; the pinned commit is fetchable
from SagerNet/sing-dns. The sing-box pinned commit also needs the
fetch-by-SHA fallback.)

Then:

```bash
cd nekoray
export PATH=/path/to/go1.20/bin:$PATH
GOOS=windows GOARCH=amd64 bash libs/build_go.sh
# -> deployment/windows64/{nekoray_core.exe,nekobox_core.exe,updater.exe}
```

## 3. sshcore (new)

Toolchain: Go **1.23.4**. Only dependency: `golang.org/x/crypto v0.31.0`.

```bash
cd nekoray/go/cmd/sshcore
go test ./...    # end-to-end SSH/SOCKS tests
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -ldflags "-s -w" -o sshcore.exe .
```

## 4. GUI (Qt5, MinGW cross-compile)

Toolchains used:

- `mingw-w64` from Ubuntu 24.04: GCC **13.0.0**, posix thread model
  (`x86_64-w64-mingw32-g++-posix`)
- Host Qt tools 5.15.13 (`qtbase5-dev`, `qttools5-dev-tools`) for
  moc/uic/rcc/lrelease — the repo's `NKR_CROSS=1` mode points CMake at
  `/usr/bin/{moc,uic,rcc,lrelease,lupdate}`
- Target Qt **5.15.2 MinGW 8.1 x64** official archives from
  `download.qt.io/online/qtsdkrepository/windows_x86/desktop/qt5_5152/`
  (`qt.qt5.5152.win64_mingw81` qtbase/qtsvg/qttools/qtimageformats),
  extracted to `toolchain/qt/5.15.2/mingw81_64`
- Ninja, CMake

C++ deps (versions from `libs/build_deps_all.sh`), built static for
MinGW into one prefix `deps-built/`:

- zxing-cpp **2.0.0**, yaml-cpp **0.7.0**, protobuf **21.4**
  (branch `v21.4` of protocolbuffers/protobuf)
- protobuf needs a host `protoc` of the same version for code
  generation: build `protoc` natively first, build the MinGW static
  libprotobuf, install, then replace the installed
  `deps-built/bin/protoc.exe` **and** `protoc.exe-3.21.4.0` with a
  small shell wrapper that execs the host protoc (the imported
  `protobuf::protoc` target points at the versioned name).

Toolchain file (`mingw-toolchain.cmake`):

```cmake
set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86_64)
set(CMAKE_C_COMPILER x86_64-w64-mingw32-gcc-posix)
set(CMAKE_CXX_COMPILER x86_64-w64-mingw32-g++-posix)
set(CMAKE_RC_COMPILER x86_64-w64-mingw32-windres)
set(CMAKE_FIND_ROOT_PATH /usr/x86_64-w64-mingw32
    $ENV{HOME}/workspace/nekoray-mod/toolchain/qt/5.15.2/mingw81_64
    $ENV{HOME}/workspace/nekoray-mod/deps-built)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
```

Configure + build:

```bash
cmake -S nekoray -B build-gui -GNinja \
  -DCMAKE_TOOLCHAIN_FILE=$PWD/toolchain/mingw-toolchain.cmake \
  -DCMAKE_BUILD_TYPE=Release \
  -DNKR_CROSS=1 \
  -DNKR_LIBS=$PWD/deps-built \
  -DCMAKE_PREFIX_PATH="$PWD/toolchain/qt/5.15.2/mingw81_64;$PWD/deps-built"
cmake --build build-gui -j2
x86_64-w64-mingw32-strip build-gui/nekoray.exe   # optional, as shipped
```

## 5. Extra cores (official releases, hash-verified)

- Hysteria **v2.14.1**: `hysteria-windows-amd64.exe` from
  HyNetworks/hysteria (formerly apernet/hysteria) release `app/v2.14.1`,
  verified against the release `hashes.txt`, renamed to `hysteria2.exe`.
  SHA-256 `e7548e893a8af8e50126595795641201433ba820907ba63e8fd931899b39b84a`.
- Xray-core **v26.12.22**: `xray.exe` from `Xray-windows-64.zip`
  (XTLS/Xray-core), ZIP verified against the official `.dgst`.
  `xray.exe` SHA-256 `ae822a90c80378365c4656b6606b3f226d36aa7cd4c1255c37fb8f031fcab3eb`.

## 6. Bundle

Portable folder `nekoray/` containing:

- `nekoray.exe` (step 4), `nekoray_core.exe`, `nekobox_core.exe`,
  `updater.exe` (step 2), `sshcore.exe` (step 3),
  `hysteria2.exe`, `xray.exe` (step 5)
- `geoip.dat`, `geosite.dat`, `geoip.db`, `geosite.db`, `nekoray.png`,
  `nekobox.png`, `qtbase_zh_CN.qm` — unchanged from the official
  Nekoray 2.28 Windows ZIP
  (`nekoray-2.28-2023-05-03-windows64.zip`,
  SHA-256 `5550ac7aa864bd1b650746abad9a4d61829c6626119fa1ddb3fc0ab49f8b8864`)
- Qt 5.15.2 MinGW DLLs: `Qt5Core/Gui/Widgets/Network/Svg.dll`,
  `libEGL.dll`, `libGLESv2.dll`
- MinGW GCC 13 runtime: `libgcc_s_seh-1.dll`, `libstdc++-6.dll`,
  `libwinpthread-1.dll`
- Qt plugins: `platforms/qwindows.dll`, `styles/qwindowsvistastyle.dll`,
  `imageformats/{qgif,qico,qjpeg,qsvg,qwebp}.dll`,
  `iconengines/qsvgicon.dll`, `bearer/qgenericbearer.dll`

DLL imports of the GUI and all bundled plugins were checked with
`x86_64-w64-mingw32-objdump -p`: everything imported is either in the
bundle or a Windows system DLL.

## 7. Tests

- Link/config harness (real GUI code, headless):
  see the build command in the header of `test/mod1_harness.cpp`;
  run with an output folder to also dump the generated external
  configs. Result: 84/84 checks passed.
- `xray run -test -c <generated config>` for each generated Xray config.
- Loopback end-to-end tests with the official Linux builds of the same
  Hysteria/Xray versions, plus `go test` in `go/cmd/sshcore`.
- Not tested on real Windows.

## 8. mod2: OpenSSL DLLs for Qt HTTPS (subscription fix)

mod1 missed the OpenSSL DLLs Qt 5.15.2 loads at runtime
(`libssl-1_1-x64.dll` / `libcrypto-1_1-x64.dll`), so every HTTPS
subscription fetch failed with "TLS initialization failed" even with
ignore-TLS on. Qt's own `tools_openssl_x64` (1.1.1) package no longer
exists on download.qt.io (only OpenSSL 3.x, whose DLL names Qt 5.15.2
does not load), so mod2 bundles:

- **OpenSSL 1.1.1w** DLLs from Shining Light Productions'
  `Win64OpenSSL_Light-1_1_1w.exe`
  (https://slproweb.com/download/Win64OpenSSL_Light-1_1_1w.exe).
  Installer SHA-256
  `82fc564efc673be043dac12baefc5f4d3276a7e11b222d0f948a70c7367dd162`,
  matching the publisher's official hash list
  (github.com/slproweb/opensslhashes). Extracted with `innoextract`;
  took `libssl-1_1-x64.dll` (SHA-256 `6ba837ce…f025f72`) and
  `libcrypto-1_1-x64.dll` (SHA-256 `13071dc7…cdb51`) from `app/bin/`.
  The installer/DLLs are unsigned; provenance is the publisher hash.
- **`vcruntime140.dll`** (14.42.34226.3, SHA-256 `36585912…21e153`),
  the MSVC runtime those OpenSSL DLLs import, taken from the official
  Python 3.12.8 embeddable ZIP
  (https://www.python.org/ftp/python/3.12.8/python-3.12.8-embed-amd64.zip);
  Microsoft Authenticode signature verified with `osslsigncode`.

No code change was needed for CA verification: Qt's Windows OpenSSL
backend uses the Windows system CA store by default (plus on-demand
root fetching). Verified under Wine: a Qt probe built with the same
Qt/MinGW reports `supportsSsl=0` + "TLS initialization failed"
without the DLLs, and with them `supportsSsl=1`, OpenSSL 1.1.1w,
125 system CAs, and HTTPS GETs succeed verified and ignore-TLS.
The mod2 GUI itself is the mod1 GUI rebuilt with only
`nekoray_version.txt` bumped to `2.28-mod2`; it was also launched
under Wine/Xvfb and stayed running (created its config folder).

## 9. mod3: WireGuard/AmneziaWG, DNSTT, Slipstream, OpenVPN, allowInsecure

### wgcore (WireGuard/AmneziaWG, new)

Toolchain: Go **1.25** (amneziawg-go/v3 requires it; `GOTOOLCHAIN=auto`
with Go 1.23.4 fetches it). Engine:
`github.com/amnezia-vpn/amneziawg-go/v3 v3.1.20261221` (MIT), pinned in
`go/cmd/wgcore/go.mod` (x/crypto pinned v0.42.0 — do not `go get -u`,
newer x/crypto drags in Go 1.26).

```bash
cd nekoray/go/cmd/wgcore
go vet ./... && go test ./...   # netstack loopback: WG + AWG 2.0/3.1
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -ldflags "-s -w" -o wgcore.exe .
# SHA-256 47aaa3073c53ba213401ff53e444683901eba706b014a903e8f16891be70402c
```

### dnstt-client (built from official source)

```bash
git clone https://www.bamsoftware.com/git/dnstt.git
cd dnstt && git checkout v1.20260501.0   # commit 0c5c52a, CC0
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -ldflags "-s -w" -o dnstt-client.exe ./dnstt-client
# Go 1.23.4; SHA-256 57393d4b9101961a0f3da6d7f59b01569adf68be61c172ae2f89465ffc9e02fd
```

### slipstream-client (prebuilt, provenance note)

Upstream `Mygod/slipstream-rust` (Apache-2.0) is archived and its Windows
build is MSVC-only; there is no official Windows binary and no Rust/MSVC
toolchain in this build environment. Bundled is the ecosystem prebuilt
`slipstream-client-windows-amd64.exe` from
`AliRezaBeigy/slipstream-rust-deploy` release `42e3e75`
(SHA-256 `63988d9566ad3d7ceead07a5b75bbc9e62ed71a15056afeca9650e432330dbea`),
renamed to `slipstream-client.exe`. Imports checked with objdump: only
Windows system DLLs + `vcruntime140.dll` (already bundled since mod2).
Launches under Wine; `--help` flags match the GUI's generated arguments.
To rebuild it yourself: clone Mygod/slipstream-rust at `7de506b`, on
Windows run `. ./scripts/build_picoquic_windows.ps1` then
`cargo build --release -p slipstream-client`, or replace the exe via
Basic Settings → Extra Core.

### ovpncore (OpenVPN via sing-box endpoint)

Official sing-box **v1.14.11** Windows amd64 release ZIP from
SagerNet/sing-box (GPL-3.0), ZIP SHA-256
`8cccfc8e6c8f1fe5c52095f62140b86c0b507a94b94010db4281b7dec7c27405`;
bundled only `sing-box.exe` renamed to `ovpncore.exe`
(SHA-256 `221a7ecb4e3caa723f77976ed4e085d625f54d776d1425492aeef4a90cb814d6`,
imports only kernel32; `libcronet.dll` is NaiveProxy-only, omitted).
The GUI translates the profile's `.ovpn` text into a sing-box config
(socks inbound → `openvpn-client` endpoint, `system:false`).

### xray-legacy (allowInsecure TLS)

Official Xray-core **v26.1.23** Windows 64 ZIP (MPL-2.0), ZIP SHA-256
`4a5e110939e2ab80f82c5605e92f16b7dc0f62b8e703f8635f81695bcdb9aa26`;
bundled only `xray.exe` renamed to `xray-legacy.exe`
(SHA-256 `ad8b3c1d3b71620497d6cb7f2603272bad97f2d38bd9ace381b6c4ddbe098416`).
v26.1.23 is the newest Xray still supporting `allowInsecure` (removed in
v26.2.6, verified empirically); the GUI routes only allow-insecure plain
TLS profiles without a cert pin to it, generating the legacy
vnext/servers settings format for it.

### mod3 tests

- `test/mod3_harness.cpp` (build command in its header; needs host
  yaml-cpp 0.7.0 static lib): 87/87 checks. `test/mod1_harness.cpp`:
  84/84 regression checks.
- wgcore `go test`: WG/AWG netstack loopback (channel binds; sandbox
  blocks UDP sockets).
- OpenVPN TCP loopback with sing-box server+client; self-signed
  VLESS+XHTTP+TLS loopback through legacy Xray allowInsecure.
- All bundled Windows cores launch under Wine. DNSTT/Slipstream UDP
  loopback and real-Windows runs remain to be confirmed by the user.

## 10. mod4: Proxifier sniffing, defaults, speed/real-ping, flags, IP swap

No new cores and no new toolchain: mod4 is GUI-only on top of mod3
(same Qt 5.15.2 MinGW cross-compile as §4; `nekoray_version.txt` =
`2.28-mod4`). The bundle is the mod3 bundle with only `nekoray.exe`
replaced (plus the mod4 README). Real ping uses Windows
`IcmpSendEcho`/`Icmp6SendEcho2` from `iphlpapi` (already linked since
upstream) with a TCP-connect fallback; no new DLLs.

New source files:

- `main/ProfileTools.hpp/.cpp` — flag-emoji rich text, DoH-first
  resolver (8.8.8.8/dns.google/Cloudflare/1.1.1.1 JSON API, system
  fallback), domain/IP swap + SNI preservation, real ping, speed math.
- `res/flags/*.png` (252 files, ~140 KiB) + `res/flags/LICENSE.txt` +
  `res/flags.qrc` — Twemoji regional-indicator flags (jdecked/twemoji,
  graphics CC-BY 4.0), downloaded 2026-12-25 and renamed unmodified to
  lowercase ISO codes (`1f1f3-1f1f1.png` -> `nl.png`). Attribution:
  flag graphics by Twemoji contributors / Twitter, Inc. and other
  contributors, CC-BY 4.0.
- `test/mod4_harness.cpp` — build command in its header (host Qt5 +
  yaml-cpp, `-DNKR_NO_QUICKJS`, moc for GroupUpdater/HTTPRequestHelper,
  `rcc -name flags res/flags.qrc`).

Changed behavior worth knowing when rebuilding/testing:

- `DataStore` defaults changed (fresh installs only; saved settings
  win): theme `3` (blacksoft), `sub_insecure`, `skip_cert`,
  `remember_enable`, `inbound_http_port=2081`, `remote_dns="8.8.8.8"`,
  `fake_dns`, `sniffing_mode=FOR_DESTINATION`, new persisted
  `proxifier_compat=true`, `vpn_implementation=1` (System),
  `vpn_mtu=1500`. First-setup dialog pre-selects V2Ray.
- `db/ConfigBuilder.cpp`: effective sniffing mode forces
  FOR_DESTINATION when `proxifier_compat` is on; v2ray SOCKS+HTTP
  inbounds always carry sniffing destOverride
  `[fakedns,http,tls,quic]` (HTTP inbound previously missed sniffing
  when FakeDNS was on but mode was DISABLE); sing-box mixed/TUN sniff +
  override, plus a new sing-box HTTP inbound on the HTTP port;
  sing-box `domain_strategy` values translated (`AsIs` -> `""`, etc.,
  the v2ray names are invalid in sing-box); TUN helper config
  (`res/vpn/sing-box-vpn.json`) sniff placeholders filled from the same
  effective mode. Warning logged when sniffing ends up disabled.
- Profile JSON: beans gain optional `addr_domain` / `addr_ips`;
  ProxyEntity gains optional `real_ping` / `speed_report` /
  `speed_time`. Old profiles without them load unchanged.

### mod4 tests

- `test/mod4_harness.cpp`: 72/72 checks (defaults, generated-config
  sniffing for internal + external AWG in both cores incl. HTTP/TUN
  inbounds and FakeDNS on/off, flag conversion, DoH parsing, swap/SNI,
  speed math, real-ping TCP fallback, display string).
- Regression: `test/mod3_harness.cpp` 87/87 (one check updated: global
  `skip_cert` now defaults ON, so the harness turns it off to verify
  per-profile `insecure=0` still selects current Xray),
  `test/mod1_harness.cpp` 84/84.
- Sniffing loopback: SOCKS5 connect to a FakeDNS-range IP
  (198.18.0.5) with an HTTP `Host:` header through a sniffing inbound
  (same destOverride object the GUI generates) reached a local HTTP
  target by domain, using the Linux Xray build. The Matsuri v2ray core
  shares this sniffing design; Proxifier itself was not tested (no
  Windows/Proxifier here).
- GUI launched under Wine/Xvfb from a fresh folder: stayed running,
  first-setup dialog (V2Ray pre-selected). Not tested on real Windows.

## 11. mod5: UI fixes, real-ping revert, app routing, Microsoft services, subscription full-replace

GUI: same Qt 5.15.2 MinGW cross-compile as §4
(`nekoray_version.txt` = `2.28-mod5`). New source files:
`main/MsServices.hpp/.cpp` (Microsoft Store/services apply/restore),
`test/mod5_harness.cpp`, `patches/` (core patches below). Bundle is
the mod4 bundle with `nekoray.exe`, `nekoray_core.exe` and
`nekobox_core.exe` replaced (plus the mod5 README).

Real ping (mod4) is fully removed: ProfileTools ping functions,
ProxyEntity `real_ping` field/JSON key, DisplayTestResult ping part,
and the per-profile ping step in group tests. Old profile files with
`real_ping` load unchanged (unknown JSON keys are ignored).

### Core patches (app/process routing)

Pinned V2Ray 5.3.0 has no process routing; pinned sing-box has it but
case-sensitive with NT device paths. Apply before §2 core build:

```bash
cd ../v2ray-core && git apply ../nekoray/patches/v2ray-core-process-routing.patch
cd ../sing-box  && git apply ../nekoray/patches/sing-box-process-case.patch
```

- `patches/v2ray-core-process-routing.patch` (SHA-256
  `49a8a025a5e78d90d0938f3035a6d6e3196bdb477a042de5c42ba27fc6e50beb`):
  `app/router/condition.go` AttributeMatcher resolves
  `process_name`/`process_path` attrs once per connection from source
  IP/port/network and caches them (empty on failure, lowercased,
  backslash path); new `app/router/process_windows.go`
  (GetExtendedTcp/UdpTable + QueryFullProcessImageNameW dwFlags=0) and
  `process_other.go` stub; `features/routing/session/context.go`
  lazily allocates the attributes map. GUI emits attrs rules like
  `attrs.get("process_name","") in ["chrome.exe"]`. No protobuf change.
- `patches/sing-box-process-case.patch` (SHA-256
  `05741c1c5a1ae1703a315880cf94f0618f433115077a617fe5ffedf01265e3a6`):
  case-insensitive `process_name`/`process_path` matching, and
  QueryFullProcessImageNameW flag 1 -> 0 so paths are Win32
  (`c:\...`) not NT device paths.
- Rebuild cores exactly as §2 (Go 1.20.14, GOOS=windows GOARCH=amd64,
  `libs/build_go.sh`); mod5 `nekoray_core.exe` SHA-256
  `37821b5213d0a4221979735546e1103d8fe4f194d0d8e124ebab7740a1607daf`,
  `nekobox_core.exe` SHA-256
  `b48389d02381ec0fbe03827c05513e2fc0251df7e81499afb5993d9ede17876e`,
  `updater.exe` unchanged.

### mod5 tests

- `test/mod5_harness.cpp`: 44/44 (app/MS config rules both cores,
  MsServices script/parse, subscription full-replace vs local panel
  incl. duplicates/unchanged/rematch/empty-response, real_ping compat).
  Build command in its header; run in a scratch dir.
- Regression: mod4 harness 66/66 (72 - 6 real-ping checks removed),
  mod3 87/87, mod1 84/84. Note mod3/mod1 harnesses now also need
  `db/ProfileFilter.cpp sys/ExternalProcess.cpp
  main/HTTPRequestHelper.cpp main/ProfileTools.cpp main/MsServices.cpp`
  + moc outputs + flags rcc on the link line (same list as mod5).
- Patched V2Ray core Linux end-to-end: attrs process rules evaluate,
  stub lookup fails gracefully, traffic falls through / blocks as
  configured. Windows process lookup compile-verified only.
- GUI under Wine/Xvfb (blacksoft, seeded flag profile): toolbar labels
  inside buttons, single flag rendering, HTTP-only test result.
  Real Windows / Store / WinHTTP / Proxifier still to confirm.

## 12. mod6: theme UI fix + folder (Netch-style) app routing

GUI: same Qt 5.15.2 MinGW cross-compile as §4
(`nekoray_version.txt` = `2.28-mod6`). Bundle is the mod5 bundle with
`nekoray.exe`, `nekoray_core.exe` and `nekobox_core.exe` replaced
(plus the mod6 README). Do not mix mod6 GUI with mod5 cores.

Theme fix: bundled QSS themes set
`.QPushButton,.QToolButton{padding:5px;min-height:15px}`; Qt
stylesheet polish writes that min-height into widgets, wiping
code-set minimum heights on live theme switch (measured
67px -> 27px System->blacksoft, -> 0 back). Fix: corrective QSS in
`res/neko.css` for the six top-bar buttons (appended after every
theme), extra slack rules in `ui/ThemeManager.cpp` for bundled QSS
themes only, single `setStyleSheet` per apply, and
`MainWindow::fixTopBarButtonSizes()` re-applied on
StyleChange/FontChange with forced relayout.

Folder app routing: same three settings lists; folder entries are
trailing-slash paths, `folder:`-prefixed paths, or extensionless
paths, normalized lowercase/backslash/trailing-backslash in
`db/ConfigBuilder.cpp`. Precedence exact exe path > longer folder >
shorter folder > exe name, block > direct > proxy per tier.
V2Ray mode: attrs `process_path.startswith("<folder>")` (no core
code change; `condition_mod6_test.go` covers it). sing-box mode:
new `process_path_prefix` route/DNS rule item.

Core patches (apply before §2 core build, replaces mod5 patches):

```bash
cd ../v2ray-core && git apply ../nekoray/patches/v2ray-core-process-routing.patch
cd ../sing-box  && git apply ../nekoray/patches/sing-box-process-case.patch
```

- `patches/v2ray-core-process-routing.patch` (SHA-256
  `65023f6925cbd413970136fb7cb0508c46c72ac6abe8f4e7979e90fabd00f226`):
  mod5 patch + `app/router/condition_mod6_test.go` only; core code
  unchanged from mod5 (binary differs by version string).
- `patches/sing-box-process-case.patch` (SHA-256
  `6f6e00721ed0675ebceb11b73346988b38381d184bcb143b5a204807270480d6`):
  mod5 case/path patch + `process_path_prefix` (option fields in
  `option/route.go`/`option/dns.go`, `ProcessPathPrefixItem` in
  `route/rule_process_path.go`, wiring in `route/rule.go`,
  `route/rule_dns.go`, `route/router.go`) +
  `route/rule_process_prefix_mod6_test.go`.
- Rebuild cores exactly as §2 (Go 1.20.14, GOOS=windows
  GOARCH=amd64, `libs/build_go.sh`); mod6 `nekoray_core.exe`
  SHA-256 `9af02b2b15e95fcc2bd1fe5d350af917f7da625f7850d4bbedcec251266da1ba`,
  `nekobox_core.exe` SHA-256
  `fc496d487b6168195d7125dd93865715e6b6983243834f6dfb61aa7f60e3a1b3`,
  `updater.exe` unchanged.

### mod6 tests

- `test/mod6_harness.cpp`: 20/20 (folder variants, generated rules
  both cores, precedence, mod5 compat). Same build command as mod5.
- Core unit tests above pass (v2ray: run with `-vet=off` + overlay
  replacing upstream's broken `router_test.go` mock).
- Regression: mod5 44/44, mod4 66/66, mod3 87/87, mod1 84/84.
- Wine/Xvfb screenshots: main window System/flatgray/lightblue/
  blacksoft/Fusion, live System->blacksoft switch via Basic
  Settings, Basic + Routing dialogs under blacksoft
  (`tests/mod6-shots/`). Real Windows fonts/process matching still
  to confirm.

### mod6 crash + button fixes (same build)

Dump analysis: `Qt5Widgets.dll+0x3f816` = `QWidget::adjustSize()`
on null `this` (read @8), via QTimer -> queued `runOnUiThread`
lambda from ProxyItem/GroupItem refresh
(`parent()->adjustSize()` with null parent after item removal
during subscription update; timer was not lifetime-bound).
Fixes: context-bound connection in `runOnUiThread`
(`main/NekoRay_Utils.cpp`), parent null-guards, single-flight
`GroupUpdater::AsyncUpdate` (atomic), finish callbacks marshaled
to UI thread. Button: `MainWindow::refreshUpdateSubButton()`
based on selected tab's group, called on tab change/show_group/
refresh_groups/refresh_status; click handler uses same group.
Wine stress: 6 full-replace updates, 26 flag profiles, tab
switching, no crash; button state per tab verified by screenshot.

## 13. mod7 (app-entry management, group tabs, resizable dialogs)

GUI/config only; cores byte-identical to mod6 (ZIP diff vs mod6:
only `nekoray.exe` + README change). Rebuild GUI exactly as §4
after bumping `nekoray_version.txt` to `2.28-mod7` — note CMake
reads that file at **configure** time (`cmake/nkr.cmake`
`file(STRINGS ...)`), so re-run the cmake configure step or the
window title keeps the old version string.

- App entries: `main/AppRoutingEntries.hpp` (header-only model:
  parse/serialize/dedupe/classify). Same settings keys as
  mod5/mod6; disabled entry = `#disabled: <entry>` comment line,
  which config generation already skips (`SplitLinesSkipSharp`),
  so no ConfigBuilder change and mod5/mod6 downgrade-safe.
  Dialog: `ui/dialog_manage_routes.{h,cpp}` three checkable
  `QListWidget`s + input/Add/Browse exe (multi)/Browse folder/
  Remove selected/Delete key.
- Group tabs: `ui/mainwindow.{h,cpp}` — `addGroupButton`
  overlay positioned after last tab (`positionAddGroupButton`,
  clamped on overflow, repositioned on resize/refresh/theme),
  `QTabBar::tabBarDoubleClicked` -> `editGroupFromTab(index)`
  using `tabData` gid; add flow reuses `DialogEditGroup` +
  `ProfileManager::AddGroup`, selects new tab. Corrective QSS
  for the "+" in `res/neko.css`.
- Resizable dialogs: `MakeDialogResizableScrollable()` in
  `main/GuiUtils.hpp` — moves dialog layout into a `QScrollArea`,
  pins `QDialogButtonBox` below, compact group boxes
  (vertical Maximum unless list/text/table inside), stretch-to-top
  for non-growable vertical layouts, minimum 420x320, default
  capped 1100x620/screen, size remembered in
  `config/dialog-sizes.ini`. Applied in Basic/Routing/VPN/Hotkey/
  Manage Groups/Edit Group/Edit Profile/First Setup constructors.
  Profile editor `ADJUST_SIZE` no longer calls `adjustSize()`.

### mod7 tests

- `test/mod7_harness.cpp`: 34/34 (migration, disabled marker,
  roundtrip, dedupe, add/re-enable, remove model, classify,
  disabled excluded from both cores' generated config,
  re-enable restores folder rule). Same build command as mod5.
- Regression: mod6 20/20, mod5 44/44, mod4 66/66, mod3 87/87,
  mod1 84/84.
- Wine/Xvfb screenshots (`tests/mod7-shots/`): main blacksoft +
  System ("+" after tabs), add group via "+" (new tab selected),
  double-click Khodam tab (its settings + URL), Routing app
  lists (checkboxes, disabled dimmed, folder icon), Basic +
  Routing at 700x500 blacksoft/System scrolled top/bottom with
  OK/Cancel pinned. Real-Windows confirmation still pending.

## 14. mod8 (WG/AWG cold-start tests, Update app button)

GUI + wgcore; all other cores byte-identical to mod7/mod6 (ZIP diff
vs mod7: `nekoray.exe`, `wgcore.exe`, README). Rebuild GUI as §4
after bumping `nekoray_version.txt` to `2.28-mod8` and re-running
cmake configure (version is read at configure time). Rebuild
wgcore as §9 (`go vet`, `go test`, windows build;
SHA-256 `1f71a1d1315bb8b640df7df0a163b8986768e9348c1e8b22ddc2d26baf870b29`).

Cold-start test fix. Root cause: WireGuard establishes its tunnel
lazily on first data packet; the unconnected URL test was a single
3 s attempt after a fixed 500 ms external-core wait, so AmneziaWG
junk + handshake (5 s retransmit) + in-tunnel DNS + TCP could not
fit — while the running profile (handshake done) tested fine. The
bandwidth test likewise made the 10 MB download the first packet
after a 1.5 s wait.

- `main/TestPolicy.hpp`: slow cold-start types
  (wireguard/amneziawg/dnstt/slipstream/openvpn/chain, plus
  detection by external program name for chains) get URL-test
  6 s x 3 attempts; other external 4 s x 2; internal unchanged
  3 s x 1. Bandwidth warmup budget 25 s / 8 s.
- `fmt/AbstractBean.hpp` + `db/ConfigBuilder.cpp`:
  `ExternalBuildResult` now carries `mapping_port`/`socks_port`.
- `ui/mainwindow_grpc.cpp`: URL test waits for each external SOCKS
  port to accept (<=5 s) instead of `msleep(500)`, retries the
  Test RPC while the external process stays alive (handshake
  carries over). Bandwidth test warms up with lightweight GETs of
  `test_url` through the live SOCKS inbound until one succeeds
  before measuring, when it had to start the profile temporarily.
- `go/cmd/wgcore/main.go`: `warmupHandshake` goroutine at startup
  sends one in-tunnel DNS query (retries ~25 s) so the handshake
  starts immediately, not on first SOCKS dial. Harmless if the DNS
  server is outside allowedIPs.

Update app button: top-bar `toolButton_update` relabelled
"Update app" (`ui/mainwindow.ui` + `ui/mainwindow.cpp`), old
upstream-core `CheckUpdate` removed from `ui/mainwindow_grpc.cpp`,
new flow in `ui/app_update.cpp` (added to `CMakeLists.txt`),
pure helpers in `main/AppUpdate.hpp` (version compare numeric per
component, release JSON parse, asset selection exact
`nekoray-<tag>-windows64.zip` -> `*windows64.zip` -> largest zip,
SHA256SUMS parse, https GitHub-host URL allowlist, updater .bat
generation). Flow: GET
`api.github.com/repos/SomeBytee/nekoray-mod/releases/latest`
(UA `Nekoray-<version>`, proxy/TLS follow subscription settings),
confirm dialog with notes+size, download to `.update/` with
progress/cancel, SHA-256 verify when `SHA256SUMS.txt` exists
(mismatch aborts), extract via `tar.exe` (fallback PowerShell
`Expand-Archive`) to `.update/staging`, writability probe,
confirm, write `.update/apply-update.bat` (waits for
nekoray/nekoray_core/nekobox_core exit <=120 s, backs up
`nekoray.exe.bak`, `robocopy /E` without `/PURGE`, `/XD config
.update`, relaunches, logs `.update/update.log`), launch it and
exit via `on_menu_exit_triggered()` (normal cleanup: profile,
System Proxy, VPN, MS-services, core daemon). No startup
auto-check.

### mod8 tests

- `test/mod8_harness.cpp`: 40/40 (cold-start policy, AWG test
  config ext ports, version compare incl. mod10>mod9, release
  fixture parse/asset/checksum selection, rate-limit error, URL
  allowlist, SHA256SUMS parse, updater script contents). Same
  build command as mod5.
- wgcore `go test`: plain WG + AWG 2.0/3.1 loopback incl. new
  cold-start `warmupHandshake` assertion (channel binds; sandbox
  blocks real UDP).
- Regression: mod7 34/34, mod6 20/20, mod5 44/44, mod4 66/66,
  mod3 87/87, mod1 84/84.
- Wine/Xvfb screenshot of top bar (blacksoft + System) with the
  "Update app" button. Real-Windows WG/AWG unconnected tests and
  the self-update replace/restart still need user confirmation.

## 15. mod9 (right-click group tab menu)

GUI-only; all cores byte-identical to mod8 (ZIP diff vs mod8:
`nekoray.exe`, README renamed mod8 -> mod9). Rebuild GUI as §4
after bumping `nekoray_version.txt` to `2.28-mod9` and re-running
cmake configure (version is read at configure time).

Right-clicking a group tab opens a small menu for THAT group
(selected tab unchanged): "Open subscription link in browser",
"Update subscription", "Edit group...". Local groups (no
subscription URL) get Open/Update greyed with a tooltip; Edit
always works.

- `main/TabMenu.hpp`: pure helpers — tab index -> gid resolution
  from tabData, subscription URL check (only http/https with a
  host is openable; missing/other schemes refused, never guessed),
  menu enable-state.
- `ui/mainwindow.cpp`: `Qt::CustomContextMenu` on the tab bar,
  `showTabContextMenu` resolves the group via `QTabBar::tabAt` +
  `tabData` (right-clicked tab, not selected; QTabBar does not
  switch tabs on right-click), `openSubscriptionLink` opens via
  `QDesktopServices::openUrl` and logs host only (full URL may
  contain a token). `updateSubscriptionForGroup(gid)` /
  `editGroupById(gid)` factored out so the top-bar button and
  double-click keep their exact previous behaviour.

### mod9 tests

- `test/mod9_harness.cpp`: 19/19 (tab->gid resolution incl.
  out-of-range, URL validation http/https/host/case/spaces and
  refusal of no-scheme/file/javascript/ftp/proxy-link, menu
  enable-state local vs subscription vs non-http, real
  QTabBar tabAt/tabData + no tab switch, real QMenu disabled
  action + tooltip). Same build command as mod5.
- Regression: mod8 40/40, mod7 34/34, mod6 20/20, mod5 44/44,
  mod4 66/66, mod3 87/87, mod1 84/84.
- Wine/Xvfb screenshots of the right-click menu on a subscription
  tab and a local tab (blacksoft). Real-Windows right-click
  behaviour still needs user confirmation.

## 16. mod10 (App Mode: per-app full tunnel via WinDivert)

GUI + new appcore; all other cores byte-identical to mod9/mod8
(ZIP diff vs mod9: `nekoray.exe` changed; `appcore.exe`,
`WinDivert.dll`, `WinDivert64.sys`, `WinDivert-LICENSE.txt` added;
README renamed mod9 -> mod10; 52 files). Rebuild GUI as §4 after
bumping `nekoray_version.txt` to `2.28-mod10` and re-running cmake
configure.

App Mode (Netch ProcessMode style, no TUN adapter, no route
changes): top-bar "App selection" panel (`ui/dialog_app_mode.*`)
with config selector over existing groups/profiles and an
app/folder checkable list identical to Routing Settings
(`appmode_profile_id` / `appmode_profile_name` / `appmode_apps`
settings, `#disabled:` lines). Start (`ui/app_mode.cpp`) runs the
selected profile as a private instance — second core daemon
(`-port` + `-token`) + its external cores — with the config
rewritten by `main/AppMode.hpp` (one hidden localhost SOCKS
inbound, chain-mapping rules kept, DNS hijack, final=proxy, no
HTTP/TUN/custom inbounds, no api/stats/clash duplication), then
launches `appcore.exe -config config/appmode.json` elevated via
UAC when the GUI is not admin. Stop writes `config/appmode.stop`
(appcore may be elevated; GUI cannot kill it), waits, tears the
private instance down. Exit/self-update stops App Mode first.
Subscription full-replace rematches `appmode_profile_id` by
identity like the remembered profile. `rpc::Client` gained a
destructor defined in `rpc/gRPC.cpp` (channel type complete
there) so the private client can be deleted.

appcore (`go/cmd/appcore/`, own Go module, no deps, no cgo):
WinDivert 2.2.2 official `WinDivert-2.2.2-A.zip` from
reqrypt.org, ZIP SHA-256
`63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15`;
bundle `x64/WinDivert.dll`
(`c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2`),
`x64/WinDivert64.sys`
(`8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2`),
`LICENSE` as `WinDivert-LICENSE.txt` (dual LGPLv3/GPLv2).
Build: `cd go/cmd/appcore && GOOS=windows GOARCH=amd64
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o appcore.exe .`
(SHA-256 `a07e3c7183a9a9221ca043e5e9e34f2afecd6b53eec9ecfdda2d5b0a387e0d79`).
Capture: SOCKET-layer process attribution + NETWORK-layer
reflection NAT to a local relay; TCP via SOCKS5 CONNECT, UDP via
per-flow UDP ASSOCIATE, DNS (incl. LAN resolver) through tunnel,
loopback/LAN/private direct, IPv6 supported, exclusions for GUI +
all cores + own/parent PID, fail-open on any doubt, parent-PID
watchdog, stop/status files. Full schema/design in
`go/cmd/appcore/README.md`. CI: release workflow builds appcore
from source and downloads WinDivert pinned + hash-verified.

### mod10 tests

- `test/mod10_harness.cpp`: 19/19 (private config rewrite both
  cores, appcore JSON, exclusions, settings roundtrip).
- appcore `go test` Linux 14/14, `go vet` clean Linux + windows;
  `--selftest` 5 PASS + 1 SKIP (sandbox blocks UDP sendto).
- Regression: mod9 19/19, mod8 40/40, mod7 34/34, mod6 20/20,
  mod5 44/44, mod4 66/66, mod3 87/87, mod1 84/84.
- Wine/Xvfb screenshots `tests/mod10-shots/` (main window with
  App selection button, panel under blacksoft). WinDivert driver
  cannot load in sandbox/Wine: real-Windows App Mode test still
  needed (see README test steps).

## 17. mod11 (column-width default + embedded App Mode engine)

GUI-only; cores byte-identical to mod10 (ZIP diff: `nekoray.exe`
+ README renamed). Bump `nekoray_version.txt` to `2.28-mod11`,
re-run cmake configure, rebuild GUI as §4. Exe grows ~4 MB
(6.5 -> 10.7 MB) from the embedded engine.

- `Group.manually_column_width` default `false` -> `true`
  (`db/Group.hpp`): new groups show the checkbox checked and
  persist dragged column widths per group (existing mainwindow
  save/restore). Stored values win on load; group JSON saved
  before the field existed (no key) loads as ON.
- App Mode engine embedded in nekoray.exe: `appcore.exe`,
  `WinDivert.dll`, `WinDivert64.sys`, `WinDivert-LICENSE.txt`
  as base64 text Qt resources (`res/appmode.qrc` +
  `res/appmode/*.b64`, text so they travel with the source and
  every CI build is complete even with an outdated release
  workflow). `EnsureAppModeFiles` (`main/AppMode.hpp`) extracts
  missing files next to nekoray.exe on panel open / App Mode
  start: SHA-256 verified against pinned hashes (appcore
  `a07e3c71...`, WinDivert.dll `c1e060ee...`, WinDivert64.sys
  `8da08533...`, LICENSE `14a0cb52...`), temp file + rename,
  existing files never overwritten, clear not-writable error.
  Bundled copies remain in the ZIP. Regenerate `.b64` with
  `base64 -w 76 <file>` whenever appcore/WinDivert changes and
  update the pinned hashes.
- Update-app completeness gate (`MissingBundleFiles`,
  `main/AppUpdate.hpp`): update ZIP without `nekoray.exe`
  aborts before replacing anything, current version untouched;
  missing engine files are fine (embedded, extracted on use).
  App Mode start lists every still-missing file, no partial
  start.

### mod11 tests

- `test/mod11_harness.cpp`: 27/27 (group default/stored/legacy/
  roundtrip, missing-file lists, bundle gate, embedded resource
  presence, extraction + pinned-hash verify, existing file
  untouched, partial re-extract). Harness build also compiles
  `res/appmode.qrc` (`tests/build-harness.sh`).
- Regression: mod10 19/19, mod9 19/19, mod8 40/40, mod7 34/34,
  mod6 20/20, mod5 44/44, mod4 66/66, mod3 87/87, mod1 84/84.
- Patch `git apply` verified on pristine 2.28 (`0b10200`).

## 18. mod12 (App Mode WinDivertOpen SOCKET fix)

Real-Windows mod11 failure: `WinDivertOpen(SOCKET) failed:
invalid filter/parameter` (ERROR_INVALID_PARAMETER 87).
Root cause: WinDivert SOCKET layer must be opened with
`WINDIVERT_FLAG_RECV_ONLY` (official docs example; socketdump
uses `SNIFF|RECV_ONLY`). mod11 passed only `SNIFF`.
Fix in `go/cmd/appcore/engine_windows.go`: open
`SNIFF|RECV_ONLY`, narrowed socket filter (TCP CONNECT/CLOSE,
UDP BIND/CONNECT/CLOSE). Full WinDivert audit vs official
2.2.2 header (`dl/WinDivert-2.2.2-A.zip`, SHA-256
`63cb4176...f3f15`): layer/flag/param/shutdown enums, filter
fields (`!impostor`, `outbound`, `loopback`, `tcp.SrcPort`,
`udp.SrcPort` all valid NETWORK fields), WINDIVERT_ADDRESS
layout (flags@8: event bits 8-15, outbound 17, loopback 18,
IPv6 20, checksums 21-23; Network IfIdx@16; Socket PID@32,
LocalPort@68, Protocol@72), SetParam values in range,
Recv/Send signatures — no other defects found.

- Rebuild appcore (Go, `GOOS=windows GOARCH=amd64 go build
  -trimpath -ldflags '-s -w'`), regenerate
  `res/appmode/appcore.exe.b64` (`base64 -w 76`), update
  pinned hash in `main/AppMode.hpp`
  (mod12 appcore `ad0afedf...e602`).
- `EnsureAppModeFiles` now replaces a stale engine whose
  SHA-256 differs from pinned (mod11 appcore next to a mod12
  GUI), instead of keeping it.
- `appcore.exe --selftest` elevated on Windows opens+closes
  SOCKET (sniff|recv_only) and NETWORK handles with the real
  filters, PASS/FAIL with Win32 error; non-admin SKIP.
- Bump version, rebuild GUI §4. ZIP diff vs mod11:
  `nekoray.exe` + `appcore.exe` + README.
- Patch is slim style: `git diff --binary 0b10200 --
  . ':(exclude)res/appmode/*.b64'` (~1.1 MB, pushable);
  `.b64` resources travel as source in the repo.

### mod12 tests

- appcore `go test` 14/14, vet clean Linux+windows.
- `test/mod12_harness.cpp`: stale-engine replacement.
- Regression: mod11 27, mod10 19, mod9 19, mod8 40, mod7 34,
  mod6 20, mod5 44, mod4 66, mod3 87, mod1 84.
- Patch `git apply` verified on pristine 2.28 (`0b10200`).

## 19. mod13: Split connection data plane + UI

- appcore: inbound firewall allow rule for reflected relay
  packets (netsh advfirewall, exe+relay ports+loopback only,
  added at start, removed on exit, stale cleared first);
  DNS port-53 destination rewrite to 8.8.8.8 /
  2001:4860:4860::8888 except well-known public resolvers
  (flowEntry.relayDst, reply spoof uses origDst); relay
  accept/SOCKS OK/fail/first-reply/UDP logging + 15s stats;
  SOCKS TCP timeout 8s, RST (linger 0) to app on failure.
- GUI: App selection -> Split connection (red/green/amber dot
  icon), "?" help dialog, HTTP ping selected config in panel
  (RunProfileTest extracted in mainwindow_grpc.cpp), Running
  processes picker (ui/dialog_running_processes.*) in Split
  panel + Routing Settings lists.
- Rebuild appcore (go1.23.4, windows/amd64, -trimpath
  -ldflags "-s -w"), regenerate res/appmode/appcore.exe.b64
  (base64 -w 76), update pinned SHA in main/AppMode.hpp
  (mod13 appcore f4beda8a...183a), bump version, rebuild GUI
  both variants (NKR_EMBED_APPCORE ON/OFF), strip.
- Patch slim style as mod12.

### mod13 tests

- appcore go test (incl. TestDnsRelayDst), vet Linux+windows.
- test/mod13_harness.cpp: embedded engine extraction/pin.
- Regression harnesses mod12..mod1.

## 20. mod14: Split connection reflection direction + status text

- appcore flow.go: app->relay reflection injected OUTBOUND on
  loopback (src=dst=127.0.0.1/::1). Inbound loopback injection
  (mod10-13) never reached the relay on real Windows
  (redirects>0, relayTcpAccepts=0); WinDivert issue #82 working
  loopback redirector uses outbound. Relay->app stays inbound.
- appcore firewall.go + engine_windows.go: netsh inbound rule
  fallback chain a-d (program+port+localsubnet, program+port,
  port+localsubnet, program; profile=any), distinct TCP/UDP
  rule names, show-rule verification, trimmed one-line errors,
  delete legacy+new names on start/exit. remoteip=127.0.0.1,::1
  (mod13) is invalid netsh syntax and never added.
- GUI: status text under Split connection button ("Split
  connection active" / "Splitting not active" / starting),
  palette-aware colors, container layout in top bar.
- Rebuild appcore (go1.23.4 windows/amd64 -trimpath -s -w),
  regenerate res/appmode/appcore.exe.b64, update pinned SHA in
  main/AppMode.hpp (mod14 appcore 5272c44a...3bd), bump
  version, rebuild GUI both variants, strip. Patch slim style.

### mod14 tests

- appcore go test (reflection outbound TCP/UDP new+existing,
  firewall variant args/verify/trim), vet Linux+windows.
- test/mod14_harness.cpp: embedded engine extraction/pin.
- Regression harnesses mod13..mod1.

## 21. mod15: Split connection async start + perf, update dialog/ZIP install

- GUI ui/app_mode.cpp rewritten as async state machine
  (Stopped/Starting/Running/Stopping): session worker thread
  owns private core/external cores/appcore, generation+cancel,
  Stop during Starting cancels, no UI-thread waits/processEvents,
  log lines batched ~4x/sec. stopAppModeSync bounded for exit.
- appcore: NETWORK capture handle opens LAST (after relay,
  SOCKS check, firewall rules), QueueTime 4000->1000ms, async
  sampled logging (redirect/relay/udp first-N then sampled,
  first-reply true first per flow, cap 5), lock-free throttled
  flow touch, RWMutex direct/redirect lookup, cached clock,
  attribution sleeps removed (forced-fresh owner table).
- Update dialog: total/downloaded/remaining MB, speed, %, ETA;
  verify/extract on worker thread. Program menu "Install
  update from ZIP...": any-version ZIP, completeness gate,
  shared applyStagedUpdate swap preserving config/.
- README: mod10-mod14 marked BUG (Split connection broken, do
  not download/test); mod15 no marker.
- Rebuild appcore (go1.23.4 windows/amd64 -trimpath -s -w,
  mod15 appcore e8071eba...22f), regen b64 + pin, bump
  version, rebuild GUI both variants, strip. Patch slim style.

### mod15 tests

- appcore go test + -race, perf_test.go (sampling, async
  logger, touch throttle, attribution), vet/build windows,
  --selftest 5 pass 3 skip.
- test/mod15_harness.cpp 41/41 (log batcher, progress format/
  speed/ETA, ZIP validation/staged root/gate); regression
  mod14 5/5, mod8 40/40, earlier harnesses per mod14.

## 22. mod16: Split connection on ProxiFyre (primary), conflict avoidance

- Engine: official ProxiFyre v2.12.0 payload (AGPL-3.0) embedded
  as base64 Qt resources res/proxifyre/*.b64 (5.7 MB), extracted
  to proxifyre/ beside exe on first Split panel/Start, SHA-256
  pinned per file, stale replaced, user app-config.json/logs
  preserved. Driver (Windows Packet Filter) and VC redist are
  NOT bundled: Install-driver button downloads official signed
  installers (pinned size+SHA-256+Authenticode) into
  config/proxifyre-driver/ cache, elevated install; uninstall
  button removes driver + firewall rules.
- WinDivert/appcore removed from main build/package (go/cmd/
  appcore source kept for the separate WinDivert track repo).
  Note: uneditable CI workflow still bundles legacy appcore/
  WinDivert files into CI ZIP; GUI does not use them. Local ZIP
  excludes them.
- Async start/stop state machine from mod15 retained; engine =
  elevated ProxiFyre console process, generated
  proxifyre/app-config.json (child processes / DNS proxy / LAN
  bypass options), readiness from engine log, fail-open teardown.
- Conflict avoidance: Split Running sets runtime exclusion
  snapshot; ConfigBuilder emits highest-precedence direct process
  rules for enabled split entries in main V2Ray+sing-box configs
  (private Split instance suppressed), main core restarted on
  Split start/stop if running, restored on stop. Log:
  "[Split] Split apps excluded from main connection".
- Tests: proxifyre_harness 97/97, mod15_harness 41/41,
  mod16 conflict harness (see test/), GUI cross-compile.

## 23. mod17: normal exe, plain proxifyre/ folder (Defender fix)

- mod16 embedded the ProxiFyre payload in nekoray.exe as base64
  Qt resources; Windows Defender flagged the CI exe
  Trojan:Script/Wacatac.H!ml (Severe). mod17 removes ALL
  embedded payload resources (res/proxifyre.qrc + res/proxifyre/
  *.b64 deleted, CMake no longer links them): nekoray.exe is
  back to normal GUI size/profile (~6.6 MB like mod9/local
  ProxiFyre variant, vs 12.7 MB mod16 / 11.0 MB mod15).
- Engine ships as plain proxifyre/ folder beside nekoray.exe in
  the local ZIP (official v2.12.0 files + AGPL LICENSE/NOTICE).
  GUI verifies pinned per-file SHA-256 before Start; missing/
  wrong files fail with a clear message, nothing is extracted
  from the exe.
- CI route: the release workflow packaging list is fixed and
  cannot be edited via the GitHub App (403 on workflows), and
  repo pushes are text-only, so the CI ZIP cannot carry the
  proxifyre/ folder. Instead "Download engine" in the Split
  panel downloads the official ProxiFyre-v2.12.0-x64.zip once
  (1,924,412 bytes, SHA-256 183487eb...ecc5c pinned), caches it
  under config/proxifyre-driver/, extracts with tar.exe and
  installs only the pinned payload files (hash-verified).
  Same download-on-install pattern as driver MSI/VC runtime.
  Updating from mod16 keeps the already-extracted proxifyre/
  folder (update copy never deletes it).
- Optional future CI improvement (needs one manual workflow
  paste by the repo owner): add a pinned ProxiFyre download +
  proxifyre/ copy + completeness-gate entries to release.yml,
  then the CI ZIP carries the folder like the local ZIP.

## 24. mod18: Split + System Proxy chain (split-socks), release guard

- Bug (user-confirmed on Windows, mod17): with System Proxy on,
  split apps that honor it (Chrome, Discord/Electron) connect to
  127.0.0.1:<main HTTP port>; loopback/LAN bypass means ProxiFyre
  never captures that traffic, and the mod16/17 conflict rules
  sent it direct/bypass in the main core. Direct is not the
  Split config, so Discord would not open (even with Discord in
  the Direct app list) and Chrome ignored Split.
- Fix: chain, not direct. While Split is Running, ConfigBuilder
  emits a `split-socks` SOCKS5 outbound to the private Split
  instance (127.0.0.1:<split_socks_port>, runtime state in
  DataStore) and the highest-precedence process rules
  (name/path/folder, main/SplitExclusion.hpp) point at it instead
  of bypass/direct — V2Ray main, sing-box main (incl. tun-in),
  and the external VPN TUN sidecar (which chains straight to the
  private instance, bypassing the main core; outbound injected
  via %SPLIT_SOCKS_OUTBOUND% or, for user templates without the
  placeholder, as first outbounds entry). Rules are prepended
  before custom/global/app/Microsoft/domain/IP/DNS rules.
  Process ID on proxy inbounds: both patched cores resolve the
  owner from source IP/port via the extended TCP/UDP table
  (V2Ray attrs lookup; sing-box router FindProcessInfo), which
  works for HTTP/SOCKS/mixed inbounds, not only TUN. UDP chains
  via SOCKS UDP ASSOCIATE (voice/QUIC); DNS port-53 from split
  apps matches the chain rule before dns-out and is resolved by
  the private instance through the Split profile.
- Lifecycle (ui/app_mode.cpp): private instance listening ->
  engine ready -> chain state set -> main + sidecar reload.
  User Stop: chain cleared + main reloaded first, then engine/
  private teardown (no rule ever points at a dead port); exit
  paths skip the reload (main is stopping anyway). Engine/core
  crash: final handler clears + reloads. Start failure never
  sets the chain. Profile switch while Split runs rebuilds the
  main config with the same chain/port; Stop+Start with another
  Split config re-chains to the new private port. Main not
  running: nothing to reload, next start picks the chain up.
  Loop prevention: private instance builds excludeSplit=false
  (never chains to itself); ProxiFyre excludes nekoray.exe and
  every core exe by name. Active-but-no-port emits no rules
  (never a direct fallback).
- tools/release_guard.py (user-approved): run before pushing a
  version, e.g. `python3 tools/release_guard.py --patch
  patches/nekoray-2.28-mod18.patch --zip
  dist/nekoray-2.28-mod18-windows64.zip --tree .` — checks the
  patch carries the binary flag PNGs, nekoray.exe is normal
  size (no embedded payload), proxifyre/ present or CI
  download-engine warning, ndisrd.sys not bundled, no linked
  .b64 qrc. Dead res/appmode.qrc + res/appmode/*.b64 deleted
  from the repo (WinDivert track keeps its own copies).
- Tests: test/mod18_harness.cpp 32/32 (both cores: chain rules
  first -> split-socks, outbound 127.0.0.1:<port>, wins over
  Direct app list/custom/domain/VPN process list; private/
  test/export/split-off/no-port emit nothing; sidecar chain +
  outbound injection without placeholder). GUI cross-compile.
  Real-Windows Split+System Proxy confirmation still pending.

## 25. mod19: per-entry Split protocol modes ([TCP] [UDP])

- UI: each Split app/folder row has three checkboxes —
  [enable] [TCP] [UDP] path, column header + tooltips. Both
  protocol boxes ticked by default. Ticked = via Split config,
  unticked = completely direct. Full / TCP-only Proxy-style
  (Discord voice direct) / UDP-only (game UDP via config, TCP
  direct) / neither = direct/excluded. Disabled entries keep
  their mode (greyed boxes).
- Storage: same appmode_apps string; line prefixes
  "#tcp-only:" / "#udp-only:" / "#direct:" combinable with
  "#disabled:" either order ("#proxy:" accepted as tcp-only
  alias) in main/AppRoutingEntries.hpp. Old entries load Full;
  new entries (incl. running-process picker) default Full;
  duplicate copies union protocols. Downgrade: older builds
  treat prefixed lines as comments, so non-Full entries are
  inert there (never silently full-tunneled).
- Engine: BuildProxiFyreConfigJson emits up to three rules to
  the same private SOCKS in order — "nekoray-split-tcp"
  (["TCP"]), "nekoray-split-udp" (["UDP"]), "nekoray-split"
  (["TCP","UDP"]); Direct entries go into excludes (win over
  rules + inheritance). includeChildren/bypassLan apply to
  all rules. DNS: dns.proxyId must name a TCP+UDP rule, so
  with Route DNS on the Full rule is always emitted (empty
  appNames when no Full entries); DNS is global — on: all DNS
  via Split config regardless of checkboxes, off: all
  port-53 direct incl. UDP-only apps' DNS.
- Main-core chain (main/SplitExclusion.hpp SplitEntrySets):
  Direct / TCP-only / UDP-only / Full in that order (matching
  engine order); checked protocols -> split-socks, unchecked
  -> bypass (main) / direct (TUN sidecar), highest precedence
  over app/Microsoft/domain/IP/DNS/custom, so System
  Proxy/VPN cannot capture direct traffic. Port-53 follows
  its protocol's checkbox in the cores. split-socks outbound
  emitted only when some entry chains a protocol.
- Tests: test/mod19_harness.cpp (all 4 combos: storage
  roundtrip/migration/disabled/duplicate union, ProxiFyre
  rules incl. only-partial DNS on/off, only-direct excludes,
  only-full; V2Ray + sing-box TUN + sidecar per combo).
  proxifyre harness 95/95. GUI cross-compile + Wine panel
  screenshot. Real-Windows confirmation pending: Discord
  TCP-only voice direct, game UDP-only, with System Proxy
  and VPN on.

## 26. mod20: Downgrade version hyperlink + all-releases picker

- UI: `label_downgrade` QLabel hyperlink in `ui/mainwindow.ui`,
  in a vertical layout with `toolButton_update` so it sits
  exactly below Update app (8pt underlined, centered);
  `fixTopBarButtonSizes` reserves its full text size so QSS
  themes never clip it. Click -> `MainWindow::DowngradeVersion`
  (ui/app_update.cpp).
- Fetch: `RepoApiReleasesUrl(page)` (per_page=100) following
  the Link header `rel="next"` (`NextPageUrl`, GitHub hosts
  only) until exhausted; same NAM/proxy/TLS policy as Update
  app, 30 s timeout per page, cancellable progress dialog.
  Partial list is shown if a later page fails; total failure
  warns and changes nothing.
- Parse/marking (main/AppUpdate.hpp, harness-tested):
  `ParseReleaseListJson` (drafts/tagless skipped, order kept,
  rate-limit object -> error), `IsCurrentVersion`,
  `IsPerfectBuild` (mod18), `IsBugVersion` (mod10-mod16),
  `FormatReleaseRow` (tag + markers + date + ZIP MB / no-ZIP).
  Picker dialog: list + detail (notes, BUG/current warnings),
  double-click or Download & install, Open release page,
  Cancel; preselects PERFECT BUILD when not current. Confirm
  step states direction (downgrade/newer/reinstall current)
  and BUG warning; declining returns to the list.
- Install: shared `downloadAndInstallRelease(info, title)`
  extracted from CheckUpdate — same MB/downloaded/remaining/
  speed/ETA dialog, SHA256SUMS.txt verification when present,
  staging + completeness gate, apply-update.bat swap
  preserving `config/` and `proxifyre/`, relaunch. Update app
  behavior unchanged.
- Tests: test/mod20_harness.cpp 40/40 (list parse/order/
  draft skip, marking, row format, asset+sums selection,
  pagination Link parsing incl. evil-host rejection,
  rate-limit/garbage/empty errors). GUI cross-compile +
  Wine screenshot of the hyperlink. Real-Windows picker/
  downgrade install confirmation pending.

## 27. mod21: VPN toggle auto-restarts running profile

- Bug: Hysteria2 (and every direct-external profile,
  NeedExternal stat 2) running without VPN set
  need_keep_vpn_off; neko_set_spmode_vpn(true) refused with
  "Current server is incompatible with VPN. Please stop the
  server first, enable VPN mode, and then restart."
- Fix (main/VpnToggle.hpp plan, ui/mainwindow.cpp
  neko_set_spmode_vpn): enable = set spmode_vpn, restart
  current profile (config rebuilt: stat 1 mapping inbound,
  external core connects to loopback, main core forwards
  direct to server), then StartVPNProcess sidecar. Disable =
  StopVPNProcess, clear flag, restart profile direct.
  Internal TUN (sing-box): flag + restart adds/drops TUN
  inbound. No profile running: sidecar/flag only, as before.
  Same-state: noop. Exit path passes restartProfile=false.
- Direct-stays-direct cases (Hysteria2 hopPort, DNSTT
  DoH/DoT, stat 2 even in VPN mode): WriteVPNSingBoxConfig
  injects a process_name direct rule for all bundled
  external cores (hysteria2/wgcore/dnstt-client/
  slipstream-client/ovpncore/sshcore/xray/naive + .exe
  forms), after the Split chain rules, also for user
  vpn/sing-box-vpn.json overrides. Their server connection
  bypasses TUN instead of looping through main SOCKS.
- Rollback: neko_start now returns bool and builds config
  before stopping the old profile (build failure = old
  profile untouched, only flag restored). Restart/sidecar
  failure restores flag, sidecar (disable path) and restarts
  profile in previous mode; remember_spmode saved only on
  success. [VPN] log lines state each step/rollback.
  System Proxy untouched (ports unchanged); Split chain
  rules regenerate in main + sidecar configs.
- Tests: test/mod21_harness.cpp 36/36 (plan state machine
  enable/disable x running/not x sidecar/internal TUN +
  rollback orders, bypass names, NeedExternal switching
  Hysteria2/WG/SSH/Slipstream/OpenVPN/DNSTT, sidecar config
  bypass injection + Split precedence). GUI cross-compile,
  release guard. Real-Windows Hysteria2 VPN toggle
  confirmation pending.

## 28. mod22: no-refresh Split option, Split speeds, panel top Start/Stop

- No-refresh (persisted appmode_no_main_refresh, default
  false; panel checkbox "Don't refresh main connection on
  Split start/stop (requires program restart)"): captured
  once at MainWindow startup into
  DataStore::split_no_refresh_effective
  (main/SplitStats.hpp CaptureNoRefreshEffective, Windows
  only). On: fixed private SOCKS + daemon ports allocated at
  startup, permanent chain (split-socks outbound + process
  rules from the CURRENT enabled appmode_apps entries) in
  every main (both cores) and VPN-sidecar config build
  (db/ConfigBuilder.cpp, SplitChainShouldEmit; never into
  private/test/export builds), and an always-on private
  instance (direct config while Split is off, so chained
  traffic goes direct) started before remembered
  profile/VPN restore. Split start/stop only restarts the
  private profile part (engine too if apps/options changed)
  via restartAppModeForConfigChange(); main core and sidecar
  are never reloaded. Editing apps/config/options while
  Running auto-applies from the panel (1 s status timer, once
  per distinct settings key; startAppMode() while Running
  no-ops when unchanged). Failure rolls back to the direct
  private config with Split stopped. Off: mod18-21 behavior
  exactly (chain only while Running, snapshot entries,
  reload on start/stop, edits on next Start).
- Statistics (main/SplitStats.hpp, ui/app_mode.cpp worker,
  rpc/gRPC QueryStats): private config duplicates the
  "proxy" outbound per enabled entry (split-entry-<i>) with
  process rules (name/path/folder, checked protocols only)
  before the final proxy rule, both cores; worker polls
  QueryStats deltas (proxy + split-entry-*, up/down, ~1 s;
  delta semantics verified in both cores), aggregates totals
  since start + rates per measured interval, freezes on
  stop, resets on start. UI: per-row ↓/↑/Σ in the panel,
  total (+"unattributed Σ" when nonzero) at panel bottom,
  "Split: …↑ …↓" line in the main status bar (label_speed,
  1 s timer so it stays live with main stopped). Honest
  limit: main-core-chained (System Proxy / VPN TUN) and
  DNS-hijack traffic cannot be attributed to an entry and
  lands in the unattributed "proxy" bucket; per-entry is a
  lower bound, total is exact.
- Panel (ui/dialog_app_mode.cpp): Start/Stop + status dot +
  status at the top, long explanation only behind "?" help,
  tighter spacing, first-open size fits without scrolling.
- Tests: test/mod22_harness.cpp (no-refresh capture/chain
  emission both cores + sidecar, private/test/export never
  chain, direct private config, per-entry outbounds/rules/
  tags, aggregation deltas/rates/unattributed/clamp/freeze/
  reset/reconfigure) + mod19 regression harness. GUI
  cross-compile, strip, release guard. Real-Windows
  confirmation pending; mod18 remains ⭐ PERFECT BUILD.

## 29. mod23: Split per-entry attribution by port

mod22 per-entry rows stayed zero on real Windows: ProxiFyre
dials the private SOCKS itself, so the private core sees
ProxiFyre.exe as owner and process rules never match. Fix:
per-entry private inbound ports (base+1+i, span headroom 65),
one ProxiFyre rule per entry to its port (mode precedence,
then exact exe > folder > name), private inbound rules
split-in-<i> -> split-entry-<i> before DNS (both cores),
per-entry chain outbounds split-socks-<i> in main + sidecar,
direct (no-refresh off) config listens on entry ports,
base-port allocation checks the whole range is free.
test/mod23_harness.cpp simulates the Steam overlapping-entry
case (24/24). No new dependencies; GUI rebuild as §4.

## 30. mod24: Split port allocation fix + always-visible Split speed

mod23 Split failed on real Windows: "could not allocate local
ports" (6 entries). Cause: span headroom 65 consecutive ports
from an ephemeral MkPort() base; Windows ephemeral range is
fragmented (in-use + excluded/reserved ranges), 50 tries all
failed. Fix: SplitPortSpan = enabled+1+8; FindSplitBasePort
(main/SplitStats.hpp, pure/harness-tested) scans aligned blocks
then consecutive runs in 21000-45000 / 10240-21000 /
45000-49151 with bind tests, avoid list = main core/SOCKS/HTTP
ports, daemon port never inside entry range, 3 allocation
rounds, exact failure detail logged ([AppMode] port allocation
failed: span/tried/last bind error) and chosen base/span/daemon
logged on start. Status bar label_speed always shows Proxy /
Direct / Split lines (Split 0.00 B/s while off/failed).
Downgrade picker IsBugVersion includes mod23. Harness:
test/mod24_harness.cpp. GUI rebuild as §4.

## 31. mod25: Reality profiles on external Xray core

Plain Reality (VLESS/Trojan/VMess, security=reality) on
tcp/ws/grpc/httpupgrade was routed to the internal V2Ray 5.3.0
core (only xhttp/httpupgrade/kcp + VLESS encryption were
external). BuildStreamSettingsV2Ray has no Reality: pbk/sid/spx
and flow dropped, plain TLS + allowInsecure dialed, server EOF,
HTTP Unavailable (real-Windows log; same config 193 ms in
v2rayN/Xray). Fix: V2rayStreamSettings::IsReality() (stored
security="tls"+pbk, or security="reality"; stale pbk with
security off is not Reality) included in TrojanVLESSBean::
NeedXrayExternal and VMessBean::NeedXrayExternal, so
NeedExternal=1 mapping for every Reality transport; main-core
routing/TUN/System Proxy/Split chain/stats/ping unchanged.
BuildXrayExternal: Reality branch for both stored forms, pbk
required (clear error), no allowInsecure/insecure/alpn in
Reality config, fingerprint default chrome + V2Ray preset names
normalized (chrome_100->chrome, randomizedalpn->randomized),
headerType=none omitted (tcp/kcp), grpc authority/multiMode,
ws early data. Import keeps fp for every transport (was dropped
for plain Reality under V2Ray core), grpc authority/mode, tcp
header path; export drops allowInsecure for Reality and keeps
fp; Clash VMess reality-opts + client-fingerprint/alpn added.
Xray Reality supports RAW/XHTTP/gRPC only; ws/httpupgrade
Reality now fails with that explicit Xray error instead of
silent unavailable. Harness: test/mod25_harness.cpp (54 checks,
generated configs validated with xray run -test). GUI rebuild
as section 4.

## 32. mod26: Split DNS respects system DNS

Cause: ProxiFyre dns Proxy mode with serverOverride=1.1.1.1
rewrote every port-53 destination, and the private core's
base-inbound port-53 -> dns-out rule hijacked again to core
DNS. User's adapter AdGuard got no queries/log while Split
ran; explicit nslookup server ignored. Fix: sub-option
appmode_dns_respect_system (default on). At Split start,
DetectSystemDnsServers (GetAdaptersAddresses, gateway
adapters first, loopback/TUN/TAP skipped) +
ResolveDnsOverride: respect + any public adapter DNS -> omit
serverOverride (ProxiFyre asks proxy for originally queried
server) AND MakeAppModeCoreConfig(dnsPreserveDestination)
drops dns-out rule both cores + sing-box
sniff_override_destination off, so port 53 exits via profile
to the asked server. Respect off / LAN-only / none detected
-> 1.1.1.1 old behavior, logged with detected servers.
Harness test/mod26_harness.cpp (31 checks) + proxifyre 95/95.
GUI rebuild as section 4.

## 33. mod27: Update available glow

Silent background check: startBackgroundUpdateCheck() from
MainWindow ctor, first check after 8 s then every 6 h
(UpdateCheckStartupDelayMs/UpdateCheckIntervalMs in
main/AppUpdate.hpp), same MakeNam/MakeRequest proxy/TLS as
manual CheckUpdate, failures silent (no dialog/log), one log
line when found. IsUpdateAvailable = numeric CompareVersions
> 0. Glow: label_update_available in mainwindow.ui above
toolButton_update, row height/width always reserved in
fixTopBarButtonSizes (no layout shift/clip), text
"Update available!" + QGraphicsDropShadowEffect (blur 18,
alpha 170) + stylesheet border/tint, QTimer 50 ms,
UpdateGlowColorAt over shuffled curated soft palette
(teal/violet/amber/rose/blue/mint), smoothstep blend,
2600 ms/colour. Manual check result also sets/clears glow.
Env hooks for testing: NKR_FORCE_UPDATE_GLOW=1,
NKR_DISABLE_UPDATE_CHECK=1. Harness test/mod27_harness.cpp.
GUI rebuild as section 4.

## 34. mod28: remove global Split DNS capture

ProxiFyre dns Proxy mode captures port 53 for every process
(Windows resolves centrally in Dnscache); upstream docs:
"all conventional DNS ... including the Windows DNS
Client's" and port 53 bypasses per-app rules in Direct mode.
No per-app DNS mechanism exists in app-config.json. Real-
Windows: Discord TCP-only in Split, AdGuard log showed all
PC requests with client = Split exit. Fix: BuildProxiFyre-
ConfigJson never emits dns section or empty-appNames DNS
rule (options.dnsProxy deprecated/ignored, default false,
appmode_dns_proxy migrated false on panel save, forced false
at start); Route DNS checkbox removed, note label added;
Respect system DNS retained for chained DNS destination
(DnsPreserveDestination no longer gated on dnsProxy); start
log states DNS not captured + detected adapter DNS.
Harness test/mod28_harness.cpp (25 checks, legacy dnsProxy
true/false x respect true/false); proxifyre 94/94, mod26
29/29 expectations updated. GUI rebuild as section 4.

## 35. mod29 PRE-RELEASE: restore mod25 Split/DNS

User: mod26-mod28 DNS changes broke Split; stable ground
mod25; every future build pre-release until user tests and
says make latest. Reverted exactly to mod25 source:
main/AppMode.hpp, main/NekoRay.cpp, main/NekoRay_DataStore.hpp,
main/ProxiFyreWin.hpp, ui/app_mode.cpp, ui/dialog_app_mode.cpp/.h,
test/proxifyre_harness.cpp, test/mod19_harness.cpp (global DNS
proxy on, serverOverride 1.1.1.1, Route DNS checkbox back).
Kept mod27 glow (AppUpdate/mainwindow/app_update).
IsBugVersion now mod10-16, mod23, mod26-28. Harness
test/mod29_harness.cpp. Release workflow must publish
prerelease:true, make_latest:false (see release-workflow/).

## 36. mod30 PRE-RELEASE: Update route choice proxy/direct

Clicking Update app (or Downgrade version) first asks:
Through Nekoray proxy vs Direct (no proxy), Cancel = no-op.
Choice remembered in config/update.ini (route=proxy|direct,
default proxy); proxy button disabled when no profile is
connected. Pure logic in main/AppUpdate.hpp (UpdateRoute,
ResolveUpdateProxy): Direct => QNetworkProxy::NoProxy set
explicitly on the QNetworkAccessManager, so check,
redirects, SHA256SUMS and ZIP all bypass any proxy;
ThroughProxy => connected profile's local inbound
(Socks5, Http for nekobox, auth + HostNameLookup) even
when sub_use_proxy is off. Silent background glow check
unchanged (proxy only when sub_use_proxy on, via
requireUseProxySetting). Route threaded CheckUpdate /
DowngradeVersion -> downloadAndInstallRelease(info,title,
route). Harness test/mod30_harness.cpp. Split/DNS files
untouched (mod25 identical). Pre-release until tested.

## 37. mod31 PRE-RELEASE: Split territory, channel, games, VPN, thin shell

Split: ProxiFyre global dns section removed forever (BUG1:
captured every process incl. Dnscache). mod28 removal alone
broke Discord (BUG2: port 53 bypasses all rules, poisoned
direct answers + bypassLan private ranges never captured).
Fix capture-then-sniff: engine bypassLan:false, LAN-direct in
private core, per-entry rules/ports/protocols unchanged,
private core sniff-override, port53 -> dns-out, remote DoH
via profile, AAAA suppressed, no FakeDNS. Non-selected apps
untouched. Limits: NXDOMAIN adapter DNS unrescuable, no-SNI/
IP-literal, UDP-only TCP direct by design.
Update: channel stable|prerelease persisted config/update.ini,
glow+manual respect it, BUG skipped; downloaded ZIP deleted
after successful install, user Install-from-ZIP never deleted.
Games compatibility checkbox default ON: Riot/Valorant
domains merged into WinINET ProxyOverride + WinHTTP bypass,
exact snapshot restore. Delete group in tab right-click menu
(confirm, running/remembered/Split/last-group handling).
VPN: Bypass-LAN default, sidecar DNS hijack after Split
chain, AAAA suppressed IPv6-off, MS/NCSI proxied real
answers, MTU clamp 1400, WinHTTP leftover restore, [VPN]
diag log. Harnesses test/mod31*_harness.cpp.
Releases: FROZEN thin-shell workflow (one user paste, last
manual step) triggers only; all logic in ci/build_release.sh,
ci/release_admin.sh, ci/detect.sh, ci/release_config.txt +
release_channel.txt (prerelease) + release_admin.txt
(rename-all, BUG mod10-16/23/26-28, prerelease mod29,
promote mod30). Stable ground mod25, mod30 promotion
pending. Pre-release until Windows-tested and promoted.

## 38. mod32 PRE-RELEASE: Split restored to mod30, CI path fix

mod31 CI run #33 failed: ci/build_release.sh cd build-root
then used repo-root paths (cache, GUI build dir, extra-cores)
and deps-cache hit exited the script. Fixed in ci/ only
(cd "$ROOT" after sibling fetch, skip-block not exit, Go
cores in subshell, extra-cores under $ROOT); workflow shell
unchanged. Split selection/usage/UI/DNS restored byte-
identical to mod30 (ui/app_mode.cpp, ui/dialog_app_mode.*,
main/AppMode.hpp, main/ProxiFyreWin.hpp, main/SplitStats.hpp,
translations); capture-then-sniff reverted, mod31 = BUG in
IsBugVersion + release_admin.txt run 2. DNS tradeoff as
mod30: Route DNS on = global, off = direct adapter DNS.
Kept mod31 games/delete-group/channel/ZIP-cleanup/VPN.
Stable/Latest = mod30. Pre-release until tested/promoted.
Split downloads always include JoinParts.bat.

## 39. mod33 PRE-RELEASE: identical to mod31, CI fixed

User tested mod31 local build all OK (problem was own
internet). mod33 = mod31 exactly (capture-then-sniff Split
DNS, games, delete group, update channel, ZIP cleanup, VPN)
with ci/build_release.sh path fix from mod32. mod31 is NOT
BUG (CI failed only): removed from IsBugVersion and
release_admin.txt (run 3). Stable/Latest = mod30.
Pre-release until tested/promoted. JoinParts.bat included.

## §40 mod34: VPN reverted to mod30
mod31 VPN TUN changes (VpnTun.hpp, sing-box-vpn.json DNS
hijack/Bypass-LAN/MTU clamp, ConfigBuilder VPN rules,
WinHTTP check) broke VPN alone and with Split on Windows.
mod34 restores db/ConfigBuilder.cpp and
res/vpn/sing-box-vpn.json byte-identical to mod30, deletes
main/VpnTun.hpp + test/mod31_vpn_harness.cpp, removes
CheckWinHttpForVpn. Split/games/delete-group/channel/ZIP
cleanup unchanged from mod33. Latest/stable = mod33.

## §41 mod35: games direct for external configs
VAL 59 System Proxy + Hysteria2, fine VMess: mod31 bypass list
missed riotgames.net/valorant.com/leagueoflegends.com/
riotcdn.com/riotstatic.net/rstatic.net/rgpub.io/rdatasrv.net
(+ apexes), so platform calls exited via the config and Riot
login queue rejected that exit. mod35 expands
RiotBypassEntries (13 suffixes apex+wildcard; EntryCovers fixed:
*.d never covers apex d), adds RiotDirectDomains/
RiotProcessNames, and ConfigBuilder GamesRulesActive (option on,
main config only, not test/export/Split-private) emits direct
domain+process rules before app/Microsoft/user rules in both
V2Ray and sing-box builders + direct DNS for Riot domains.
Split chain prepended still wins; VPN sidecar untouched.
Games toggle restarts running profile. Harness
test/mod31_games_harness.cpp 201 checks. Latest = mod33.

## §42 mod36: VPN TUN adapter DNS 8.8.8.8
Store/Xbox login 0x800704cf in VPN mode; WinHTTP reset was not
the cause (user-tested). User-directed fix: sing-tun adapter
itself gets 8.8.8.8. New main/VpnTunDns.hpp/.cpp: ApplyAsync
polls for nekoray-tun (172.19.0.1/28) after VPN on, snapshots
previous DNS to DataStore vpn_tun_dns_applied/prev (persisted
before change), elevated netsh set/add dnsservers static
8.8.8.8 primary + 8.8.4.4 index=2 validate=no, verify, log
[VPN] dns; UAC decline = warning only, VPN continues.
Restore() before sidecar stop / on exit puts back snapshot
(empty = dhcp/automatic), adapter gone = clear state;
RecoverOnStartup() crash recovery when VPN not remembered.
Hooks only in neko_set_spmode_vpn + startup recovery block.
No other VPN changes. Harness test/mod36_harness.cpp 12 checks.
Latest/stable = mod33.

## §43 mod37: VPN sidecar DNS hijack (direct)
Store/Xbox login 0x800704cf still on mod36 (TUN adapter DNS
8.8.8.8 confirmed via ipconfig). One change only:
res/vpn/sing-box-vpn.json route rules gain
{"protocol":"dns","outbound":"dns-out"} right after the
dns-in rule. dns-out uses existing dns-direct server
(%DNS_ADDRESS% = underlying://0.0.0.0 by default, detour
direct), so app DNS entering TUN resolves via adapter
resolver directly, never remote-via-SOCKS (mod31 mistake).
No MTU/bypass/main-core/Split changes. Harness
test/mod37_harness.cpp. Latest/stable = mod36.

## §44 mod38: VPN sidecar DNS 8.8.8.8 via profile
Mod37 log: hijack worked, underlying resolver 185.154.155.160 poisoned answers, Store still 0x800704cf. One change: res/vpn/sing-box-vpn.json dns server dns-remote 8.8.8.8 detour nekoray-socks; protocol dns rule kept. Harness test/mod38_harness.cpp. Latest/stable = mod36.

## §45 mod39: VPN DNS deadlock fix (mod38 BUG)
Mod38 user log 2026-12-28 22:44 Tehran: VPN completely broken
alone/+Split/+System Proxy, HTTP ping killed. Cause: sidecar
dns-remote 8.8.8.8 detour nekoray-socks + protocol=dns rule
captured nekoray_core.exe's own DNS (server domain) entering
TUN, looping DNS through the profile that needs that DNS.
Fix one rule: res/vpn/sing-box-vpn.json (both trees) gains
process_name [all bundled cores +/- .exe] -> direct BEFORE
protocol=dns; app DNS unchanged dns-out -> 8.8.8.8 via
profile. IsBugVersion += 38. Harness test/mod39_harness.cpp
20 checks both trees. Latest/stable = mod36.
Plus user-directed sing-box upgrade: sidecar only, official
SagerNet sing-box 1.14.11 windows-amd64 ZIP sha256
8cccfc8e6c8f1fe5c52095f62140b86c0b507a94b94010db4281b7dec7c27405
(matches GitHub digest; same pinned download CI already used
for ovpncore.exe, exe sha256 221a7ecb...), bundled as
singbox_core.exe + libcronet.dll + LICENSE-sing-box.txt; CI
copies from verified dl/sing-box + completeness gate. Main/
private nekobox_core unchanged (IS_NEKO_BOX + Split daemon).
Template migrated: log, dns type udp 8.8.8.8 detour
nekoray-socks final dns-remote, tun address[]/tag, socks
auth placeholder now leading-comma, sniff action, core
process direct, protocol dns hijack-dns, reject actions,
default_domain_resolver dns-remote; Split folder rules via
SplitExclusionRulesSingBoxEntries(newSingBoxFormat=true) ->
process_path_regex (?i)^escaped.* (prefix field removed in
1.14); external-core bypass + user process/CIDR + final as
before. Validated linux sing-box 1.14.11 check: base,
ipv6/strict/gvisor/mtu1400, mixed/auth/final-direct, split
chain+cidr (after regex fix). Old user override detected
(inet4_address/type dns/dns-out) -> warning log + bundled.
StartVPNProcess requires singbox_core.exe (clear error, no
nekobox fallback), early-exit <10s [VPN] error log;
StopVPNProcess taskkill singbox_core only; Linux script/pkill
singbox_core; BundledCoreExeNames + updater wait +=
singbox_core.exe. Harness 26 checks both trees.

## §46 mod40
Base mod37 perfect. Glow: background check always releases/latest, glow only if higher than installed. VPN: sidecar template core-process direct exclusion before protocol=dns rule; dns-remote 8.8.8.8 detour nekoray-socks. No singbox_core.

## §47 mod41
Base mod37 ⭐ PERFECT BUILD exactly: VPN sidecar template,
dialog_vpn_settings, ConfigBuilder, mainwindow, AppMode,
SplitExclusion, DataStore/NekoRay restored byte-identical
mod37; no singbox_core/libcronet, no adapter choice, CI
build_release.sh back to mod37. IsBugVersion += 38,39,40.
Glow: background check always releases/latest (Stable),
glows only if Latest > installed; manual channel unchanged.
Update ZIP cache: verified release ZIPs kept in
config/update-cache/ (+ .sha256 sidecar, all versions kept,
survives update copy since config/ excluded); Downgrade
picker 💾 cached marker + detail; cached install verifies
SHA-256 (SHA256SUMS/sidecar), corrupt cache dropped and
fresh download once; Install-from-ZIP release-named ZIPs
also cached, user file untouched. Harness
test/mod41_harness.cpp 21 checks both trees.

## §48 mod42
Routing IP/Domain six lists checkable like app lists: checkbox enable/disable (#disabled: lines in existing keys, config generation skips #), input type/paste Enter/Add multi-entry, Remove selected/Delete, double-click edit. Preset/Custom/Default unchanged. Harness test/mod42_harness.cpp 18 checks both trees.

## §49 mod43
Split domain/IP rules: storage appmode_domain_rules (scope TAB mode TAB pattern, #disabled: prefix; empty scope=global, else app entry text). Direct checkbox per app/domain row greys TCP/UDP. Effective capture = app routed protocols union applicable routed domain protocols (engine + main chain snapshot); private core rule order per-app domain/IP > global domain/IP > sniffed-domain rescue > LAN > entry inbound, direct/unchecked protocols bypass when domain rules exist. Direct DNS: V2Ray freedom AsIs + localhost DNS server for direct domains; sing-box dns-direct underlying:// detour bypass + DNS rules (routed patterns first). Routed re-resolves by hostname through Split config. No domain rules = mod42 exactly. Harness test/mod43_harness.cpp 33 checks.

## §50 mod44
Split UI correction: giant domain section removed, panel compact
820x540 (size key app-mode-mod44). Per-app Domains button opens
manager dialog; named global domain groups in Apps list
(appmode_domain_groups, scope @group:Name, group mode caps rules
by intersection, disabled group inert). Migration empty-scope ->
@group:Global. Fix: ParseSplitDomainRules trimmed leading tab
(global scope) so global rules never showed/applied. Program menu
Open program folder. Harness test/mod44_harness.cpp 106 checks.

## §51 mod45
Live Split editing: capture superset (all entries Full TCP+UDP to stable slot relay ports; private core enforces mode/disabled/domain, direct=bypass system DNS). Per-entry relay (main/SplitRelay.hpp) fronts private-core generations; live edit starts new generation beside old, atomically switches relay targets, old drains (torn down next switch/stop). Queue: one change, controls lock, Applying/Rule changed, failure restores applied settings snapshot. Engine restart only capture-set growth/includeChildren (ProxiFyre no hot reload). Harnesses test/mod45_relay_harness.cpp + test/mod45_core_harness.cpp.

## §52 mod46
Per-entry generation isolation: ChangedSlots diff (entry mode/enabled/per-app rules; config/bypass/global rules = global), relay SetTarget only changed slots, generations list kept until untargeted + relay activeForTargetRange==0 (reaped in monitor), stats summed across generations. Staged Apply/Discard + pendingChanges summary in panel; no auto-apply; failure keeps pending. Harness test/mod46_harness.cpp.

## §53 mod47
Split UI fixes: domain manager Apply/Discard inside dialog
(mirrors panel pending state, queued applyLiveSplitEdit /
restoreAppliedSplitSettings); preset domain sets
main/SplitDomainPresets.hpp (YouTube/Twitch/Discord/Google/
Microsoft-Xbox/Steam/GitHub/Telegram/Spotify/Netflix,
MergeSplitDomainPreset dedupes + re-enables disabled, scope
match group-name/app-key); panel Apply/Discard/pending row at
top; panel+manager no scroll wrapper, layout shrinks with
window (list takes slack), sizes remembered
config/dialog-sizes.ini keys app-mode-mod47 /
app-mode-domain-manager. Harness test/mod47_harness.cpp.

## §54 mod48
Update-cache management: AppUpdate helpers list/total/remove
one/clear all (known release ZIP names + .sha256 sidecars
only, symlinks/dirs/unknown files refused); Downgrade picker
cache row size + Delete cached version + Clear cache with
confirm + in-place refresh. Crash fix: Split rows looked up
by text+group (findSplitItem), refreshAppItem validates
membership by pointer comparison — Domains lambda no longer
dereferences an item fillApps() deleted during the modal
manager (dump c0000005 refreshAppItem vtable garbage).
Stuck-Apply fix: no-op apply (config key unchanged, e.g.
global group cap) bumps result seq + snapshots; 20 s
checkLiveApplyTimeout watchdog in panel/manager/apply
unlocks and keeps pending for retry/Discard.
Harness test/mod48_harness.cpp.

## §55 mod49
Domain groups lose group mode: row = enable + Domains… only,
domains carry TCP/UDP/Direct. SplitDomainGroup.legacyMode
parsed from mod44-48 "name\tmode" lines, MigrateSplitDomainRules
folds it into group rules by intersection once and clears it;
SerializeSplitDomainGroups writes name only; Effective rules
use each domain's own mode (no cap). Apply audit:
ui.reloaded clears applying before Running check, Discard
enabled whenever pending (panel+manager), manager no-op
hint instant, canonical group dirty check. Harness
test/mod49_harness.cpp.

## §56 mod50
Row meta in `appmode_row_meta` (`main/SplitRowMeta.hpp`):
domains on/off, visual order, custom name, icon path.
Guidance text from `ExplainSplitRow`. Harness
`test/mod50_harness.cpp`.

## §57 mod51

Fixed-width stats/Domains columns (240/112 px) in the Split
panel. Domain manager Copy selected/all + Ctrl+C (patterns,
one per line). Priority by list order:
`EffectiveSplitDomainRulesForApps` expands a global group's
rules only to apps below it (or Direct apps anywhere);
Dom-off app blocks global too; per-app beats expanded global
(builders emit per-app first, `fromGlobalGroup` second).
Catch-all `@catchall` synthetic entry always last; stored
`appmode_catchall_enabled/mode`; ProxiFyre `appNames: [""]`
rule emitted last only when enabled (off = never captured);
toggle = engine restart via captureGrows. Order/catch-all
are pending Apply changes. Harness `test/mod51_harness.cpp`
24/24. Not Windows-tested yet; catch-all relies on
ProxiFyre's documented empty-appNames catch-all.

## §58 mod52

Split priority simplified in
`EffectiveSplitDomainRulesForApps`
(`main/SplitDomainRules.hpp`): group rank >= app rank =
never expands to that app (Direct exception removed);
group above expands only when the app's Dom is OFF or its
row is Direct; Dom ON + routed = own domains control,
group above ignored; per-app rules still emitted before
expanded global rules (`fromGlobalGroup`). Catch-all
`@catchall` expansion unchanged (Dom-on catch-all always
receives group rules, Dom-off blocks them). Guidance in
`ExplainSplitRow` (`main/SplitRowMeta.hpp`), global
Routing summary, help, domain-manager headers, Dom/order
pending text (`ui/dialog_app_mode.cpp`) updated to the
same rule. Harness `test/mod52_harness.cpp` covers the
full matrix: group below+Direct/Dom-off no touch, group
above+Dom-off touch, group above+Direct touch, Chromium
Dom-off+Direct touch, group above+Dom-on routed
(Full/TCP/UDP) no touch, per-app kept/beats global,
group Dom-off/disabled, catch-all unchanged. Not
Windows-tested yet.
Everything/disabled rule (same mod52): Everything ON
ignores enabled own rules (capture first-match + own
slot); a disabled listed entry is treated as not there --
`BuildProxiFyreConfigJson` emits no capture rule for it
(falls through to the empty-appNames catch-all rule),
`SplitCoreEffectiveApps` makes its private-core slot
enforce the Everything mode (main-chain/stale-capture
traffic), and `EffectiveSplitDomainRulesForApps` drops its
own/group-expanded rules and clones Everything's own +
group-expanded rules to it. Live enable/disable/add/remove
with Everything ON either side restarts the engine
(capture set changed); Everything OFF both sides =
exactly mod50 (disabled entry keeps superset capture,
slot bypasses, untouched). Harness cases cover capture
config, core-effective apps, domain-rule cloning, and
Everything-off invariance. Stable ground: mod50 =
Latest + perfect build (supersedes mod44/mod42).
Everything alongside rules + DNS (same mod52): capture
(`BuildProxiFyreConfigJson` slotMap arg) and main-chain
snapshot (`SplitExclusionSnapshotApps`, `#chain:<slot>:`
prefix, `AppRoutingEntry.chainSlot`) use stable core
slots, not list position; disabled+Everything chains to
the Everything slot. Private-core rule order: localhost
by name direct, domain/IP rules, sniffed-domain rescue,
then loopback/LAN CIDR-direct -- filtered 127.0.0.1/
private adapter-DNS answers for routed domains
re-resolve through the Split config (SNI/Host/QUIC sniff
override, both cores). `SplitDnsSuffixes`: routed DNS
suffixes win, direct suffixes under a routed suffix are
dropped from the core DNS module; V2Ray DNS servers
routed-first (was localhost-first by prepend order).
Engine DNS: Everything ON + Full only, `dns:{mode:Proxy,
proxyId:nekoray-split-catchall,serverOverride:1.1.1.1}`
(global engine policy incl. Dnscache; Direct listed
apps' DNS tunneled in that mode, traffic direct).
Everything OFF/not Full: no dns section (mod50).
Live Everything Full-ness change restarts the engine.
Harness covers slot capture/chain, DNS gating, suffix
filter, rule order both cores.


## §59 mod53

Split bootstrap pinning (`main/AppMode.hpp`
`SplitBootstrapHostsIn`/`PinSplitBootstrap`/
`PinSplitBootstrapExternalJson`, `ui/app_mode.cpp`
`BuildPrivateProfileConfig`): before engine capture
starts (generation built first, engine launched after;
refreshed on every start/live apply/new generation) the
Split server hostname(s) -- private-core outbound
server/address, mapping-inbound override, external-core
JSON server/endpoint, profile serverAddress -- are
pre-resolved via `QHostInfo::fromName` (system/adapter
DNS, worker thread) and pinned to IPs in the private
core (proxy + split-entry copies + chain hops + mapping
inbounds) and direct external-core JSON configs/temp
files + exact host[:port] args; Naive gets
`--host-resolver-rules=MAP <name> <pinned IP>`. Implicit
SNI/ws-Host/http-Host/grpc-authority/xhttp-host names
are made explicit with the real hostname before pinning.
Unresolvable: clear log, unpinned, private-core DNS
fallback rule for that name only (V2Ray localhost
`full:<host>` first / sing-box `dns-direct` domain rule
first), engine DNS tunnel disabled that session
(`dnsTunnelBootstrapOk=false` via
`PrivateInstance.bootstrapPinFailed`). Remote DoH is
IP-literal `https://8.8.8.8/dns-query` in the private
V2Ray core (was dns.google, itself a bootstrap lookup)
and in external Xray configs (`fmt/Bean2External.cpp`,
dns tag + routing inboundTag dns -> proxy), so
destination hostnames re-resolve through the tunnel,
never adapter DNS. Everything DNS tunnel
(`SplitEverythingDnsTunnel`, `main/SplitDomainRules.hpp`)
now Full **and TCP-only** (only DNS tunneled in
TCP-only, other UDP direct; catch-all slot port-53
both protocols -> dns-out in `SplitDnsPortRules*`);
UDP-only/Direct/off unchanged. Engine restart when the
DNS-tunnel boolean changes (Full<->TCP-only no restart).
Harness `test/mod53_harness.cpp`. Not Windows-tested yet.

## §60 mod54

Split DNS Proxy for any routed entry (`SplitDnsProxyNeeded`
+ `SplitEntryRouted`, `main/SplitDomainRules.hpp`): engine
`dns` section was Everything-only (mod52/53), but Windows
conventional DNS is sent by Dnscache (svchost.exe), not the
routed app, so with Everything off it escaped to the
adapter resolver (AdGuard 185.154.155.160) and poisoned
answers broke Twitch icons pre-connection. Now
`BuildProxiFyreConfigJson` emits DNS Proxy whenever any
routed entry exists (enabled Full/TCP/UDP app/folder,
Everything routed, or Direct entry + routed domain rule),
via a dedicated DNS-only rule `nekoray-split-dns`
(appNames `nekoray-split-dns-only.invalid.exe` matches no
real program, captures no traffic; endpoint = private base
inbound) -> base port-53 -> dns-out through the pinned
Split config, serverOverride 1.1.1.1. `SplitDnsPortRules*`
(`main/SplitStats.hpp`): base + routed entries both
protocols -> dns-out (DNS is the TCP/UDP-only exception),
Direct app-own DNS bypasses, Direct+routed-domain both
protocols. Honest global scope in log/panel/README:
Direct/unlisted conventional DNS queries may also be
tunneled (Dnscache unattributable), traffic stays direct;
Everything off captures no unlisted traffic; no routed
entry = no dns section, exactly mod50. Pin hardening
(`SplitPinIpLooksPoisoned`/`SplitBootstrapDohUrls`/
`SplitParseDohJson`, `main/AppMode.hpp`;
`ResolveBootstrapHostViaDoh`, `ui/app_mode.cpp`):
system-DNS failure or loopback/private/CGNAT answer ->
IP-literal DoH fallback (8.8.8.8/1.1.1.1/8.8.4.4 dns-json,
4 s each, server hostname only) before pin failure
disables DNS Proxy; poisoned-looking system answer kept
only when DoH gives no public answer (LAN server), with
warning. `FlushWindowsDnsCache` (`ipconfig /flushdns`)
runs in `LaunchEngine` after engine-ready. Live apply
restarts the engine when the DNS-Proxy boolean or the pin
state flips. Harness `test/mod54_harness.cpp`. Not
Windows-tested yet.

## 61. mod55 (PRE-RELEASE): continuous logs + adapter DNS switch

On top of mod54; Latest/stable/perfect = mod53
(only perfect build). Two user-visible changes, nothing else:

1. **Continuous log system** (`main/AppLog.hpp`, header-only,
   wired from `main/main.cpp`, `ui/mainwindow.cpp`,
   `ui/app_mode.cpp`, `ui/dialog_app_mode.cpp`,
   `db/TrafficLooper.cpp`, `sys/ExternalProcess.cpp`):
   `logs/` beside the exe (fallback `config/logs`),
   `app-`/`core-`/`connections-YYYY-MM-DD.log`, timestamped,
   open-append-flush-close per line, 10 MiB size rotation,
   keep 14 files per channel. Settings snapshot (allowlist
   keys only; secret keys redacted structurally, custom JSON
   parsed-and-redacted or omitted) and Split snapshot (rows
   in priority order, TCP/UDP/Direct, Dom, domain rules,
   global groups, Everything catch-all, effective rules,
   config name/protocol only) on program start, Split start
   and Apply, also written as `logs/settings-snapshot.json`
   / `logs/split-snapshot.txt`. Every line passes
   `applog::Redact` (share links, URL userinfo, Bearer/Basic,
   key=value secrets, `-token` args, UUIDs, long hex/base64);
   the external-core environment is no longer logged at all.
   Connection log from main core + Split private core
   (`enable_nekoray_connections` always on; UI list still
   opt-in): app/rule via `split-entry-<slot>`, domain/IP,
   TCP/UDP, routed/direct/blocked/dns-tunnel, matched domain
   rule, DNS decision. Honest limits: core list has no
   process field, v2ray omits dns-out/direct, 100-entry cap.
   Apply/Discard log the pending list + result/timeout;
   Split/System Proxy/VPN Start/Stop events; session marker
   + clean-exit marker, previous unclean shutdown detected
   and logged (second-instance wake-up cannot fake it: init
   is after RunGuard; `-many` disables the marker). UI:
   Program menu + Split panel **Open logs folder** /
   **Export diagnostics ZIP** (stored ZIP written by
   `applog::ExportDiagnostics` in the program folder: recent
   redacted log tails capped at 1 MiB each + snapshots +
   ProxiFyre log tails, path shown to the user).

2. **Stronger Split DNS: adapter switch**
   (`main/SplitAdapterDns.hpp/.cpp`, lifecycle in
   `ui/app_mode.cpp`). While Split runs with a routed entry:
   local DNS listener on 127.0.0.1:53 (+ ::1:53 if bindable)
   forwarding DNS-over-TCP via SOCKS5 to the stable relay
   base inbound → private-core port-53 rule → dns-out
   through the pinned Split config; every query logged.
   Adapter DNS is switched to the listener only after, in
   order: server-hostname pin succeeded (pin failure = no
   switch), private core + engine running, listener bound,
   self-test query answered through the tunnel. Exact
   original adapter DNS (per adapter, per IPv4/IPv6: static
   list in order or DHCP mode, from registry
   NameServer/DhcpNameServer) is persisted (DataStore
   `split_adapter_dns_applied`/`split_adapter_dns_snapshot`
   + `logs/adapter-dns-snapshot.json` + marker) BEFORE the
   elevated netsh switch; before/during/after-restore states
   are logged and verified (`SnapshotPointsAtLocal`,
   `SnapshotRestoredEqual`; DHCP lease changes still count
   as exact). Restore on Stop, live Apply to no-routed,
   finish(), and next program start after a crash
   (`RecoverOnStartup`). Any pin/bind/self-test/UAC failure
   leaves adapter DNS untouched with a loud log and the
   mod54 ProxiFyre DNS Proxy as fallback. Direct traffic
   stays direct; only its conventional DNS tunnels while
   Split runs.

Harness: `test/mod55_harness.cpp` (redaction, snapshot
redaction/structure, Split snapshot, connection formatting,
logger rotation/keep-N/crash markers, diagnostics ZIP
contents + no secrets, adapter snapshot parse/apply/restore
exactness incl. order and DHCP, DNS packet helpers, source
checks). GUI cross-compile clean. **Not tested on real
Windows**: adapter switch, UAC prompts, port-53 conflicts,
Dnscache behavior and exact restore need the user's test;
mod55 stays PRE-RELEASE until then.

Fast Apply (same mod55): removed the validate build in
`ReloadPrivateForConfigChange` (it repeated the full
bootstrap pin, then `StartGeneration` repeated it again --
main Applying... stall on config switch to e.g. Hysteria;
generation failure still keeps old generation/engine).
Pin cache 10 min (`CachedBootstrapPin`), system DNS
bounded 3 s on a detached thread (`ResolveSystemDnsBounded`,
QHostInfo has no timeout), DoH endpoints race in parallel
2.5 s total (was serial 3x4 s), DNS-cache flush bounded
2 s and skipped on live-Apply engine restart while adapter
DNS already applied, no redundant flush after adapter
switch (netsh script flushes), readiness polls 100/80 ms
-> 25/20 ms, self-test bound 3.5 s. Per-stage
`[apply-timing]` lines in the app log (pin/cache/DoH,
daemon, build+pin, load+exts+wait-port, engine stop/
restart, adapter-dns bind/self-test/ensure/restore, Apply
total).

## 62. mod56 (PRE-RELEASE): fake-IP Split DNS + faster Apply

On top of mod55; Latest/stable/perfect = mod53 (only
perfect build). User test of mod55: working, Apply
faster, Twitch avatars still broken with custom adapter
DNS 185.154.155.160. Proxifier "Resolve hostnames through
proxy" (fake IPs) fixes Twitch; automatic DNS detection
breaks it. mod56 implements that shape:

1. **Fake-IP** (`main/SplitFakeIp.hpp` std-only map +
   SOCKS rewrite helpers; policy/decision/response
   synthesis in `main/SplitAdapterDns.hpp`, attribution +
   forwarding in `main/SplitAdapterDns.cpp`, dest rewrite
   in `main/SplitRelay.hpp`, lifecycle in
   `ui/app_mode.cpp`). The mod55 local listener attributes
   each query by source port -> PID -> exe path (Windows
   extended TCP/UDP table, ancestors when includeChildren)
   and decides (`DecideDns`):
   - attributable routed app (entry mode + domain rules,
     per-app > expanded global > global, mirroring core
     order): fake A 198.18.0.0/15 / AAAA 2001:db8::/32,
     TTL 60, HTTPS/SVCB NODATA, PTR for fake reverse;
   - attributable Direct/unlisted: real answer from the
     ORIGINAL adapter resolver, untouched (direct socket,
     UDP then TCP on truncation; tunnel only as a logged
     fallback if the original does not answer);
   - Dnscache/unknown (unattributable): Everything off =
     mod55 real answer via private-core dns-out;
     Everything routed on = fake, except direct-only
     domain rules;
   - bootstrap/pin hostname, localhost/LAN names, own
     processes: never faked, original resolver. Pinning
     itself is unchanged (mod53/54/55).
   The relay rewrites SOCKS5 TCP CONNECT and UDP datagram
   dest fake-IP -> original hostname (blind byte-exact
   fallback for non-SOCKS/unmapped), and UDP replies back
   to the fake dest; the private core dials by hostname
   through the pinned Split config, never the adapter
   answer. One index per hostname drives both families.
   The map lives in the Split session: persists across
   live Apply (policy refreshed, adapter untouched), and
   is cleared on Stop only after adapter restore +
   resolver-cache flush. Limits: Dnscache-only apps get
   real tunnel answers with Everything off; browser
   Secure DNS/DoH bypasses fake-IP; non-A/AAAA types
   tunnel real; a genuine 198.18.0.0/15 or 2001:db8::/32
   destination that collides with an allocated index
   would be rewritten (documented ranges, accepted).
2. **Faster Apply**: incremental engine-log polling
   (`appmode::EngineLogTail`, only appended bytes, split-
   needle tail, directory refresh 500 ms); Win32 adapter
   snapshot (`GetAdaptersAddresses` + registry
   NameServer/DhcpNameServer, no PowerShell);
   in-process `DnsFlushResolverCache` (dnsapi.dll,
   ipconfig fallback); cached ProxiFyre payload hash
   (path+size+mtime); shorter polls (port/engine-ready/
   engine-stop/monitor); `[apply-timing]` stages include
   engine-payload-verify, win32-snapshot, fake-ip policy
   update, dns-cache-flush (stop).

Harness: `test/mod56_harness.cpp` (map, response
synthesis, decision matrix, SOCKS rewrite units + live
relay TCP/UDP, log tail, hash cache behavior, source
checks). GUI cross-compile clean. **Not tested on real
Windows**: attribution, fake-IP in Chrome/Twitch,
Dnscache/Everything behavior, exact restore and Apply
timing need the user's test; mod56 stays PRE-RELEASE
until then. Latest/stable/perfect remains mod53.

## mod57

SNI/Host sniff-override routed TCP (existing private-core destOverride verified), QUIC UDP/443 block for TCP-routed entries in SplitStats, block outbound ensured in AppMode, sni-rescue connection logging, Domains checkbox label width 92. Harness test/mod57_harness.cpp.

## mod58

User patch mod57-split-dns-fix: SnapshotPointsAtLocal ignores empty family, anyLocal required; FakeIpPolicy.allowFake gate, policy.allowFake=false in ui/app_mode.cpp, routed RealTunnel real answers. Harness test/mod58_harness.cpp.

## mod60 (PRE-RELEASE)

From mod58 ground; mod59 BUG/deleted (release_admin `delete
2.28-mod59`, exact tag+release, idempotent; Rescue checkbox
and all per-rule rescue code removed, legacy `rescue:` meta
token parsed+dropped, sniff/QUIC always on). Server-pin fix
kept narrowed: only `fakedns` subtree and `dns.servers`
resolver list skipped in bootstrap collect/pin walk.
Staged DNS never both: EnsureAdapterDns (listener bind
retry x3, IPv6 UDP/TCP independent, self-test A+AAAA must
return public answers, retry once) runs BEFORE LaunchEngine;
adapter success -> engineDnsProxy=false, failure ->
engine DNS Proxy fallback in same launch, adapter untouched,
Split+SNI keep working, never dead DNS. Adapter snapshot
gains v4Bound/v6Bound (unicast present; legacy JSON defaults
bound=servers present): bound families switched/restored
even when original servers empty (restore source=dhcp),
unbound ignored, IPv6 leak fails verification when ::1
listener down; apply/restore scripts retry each netsh once,
log per-family errorlevel + show dnsservers; verify loops
4x400ms; drift check on live Apply (restore+reapply).
Routed/tunnel DNS real public only: FilterPublicDnsAnswers
strips private/loopback/link-local/CGNAT/documentation/
198.18/fake A/AAAA + drops NS/AR, all-private retried once
then SERVFAIL; HTTPS/SVCB NODATA on tunnel decision.
Listener concurrency: slot queue 512 forwards wait 8s (was
64-cap SERVFAIL), UDP write mutex, 200ms attribution table
cache, setSocksPort updates impl_ (bug fix). Harness
test/mod60_harness.cpp. GUI cross-compile; not tested on
real Windows. Latest/stable/perfect = mod53 only.
