#pragma once

#include <QString>
#include <QStringList>

// mod31: "Games compatibility (Riot/Valorant)" sub-option of System
// Proxy (checked by default, visible only while System Proxy is on,
// exactly like the mod5 Microsoft Store & services sub-option).
//
// Bug: with System Proxy active, VALORANT fails at startup with
// "There was an error connecting to the platform" (VAL 59,
// LoginQueueFetchTokenFailure: the Riot Client cannot fetch the
// login-queue token). Stopping the proxy, starting the game and
// re-enabling the proxy works, which points at the Riot Client /
// game platform HTTPS calls being sent through the local proxy.
// Fix: while System Proxy is on and this option is checked, merge
// Riot/Valorant bypass entries into
//   1. WinINET ProxyOverride (HKCU Internet Settings; what the
//      Riot Client and other desktop apps read), and
//   2. the WinHTTP bypass list (netsh winhttp set proxy
//      bypass-list=...; what services / WinHTTP consumers read),
// without clobbering entries the user already had. The exact
// previous values are snapshotted in DataStore before applying and
// restored verbatim on uncheck, System Proxy off, exit and crash
// recovery, like MsServices. If WinHTTP is direct (no proxy), there
// is nothing to bypass and WinHTTP is left alone (netsh requires a
// proxy-server value; Microsoft Learn, "Netsh.exe commands").
//
// Domain list (kept tight; sources checked 2026-12-28):
//   *.riotgames.com   auth.riotgames.com (login),
//                     entitlements.auth.riotgames.com (entitlement
//                     token), account/data/status.riotgames.com,
//                     clientconfig.rpg.riotgames.com (Riot Client
//                     config), riot-geo.pas.si.riotgames.com (geo /
//                     PAS token), {region}.chat.si.riotgames.com
//                     (chat/presence). Endpoint reference:
//                     https://techchrism.github.io/valorant-api-docs/common-components.html
//                     and https://github.com/ajaxfnc-yt/valorant-thing/blob/HEAD/val.md
//   *.pvp.net         pd.{shard}.a.pvp.net (player data/store),
//                     glz-{region}-1.{shard}.a.pvp.net (party /
//                     pre-game / current game),
//                     shared.{shard}.a.pvp.net (content/config).
//                     Same references as above.
//   *.riotcdn.net     Riot patcher/CDN hosts, e.g.
//                     sieve.services.riotcdn.net,
//                     valorant.secure.dyn.riotcdn.net. Valorant
//                     target list:
//                     https://help.firewalla.com/hc/en-us/articles/18275537085075-Tutorial-Blocking-Specific-Games-with-Firewalla-Using-Target-Lists
//   playvalorant.com  official VALORANT site / client web content
//   *.playvalorant.com  (same Firewalla / Riot domain lists;
//                     valorant.com itself is not a client platform
//                     host in any source, so it is not included)
//   *.vivox.com       Vivox voice signalling used by VALORANT
//                     (Firewalla target list above). Voice audio is
//                     UDP and never used the system proxy; this only
//                     keeps its HTTPS signalling direct too.
// mod35 (user report: VAL 59 with System Proxy on a Hysteria2
// profile, fine on VMess): the mod31 list missed Riot hosts the
// client also uses, so those calls entered the proxy and exited
// through the selected config -- Riot's login queue rejects some
// exits (datacenter/region) and accepts others, which is why it
// looked config-dependent. Added from the v2fly domain-list-
// community "riot" list and Valorant blocklists (checked
// 2026-12-28): riotgames.net, riotcdn.com, riotstatic.net,
// rstatic.net, valorant.com, leagueoflegends.com, rgpub.io,
// rdatasrv.net, plus apex entries (WinINET "*.domain" does not
// match the apex). Defence in depth in db/ConfigBuilder.cpp:
// while this option is on, the main core (V2Ray and sing-box,
// internal and external/mapping profiles alike) also routes
// Riot domains AND Riot process names direct and resolves Riot
// domains via direct DNS (never FakeDNS), so a host that misses
// the WinINET bypass -- or an app that ignores it -- still never
// exits through the config. Split chain rules keep precedence
// (a Split-selected Riot app still uses the Split profile) and
// the private Split instance gets no such rule.
// Wildcard form "*.domain" is the documented WinINET/WinHTTP bypass
// syntax (Microsoft Learn, "Working with Proxy Servers": "*.example.com"
// bypasses entries ending in .example.com); the apex is listed
// separately only where the apex itself is used (playvalorant.com).
//
// NO_PROXY / HTTP_PROXY environment variables are deliberately NOT
// persisted: Nekoray does not launch the Riot Client, so a per-process
// variable would never reach it, and writing the user's persistent
// environment is invasive and goes stale when ports change.
//
// Honest limit: this only stops Riot platform hosts from being sent
// through the system proxy. VAL 59 can also be a Riot-side login
// queue outage, Vanguard, firewall or plain network problem (Riot's
// own fix is restart the Riot Client and check support banners), and
// a game/Riot Client that is already running may keep its cached
// proxy settings until restarted.
namespace NekoRay::games {

    // The bypass entries merged in while the option is active.
    QStringList RiotBypassEntries();
    // mod35: same hosts as core routing domains ("domain:" suffix
    // form, apex included) for the direct rule + direct DNS in
    // db/ConfigBuilder.cpp.
    QStringList RiotDirectDomains();
    // mod35: Riot executable names routed direct by process in
    // the main core (covers IP-literal / unlisted hosts).
    QStringList RiotProcessNames();

    // Pure bypass-list helpers (unit-tested in the harness).
    // Lists are semicolon-separated, as WinINET/WinHTTP store them.
    // Merge preserves existing entries verbatim and in order
    // (including "<local>"), appends only missing entries, and
    // de-duplicates case-insensitively. An existing entry that
    // already covers an added one (e.g. "*.riotgames.com" or a
    // broader "*.com" the user set) also counts as present.
    QString MergeBypassList(const QString &existing, const QStringList &add);
    // Remove exactly the given entries (case-insensitive), keeping
    // everything else verbatim and in order.
    QString RemoveBypassEntries(const QString &existing, const QStringList &remove);
    // True when every entry of `wanted` is present in `list`
    // (exact entry, case-insensitive; coverage by a broader user
    // wildcard does not count here, this checks our own merge).
    bool BypassListContainsAll(const QString &list, const QStringList &wanted);
    // Would this bypass list send `host` direct? Implements the
    // "*.domain" (any subdomain) and exact-host entry forms plus
    // "<local>" (dotless hostnames); used by the harness sanity
    // checks, not by the apply path.
    bool BypassListMatchesHost(const QString &list, const QString &host);

    // Pure script builders (unit-tested in the harness). Both set
    // the WinHTTP proxy and bypass list together because netsh
    // requires proxy-server; the proxy value passed in is the one
    // already configured (Nekoray's via MsServices, or the user's),
    // never a new one invented here. advproxy machine settings are
    // written too, mirroring MsServices, so both WinHTTP surfaces
    // agree.
    QString BuildWinHttpApplyScript(const QString &proxy, const QString &mergedBypass,
                                    const QString &logPath);
    QString BuildWinHttpRestoreScript(const QString &prevProxy, const QString &prevBypass,
                                      const QString &logPath);

    // Windows only; on other platforms logs and returns false.
    // Updates DataStore games_* state and saves it (snapshot is
    // saved before anything is changed, so crash recovery can
    // restore). Never throws; on failure *error says exactly what
    // did not apply. httpPort is only used to recognise the WinHTTP
    // proxy MsServices set for Nekoray (in that case the Riot
    // entries were already merged by the Microsoft apply script and
    // no second administrator prompt is needed).
    bool Apply(int httpPort, QString *error = nullptr);
    // Restore the exact snapshotted ProxyOverride / WinHTTP values.
    // winHttpSubsumedByMsRestore: the caller is about to run
    // ms::Restore(), which rewrites the whole WinHTTP proxy+bypass
    // anyway, so the WinHTTP part here is skipped (avoids a second
    // administrator prompt on System Proxy off / exit when both
    // sub-options are on). Only pass true when ms_applied is set.
    bool Restore(QString *error = nullptr, bool winHttpSubsumedByMsRestore = false);

} // namespace NekoRay::games
