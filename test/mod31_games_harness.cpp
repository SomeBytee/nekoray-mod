// mod31 harness: Games compatibility (Riot/Valorant) System Proxy
// bypass merge / exact restore / domain-list sanity. Pure logic in
// main/GamesCompat.cpp (+ the mod31 extra-bypass parameter of
// main/MsServices.cpp). Separate file from test/mod31_harness.cpp
// (update channel) so the two mod31 tracks do not clobber each other.
//   g++ -std=c++17 -fPIC -ffunction-sections -I. \
//       test/mod31_games_harness.cpp main/GamesCompat.cpp \
//       main/MsServices.cpp \
//       $(pkg-config --cflags --libs Qt5Widgets Qt5Network) \
//       -Wl,--gc-sections -o /tmp/mod31_games_harness
//   QT_QPA_PLATFORM=offscreen /tmp/mod31_games_harness
#include <QApplication>
#include <QRegularExpression>
#include <cstdio>
#include "main/GamesCompat.hpp"
#include "main/MsServices.hpp"
using namespace NekoRay::games;
static int failures = 0, checks = 0;
#define CHECK(c, m) do { checks++; if (!(c)) { failures++; std::printf("FAIL %d %s\n", __LINE__, m); } } while (0)

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    const auto entries = RiotBypassEntries();

    // ---- domain list sanity ----
    CHECK(entries.size() == 26, "mod35 list: 13 suffixes apex+wildcard");
    CHECK(entries.contains("*.riotgames.com"), "riotgames wildcard");
    CHECK(entries.contains("*.pvp.net"), "pvp.net wildcard");
    CHECK(entries.contains("*.riotcdn.net"), "riotcdn wildcard");
    CHECK(entries.contains("playvalorant.com"), "playvalorant apex");
    CHECK(entries.contains("*.playvalorant.com"), "playvalorant wildcard");
    CHECK(entries.contains("*.vivox.com"), "vivox wildcard");
    // mod35 additions (missed hosts caused config-dependent VAL 59)
    for (const char *e: {"riotgames.com", "*.riotgames.net", "riotgames.net",
                         "*.riotcdn.com", "*.riotstatic.net", "*.rstatic.net",
                         "valorant.com", "*.valorant.com",
                         "leagueoflegends.com", "*.leagueoflegends.com",
                         "*.rgpub.io", "*.rdatasrv.net"}) {
        CHECK(entries.contains(e), e);
    }
    {
        auto domains = RiotDirectDomains();
        CHECK(domains.size() == 13, "13 core direct domains");
        CHECK(domains.contains("domain:riotgames.com"), "core domain form");
        CHECK(domains.contains("domain:valorant.com"), "core valorant domain");
        for (const auto &d: domains) CHECK(d.startsWith("domain:"), "domain: prefix");
        auto procs = RiotProcessNames();
        CHECK(procs.contains("riotclientservices.exe"), "riot client process");
        CHECK(procs.contains("valorant-win64-shipping.exe"), "valorant process");
        CHECK(procs.contains("vgc.exe"), "vanguard process");
        for (const auto &n: procs) CHECK(n == n.toLower() && n.endsWith(".exe"), "process name form");
    }
    {
        auto copy = entries;
        copy.removeDuplicates();
        CHECK(copy.size() == entries.size(), "no duplicate entries");
        static const QRegularExpression re(
            "^(\\*\\.)?[a-z0-9-]+(\\.[a-z0-9-]+)+$");
        for (const auto &e: entries) {
            CHECK(re.match(e).hasMatch(), "entry is a plain domain/wildcard");
            CHECK(e == e.toLower(), "entry lowercase");
            CHECK(!e.contains('/') && !e.contains(':') && !e.contains(';'),
                  "entry has no scheme/port/separator");
        }
        // Nothing broader than the Riot-owned domains themselves.
        CHECK(!entries.contains("*.com") && !entries.contains("*") &&
                  !entries.contains("*.net"),
              "no whole-TLD wildcard");
    }

    // ---- hosts that must go direct (platform/login path) ----
    const auto mergedEmpty = MergeBypassList("", entries);
    for (const char *host: {"auth.riotgames.com",
                            "entitlements.auth.riotgames.com",
                            "account.riotgames.com",
                            "data.riotgames.com",
                            "status.riotgames.com",
                            "clientconfig.rpg.riotgames.com",
                            "riot-geo.pas.si.riotgames.com",
                            "euw1.chat.si.riotgames.com",
                            "pd.na.a.pvp.net",
                            "pd.eu.a.pvp.net",
                            "glz-na-1.na.a.pvp.net",
                            "glz-eu-1.eu.a.pvp.net",
                            "shared.na.a.pvp.net",
                            "sieve.services.riotcdn.net",
                            "valorant.secure.dyn.riotcdn.net",
                            "playvalorant.com",
                            "www.playvalorant.com",
                            "tts.vivox.com",
                            "riotgames.com", "auth.riotgames.net",
                            "valorant.com", "www.valorant.com",
                            "leagueoflegends.com", "acs.leagueoflegends.com",
                            "cdn.riotcdn.com", "x.riotstatic.net",
                            "x.rstatic.net", "x.rgpub.io", "x.rdatasrv.net"}) {
        CHECK(BypassListMatchesHost(mergedEmpty, host), host);
    }
    // ---- hosts that must stay proxied ----
    for (const char *host: {"example.com",
                            "www.google.com",
                            "riotgames.com.evil.com",
                            "evilriotgames.com",
                            "pvp.net.evil.com",
                            "notpvp.net",
                            "playvalorant.com.evil.com",
                            "microsoft.com"}) {
        CHECK(!BypassListMatchesHost(mergedEmpty, host), host);
    }

    // ---- merge: existing entries preserved verbatim, in order ----
    {
        const QString existing = "<local>;localhost;127.0.0.1;*.corp.example;printer";
        auto merged = MergeBypassList(existing, entries);
        CHECK(merged.startsWith(existing + ";"), "existing prefix preserved");
        CHECK(BypassListContainsAll(merged, entries), "all riot entries merged");
        CHECK(BypassListMatchesHost(merged, "printer"), "<local>/exact kept working");
        CHECK(BypassListMatchesHost(merged, "host.corp.example"), "user wildcard kept");
        // Exact restore: removing our entries returns the snapshot.
        CHECK(RemoveBypassEntries(merged, entries) == existing,
              "restore exact after merge over existing");
    }
    {
        // Empty / whitespace / trailing separators.
        CHECK(MergeBypassList("", entries) == entries.join(';'), "merge into empty");
        CHECK(MergeBypassList("  ; ; ", entries) == entries.join(';'),
              "merge into separators-only");
        auto merged = MergeBypassList("<local>;", entries);
        CHECK(merged == "<local>;" + entries.join(';'), "trailing separator normalised");
        CHECK(RemoveBypassEntries(merged, entries) == "<local>",
              "restore exact (normalised snapshot form)");
    }
    {
        // Dedupe: entries already present (any case) are not repeated,
        // and a broader user wildcard counts as covering.
        const QString existing = "*.RIOTGAMES.COM;*.pvp.net";
        auto merged = MergeBypassList(existing, entries);
        CHECK(merged.startsWith(existing + ";"), "pre-existing riot entries kept verbatim");
        CHECK(merged.count("*.riotgames.com", Qt::CaseInsensitive) == 1,
              "no duplicate riotgames wildcard");
        CHECK(merged.contains(";riotgames.com;"), "apex added beside wildcard");
        CHECK(merged.count("*.pvp.net") == 1, "no duplicate pvp entry");
        CHECK(BypassListContainsAll(merged, {"*.riotcdn.net", "*.vivox.com"}),
              "missing entries still added");
        // Idempotent: merging again changes nothing.
        CHECK(MergeBypassList(merged, entries) == merged, "merge idempotent");
        // User already bypasses everything under .com: our .com
        // entries are covered, only the .net entries are appended.
        auto broad = MergeBypassList("*.com", entries);
        CHECK(broad == "*.com;riotgames.net;*.riotgames.net;pvp.net;*.pvp.net;riotcdn.net;*.riotcdn.net;riotstatic.net;*.riotstatic.net;rstatic.net;*.rstatic.net;rgpub.io;*.rgpub.io;rdatasrv.net;*.rdatasrv.net",
              "broader user wildcard covers .com entries");
        CHECK(BypassListMatchesHost(broad, "auth.riotgames.com"),
              "covered host still direct");
        // Exact user entry does not cover our wildcard entry.
        auto exact = MergeBypassList("playvalorant.com", entries);
        CHECK(exact.contains("*.playvalorant.com"), "exact apex does not cover wildcard");
        CHECK(exact.count("playvalorant.com") == 2, "apex once + wildcard once");
        // mod35 upgrade: old mod31-34 merged list gains only new entries
        const QString oldList = "<local>;*.riotgames.com;*.pvp.net;*.riotcdn.net;"
                                "playvalorant.com;*.playvalorant.com;*.vivox.com";
        auto upgraded = MergeBypassList(oldList, entries);
        CHECK(BypassListContainsAll(upgraded, entries), "upgrade merge complete");
        CHECK(upgraded.count("*.riotgames.com") == 1, "upgrade no duplicates");
    }
    {
        // Remove only ours, case-insensitive, keep the rest exact.
        CHECK(RemoveBypassEntries("<local>;*.RiotGames.com;*.corp;*.pvp.net", entries) ==
                  "<local>;*.corp",
              "remove exact entries only");
        CHECK(RemoveBypassEntries("", entries).isEmpty(), "remove from empty");
        CHECK(!BypassListContainsAll("<local>;*.riotgames.com", entries),
              "contains-all false when partial");
        CHECK(BypassListContainsAll(mergedEmpty, entries), "contains-all true when merged");
    }

    // ---- WinHTTP scripts ----
    {
        auto merged = MergeBypassList("<local>;localhost;127.0.0.1", entries);
        auto apply = BuildWinHttpApplyScript("127.0.0.1:2081", merged, "C:\\cfg\\games-compat.log");
        CHECK(apply.contains("netsh winhttp set proxy proxy-server=\"127.0.0.1:2081\""),
              "apply script keeps existing proxy value");
        CHECK(apply.contains("bypass-list=\"<local>;localhost;127.0.0.1;riotgames.com;*.riotgames.com;"),
              "apply script merged bypass, existing first");
        CHECK(apply.contains("netsh winhttp set advproxy"), "apply script advproxy");
        CHECK(apply.contains("NEKORAY_GAMES_DONE"), "apply script done marker");

        auto restore = BuildWinHttpRestoreScript("10.0.0.1:8080", "<local>;*.corp",
                                                 "C:\\cfg\\games-compat.log");
        CHECK(restore.contains("proxy-server=\"10.0.0.1:8080\""), "restore previous proxy");
        CHECK(restore.contains("bypass-list=\"<local>;*.corp\""), "restore previous bypass exact");
        CHECK(!restore.contains("riotgames"), "restore has no riot entries left");

        auto restoreDirect = BuildWinHttpRestoreScript("", "", "C:\\cfg\\games-compat.log");
        CHECK(restoreDirect.contains("netsh winhttp reset proxy"),
              "restore direct when previously no proxy");
    }

    // ---- Microsoft apply script carries Riot entries (one UAC) ----
    {
        auto plain = NekoRay::ms::BuildApplyScript(
            2081, {"Microsoft.WindowsStore_8wekyb3d8bbwe"}, "C:\\cfg\\ms-services.log");
        CHECK(plain.contains("bypass-list=\"<local>;localhost;127.0.0.1\""),
              "ms apply unchanged without extra bypass");
        auto withGames = NekoRay::ms::BuildApplyScript(
            2081, {"Microsoft.WindowsStore_8wekyb3d8bbwe"}, "C:\\cfg\\ms-services.log",
            entries);
        CHECK(withGames.contains(
                  "bypass-list=\"<local>;localhost;127.0.0.1;" + entries.join(';') + "\""),
              "ms apply merges riot entries after local defaults");
        CHECK(withGames.contains("\"ProxyBypass\":\"<local>;localhost;127.0.0.1;riotgames.com;*.riotgames.com;"),
              "ms advproxy bypass carries riot entries too");
        // The Games module recognises that merged list as its own and
        // derives the exact restore value (Microsoft base list).
        const QString msMerged =
            "<local>;localhost;127.0.0.1;" + entries.join(';');
        CHECK(BypassListContainsAll(msMerged, entries), "ms-merged list contains all");
        CHECK(RemoveBypassEntries(msMerged, entries) == "<local>;localhost;127.0.0.1",
              "via-ms restore value is the microsoft base list");
    }

    std::printf("%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
