// mod45 core enforcement harness: superset capture + private
// core enforces entry mode/disabled, so live mode/domain edits
// need no engine restart.
//   g++ -std=c++17 -fPIC -I. test/mod45_core_harness.cpp \
//       $(pkg-config --cflags --libs Qt5Core) -o /tmp/mod45_harness
//   /tmp/mod45_harness
#include <QCoreApplication>
#include <QDebug>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStringList>

#include "main/AppMode.hpp"

using namespace NekoRay;
using namespace NekoRay::appmode;
namespace ss = NekoRay::splitstats;

static int failures = 0, checks = 0;
#define CHECK(c, m)                                                        \
    do {                                                                   \
        checks++;                                                          \
        if (!(c)) {                                                        \
            failures++;                                                    \
            qWarning() << "FAIL:" << m << "(line" << __LINE__ << ")";      \
        }                                                                  \
    } while (0)

static QJsonObject Sample(bool sing) {
    return QJsonObject{
        {"inbounds", QJsonArray{}},
        {"outbounds",
         QJsonArray{QJsonObject{{"protocol", "vless"},
                                {"type", "vless"},
                                {"tag", "proxy"}},
                    QJsonObject{{"protocol", "freedom"},
                                {"type", "direct"},
                                {"tag", "bypass"}}}},
        {"routing", QJsonObject{{"rules", QJsonArray{}}}},
        {"route", QJsonObject{{"rules", QJsonArray{}}}},
        {"_sing", sing},
    };
}

// First-match evaluator over the private config rules.
// domain = sniffed domain ("" = none), ip = destination IP.
static bool Ipv4InCidr(const QString &ip, const QString &cidr) {
    auto toInt = [](const QString &a) -> quint32 {
        quint32 v = 0;
        for (const auto &part : a.split('.')) v = (v << 8) | part.toUInt();
        return v;
    };
    if (!cidr.contains('/')) return ip == cidr;
    const int bits = cidr.section('/', 1).toInt();
    if (bits < 0 || bits > 32 || ip.contains(':')) return false;
    const quint32 mask = bits == 0 ? 0u : (~0u << (32 - bits));
    return (toInt(ip) & mask) == (toInt(cidr.section('/', 0, 0)) & mask);
}
static QString Route(const QJsonObject &cfg, bool sing, const QString &inbound,
                     const QString &network, int port, const QString &domain,
                     const QString &ip) {
    const auto rules = sing ? cfg["route"].toObject()["rules"].toArray()
                            : cfg["routing"].toObject()["rules"].toArray();
    for (const auto &v : rules) {
        const auto r = v.toObject();
        if (r.contains("attrs") || r.contains("process_name") ||
            r.contains("process_path") || r.contains("process_path_prefix"))
            continue; // base process fallback, not under test
        const auto inbounds = r[sing ? "inbound" : "inboundTag"].toArray();
        if (!inbounds.isEmpty()) {
            bool hit = false;
            for (const auto &t : inbounds) hit = hit || t.toString() == inbound;
            if (!hit) continue;
        }
        const QString net = r["network"].toString();
        if (!net.isEmpty() && net != network) continue;
        if (sing) {
            const auto ports = r["port"].toArray();
            if (!ports.isEmpty() && !ports.contains(port)) continue;
        } else if (r.contains("port") && r["port"].toString() != QString::number(port)) {
            continue;
        }
        const auto domains = r["domain"].toArray();
        if (!domains.isEmpty()) {
            bool hit = false;
            for (const auto &d : domains) {
                const QString pat = d.toString();
                if (pat == "regexp:.+") hit = hit || !domain.isEmpty();
                else if (pat.startsWith("domain:"))
                    hit = hit || domain == pat.mid(7) ||
                          domain.endsWith("." + pat.mid(7));
            }
            if (!hit) continue;
        }
        const auto suffixes = r["domain_suffix"].toArray();
        if (!suffixes.isEmpty()) {
            bool hit = false;
            for (const auto &d : suffixes)
                hit = hit || domain == d.toString() ||
                      domain.endsWith("." + d.toString());
            if (!hit) continue;
        }
        if (!r["domain_regex"].toArray().isEmpty() && domain.isEmpty()) continue;
        const auto ips = r[sing ? "ip_cidr" : "ip"].toArray();
        if (!ips.isEmpty()) {
            bool hit = false;
            for (const auto &c : ips) hit = hit || Ipv4InCidr(ip, c.toString());
            if (!hit) continue;
        }
        return r[sing ? "outbound" : "outboundTag"].toString();
    }
    return sing ? cfg["route"].toObject()["final"].toString() : QString("proxy");
}

int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    const int base = 23456;
    // Slot order: 0 Discord TCP-only, 1 chrome Full, 2 game
    // UDP-only, 3 tool Direct, 4 off disabled Full.
    const QList<AppRoutingEntry> apps{
        {"Discord.exe", true, SplitAppMode::TcpOnly},
        {"chrome.exe", true, SplitAppMode::Full},
        {"game.exe", true, SplitAppMode::UdpOnly},
        {"tool.exe", true, SplitAppMode::Direct},
        {"off.exe", false, SplitAppMode::Full},
    };

    // ---- 1) superset helper ----
    {
        const auto sup = ss::SplitCaptureSupersetApps(apps);
        CHECK(sup.size() == apps.size(), "superset size/order kept");
        bool allFull = true;
        for (int i = 0; i < sup.size(); i++)
            allFull = allFull && sup[i].enabled &&
                      sup[i].mode == SplitAppMode::Full &&
                      sup[i].text == apps[i].text;
        CHECK(allFull, "superset: all enabled Full, text/order preserved");
        CHECK(apps[3].mode == SplitAppMode::Direct && !apps[4].enabled,
              "superset does not mutate input");
    }

    // ---- span counts all entries ----
    CHECK(ss::SplitPortSpan(apps) == 5 + 1 + 8, "span = all entries+1+8");
    CHECK(ss::SplitPortSpan({}) == 9, "span empty = 9");

    // ---- 2) padded snapshot ----
    {
        const QList<AppRoutingEntry> cur{
            {"chrome.exe", true, SplitAppMode::TcpOnly},
            {"tool.exe", true, SplitAppMode::Direct},
            {"off.exe", false, SplitAppMode::Full},
            {"new.exe", true, SplitAppMode::Full}, // no slot yet
        };
        QMap<QString, int> slotCount{{AppRoutingEntryKey("chrome.exe"), 2},
                                 {AppRoutingEntryKey("tool.exe"), 0},
                                 {AppRoutingEntryKey("off.exe"), 5}};
        const auto padded = ss::SplitPaddedSnapshotApps(cur, slotCount, 9);
        CHECK(padded.size() == 9, "padded: 8 slotCount + appended unslotted");
        CHECK(padded[2].text == "chrome.exe" &&
                  padded[2].mode == SplitAppMode::TcpOnly,
              "padded: enabled entry at its slot, current mode");
        CHECK(padded[0].text == "tool.exe" && padded[5].text == "off.exe" &&
                  !padded[5].enabled,
              "padded: Direct/disabled keep their slotCount");
        bool fillerOk = true;
        for (int i : {1, 3, 4, 6, 7})
            fillerOk = fillerOk && ss::SplitIsFillerEntry(padded[i]) &&
                       !padded[i].enabled &&
                       padded[i].mode == SplitAppMode::Direct;
        CHECK(fillerOk, "padded: unowned slotCount are disabled Direct filler");
        CHECK(padded[8].text == "new.exe",
              "padded: unslotted appended after padded region");
        CHECK(ss::SplitStatsTags(padded).size() == 10 &&
                  ss::SplitStatsTags(padded).last() == "split-entry-8",
              "stats tags align with slot positions");
        // collision + out-of-span slot
        QMap<QString, int> bad{{AppRoutingEntryKey("chrome.exe"), 1},
                               {AppRoutingEntryKey("tool.exe"), 1},
                               {AppRoutingEntryKey("off.exe"), 20}};
        const auto p2 = ss::SplitPaddedSnapshotApps(cur.mid(0, 3), bad, 9);
        CHECK(p2[1].text == "chrome.exe" && p2.size() == 22 &&
                  p2[20].text == "off.exe" && p2[21].text == "tool.exe",
              "padded: first claim wins, big slot extends, loser appended");
    }

    // ---- 4) engine superset config ----
    {
        ProxiFyreOptions opt;
        opt.domainRules = ParseSplitDomainRules("tool.exe\tfull\tx.com");
        const auto cfg = BuildProxiFyreConfigJson(base, apps, opt, "C:/Nekoray");
        const auto proxies = cfg["proxies"].toArray();
        CHECK(proxies.size() == 5, "engine: rule per entry incl Direct/disabled");
        QMap<QString, QJsonObject> byId;
        for (const auto &v : proxies) byId[v.toObject()["id"].toString()] = v.toObject();
        bool allFull = true;
        for (int i = 0; i < 5; i++) {
            const auto r = byId[QString("nekoray-split-%1").arg(i)];
            allFull = allFull &&
                      r["supportedProtocols"].toArray() == QJsonArray{"TCP", "UDP"} &&
                      r["socks5ProxyEndpoint"].toString() ==
                          QString("127.0.0.1:%1").arg(base + 1 + i);
        }
        CHECK(allFull, "engine: every entry TCP+UDP to its slot port");
        const auto excludes = cfg["excludes"].toArray();
        CHECK(excludes.contains("nekoray.exe") &&
                  excludes.contains("nekoray_core.exe") &&
                  excludes.contains("ProxiFyre.exe") &&
                  !excludes.contains("tool.exe") &&
                  !excludes.contains("off.exe") &&
                  !excludes.contains("Discord.exe"),
              "engine: excludes only nek cores + ProxiFyre, no Direct excludes");
        CHECK(!cfg.contains("dns") && cfg["bypassLan"].toBool() == false,
              "engine: no dns section, bypassLan false (mod31 kept)");
        // specificity: exact exe before folder even if exe Direct
        const QList<AppRoutingEntry> overlap{
            {R"(D:\Games\)", true, SplitAppMode::Full},
            {R"(D:\Games\tool.exe)", true, SplitAppMode::Direct},
        };
        const auto ocfg = BuildProxiFyreConfigJson(base, overlap, opt, "C:/N");
        const auto opro = ocfg["proxies"].toArray();
        CHECK(opro.size() == 2 &&
                  opro[0].toObject()["id"].toString() == "nekoray-split-1",
              "engine: exact Direct exe wins over Full folder (own slot)");
    }

    // ---- 3+5) private core enforcement, both cores ----
    for (bool sing : {false, true}) {
        ProxiFyreOptions opt;
        opt.domainRules = ParseSplitDomainRules(
            "tool.exe\tfull\trouted.example\n"   // per-app routed
            "\tudp\tvoice.example\n"             // global routed UDP
            "\tdirect\tdirect.example\n");         // global direct
        const auto cfg = MakeAppModeCoreConfig(Sample(sing), sing, base, apps, opt);
        const QString tag = sing ? "sing" : "v2ray";
        const QString baseIn = sing ? "mixed-in" : "socks-in";
        auto route = [&](const QString &in, const QString &net, int port,
                         const QString &dom, const QString &ip) {
            return Route(cfg, sing, in, net, port, dom, ip);
        };
        const QString pub = "203.0.113.10";
        // partial modes: non-routed protocol bypasses always
        CHECK(route("split-in-0", "tcp", 443, "discord.com", pub) == "split-entry-0",
              tag + ": Discord TCP routed");
        CHECK(route("split-in-0", "udp", 50000, "discord.com", pub) == "bypass",
              tag + ": Discord UDP bypass (no domain rule match)");
        CHECK(route("split-in-0", "udp", 50000, "voice.example", pub) == "split-entry-0",
              tag + ": Discord UDP matched global routed domain wins");
        CHECK(route("split-in-2", "udp", 7777, "", pub) == "split-entry-2",
              tag + ": game UDP routed");
        CHECK(route("split-in-2", "tcp", 443, "game.com", pub) == "bypass",
              tag + ": game TCP bypass");
        // Full + global direct exception
        CHECK(route("split-in-1", "tcp", 443, "chrome.com", pub) == "split-entry-1",
              tag + ": chrome Full routed");
        CHECK(route("split-in-1", "tcp", 443, "direct.example", pub) == "bypass",
              tag + ": chrome global direct domain bypass");
        // Direct / disabled: bypass all except domain-routed
        CHECK(route("split-in-3", "tcp", 443, "tool.com", pub) == "bypass",
              tag + ": Direct entry bypass");
        CHECK(route("split-in-3", "udp", 53 + 1000, "", pub) == "bypass",
              tag + ": Direct entry UDP bypass");
        CHECK(route("split-in-3", "tcp", 443, "routed.example", pub) == "split-entry-3",
              tag + ": Direct entry per-app routed domain wins");
        CHECK(route("split-in-3", "udp", 50000, "voice.example", pub) == "split-entry-3",
              tag + ": Direct entry global routed UDP domain wins");
        CHECK(route("split-in-4", "tcp", 443, "off.com", pub) == "bypass",
              tag + ": disabled entry bypass");
        CHECK(route("split-in-4", "udp", 50000, "voice.example", pub) == "split-entry-4",
              tag + ": disabled entry global routed domain wins");
        // headroom (span-2 = 12): bypass, never proxy
        CHECK(route("split-in-12", "tcp", 443, "x.com", pub) == "bypass",
              tag + ": headroom sniffed bypass");
        CHECK(route("split-in-12", "udp", 50000, "", pub) == "bypass",
              tag + ": headroom UDP bypass");
        CHECK(route("split-in-12", "udp", 50000, "voice.example", pub) == "bypass",
              tag + ": headroom ignores global routed domain");
        // base inbound stays unattributed proxy
        CHECK(route(baseIn, "tcp", 443, "x.com", pub) == "proxy",
              tag + ": base inbound proxy");
        // DNS port 53 scoped to routed protocols
        CHECK(route("split-in-1", "udp", 53, "", "8.8.8.8") == "dns-out",
              tag + ": Full entry DNS -> dns-out");
        CHECK(route("split-in-0", "tcp", 53, "", "8.8.8.8") == "dns-out",
              tag + ": TCP-only entry TCP DNS -> dns-out");
        CHECK(route("split-in-0", "udp", 53, "", "8.8.8.8") == "bypass",
              tag + ": TCP-only entry UDP DNS bypass (not profile)");
        CHECK(route("split-in-2", "udp", 53, "", "8.8.8.8") == "dns-out",
              tag + ": UDP-only entry UDP DNS -> dns-out");
        CHECK(route("split-in-2", "tcp", 53, "", "8.8.8.8") == "bypass",
              tag + ": UDP-only entry TCP DNS bypass");
        CHECK(route("split-in-3", "udp", 53, "", "8.8.8.8") == "bypass",
              tag + ": Direct entry DNS bypass");
        CHECK(route("split-in-4", "udp", 53, "", "8.8.8.8") == "bypass",
              tag + ": disabled entry DNS bypass");
        CHECK(route("split-in-12", "udp", 53, "", "8.8.8.8") == "bypass",
              tag + ": headroom DNS bypass");
        CHECK(route(baseIn, "udp", 53, "", "8.8.8.8") == "dns-out",
              tag + ": base DNS -> dns-out");
        // entry outbounds exist for every slot incl disabled
        bool obs = true;
        for (int i = 0; i < 5; i++) {
            bool found = false;
            for (const auto &v : cfg["outbounds"].toArray())
                found = found || v.toObject()["tag"].toString() ==
                                     QString("split-entry-%1").arg(i);
            obs = obs && found;
        }
        CHECK(obs, tag + ": split-entry outbounds for all slotCount");
        // no domain rules at all: enforcement still applies
        const auto plain = MakeAppModeCoreConfig(Sample(sing), sing, base, apps,
                                                 ProxiFyreOptions{});
        CHECK(Route(plain, sing, "split-in-0", "udp", 50000, "discord.com", pub) ==
                  "bypass",
              tag + ": partial bypass without any domain rules");
        CHECK(Route(plain, sing, "split-in-3", "tcp", 443, "tool.com", pub) ==
                  "bypass",
              tag + ": Direct bypass without any domain rules");
    }

    // ---- explicit span with padded snapshot: no span inflation ----
    {
        const QList<AppRoutingEntry> cur{{"chrome.exe", true, SplitAppMode::Full}};
        QMap<QString, int> slotCount{{AppRoutingEntryKey("chrome.exe"), 3}};
        const int span = 14;
        const auto padded = ss::SplitPaddedSnapshotApps(cur, slotCount, span);
        CHECK(padded.size() == span - 1, "padded fills span-1 slotCount");
        for (bool sing : {false, true}) {
            const auto cfg = MakeAppModeCoreConfig(Sample(sing), sing, base, padded,
                                                   ProxiFyreOptions{}, span);
            CHECK(cfg["inbounds"].toArray().size() == span,
                  "explicit span: inbound count = allocated span");
            const QString in3 = "split-in-3", in0 = "split-in-0";
            CHECK(Route(cfg, sing, in3, "tcp", 443, "x.com", "203.0.113.10") ==
                      "split-entry-3",
                  "padded slot 3 routes to split-entry-3");
            CHECK(Route(cfg, sing, in0, "tcp", 443, "x.com", "203.0.113.10") ==
                      "bypass",
                  "filler slot 0 bypasses");
            const auto direct = MakeSplitDirectCoreConfig(sing, base, padded, span);
            CHECK(direct["inbounds"].toArray().size() == span,
                  "direct config explicit span inbound count");
        }
    }

    // ---- stats aggregation keyed by slot ----
    {
        ss::Aggregator agg;
        agg.Reset(apps);
        agg.ApplyPoll({{"proxy", {10, 20}}, {"split-entry-4", {1, 2}}}, 1.0);
        const auto snap = agg.snapshot();
        CHECK(snap.entries.size() == 5 && snap.entries[4].entryText == "off.exe" &&
                  snap.entries[4].down == 2 && snap.unattributedDown == 20,
              "aggregator rows keyed by slot incl disabled");
        // mode-only live edit keeps totals (same positional texts)
        auto edited = apps;
        edited[0].mode = SplitAppMode::Full;
        edited[4].enabled = true;
        agg.Reconfigure(edited);
        CHECK(agg.snapshot().entries[4].down == 2,
              "aggregator keeps totals across mode/enabled edit");
    }

    qInfo() << checks - failures << "/" << checks << "checks passed";
    return failures == 0 ? 0 : 1;
}
