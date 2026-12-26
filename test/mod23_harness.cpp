// Test harness for mod23: per-entry Split attribution by port.
//
// Bug (real Windows, mod22): Steam downloading through Split
// (Hysteria2), bottom Split total correct, every per-entry row
// 0.00 B/s and everything "unattributed". Cause: ProxiFyre
// itself dials the private SOCKS, so the private core sees
// ProxiFyre.exe as the owning process; mod22 process rules
// could never match the real app. Fix: per-entry private
// inbound ports (base+1+i), one ProxiFyre rule per entry to
// its port, per-entry chain outbounds split-socks-<i> in the
// main core + VPN sidecar, inbound rules split-in-<i> ->
// split-entry-<i> in the private config (both cores), direct
// (no-refresh off) config listens on the entry ports too.
//
// Build (Linux, Qt5 dev), from the repo root:
//   g++ -std=c++17 -fPIC -I. test/mod23_harness.cpp \
//       $(pkg-config --cflags --libs Qt5Core) -o /tmp/mod23_harness
// Run: /tmp/mod23_harness
#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include "main/AppMode.hpp"

using namespace NekoRay;

static int failures = 0;
static int checks = 0;
#define CHECK(cond, msg)                                                  \
    do {                                                                  \
        checks++;                                                         \
        if (!(cond)) {                                                    \
            failures++;                                                   \
            qWarning() << "FAIL:" << msg << "(line" << __LINE__ << ")";   \
        } else {                                                          \
            qInfo() << "ok:" << msg;                                      \
        }                                                                 \
    } while (0)

static QJsonObject outboundOf(const QJsonObject &cfg, const QString &tag) {
    for (const auto &v: cfg["outbounds"].toArray()) {
        if (v.toObject()["tag"].toString() == tag) return v.toObject();
    }
    return {};
}
static QJsonObject inboundOf(const QJsonObject &cfg, const QString &tag) {
    for (const auto &v: cfg["inbounds"].toArray()) {
        if (v.toObject()["tag"].toString() == tag) return v.toObject();
    }
    return {};
}
static int ruleIndex(const QJsonArray &rules, const QString &needle) {
    for (int i = 0; i < rules.count(); i++) {
        if (QString::fromUtf8(QJsonDocument(rules[i].toObject())
                                  .toJson(QJsonDocument::Compact))
                .contains(needle))
            return i;
    }
    return -1;
}

int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    const int base = 23456;
    // The user's exact entry list (screenshot), all Full.
    QList<AppRoutingEntry> apps{
        {R"(C:\Users\SomeByte\AppData\Local\Discord)", true},
        {R"(C:\Programs_Portable\ungoogled-chromium_136.0.7103.113-1.1_windows_x64\ungoogled-chromium_136.0.7103.113-1.1_windows_x64\chrome.exe)", true},
        {R"(D:\Steam\steamapps\common\Where Winds Meet\)", true},
        {R"(C:\Program Files (x86)\Steam\bin\cef\cef.win64\steamwebhelper.exe)", true},
        {R"(C:\Program Files (x86)\Steam\steam.exe)", true},
        {R"(C:\Program Files (x86)\Common Files\Steam\)", true},
    };
    CHECK(splitstats::SplitEntryPort(base, 4) == base + 5,
          "steam.exe entry port = base+1+4");
    CHECK(splitstats::SplitPortSpan(apps) == 15, "span 6 entries = 15 (mod24, was 65)");
    CHECK(splitstats::SplitPortRangeValid(base, 65) &&
              !splitstats::SplitPortRangeValid(65500, 65),
          "port range validity");

    // ---- ProxiFyre: one rule per entry to its own port ----
    {
        appmode::ProxiFyreOptions opt;
        auto cfg = appmode::BuildProxiFyreConfigJson(base, apps, opt, "C:\\Nekoray");
        auto proxies = cfg["proxies"].toArray();
        CHECK(proxies.count() == 7, "proxifyre: DNS rule + 6 entry rules");
        CHECK(proxies[0].toObject()["id"].toString() == "nekoray-split" &&
                  proxies[0].toObject()["appNames"].toArray().isEmpty() &&
                  proxies[0].toObject()["socks5ProxyEndpoint"].toString() ==
                      "127.0.0.1:23456",
              "proxifyre: DNS rule on base port");
        QMap<QString, QJsonObject> byId;
        for (const auto &v: proxies) byId[v.toObject()["id"].toString()] = v.toObject();
        CHECK(byId["nekoray-split-4"]["socks5ProxyEndpoint"].toString() ==
                      "127.0.0.1:23461" &&
                  byId["nekoray-split-4"]["appNames"].toArray() ==
                      QJsonArray{R"(C:\Program Files (x86)\Steam\steam.exe)"},
              "proxifyre: steam.exe rule -> entry port 23461");
        CHECK(byId["nekoray-split-3"]["socks5ProxyEndpoint"].toString() ==
                      "127.0.0.1:23460" &&
                  byId["nekoray-split-5"]["socks5ProxyEndpoint"].toString() ==
                      "127.0.0.1:23462",
              "proxifyre: cef + Common Files folder own ports");
        // Specificity: exact exe rules before folder rules.
        auto orderOf = [&](const QString &id) {
            for (int i = 0; i < proxies.count(); i++)
                if (proxies[i].toObject()["id"].toString() == id) return i;
            return -1;
        };
        CHECK(orderOf("nekoray-split-4") < orderOf("nekoray-split-5") &&
                  orderOf("nekoray-split-3") < orderOf("nekoray-split-0"),
              "proxifyre: exact exe before folders (overlap precedence)");
        CHECK(cfg["dns"].toObject()["proxyId"].toString() == "nekoray-split",
              "proxifyre: dns proxyId = base DNS rule");
    }
    // Partial modes keep protocol filter + own port.
    {
        QList<AppRoutingEntry> partial{
            {"Discord.exe", true, SplitAppMode::TcpOnly},
            {"game.exe", true, SplitAppMode::UdpOnly},
            {"tool.exe", true, SplitAppMode::Direct},
        };
        appmode::ProxiFyreOptions opt;
        opt.dnsProxy = false;
        auto cfg = appmode::BuildProxiFyreConfigJson(base, partial, opt, "C:\\Nekoray");
        auto proxies = cfg["proxies"].toArray();
        CHECK(proxies.count() == 2 &&
                  proxies[0].toObject()["supportedProtocols"].toArray() ==
                      QJsonArray{"TCP"} &&
                  proxies[0].toObject()["socks5ProxyEndpoint"].toString() ==
                      "127.0.0.1:23457" &&
                  proxies[1].toObject()["supportedProtocols"].toArray() ==
                      QJsonArray{"UDP"} &&
                  proxies[1].toObject()["socks5ProxyEndpoint"].toString() ==
                      "127.0.0.1:23458",
              "proxifyre: tcp-only/udp-only own ports, protocols kept");
        CHECK(cfg["excludes"].toArray().contains("tool.exe"),
              "proxifyre: direct entry excluded");
    }

    // ---- private config: entry inbounds + inbound rules ----
    auto proxyCfg = [] {
        return QJsonObject{
            {"inbounds", QJsonArray{}},
            {"outbounds",
             QJsonArray{
                 QJsonObject{{"protocol", "socks"}, {"tag", "proxy"}},
                 QJsonObject{{"protocol", "freedom"}, {"tag", "bypass"}},
                 QJsonObject{{"protocol", "dns"}, {"tag", "dns-out"}},
             }},
            {"routing", QJsonObject{{"rules", QJsonArray{}}}},
            {"route", QJsonObject{{"rules", QJsonArray{}}}},
        };
    };
    {
        auto cfg = appmode::MakeAppModeCoreConfig(proxyCfg(), false, base, apps);
        CHECK(inboundOf(cfg, "socks-in")["port"].toInt() == base &&
                  inboundOf(cfg, "split-in-4")["port"].toInt() == base + 5 &&
                  inboundOf(cfg, "split-in-13")["port"].toInt() == base + 14,
              "v2ray private: base + entry + headroom inbounds");
        auto rules = cfg["routing"].toObject()["rules"].toArray();
        int iEntry = ruleIndex(rules, "\"split-in-4\"");
        int iDns = ruleIndex(rules, "\"dns-out\"");
        CHECK(iEntry >= 0 && iDns > iEntry &&
                  QString::fromUtf8(QJsonDocument(rules[iEntry].toObject())
                                        .toJson(QJsonDocument::Compact))
                      .contains("\"outboundTag\":\"split-entry-4\""),
              "v2ray private: split-in-4 -> split-entry-4 before DNS");
        CHECK(!outboundOf(cfg, "split-entry-4").isEmpty(),
              "v2ray private: split-entry-4 outbound exists");
    }
    {
        auto cfg = appmode::MakeAppModeCoreConfig(proxyCfg(), true, base, apps);
        CHECK(inboundOf(cfg, "mixed-in")["listen_port"].toInt() == base &&
                  inboundOf(cfg, "split-in-4")["listen_port"].toInt() == base + 5,
              "sing-box private: base + entry inbounds");
        auto rules = cfg["route"].toObject()["rules"].toArray();
        int iEntry = ruleIndex(rules, "\"split-in-4\"");
        CHECK(iEntry >= 0 &&
                  QString::fromUtf8(QJsonDocument(rules[iEntry].toObject())
                                        .toJson(QJsonDocument::Compact))
                      .contains("\"outbound\":\"split-entry-4\""),
              "sing-box private: split-in-4 -> split-entry-4");
    }
    // Direct (no-refresh off) config listens on entry ports.
    {
        auto v = appmode::MakeSplitDirectCoreConfig(false, base, apps);
        CHECK(inboundOf(v, "split-in-4")["port"].toInt() == base + 5,
              "v2ray direct: entry port listens");
        auto rules = v["routing"].toObject()["rules"].toArray();
        CHECK(ruleIndex(rules, "\"split-in-4\"") >= 0,
              "v2ray direct: entry inbound routed to bypass");
        auto s = appmode::MakeSplitDirectCoreConfig(true, base, apps);
        CHECK(inboundOf(s, "split-in-4")["listen_port"].toInt() == base + 5 &&
                  s["route"].toObject()["final"].toString() == "bypass",
              "sing-box direct: entry port listens, final bypass");
    }

    // ---- main chain: per-entry outbounds + rules ----
    {
        auto obs = SplitChainOutboundsV2Ray(base, apps);
        QJsonObject wrap{{"outbounds", obs}};
        CHECK(outboundOf(wrap, "split-socks")["settings"]
                      .toObject()["servers"].toArray()[0]
                      .toObject()["port"].toInt() == base &&
                  outboundOf(wrap, "split-socks-4")["settings"]
                          .toObject()["servers"].toArray()[0]
                          .toObject()["port"].toInt() == base + 5,
              "chain outbounds: base + split-socks-4 -> entry port");
        auto rules = SplitExclusionRulesV2RayEntries(apps);
        int iSteam = ruleIndex(rules, "steam.exe");
        CHECK(iSteam >= 0 &&
                  QString::fromUtf8(QJsonDocument(rules[iSteam].toObject())
                                        .toJson(QJsonDocument::Compact))
                      .contains("\"outboundTag\":\"split-socks-4\""),
              "chain v2ray: steam.exe -> split-socks-4");
        auto srules = SplitExclusionRulesSingBoxEntries(apps, QJsonArray{});
        int iSteamS = ruleIndex(srules, "steam.exe");
        CHECK(iSteamS >= 0 &&
                  QString::fromUtf8(QJsonDocument(srules[iSteamS].toObject())
                                        .toJson(QJsonDocument::Compact))
                      .contains("\"outbound\":\"split-socks-4\""),
              "chain sing-box/sidecar: steam.exe -> split-socks-4");
        auto sobs = SplitChainOutboundsSingBox(base, apps);
        QJsonObject swrap{{"outbounds", sobs}};
        CHECK(outboundOf(swrap, "split-socks-4")["server_port"].toInt() == base + 5,
              "chain sing-box outbound port = entry port");
    }

    // ---- aggregation: entry delta lands on the Steam row ----
    {
        splitstats::Aggregator agg;
        agg.Reset(apps);
        // Simulated QueryStats: Steam entry downloaded 1.42 MB
        // in 1s, nothing unattributed (the fixed behavior).
        agg.ApplyPoll({{"proxy", {0, 0}},
                       {"split-entry-4", {3670, 1420000}}},
                      1.0);
        auto snap = agg.snapshot();
        CHECK(snap.entries[4].down == 1420000 &&
                  snap.entries[4].downRate == 1420000.0 &&
                  snap.unattributedDown == 0 && snap.totalDown == 1420000,
              "aggregator: steam row shows real speed/total");
    }

    qInfo() << checks - failures << "/" << checks << "checks passed";
    return failures == 0 ? 0 : 1;
}
