// Test harness for mod22 backend: no-refresh Split option +
// Split statistics.
//
// No-refresh: persisted appmode_no_main_refresh (default false)
// captured once at startup into split_no_refresh_effective;
// permanent chain emission decision; ConfigBuilder main (both
// cores) + VPN sidecar emit chain rules from the CURRENT
// enabled appmode_apps entries on every build in no-refresh
// mode (profile switch / VPN toggle pick up edits), snapshot
// entries + Running-only in default mode; private/test/export
// builds never chain; minimal direct private config both cores.
//
// Statistics: per-enabled-entry duplicate proxy outbound
// split-entry-<i> + process rules (name/path/folder, checked
// protocols only) after chain-mapping/DNS rules and before the
// final proxy rule in both private core configs; stats tags;
// aggregation of QueryStats deltas (totals since start, rates
// per measured interval, unattributed proxy bucket, unknown
// tags ignored, negatives clamped, freeze on stop, reset on
// start, reconfigure keep/reset).
//
// Build (Linux, Qt5 dev + yaml-cpp), from the repo root:
//   rcc -name flags res/flags.qrc -o /tmp/flags_qrc.cpp
//   moc sub/GroupUpdater.hpp -o /tmp/moc_GroupUpdater.cpp
//   moc main/HTTPRequestHelper.hpp -o /tmp/moc_HTTPRequestHelper.cpp
//   g++ -std=c++17 -fPIC -DNKR_NO_QUICKJS -I. -I../deps-built/include test/mod22_harness.cpp \
//       fmt/AbstractBean.cpp fmt/Bean2CoreObj_box.cpp fmt/Bean2CoreObj_ray.cpp \
//       fmt/Bean2External.cpp fmt/Bean2Link.cpp fmt/Link2Bean.cpp \
//       db/Database.cpp db/ConfigBuilder.cpp db/ProfileFilter.cpp sub/GroupUpdater.cpp \
//       sys/ExternalProcess.cpp main/HTTPRequestHelper.cpp \
//       main/NekoRay.cpp main/NekoRay_Utils.cpp main/QJS.cpp \
//       main/ProfileTools.cpp main/MsServices.cpp 3rdparty/base64.cpp /tmp/flags_qrc.cpp \
//       /tmp/moc_GroupUpdater.cpp /tmp/moc_HTTPRequestHelper.cpp \
//       ../build-yaml-host/libyaml-cpp.a \
//       $(pkg-config --cflags --libs Qt5Widgets Qt5Network) -o /tmp/mod22_harness
// Run in a scratch dir (creates profiles/groups + vpn/ template):
//   mkdir /tmp/mod22run && cd /tmp/mod22run && QT_QPA_PLATFORM=offscreen /tmp/mod22_harness
#include <QApplication>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include "db/ConfigBuilder.hpp"
#include "db/Database.hpp"
#include "fmt/includes.h"
#include "main/AppMode.hpp"
#include "main/SplitStats.hpp"

static int failures = 0;
static int checks = 0;

#define CHECK(cond, msg)                                                                 \
    do {                                                                                 \
        checks++;                                                                        \
        if (!(cond)) {                                                                   \
            failures++;                                                                  \
            qWarning() << "FAIL:" << msg << " (line" << __LINE__ << ")";                 \
        } else {                                                                         \
            qInfo() << "ok:" << msg;                                                     \
        }                                                                                \
    } while (0)

static QJsonArray rulesOf(const QJsonObject &cfg, bool singBox) {
    return singBox ? cfg["route"].toObject()["rules"].toArray()
                   : cfg["routing"].toObject()["rules"].toArray();
}

static QString ruleText(const QJsonArray &rules, int i) {
    return QString::fromUtf8(QJsonDocument(rules[i].toObject()).toJson(QJsonDocument::Compact));
}

static int ruleIndex(const QJsonArray &rules, const QString &needle) {
    for (int i = 0; i < rules.count(); i++) {
        if (ruleText(rules, i).contains(needle)) return i;
    }
    return -1;
}

static QJsonObject outboundOf(const QJsonObject &cfg, const QString &tag) {
    for (const auto &v: cfg["outbounds"].toArray()) {
        if (v.toObject()["tag"].toString() == tag) return v.toObject();
    }
    return {};
}

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    Q_INIT_RESOURCE(flags);
    MW_show_log = [](const QString &log) { qInfo() << "[log]" << log; };
    auto *ds = NekoRay::dataStore;
    ds->extraCore->Set("xray", "xray.exe");
    ds->ms_services_proxy = false;

    using namespace NekoRay;
    using namespace NekoRay::splitstats;

    // ---- option capture: persisted, once, platform-gated ----
    {
        CHECK(!ds->appmode_no_main_refresh, "persisted option defaults false");
        CHECK(!CaptureNoRefreshEffective(false, true), "capture: off stays off");
        CHECK(CaptureNoRefreshEffective(true, true), "capture: on + Windows = effective");
        CHECK(!CaptureNoRefreshEffective(true, false),
              "capture: on + non-Windows = not effective (Split is Windows-only)");
        // Changing the persisted value after capture must not
        // change the effective value until restart.
        bool persisted = true;
        const bool effective = CaptureNoRefreshEffective(persisted, true);
        persisted = false;
        CHECK(effective && !persisted, "capture is once: later toggle needs restart");
        // Registration roundtrip through the config store.
        ds->FromJson(QJsonObject{{"appmode_no_main_refresh", true}});
        CHECK(ds->appmode_no_main_refresh, "config item loads appmode_no_main_refresh");
        CHECK(ds->ToJson()["appmode_no_main_refresh"].toBool(),
              "config item saves appmode_no_main_refresh");
        ds->appmode_no_main_refresh = false;
    }

    // ---- permanent chain emission decision ----
    {
        // (noRefresh, active, port, excludeSplit, forTest, forExport)
        CHECK(!SplitChainShouldEmit(false, false, 23456, true, false, false),
              "default + Split off: no chain (mod18-21)");
        CHECK(SplitChainShouldEmit(false, true, 23456, true, false, false),
              "default + Split running: chain");
        CHECK(SplitChainShouldEmit(true, true, 23456, true, false, false),
              "no-refresh: chain while Split on");
        CHECK(SplitChainShouldEmit(true, false, 23456, true, false, false),
              "no-refresh: chain permanent even with active flag off");
        CHECK(!SplitChainShouldEmit(true, true, 0, true, false, false),
              "no-refresh without valid port: no chain");
        CHECK(!SplitChainShouldEmit(true, true, 70000, true, false, false),
              "no-refresh with out-of-range port: no chain");
        CHECK(!SplitChainShouldEmit(true, true, 23456, false, false, false),
              "private instance build never chains to itself");
        CHECK(!SplitChainShouldEmit(true, true, 23456, true, true, false),
              "test build: no chain");
        CHECK(!SplitChainShouldEmit(true, true, 23456, true, false, true),
              "export build: no chain");
    }

    // ---- direct private config (Split off, no-refresh) ----
    {
        auto v = appmode::MakeSplitDirectCoreConfig(false, 24567);
        auto vin = v["inbounds"].toArray();
        CHECK(vin.size() == 1 && vin[0].toObject()["tag"] == "socks-in" &&
                  vin[0].toObject()["port"].toInt() == 24567 &&
                  vin[0].toObject()["listen"] == "127.0.0.1",
              "direct v2ray: private socks on fixed port");
        auto vrules = rulesOf(v, false);
        CHECK(vrules.size() == 1 &&
                  vrules[0].toObject()["outboundTag"] == "bypass",
              "direct v2ray: everything to bypass");
        CHECK(!outboundOf(v, "bypass").isEmpty() && outboundOf(v, "proxy").isEmpty(),
              "direct v2ray: bypass outbound, no proxy/profile needed");

        auto s = appmode::MakeSplitDirectCoreConfig(true, 24567);
        auto sin = s["inbounds"].toArray();
        CHECK(sin.size() == 1 && sin[0].toObject()["type"] == "mixed" &&
                  sin[0].toObject()["listen_port"].toInt() == 24567,
              "direct sing-box: private mixed on fixed port");
        CHECK(s["route"].toObject()["final"] == "bypass",
              "direct sing-box: final bypass");
        CHECK(!outboundOf(s, "bypass").isEmpty() && outboundOf(s, "proxy").isEmpty(),
              "direct sing-box: bypass outbound, no proxy/profile needed");
    }

    // ---- per-entry private config, both cores ----
    QList<AppRoutingEntry> apps{
        {"Discord.exe", true, SplitAppMode::Full},
        {"C:\\Tools\\tool.exe", true, SplitAppMode::TcpOnly},
        {"D:\\Games\\", true, SplitAppMode::UdpOnly},
        {"direct.exe", true, SplitAppMode::Direct},
        {"disabled.exe", false, SplitAppMode::Full},
    };
    CHECK(SplitEnabledEntries(apps).size() == 4, "enabled snapshot drops disabled");
    CHECK(SplitStatsTags(apps) ==
              QStringList({"proxy", "split-entry-0", "split-entry-1",
                           "split-entry-2", "split-entry-3"}),
          "stats tags: proxy + split-entry-<enabled index>");
    {
        QJsonObject cfg{
            {"inbounds",
             QJsonArray{
                 QJsonObject{{"tag", "socks-in"}, {"protocol", "socks"}, {"port", 2080}},
                 QJsonObject{{"tag", "http-in"}, {"protocol", "http"}, {"port", 2081}},
                 QJsonObject{{"tag", "proxy-mapping"}, {"protocol", "dokodemo-door"}},
             }},
            {"outbounds",
             QJsonArray{
                 QJsonObject{{"protocol", "vless"},
                             {"tag", "proxy"},
                             {"settings", QJsonObject{{"marker", "keep-me"}}},
                             {"proxySettings", QJsonObject{{"tag", "g-7"}}}},
                 QJsonObject{{"protocol", "freedom"}, {"tag", "bypass"}},
                 QJsonObject{{"protocol", "dns"}, {"tag", "dns-out"}},
                 QJsonObject{{"protocol", "vless"}, {"tag", "g-7"}},
             }},
            {"routing",
             QJsonObject{{"rules",
                          QJsonArray{QJsonObject{
                              {"type", "field"},
                              {"inboundTag", QJsonArray{"proxy-mapping"}},
                              {"outboundTag", "g-7"},
                          }}}}},
            {"dns", QJsonObject{{"servers", QJsonArray{QJsonObject{{"address", "fakedns"}}}}}},
            {"api", QJsonObject{{"tag", "api"}}},
        };
        auto v = appmode::MakeAppModeCoreConfig(cfg, false, 32000, apps);
        for (int i = 0; i < 4; i++) {
            auto ob = outboundOf(v, SplitEntryTag(i));
            CHECK(ob["protocol"] == "vless" &&
                      ob["settings"].toObject()["marker"] == "keep-me" &&
                      ob["proxySettings"].toObject()["tag"] == "g-7",
                  qPrintable(QString("v2ray: split-entry-%1 is exact proxy duplicate").arg(i)));
        }
        CHECK(outboundOf(v, "split-entry-4").isEmpty(),
              "v2ray: disabled entry gets no duplicate");
        auto rules = rulesOf(v, false);
        int iMap = ruleIndex(rules, "proxy-mapping");
        int iDns = ruleIndex(rules, "dns-out");
        int i0 = ruleIndex(rules, "split-entry-0");
        int i1 = ruleIndex(rules, "split-entry-1");
        int i2 = ruleIndex(rules, "split-entry-2");
        int iDirect = ruleIndex(rules, "split-entry-3");
        int iFinal = -1;
        for (int i = 0; i < rules.count(); i++) {
            if (rules[i].toObject()["outboundTag"] == "proxy") iFinal = i;
        }
        CHECK(iMap == 0 && iDns == 1, "v2ray private: mapping + DNS rules keep precedence");
        CHECK(i0 > iDns && i1 > i0 && i2 > i1 && iFinal > i2,
              "v2ray private: entry rules in snapshot order before final proxy");
        CHECK(iDirect == -1, "v2ray private: Direct entry has duplicate but no rule");
        CHECK(ruleText(rules, i0).contains("discord.exe") &&
                  !rules[i0].toObject().contains("network"),
              "v2ray private: Full entry name rule, both protocols");
        CHECK(ruleText(rules, i1).contains("tool.exe") &&
                  rules[i1].toObject()["network"] == "tcp",
              "v2ray private: TCP-only entry path rule restricted to tcp");
        CHECK(ruleText(rules, i2).contains("startswith") &&
                  rules[i2].toObject()["network"] == "udp",
              "v2ray private: UDP-only folder rule restricted to udp");
        CHECK(ruleText(rules, i0).contains("\"socks-in\""),
              "v2ray private: entry rules on private socks inbound only");
        CHECK(!v.contains("api") && v.contains("stats") &&
                  v["policy"].toObject()["system"].toObject()["statsOutboundUplink"].toBool() &&
                  v["policy"].toObject()["system"].toObject()["statsOutboundDownlink"].toBool(),
              "v2ray private: no api inbound, outbound stats policy on");
    }
    {
        QJsonObject cfg{
            {"inbounds",
             QJsonArray{
                 QJsonObject{{"type", "mixed"}, {"tag", "mixed-in"}, {"listen_port", 2080}},
                 QJsonObject{{"type", "tun"}, {"tag", "tun-in"}},
                 QJsonObject{{"type", "direct"}, {"tag", "proxy-mapping"}},
             }},
            {"outbounds",
             QJsonArray{
                 QJsonObject{{"type", "vless"},
                             {"tag", "proxy"},
                             {"server", "example.com"},
                             {"detour", "g-7"}},
                 QJsonObject{{"type", "direct"}, {"tag", "bypass"}},
                 QJsonObject{{"type", "dns"}, {"tag", "dns-out"}},
                 QJsonObject{{"type", "vless"}, {"tag", "g-7"}},
             }},
            {"route",
             QJsonObject{
                 {"rules",
                  QJsonArray{QJsonObject{{"inbound", QJsonArray{"proxy-mapping"}},
                                         {"outbound", "g-7"}}}},
                 {"final", "bypass"},
                 {"auto_detect_interface", true},
             }},
            {"experimental", QJsonObject{{"clash_api", QJsonObject{}}}},
        };
        auto s = appmode::MakeAppModeCoreConfig(cfg, true, 32001, apps);
        for (int i = 0; i < 4; i++) {
            auto ob = outboundOf(s, SplitEntryTag(i));
            CHECK(ob["type"] == "vless" && ob["server"] == "example.com" &&
                      ob["detour"] == "g-7",
                  qPrintable(QString("sing-box: split-entry-%1 is exact proxy duplicate").arg(i)));
        }
        auto rules = rulesOf(s, true);
        int iMap = ruleIndex(rules, "proxy-mapping");
        int iDns = ruleIndex(rules, "dns-out");
        int i0 = ruleIndex(rules, "split-entry-0");
        int i1 = ruleIndex(rules, "split-entry-1");
        int i2 = ruleIndex(rules, "split-entry-2");
        CHECK(iMap == 0 && iDns == 1 && i0 > iDns && i1 > i0 && i2 > i1,
              "sing-box private: mapping/DNS precedence, entry rules after");
        CHECK(s["route"].toObject()["final"] == "proxy",
              "sing-box private: final proxy is unattributed bucket");
        CHECK(ruleText(rules, i0).contains("process_name") &&
                  ruleText(rules, i0).contains("discord.exe") &&
                  !rules[i0].toObject().contains("network"),
              "sing-box private: Full entry process_name, both protocols");
        CHECK(ruleText(rules, i1).contains("process_path") &&
                  rules[i1].toObject()["network"] == "tcp",
              "sing-box private: TCP-only entry process_path tcp");
        CHECK(ruleText(rules, i2).contains("process_path_prefix") &&
                  rules[i2].toObject()["network"] == "udp",
              "sing-box private: UDP-only entry folder prefix udp");
        CHECK(ruleIndex(rules, "split-entry-3") == -1,
              "sing-box private: Direct entry no rule");
        CHECK(!s.contains("experimental"),
              "sing-box private: clash api not duplicated");
    }
    {
        // No proxy outbound to duplicate: no entry rules either.
        QJsonObject cfg{
            {"inbounds", QJsonArray{}},
            {"outbounds",
             QJsonArray{QJsonObject{{"protocol", "freedom"}, {"tag", "bypass"}}}},
            {"routing", QJsonObject{{"rules", QJsonArray{}}}},
        };
        auto v = appmode::MakeAppModeCoreConfig(cfg, false, 32002, apps);
        CHECK(outboundOf(v, "split-entry-0").isEmpty() &&
                  ruleIndex(rulesOf(v, false), "split-entry-") == -1,
              "no proxy outbound: no duplicates, no dangling entry rules");
    }

    // ---- stats aggregation ----
    {
        Aggregator agg;
        agg.Reset(apps);
        auto snap = agg.snapshot();
        CHECK(snap.running && snap.totalUp == 0 && snap.entries.size() == 4 &&
                  snap.entries[0].entryText == "Discord.exe" &&
                  snap.entries[3].entryText == "direct.exe",
              "aggregator reset: running, zero, enabled rows in order");
        agg.ApplyPoll({{"proxy", {100, 1000}},
                       {"split-entry-0", {10, 200}},
                       {"split-entry-1", {0, 50}},
                       {"unknown-tag", {999, 999}}},
                      1.0);
        snap = agg.snapshot();
        CHECK(snap.unattributedUp == 100 && snap.unattributedDown == 1000,
              "aggregator: proxy bucket is unattributed");
        CHECK(snap.entries[0].up == 10 && snap.entries[0].down == 200 &&
                  snap.entries[1].down == 50 && snap.entries[2].down == 0,
              "aggregator: per-entry totals, unknown tag ignored");
        CHECK(snap.totalUp == 110 && snap.totalDown == 1250,
              "aggregator: total = entries + unattributed");
        CHECK(snap.upRate == 110 && snap.downRate == 1250 &&
                  snap.entries[0].downRate == 200,
              "aggregator: rates = delta / 1s interval");
        agg.ApplyPoll({{"proxy", {50, 500}}, {"split-entry-0", {-5, 100}}}, 2.0);
        snap = agg.snapshot();
        CHECK(snap.totalUp == 160 && snap.totalDown == 1850 &&
                  snap.entries[0].up == 10,
              "aggregator: deltas accumulate, negative clamped");
        CHECK(snap.downRate == 300 && snap.entries[0].downRate == 50,
              "aggregator: rates use measured 2s interval");
        agg.ApplyPoll({{"proxy", {10, 10}}}, 0.0);
        snap = agg.snapshot();
        CHECK(snap.totalDown == 1860 && snap.downRate == 0,
              "aggregator: zero interval adds totals, rate 0");
        agg.Freeze();
        snap = agg.snapshot();
        CHECK(!snap.running && snap.totalDown == 1860 && snap.downRate == 0 &&
                  snap.entries[0].downRate == 0,
              "aggregator freeze: final totals kept, rates zero");
        agg.ApplyPoll({{"proxy", {1000, 1000}}}, 1.0);
        CHECK(agg.snapshot().totalDown == 1860,
              "aggregator: polls after freeze ignored");
        // Reconfigure: same entries keep totals (profile change),
        // changed entries reset (indices would remap).
        agg.Reset(apps);
        agg.ApplyPoll({{"split-entry-0", {1, 2}}}, 1.0);
        agg.Reconfigure(apps);
        CHECK(agg.snapshot().totalDown == 2 && agg.snapshot().running,
              "aggregator reconfigure same entries: totals kept");
        QList<AppRoutingEntry> changed{{"other.exe", true, SplitAppMode::Full}};
        agg.Reconfigure(changed);
        snap = agg.snapshot();
        CHECK(snap.totalDown == 0 && snap.entries.size() == 1 &&
                  snap.entries[0].entryText == "other.exe",
              "aggregator reconfigure changed entries: reset");
        agg.Reset(apps);
        CHECK(agg.snapshot().totalDown == 0 && agg.snapshot().running,
              "aggregator reset on next start zeroes totals");
    }

    // ---- ConfigBuilder integration ----
    auto makeVless = [] {
        auto ent = NekoRay::ProfileManager::NewProxyEntity("vless");
        auto *bean = ent->TrojanVLESSBean();
        bean->name = "test vless";
        bean->serverAddress = "example.com";
        bean->serverPort = 443;
        bean->password = "11111111-2222-3333-4444-555555555555";
        bean->stream->security = "tls";
        bean->stream->sni = "example.com";
        return ent;
    };
    ds->app_proxy_process = "";
    ds->app_direct_process = "";
    ds->app_block_process = "";
    ds->routing->custom = "{\"rules\": []}";
    ds->split_socks_port = 23456;
    // Stale snapshot vs current entries: which source wins
    // depends on the mode.
    ds->split_exclusion_entries = "stale.exe";
    ds->split_exclusion_count = 1;
    ds->appmode_apps = "Discord.exe\nD:\\Games\\";

    // Default mode, Split off: no chain even though entries exist.
    ds->split_no_refresh_effective = false;
    ds->split_exclusion_active = false;
    NekoRay::coreType = NekoRay::CoreType::V2RAY;
    {
        auto cfg = BuildConfig(makeVless(), false, false)->coreConfig;
        CHECK(outboundOf(cfg, "split-socks").isEmpty() &&
                  ruleIndex(rulesOf(cfg, false), "discord.exe") == -1,
              "default + off: main build has no chain");
    }
    // Default mode, Split running: snapshot entries chain.
    ds->split_exclusion_active = true;
    {
        auto cfg = BuildConfig(makeVless(), false, false)->coreConfig;
        auto rules = rulesOf(cfg, false);
        CHECK(ruleIndex(rules, "stale.exe") >= 0 &&
                  ruleIndex(rules, "discord.exe") == -1,
              "default + running: chain uses start snapshot, not current edits");
    }
    // No-refresh: permanent chain from CURRENT entries on every
    // build, Split on or off; edits picked up by the next build
    // (profile switch / VPN toggle), stale snapshot ignored.
    ds->split_no_refresh_effective = true;
    ds->split_exclusion_active = true;
    {
        auto cfg = BuildConfig(makeVless(), false, false)->coreConfig;
        auto ob = outboundOf(cfg, "split-socks");
        CHECK(ob["settings"].toObject()["servers"].toArray()[0].toObject()["port"].toInt() ==
                  23456,
              "no-refresh v2ray: split-socks to fixed port");
        auto rules = rulesOf(cfg, false);
        CHECK(ruleIndex(rules, "discord.exe") >= 0 &&
                  ruleIndex(rules, "stale.exe") == -1,
              "no-refresh v2ray: chain from current entries, stale snapshot ignored");
        ds->appmode_apps = "newapp.exe";
        auto cfg2 = BuildConfig(makeVless(), false, false)->coreConfig;
        auto rules2 = rulesOf(cfg2, false);
        CHECK(ruleIndex(rules2, "newapp.exe") >= 0 &&
                  ruleIndex(rules2, "discord.exe") == -1,
              "no-refresh v2ray: next build picks up entry edits");
        ds->appmode_apps = "Discord.exe\nD:\\Games\\";
        // Private/test/export builds never chain.
        auto priv = BuildConfig(makeVless(), false, false, false)->coreConfig;
        CHECK(outboundOf(priv, "split-socks").isEmpty(),
              "no-refresh: private build no self-chain");
        auto test = BuildConfig(makeVless(), true, false)->coreConfig;
        CHECK(outboundOf(test, "split-socks").isEmpty(),
              "no-refresh: test build no chain");
        auto exp = BuildConfig(makeVless(), false, true)->coreConfig;
        CHECK(outboundOf(exp, "split-socks").isEmpty(),
              "no-refresh: export build no chain");
    }
    // No-refresh sing-box main build.
    NekoRay::coreType = NekoRay::CoreType::SING_BOX;
    ds->spmode_vpn = false;
    {
        auto cfg = BuildConfig(makeVless(), false, false)->coreConfig;
        auto ob = outboundOf(cfg, "split-socks");
        CHECK(ob["type"] == "socks" && ob["server_port"].toInt() == 23456 &&
                  ruleIndex(rulesOf(cfg, true), "discord.exe") >= 0,
              "no-refresh sing-box: permanent chain from current entries");
    }
    // Sidecar: permanent in no-refresh (current entries), absent
    // in default+off, snapshot in default+running.
    {
        QDir().mkpath("vpn");
        QFile tpl("vpn/sing-box-vpn.json");
        tpl.open(QIODevice::WriteOnly | QIODevice::Truncate);
        tpl.write("{\"route\":{\"final\":\"%FINAL_OUT%\",\"rules\":["
                  "{\"process_name\":[\"nekoray_core.exe\"],\"outbound\":\"direct\"}"
                  "%PROCESS_NAME_RULE%%CIDR_RULE%]},"
                  "\"inbounds\":[{\"type\":\"tun\",\"interface_name\":\"%TUN_NAME%\","
                  "%IPV6_ADDRESS%\"mtu\":%MTU%,\"strict_route\":%STRICT_ROUTE%,"
                  "\"stack\":\"%STACK%\",\"sniff\":%SNIFF%,"
                  "\"sniff_override_destination\":%SNIFF_OVERRIDE%}],"
                  "\"outbounds\":[{\"type\":\"socks\",\"tag\":\"nekoray-socks\","
                  "%SOCKS_USER_PASS%\"server\":\"127.0.0.1\",\"server_port\":%PORT%},"
                  "{\"type\":\"direct\",\"tag\":\"direct\"}],"
                  "\"dns\":{\"servers\":[{\"tag\":\"dns-direct\",\"address\":\"%DNS_ADDRESS%\","
                  "\"detour\":\"direct\"}]}}");
        tpl.close();
        ds->vpn_rule_white = false;
        ds->vpn_rule_process = "";

        auto sidecarRules = [&] {
            auto path = WriteVPNSingBoxConfig();
            QFile out(path);
            out.open(QIODevice::ReadOnly);
            auto doc = QJsonDocument::fromJson(out.readAll());
            out.close();
            CHECK(!doc.isNull(), "sidecar config valid JSON");
            return doc.object();
        };

        ds->split_no_refresh_effective = true;
        ds->split_exclusion_active = true;
        auto doc = sidecarRules();
        auto rules = doc["route"].toObject()["rules"].toArray();
        CHECK(outboundOf(doc, "split-socks")["server_port"].toInt() == 23456 &&
                  ruleIndex(rules, "discord.exe") >= 0 &&
                  ruleIndex(rules, "stale.exe") == -1,
              "no-refresh sidecar: permanent chain, current entries");

        ds->split_no_refresh_effective = false;
        ds->split_exclusion_active = false;
        doc = sidecarRules();
        rules = doc["route"].toObject()["rules"].toArray();
        CHECK(outboundOf(doc, "split-socks").isEmpty() &&
                  ruleIndex(rules, "discord.exe") == -1,
              "default + off sidecar: no chain");

        ds->split_exclusion_active = true;
        doc = sidecarRules();
        rules = doc["route"].toObject()["rules"].toArray();
        CHECK(ruleIndex(rules, "stale.exe") >= 0 &&
                  ruleIndex(rules, "discord.exe") == -1,
              "default + running sidecar: snapshot entries");
    }
    ds->split_no_refresh_effective = false;
    ds->split_exclusion_active = false;

    qInfo() << "checks:" << checks << "failures:" << failures;
    return failures == 0 ? 0 : 1;
}
