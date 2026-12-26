// Test harness for Split conflict-avoidance routing (mod18
// chain): while Split is Running, enabled split apps/folders
// that reach the main connection (System Proxy / VPN TUN) are
// chained to the private Split instance (highest-precedence
// process rules -> split-socks outbound at 127.0.0.1:<port>),
// never direct/bypass (the mod16/17 bug), in both core builders
// and the external VPN TUN sidecar config; the private Split
// instance / test / export builds and Split-off state get no
// chain. Also: active-without-port emits nothing (no direct
// fallback), and the sidecar outbound is injected even when a
// user template lacks the placeholder.
// Build (Linux, Qt5 dev + yaml-cpp), from the repo root:
//   rcc -name flags res/flags.qrc -o /tmp/flags_qrc.cpp
//   moc sub/GroupUpdater.hpp -o /tmp/moc_GroupUpdater.cpp
//   moc main/HTTPRequestHelper.hpp -o /tmp/moc_HTTPRequestHelper.cpp
//   g++ -std=c++17 -fPIC -DNKR_NO_QUICKJS -I. -I../deps-built/include test/mod18_harness.cpp \
//       fmt/AbstractBean.cpp fmt/Bean2CoreObj_box.cpp fmt/Bean2CoreObj_ray.cpp \
//       fmt/Bean2External.cpp fmt/Bean2Link.cpp fmt/Link2Bean.cpp \
//       db/Database.cpp db/ConfigBuilder.cpp db/ProfileFilter.cpp sub/GroupUpdater.cpp \
//       sys/ExternalProcess.cpp main/HTTPRequestHelper.cpp \
//       main/NekoRay.cpp main/NekoRay_Utils.cpp main/QJS.cpp \
//       main/ProfileTools.cpp main/MsServices.cpp 3rdparty/base64.cpp /tmp/flags_qrc.cpp \
//       /tmp/moc_GroupUpdater.cpp /tmp/moc_HTTPRequestHelper.cpp \
//       ../build-yaml-host/libyaml-cpp.a \
//       $(pkg-config --cflags --libs Qt5Widgets Qt5Network) -o /tmp/mod18_harness
// Run in a scratch dir (creates profiles/groups + vpn/ template):
//   mkdir /tmp/mod18run && cd /tmp/mod18run && QT_QPA_PLATFORM=offscreen /tmp/mod18_harness
#include <QApplication>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include "db/ConfigBuilder.hpp"
#include "db/Database.hpp"
#include "fmt/includes.h"
#include "main/SplitExclusion.hpp"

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

// Index of first rule containing needle, -1 if none.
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

    // ---- snapshot: enabled entries only ----
    {
        QList<AppRoutingEntry> apps{{"Discord.exe", true},
                                    {"D:\\Games\\", true},
                                    {"chrome.exe", false},
                                    {"C:\\Tools\\tool.exe", true}};
        int count = -1;
        auto snap = SplitExclusionSnapshot(apps, &count);
        CHECK(count == 3, "snapshot counts enabled entries");
        CHECK(snap == "Discord.exe\nD:\\Games\\\nC:\\Tools\\tool.exe",
              "snapshot keeps enabled only, in order");
    }

    // ---- classification (shared with app routing) ----
    {
        QStringList warnings;
        auto set = SplitExclusionEntrySet(
            "Discord\nC:\\Tools\\tool.exe\nD:\\Games\\\nfolder:E:/Apps\nbad*.exe\n#disabled: x.exe\n",
            &warnings);
        CHECK(set.names.contains("discord") && set.names.contains("discord.exe"),
              "bare stem -> name + .exe");
        CHECK(set.paths == QStringList{"c:\\tools\\tool.exe"}, "exe path classified, lowercased");
        CHECK(set.folders.contains("d:\\games\\") && set.folders.contains("e:\\apps\\"),
              "folders normalized with trailing backslash");
        CHECK(warnings.count() == 1 && warnings.first().contains("Wildcards"),
              "wildcard entry warned + ignored");
        CHECK(!set.names.contains("x.exe"), "disabled/comment lines skipped");
    }

    // ---- config generation ----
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

    // Split apps also appear in every app list + domain rules, so
    // precedence is actually exercised.
    ds->app_proxy_process = "discord.exe\n";
    ds->app_direct_process = "c:\\tools\\tool.exe\n";
    ds->app_block_process = "d:\\games\\\n";
    ds->routing->proxy_domain = "domain:example.org";
    ds->routing->custom = "{\"rules\": [{\"type\":\"field\",\"domain\":[\"domain:custom.example\"],"
                          "\"outboundTag\":\"proxy\",\"outbound\":\"proxy\"}]}";
    ds->split_exclusion_entries = "Discord.exe\nD:\\Games\\\nC:\\Tools\\tool.exe";
    ds->split_exclusion_count = 3;
    ds->split_socks_port = 23456;

    // Split off: no exclusion, routing as before.
    ds->split_exclusion_active = false;
    NekoRay::coreType = NekoRay::CoreType::V2RAY;
    {
        auto cfg = BuildConfig(makeVless(), false, false)->coreConfig;
        CHECK(outboundOf(cfg, "split-socks").isEmpty(),
              "split off: no split-socks outbound");
        auto rules = rulesOf(cfg, false);
        CHECK(ruleIndex(rules, "custom.example") == 0, "split off: custom rule first as before");
        // discord only in the proxy app rule, not a bypass rule.
        int i = ruleIndex(rules, "discord.exe");
        CHECK(i >= 0 && ruleText(rules, i).contains("\"outboundTag\":\"proxy\""),
              "split off: discord follows app proxy list");
    }

    // Split on, V2Ray: chain rules first (before custom/block/
    // proxy/domain/Direct app list), all -> split-socks, with the
    // SOCKS outbound pointing at the private instance port.
    ds->split_exclusion_active = true;
    {
        auto cfg = BuildConfig(makeVless(), false, false)->coreConfig;
        auto ob = outboundOf(cfg, "split-socks");
        CHECK(ob["protocol"].toString() == "socks" &&
                  ob["settings"].toObject()["servers"].toArray()[0].toObject()["address"].toString() == "127.0.0.1" &&
                  ob["settings"].toObject()["servers"].toArray()[0].toObject()["port"].toInt() == 23456,
              "v2ray: split-socks outbound -> 127.0.0.1:23456");
        auto rules = rulesOf(cfg, false);
        int iPath = ruleIndex(rules, "tool.exe");
        int iFolder = ruleIndex(rules, "startswith");
        int iName = ruleIndex(rules, "discord.exe");
        int iCustom = ruleIndex(rules, "custom.example");
        int iDomain = ruleIndex(rules, "example.org");
        CHECK(iPath == 0 && iFolder == 1 && iName == 2,
              "v2ray: exclusion path/folder/name are the first rules");
        CHECK(ruleText(rules, iPath).contains("\"outboundTag\":\"split-socks\"") &&
                  ruleText(rules, iFolder).contains("\"outboundTag\":\"split-socks\"") &&
                  ruleText(rules, iName).contains("\"outboundTag\":\"split-socks\""),
              "v2ray: chain rules -> split-socks (not bypass/direct)");
        // The Direct app-list rule for tool.exe exists later and
        // loses to the chain rule (user's Discord-in-Direct case).
        int iDirect = -1;
        for (int i = iName + 1; i < rules.count(); i++) {
            if (ruleText(rules, i).contains("tool.exe")) { iDirect = i; break; }
        }
        CHECK(iDirect > iPath &&
                  ruleText(rules, iDirect).contains("\"outboundTag\":\"bypass\""),
              "v2ray: chain wins over Direct app list");
        CHECK(iCustom > iName && iDomain > iName,
              "v2ray: exclusion wins over custom + domain rules");
        // The app block folder rule still exists later (inert for
        // split apps because exclusion matches first).
        CHECK(ruleIndex(rules, "\"outboundTag\":\"block\"") > iName,
              "v2ray: app block rule after exclusion");
    }

    // Private Split instance / test / export: no chain.
    {
        auto privCfg = BuildConfig(makeVless(), false, false, false)->coreConfig;
        CHECK(outboundOf(privCfg, "split-socks").isEmpty(),
              "private instance build: no split-socks (no self-chain)");
        auto priv = rulesOf(privCfg, false);
        CHECK(ruleIndex(priv, "custom.example") == 0,
              "private instance build: no exclusion");
        auto test = rulesOf(BuildConfig(makeVless(), true, false)->coreConfig, false);
        CHECK(ruleIndex(test, "discord.exe") == -1, "test build: no exclusion/app rules");
        auto exp = rulesOf(BuildConfig(makeVless(), false, true)->coreConfig, false);
        CHECK(ruleIndex(exp, "custom.example") == 0, "export build: no chain");
        // Active but no private port: emit nothing, never direct.
        ds->split_socks_port = 0;
        auto noPortCfg = BuildConfig(makeVless(), false, false)->coreConfig;
        auto noPort = rulesOf(noPortCfg, false);
        CHECK(outboundOf(noPortCfg, "split-socks").isEmpty() &&
                  ruleIndex(noPort, "custom.example") == 0,
              "active without port: no chain, no direct fallback");
        ds->split_socks_port = 23456;
    }

    // Split on, sing-box + internal TUN + white-list VPN process
    // rule naming a split app: exclusion first, includes tun-in,
    // wins over VPN process rule.
    NekoRay::coreType = NekoRay::CoreType::SING_BOX;
    ds->spmode_vpn = true;
    ds->vpn_internal_tun = true;
    ds->vpn_rule_white = true; // match -> proxy
    ds->vpn_rule_process = "discord.exe\n";
    {
        auto cfg = BuildConfig(makeVless(), false, false)->coreConfig;
        auto ob = outboundOf(cfg, "split-socks");
        CHECK(ob["type"].toString() == "socks" &&
                  ob["server"].toString() == "127.0.0.1" &&
                  ob["server_port"].toInt() == 23456,
              "sing-box: split-socks outbound -> 127.0.0.1:23456");
        auto rules = rulesOf(cfg, true);
        int iPath = ruleIndex(rules, "c:\\\\tools\\\\tool.exe");
        int iFolder = ruleIndex(rules, "process_path_prefix");
        int iName = ruleIndex(rules, "discord.exe");
        CHECK(iPath == 0 && iFolder == 1 && iName == 2,
              "sing-box TUN: chain rules first");
        CHECK(ruleText(rules, iName).contains("\"outbound\":\"split-socks\"") &&
                  ruleText(rules, iName).contains("tun-in"),
              "sing-box TUN: chain -> split-socks on tun-in too");
        // VPN white-list rule (discord -> proxy) comes later.
        int iVpn = -1;
        for (int i = iName + 1; i < rules.count(); i++) {
            if (ruleText(rules, i).contains("discord.exe")) { iVpn = i; break; }
        }
        CHECK(iVpn > iName && ruleText(rules, iVpn).contains("\"outbound\":\"proxy\""),
              "sing-box TUN: chain wins over VPN proxy process list");
        CHECK(ruleIndex(rules, "custom.example") > iName,
              "sing-box: chain wins over custom rules");
    }
    ds->spmode_vpn = false;
    ds->vpn_rule_process = "";

    // External VPN TUN sidecar config: chain rules -> split-socks
    // before the VPN process rule, outbound injected even though
    // this user template has no %SPLIT_SOCKS_OUTBOUND%
    // placeholder; absent when Split off.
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
                  "%SOCKS_USER_PASS%\"server\":\"127.0.0.1\",\"server_port\":%PORT%}],"
                  "\"dns\":{\"servers\":[{\"tag\":\"dns-direct\",\"address\":\"%DNS_ADDRESS%\","
                  "\"detour\":\"direct\"}]}}");
        tpl.close();

        ds->vpn_rule_white = true;
        ds->vpn_rule_process = "discord.exe\n";
        ds->split_exclusion_active = true;
        auto path = WriteVPNSingBoxConfig();
        QFile out(path);
        out.open(QIODevice::ReadOnly);
        auto text = QString::fromUtf8(out.readAll());
        out.close();
        auto doc = QJsonDocument::fromJson(text.toUtf8());
        CHECK(!doc.isNull(), "sidecar config is valid JSON with chain");
        auto sob = outboundOf(doc.object(), "split-socks");
        CHECK(sob["type"].toString() == "socks" &&
                  sob["server_port"].toInt() == 23456,
              "sidecar: split-socks outbound injected (no placeholder)");
        auto rules = doc.object()["route"].toObject()["rules"].toArray();
        int iName = ruleIndex(rules, "discord.exe");
        CHECK(iName >= 0 && ruleText(rules, iName).contains("\"outbound\":\"split-socks\""),
              "sidecar: split app chained to split-socks (not direct)");
        int iVpn = -1;
        for (int i = iName + 1; i < rules.count(); i++) {
            if (ruleText(rules, i).contains("discord.exe")) { iVpn = i; break; }
        }
        CHECK(iVpn > iName && ruleText(rules, iVpn).contains("nekoray-socks"),
              "sidecar: chain before VPN white-list rule");
        CHECK(ruleIndex(rules, "process_path_prefix") >= 0,
              "sidecar: folder chain rule present");

        ds->split_exclusion_active = false;
        path = WriteVPNSingBoxConfig();
        out.setFileName(path);
        out.open(QIODevice::ReadOnly);
        text = QString::fromUtf8(out.readAll());
        out.close();
        doc = QJsonDocument::fromJson(text.toUtf8());
        rules = doc.object()["route"].toObject()["rules"].toArray();
        CHECK(ruleIndex(rules, "process_path_prefix") == -1 &&
                  ruleIndex(rules, "tool.exe") == -1 &&
                  outboundOf(doc.object(), "split-socks").isEmpty(),
              "sidecar split off: no chain rules/outbound");
    }

    qInfo() << "checks:" << checks << "failures:" << failures;
    return failures == 0 ? 0 : 1;
}
