// Test harness for mod19 per-entry Split protocol modes
// ([TCP] [UDP] checkboxes, both checked by default): Full
// (TCP+UDP via config), TCP-only Proxy-style (Discord voice
// direct), UDP-only (game UDP via config, TCP direct), neither
// (direct/excluded). Covers all 4 combos: storage roundtrip /
// migration / disabled / duplicate union, ProxiFyre rules per
// combo (incl. DNS-proxy rule + Direct excludes), main-core
// chain rules per combo in both cores + VPN TUN sidecar.
// Build (Linux, Qt5 dev + yaml-cpp), from the repo root:
//   rcc -name flags res/flags.qrc -o /tmp/flags_qrc.cpp
//   moc sub/GroupUpdater.hpp -o /tmp/moc_GroupUpdater.cpp
//   moc main/HTTPRequestHelper.hpp -o /tmp/moc_HTTPRequestHelper.cpp
//   g++ -std=c++17 -fPIC -DNKR_NO_QUICKJS -I. -I../deps-built/include test/mod19_harness.cpp \
//       fmt/AbstractBean.cpp fmt/Bean2CoreObj_box.cpp fmt/Bean2CoreObj_ray.cpp \
//       fmt/Bean2External.cpp fmt/Bean2Link.cpp fmt/Link2Bean.cpp \
//       db/Database.cpp db/ConfigBuilder.cpp db/ProfileFilter.cpp sub/GroupUpdater.cpp \
//       sys/ExternalProcess.cpp main/HTTPRequestHelper.cpp \
//       main/NekoRay.cpp main/NekoRay_Utils.cpp main/QJS.cpp \
//       main/ProfileTools.cpp main/MsServices.cpp 3rdparty/base64.cpp /tmp/flags_qrc.cpp \
//       /tmp/moc_GroupUpdater.cpp /tmp/moc_HTTPRequestHelper.cpp \
//       ../build-yaml-host/libyaml-cpp.a \
//       $(pkg-config --cflags --libs Qt5Widgets Qt5Network) -o /tmp/mod19_harness
// Run in a scratch dir (creates profiles/groups + vpn/ template):
//   mkdir /tmp/mod19run && cd /tmp/mod19run && QT_QPA_PLATFORM=offscreen /tmp/mod19_harness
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

    // ---- storage: migration, roundtrip, disabled, duplicates ----
    {
        auto old = ParseAppRoutingEntries("Discord.exe\n#disabled: chrome.exe\nD:\\Games\\\n");
        CHECK(old.count() == 3 && old[0].mode == SplitAppMode::Full &&
                  old[1].mode == SplitAppMode::Full && !old[1].enabled &&
                  old[2].mode == SplitAppMode::Full,
              "migration: old entries load Full, disabled preserved");
        auto parsed = ParseAppRoutingEntries(
            "#tcp-only: Discord.exe\nchrome.exe\n#udp-only: game.exe\n"
            "#direct: tool.exe\n#disabled: #udp-only: x.exe\n"
            "#proxy: legacy.exe\n# a comment\n");
        CHECK(parsed.count() == 6, "mode entries parsed, comment dropped");
        CHECK(parsed[0].enabled && parsed[0].mode == SplitAppMode::TcpOnly,
              "#tcp-only: TCP via config, UDP direct");
        CHECK(parsed[1].enabled && parsed[1].mode == SplitAppMode::Full,
              "plain entry Full (both checked)");
        CHECK(parsed[2].enabled && parsed[2].mode == SplitAppMode::UdpOnly,
              "#udp-only: UDP via config, TCP direct");
        CHECK(parsed[3].enabled && parsed[3].mode == SplitAppMode::Direct,
              "#direct: neither protocol");
        CHECK(!parsed[4].enabled && parsed[4].mode == SplitAppMode::UdpOnly,
              "#disabled: #udp-only: disabled, mode kept");
        CHECK(parsed[5].mode == SplitAppMode::TcpOnly,
              "#proxy: alias of #tcp-only:");
        auto round = ParseAppRoutingEntries(SerializeAppRoutingEntries(parsed));
        CHECK(round.count() == 6 && round[0].mode == SplitAppMode::TcpOnly &&
                  round[1].mode == SplitAppMode::Full &&
                  round[2].mode == SplitAppMode::UdpOnly &&
                  round[3].mode == SplitAppMode::Direct && !round[4].enabled &&
                  round[4].mode == SplitAppMode::UdpOnly &&
                  round[5].mode == SplitAppMode::TcpOnly,
              "serialize/parse roundtrip all 4 combos + disabled");
        CHECK(SerializeAppRoutingEntries(parsed) ==
                  "#tcp-only: Discord.exe\nchrome.exe\n#udp-only: game.exe\n"
                  "#direct: tool.exe\n#disabled: #udp-only: x.exe\n"
                  "#tcp-only: legacy.exe",
              "serialized form exact");
        auto dup = ParseAppRoutingEntries("#tcp-only: Discord.exe\n#udp-only: DISCORD.EXE\n");
        CHECK(dup.count() == 1 && dup[0].mode == SplitAppMode::Full,
              "duplicate copies union protocols -> Full");
        auto dup2 = ParseAppRoutingEntries("#direct: a.exe\n#tcp-only: A.EXE\n");
        CHECK(dup2.count() == 1 && dup2[0].mode == SplitAppMode::TcpOnly,
              "duplicate direct+tcp-only -> TcpOnly");
        QList<AppRoutingEntry> added;
        AddAppRoutingEntries(added, {"new.exe"});
        CHECK(added.count() == 1 && added[0].mode == SplitAppMode::Full,
              "new entries (incl. running-process picker) default Full");
    }

    // ---- snapshot + classification by mode ----
    {
        QList<AppRoutingEntry> apps{{"Discord.exe", true, SplitAppMode::TcpOnly},
                                    {"chrome.exe", true, SplitAppMode::Full},
                                    {"game.exe", true, SplitAppMode::UdpOnly},
                                    {"tool.exe", true, SplitAppMode::Direct},
                                    {"off.exe", false, SplitAppMode::UdpOnly}};
        int count = -1;
        auto snap = SplitExclusionSnapshot(apps, &count);
        CHECK(count == 4 &&
                  snap == "#tcp-only: Discord.exe\nchrome.exe\n#udp-only: game.exe\n#direct: tool.exe",
              "snapshot keeps enabled + mode prefixes");
        auto sets = SplitExclusionEntrySets(snap);
        CHECK(sets.tcpOnly.names.contains("discord.exe") &&
                  sets.full.names.contains("chrome.exe") &&
                  sets.udpOnly.names.contains("game.exe") &&
                  sets.direct.names.contains("tool.exe") && sets.anyChain(),
              "entry sets split by mode, all 4 combos");
    }

    // ---- ProxiFyre config per mode ----
    {
        QList<AppRoutingEntry> apps{{"Discord.exe", true, SplitAppMode::TcpOnly},
                                    {"D:\\Games\\", true, SplitAppMode::TcpOnly},
                                    {"game.exe", true, SplitAppMode::UdpOnly},
                                    {"chrome.exe", true, SplitAppMode::Full},
                                    {"tool.exe", true, SplitAppMode::Direct},
                                    {"off.exe", false, SplitAppMode::TcpOnly}};
        appmode::ProxiFyreOptions opt;
        opt.includeChildren = true;
        opt.dnsProxy = true;
        opt.bypassLan = true;
        auto cfg = appmode::BuildProxiFyreConfigJson(23456, apps, opt, "C:\\Nekoray");
        auto proxies = cfg["proxies"].toArray();
        CHECK(proxies.count() == 3, "proxifyre: three rules (tcp, udp, full)");
        auto tcpRule = proxies[0].toObject();
        auto udpRule = proxies[1].toObject();
        auto fullRule = proxies[2].toObject();
        CHECK(tcpRule["id"].toString() == "nekoray-split-tcp" &&
                  tcpRule["supportedProtocols"].toArray() == QJsonArray{"TCP"},
              "proxifyre: tcp-only rule first, TCP only");
        CHECK(tcpRule["appNames"].toArray().contains("Discord.exe") &&
                  tcpRule["appNames"].toArray().contains("D:\\Games\\**") &&
                  !tcpRule["appNames"].toArray().contains("off.exe"),
              "proxifyre: tcp rule apps (name+folder, disabled skipped)");
        CHECK(udpRule["id"].toString() == "nekoray-split-udp" &&
                  udpRule["supportedProtocols"].toArray() == QJsonArray{"UDP"} &&
                  udpRule["appNames"].toArray() == QJsonArray{"game.exe"},
              "proxifyre: udp-only rule, UDP only");
        CHECK(fullRule["id"].toString() == "nekoray-split" &&
                  fullRule["supportedProtocols"].toArray() == (QJsonArray{"TCP", "UDP"}) &&
                  fullRule["appNames"].toArray() == QJsonArray{"chrome.exe"},
              "proxifyre: full rule TCP+UDP");
        CHECK(tcpRule["socks5ProxyEndpoint"].toString() == "127.0.0.1:23456" &&
                  udpRule["socks5ProxyEndpoint"].toString() == "127.0.0.1:23456" &&
                  fullRule["socks5ProxyEndpoint"].toString() == "127.0.0.1:23456" &&
                  tcpRule["includeChildren"].toBool() &&
                  udpRule["includeChildren"].toBool() &&
                  fullRule["includeChildren"].toBool() && cfg["bypassLan"].toBool(),
              "proxifyre: same endpoint, children + bypassLan all rules");
        CHECK(cfg["dns"].toObject()["proxyId"].toString() == "nekoray-split",
              "proxifyre: DNS proxyId names the TCP+UDP full rule");
        CHECK(cfg["excludes"].toArray().contains("nekoray.exe") &&
                  cfg["excludes"].toArray().contains("ProxiFyre.exe") &&
                  cfg["excludes"].toArray().contains("tool.exe"),
              "proxifyre: excludes = cores + Direct entries");

        // Only partial apps + DNS on: full rule present with
        // empty appNames (matches nothing) so dns.proxyId names
        // a TCP+UDP rule; DNS off: no full rule, no dns key.
        QList<AppRoutingEntry> onlyPartial{{"Discord.exe", true, SplitAppMode::TcpOnly},
                                           {"game.exe", true, SplitAppMode::UdpOnly}};
        auto cfgDns = appmode::BuildProxiFyreConfigJson(23456, onlyPartial, opt, "C:\\Nekoray");
        CHECK(cfgDns["proxies"].toArray().count() == 3 &&
                  cfgDns["proxies"].toArray()[2].toObject()["appNames"].toArray().isEmpty() &&
                  cfgDns["dns"].toObject()["proxyId"].toString() == "nekoray-split",
              "proxifyre: only-partial + DNS on -> empty full rule for dns.proxyId");
        opt.dnsProxy = false;
        auto cfgNoDns = appmode::BuildProxiFyreConfigJson(23456, onlyPartial, opt, "C:\\Nekoray");
        CHECK(cfgNoDns["proxies"].toArray().count() == 2 && !cfgNoDns.contains("dns"),
              "proxifyre: only-partial + DNS off -> tcp+udp rules, DNS direct");
        // Only Direct + DNS off: no rules at all, entry excluded.
        QList<AppRoutingEntry> onlyDirect{{"tool.exe", true, SplitAppMode::Direct}};
        auto cfgDirect = appmode::BuildProxiFyreConfigJson(23456, onlyDirect, opt, "C:\\Nekoray");
        CHECK(cfgDirect["proxies"].toArray().isEmpty() &&
                  cfgDirect["excludes"].toArray().contains("tool.exe"),
              "proxifyre: only-direct -> no capture rule, excluded");
        // Only Full apps: single rule, exactly as mod18.
        QList<AppRoutingEntry> onlyFull{{"chrome.exe", true, SplitAppMode::Full}};
        auto cfgFull = appmode::BuildProxiFyreConfigJson(23456, onlyFull, opt, "C:\\Nekoray");
        CHECK(cfgFull["proxies"].toArray().count() == 1 &&
                  cfgFull["proxies"].toArray()[0].toObject()["id"].toString() == "nekoray-split",
              "proxifyre: only-full -> single full rule (mod18 behavior)");
    }

    // ---- main-core chain per mode ----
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
    ds->app_direct_process = "discord.exe\nchrome.exe\n";
    ds->routing->custom = "{\"rules\": [{\"type\":\"field\",\"domain\":[\"domain:custom.example\"],"
                          "\"outboundTag\":\"proxy\",\"outbound\":\"proxy\"}]}";
    // Discord + Games folder TCP-only; game UDP-only; direct.exe
    // neither; Chrome + tool path Full.
    ds->split_exclusion_entries =
        "#tcp-only: Discord.exe\n#tcp-only: D:\\Games\\\n#udp-only: game.exe\n"
        "#direct: direct.exe\nchrome.exe\nC:\\Tools\\tool.exe";
    ds->split_exclusion_count = 6;
    ds->split_socks_port = 23456;
    ds->split_exclusion_active = true;

    NekoRay::coreType = NekoRay::CoreType::V2RAY;
    {
        auto cfg = BuildConfig(makeVless(), false, false)->coreConfig;
        CHECK(!outboundOf(cfg, "split-socks").isEmpty(), "v2ray: split-socks outbound present");
        auto rules = rulesOf(cfg, false);
        // Direct, tcp folder TCP/UDP, tcp name TCP/UDP, udp name
        // TCP/UDP, full path, full name.
        CHECK(ruleText(rules, 0).contains("direct.exe") &&
                  !ruleText(rules, 0).contains("\"network\"") &&
                  ruleText(rules, 0).contains("\"outboundTag\":\"bypass\""),
              "v2ray: direct entry both protocols -> bypass first");
        CHECK(ruleText(rules, 1).contains("startswith") &&
                  ruleText(rules, 1).contains("\"network\":\"tcp\"") &&
                  ruleText(rules, 1).contains("\"outboundTag\":\"split-socks\""),
              "v2ray: tcp-only folder TCP -> split-socks");
        CHECK(ruleText(rules, 2).contains("startswith") &&
                  ruleText(rules, 2).contains("\"network\":\"udp\"") &&
                  ruleText(rules, 2).contains("\"outboundTag\":\"bypass\""),
              "v2ray: tcp-only folder UDP -> bypass (direct)");
        CHECK(ruleText(rules, 3).contains("discord.exe") &&
                  ruleText(rules, 3).contains("\"network\":\"tcp\"") &&
                  ruleText(rules, 3).contains("\"outboundTag\":\"split-socks\""),
              "v2ray: tcp-only Discord TCP -> split-socks (wins over Direct list)");
        CHECK(ruleText(rules, 4).contains("discord.exe") &&
                  ruleText(rules, 4).contains("\"network\":\"udp\"") &&
                  ruleText(rules, 4).contains("\"outboundTag\":\"bypass\""),
              "v2ray: tcp-only Discord UDP -> bypass (voice direct)");
        CHECK(ruleText(rules, 5).contains("game.exe") &&
                  ruleText(rules, 5).contains("\"network\":\"tcp\"") &&
                  ruleText(rules, 5).contains("\"outboundTag\":\"bypass\""),
              "v2ray: udp-only game TCP -> bypass (direct)");
        CHECK(ruleText(rules, 6).contains("game.exe") &&
                  ruleText(rules, 6).contains("\"network\":\"udp\"") &&
                  ruleText(rules, 6).contains("\"outboundTag\":\"split-socks\""),
              "v2ray: udp-only game UDP -> split-socks");
        CHECK(ruleText(rules, 7).contains("tool.exe") &&
                  !ruleText(rules, 7).contains("\"network\"") &&
                  ruleText(rules, 7).contains("\"outboundTag\":\"split-socks\""),
              "v2ray: full path all networks -> split-socks");
        CHECK(ruleText(rules, 8).contains("chrome.exe") &&
                  !ruleText(rules, 8).contains("\"network\"") &&
                  ruleText(rules, 8).contains("\"outboundTag\":\"split-socks\""),
              "v2ray: full Chrome all networks -> split-socks");
        CHECK(ruleIndex(rules, "custom.example") > 8,
              "v2ray: mode rules win over custom rules");
        int iDirect = -1;
        for (int i = 9; i < rules.count(); i++) {
            if (ruleText(rules, i).contains("discord.exe")) { iDirect = i; break; }
        }
        CHECK(iDirect > 4, "v2ray: Direct list rule after mode rules");
    }

    NekoRay::coreType = NekoRay::CoreType::SING_BOX;
    ds->spmode_vpn = true;
    ds->vpn_internal_tun = true;
    {
        auto cfg = BuildConfig(makeVless(), false, false)->coreConfig;
        auto rules = rulesOf(cfg, true);
        CHECK(ruleText(rules, 0).contains("direct.exe") &&
                  !ruleText(rules, 0).contains("\"network\"") &&
                  ruleText(rules, 0).contains("\"outbound\":\"bypass\"") &&
                  ruleText(rules, 0).contains("tun-in"),
              "sing-box TUN: direct entry both -> bypass first");
        CHECK(ruleText(rules, 1).contains("process_path_prefix") &&
                  ruleText(rules, 1).contains("\"network\":\"tcp\"") &&
                  ruleText(rules, 1).contains("\"outbound\":\"split-socks\""),
              "sing-box TUN: tcp-only folder TCP -> split-socks");
        CHECK(ruleText(rules, 2).contains("process_path_prefix") &&
                  ruleText(rules, 2).contains("\"network\":\"udp\"") &&
                  ruleText(rules, 2).contains("\"outbound\":\"bypass\""),
              "sing-box TUN: tcp-only folder UDP -> bypass (TUN cannot capture)");
        CHECK(ruleText(rules, 3).contains("discord.exe") &&
                  ruleText(rules, 3).contains("\"network\":\"tcp\"") &&
                  ruleText(rules, 3).contains("\"outbound\":\"split-socks\""),
              "sing-box TUN: tcp-only Discord TCP -> split-socks");
        CHECK(ruleText(rules, 4).contains("discord.exe") &&
                  ruleText(rules, 4).contains("\"network\":\"udp\"") &&
                  ruleText(rules, 4).contains("\"outbound\":\"bypass\""),
              "sing-box TUN: tcp-only Discord UDP -> bypass (voice direct)");
        CHECK(ruleText(rules, 5).contains("game.exe") &&
                  ruleText(rules, 5).contains("\"network\":\"tcp\"") &&
                  ruleText(rules, 5).contains("\"outbound\":\"bypass\""),
              "sing-box TUN: udp-only game TCP -> bypass");
        CHECK(ruleText(rules, 6).contains("game.exe") &&
                  ruleText(rules, 6).contains("\"network\":\"udp\"") &&
                  ruleText(rules, 6).contains("\"outbound\":\"split-socks\""),
              "sing-box TUN: udp-only game UDP -> split-socks");
        CHECK(ruleText(rules, 7).contains("tool.exe") &&
                  !ruleText(rules, 7).contains("\"network\"") &&
                  ruleText(rules, 7).contains("\"outbound\":\"split-socks\""),
              "sing-box TUN: full path all networks -> split-socks");
        CHECK(ruleText(rules, 8).contains("chrome.exe") &&
                  !ruleText(rules, 8).contains("\"network\"") &&
                  ruleText(rules, 8).contains("\"outbound\":\"split-socks\""),
              "sing-box TUN: full Chrome all networks -> split-socks");
        CHECK(ruleIndex(rules, "custom.example") > 8,
              "sing-box: mode rules win over custom rules");
    }
    ds->spmode_vpn = false;

    // ---- external VPN TUN sidecar per mode ----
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
        ds->vpn_rule_white = true;
        ds->vpn_rule_process = "discord.exe\n";
        auto path = WriteVPNSingBoxConfig();
        QFile out(path);
        out.open(QIODevice::ReadOnly);
        auto doc = QJsonDocument::fromJson(out.readAll());
        out.close();
        CHECK(!doc.isNull(), "sidecar config valid JSON with modes");
        auto rules = doc.object()["route"].toObject()["rules"].toArray();
        int iTcp = -1, iUdp = -1;
        for (int i = 0; i < rules.count(); i++) {
            auto t = ruleText(rules, i);
            if (t.contains("discord.exe") && t.contains("\"network\":\"tcp\"")) iTcp = i;
            if (t.contains("discord.exe") && t.contains("\"network\":\"udp\"")) iUdp = i;
        }
        CHECK(iTcp >= 0 && ruleText(rules, iTcp).contains("\"outbound\":\"split-socks\""),
              "sidecar: tcp-only Discord TCP -> split-socks");
        CHECK(iUdp >= 0 && ruleText(rules, iUdp).contains("\"outbound\":\"direct\""),
              "sidecar: tcp-only Discord UDP -> direct (no bypass tag there)");
        int iGameTcp = -1, iGameUdp = -1, iDirectEntry = -1;
        for (int i = 0; i < rules.count(); i++) {
            auto t = ruleText(rules, i);
            if (t.contains("game.exe") && t.contains("\"network\":\"tcp\"")) iGameTcp = i;
            if (t.contains("game.exe") && t.contains("\"network\":\"udp\"")) iGameUdp = i;
            if (t.contains("direct.exe")) iDirectEntry = i;
        }
        CHECK(iGameTcp >= 0 && ruleText(rules, iGameTcp).contains("\"outbound\":\"direct\""),
              "sidecar: udp-only game TCP -> direct");
        CHECK(iGameUdp >= 0 && ruleText(rules, iGameUdp).contains("\"outbound\":\"split-socks\""),
              "sidecar: udp-only game UDP -> split-socks");
        CHECK(iDirectEntry >= 0 &&
                  !ruleText(rules, iDirectEntry).contains("\"network\"") &&
                  ruleText(rules, iDirectEntry).contains("\"outbound\":\"direct\""),
              "sidecar: direct entry both -> direct");
        int iChrome = ruleIndex(rules, "chrome.exe");
        CHECK(iChrome >= 0 && !ruleText(rules, iChrome).contains("\"network\"") &&
                  ruleText(rules, iChrome).contains("\"outbound\":\"split-socks\""),
              "sidecar: full Chrome all networks -> split-socks");
        CHECK(!outboundOf(doc.object(), "split-socks").isEmpty(),
              "sidecar: split-socks outbound injected");
    }

    qInfo() << "checks:" << checks << "failures:" << failures;
    return failures == 0 ? 0 : 1;
}
