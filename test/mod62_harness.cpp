// mod62: Split DNS replicates the working ProxiFyre GUI
// setup exactly + checkbox. ON (default) + routed entry:
// dns {mode:"Proxy", proxyId:first routed REAL rule,
// serverOverride:null}; the selected rule's endpoint is
// that entry's private relay port (Split config private
// core slot -> port-53 -> dns-out), deliberately NOT the
// main connection's 127.0.0.1:25000 the GUI used, and
// adapter DNS is untouched (mod55 switch disabled).
// OFF / no routed entry / pin failed: dns mode "Direct".
// Checkbox persisted (new key, default ON), staged Apply.
// Host build:
// g++ -std=c++17 -fPIC -I. test/mod62_harness.cpp
// $(pkg-config --cflags --libs Qt5Core Qt5Network) -o /tmp/mod62
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include "main/AppMode.hpp"
#include "main/AppUpdate.hpp"
using namespace NekoRay;
static int failures = 0, checks = 0;
#define CHECK(c, m) do { checks++; if (!(c)) { failures++; std::printf("FAIL %d %s\n", __LINE__, m); } } while (0)
static std::string Read(const std::string &p) { std::ifstream in(p); std::stringstream ss; ss << in.rdbuf(); return ss.str(); }
static bool Has(const std::string &s, const char *n) { return s.find(n) != std::string::npos; }
static QJsonObject Rule(const QJsonObject &cfg, const QString &id) {
    for (auto v : cfg.value("proxies").toArray()) {
        auto o = v.toObject();
        if (o.value("id").toString() == id) return o;
    }
    return {};
}
int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    const std::string root = argc > 1 ? argv[1] : ".";
    const QString chrome = "C:\\Chrome\\chrome.exe";
    const QString brave = "C:\\Brave\\brave.exe";
    auto E = [](const QString &t, bool en, SplitAppMode m) {
        return AppRoutingEntry{t, en, m};
    };
    auto CA = [&](bool en, SplitAppMode m) { return E("@catchall", en, m); };

    // Defaults: checkbox ON, empty override, resolver kept.
    CHECK(appmode::ProxiFyreOptions{}.dnsThroughSplit == true,
          "dnsThroughSplit default ON");
    CHECK(appmode::DnsProxyServerOverride().isEmpty(),
          "serverOverride empty (GUI semantics)");
    CHECK(appmode::SplitDnsOutAddress() == "1.1.1.1",
          "private-core dns-out resolver still 1.1.1.1");

    // GUI shape: routed Chrome (slot 3 via slotMap) +
    // Everything off, relay base 31000 (not main 25000).
    {
        QList<AppRoutingEntry> apps = {E(chrome, true, SplitAppMode::TcpOnly),
                                       CA(false, SplitAppMode::Full)};
        QMap<QString, int> slotMap{{AppRoutingEntryKey(chrome), 3}};
        auto cfg = appmode::BuildProxiFyreConfigJson(
            31000, apps, appmode::ProxiFyreOptions{}, "C:\\N", slotMap);
        auto dns = cfg.value("dns").toObject();
        CHECK(dns.value("mode").toString() == "Proxy", "dns mode Proxy");
        CHECK(dns.value("proxyId").toString() == "nekoray-split-3",
              "proxyId = first routed real rule (slotMap slot)");
        CHECK(dns.value("serverOverride").isNull(),
              "serverOverride null/empty, not 1.1.1.1");
        auto rule = Rule(cfg, "nekoray-split-3");
        CHECK(!rule.isEmpty(), "selected rule exists in proxies");
        CHECK(rule.value("socks5ProxyEndpoint").toString() == "127.0.0.1:31004",
              "endpoint = entry relay port base+1+slot (Split config), "
              "not relay base, not main 25000");
        CHECK(rule.value("appNames").toArray() ==
                  QJsonArray{QStringLiteral("C:\\Chrome\\chrome.exe")},
              "selected rule is the real Chrome rule");
        CHECK(Rule(cfg, "nekoray-split-dns").isEmpty(),
              "no synthetic fake-app DNS rule");
        bool fake = false, catchAll = false;
        for (auto v : cfg.value("proxies").toArray())
            for (auto n : v.toObject().value("appNames").toArray()) {
                if (n.toString().contains("invalid")) fake = true;
                if (n.toString().isEmpty()) catchAll = true;
            }
        CHECK(!fake, "no invalid.exe appName anywhere");
        CHECK(!catchAll, "Everything off: no catch-all traffic rule");
        CHECK(cfg.value("bypassLan").toBool() == false, "bypassLan still false");
    }
    // First routed selection: Direct first is skipped;
    // Direct + routed domain rule counts; Everything alone
    // selects catchall; listed routed beats Everything.
    {
        QList<AppRoutingEntry> apps = {E(chrome, true, SplitAppMode::Direct),
                                       E(brave, true, SplitAppMode::Full),
                                       CA(false, SplitAppMode::Full)};
        CHECK(appmode::SplitDnsProxySelectedRuleId(apps, {}) == "nekoray-split-1",
              "Direct first skipped, first routed selected");
        QList<SplitDomainRule> routed{{chrome, "*.twitch.tv", true,
                                       SplitAppMode::Full, false}};
        CHECK(appmode::SplitDnsProxySelectedRuleId(apps, routed) == "nekoray-split-0",
              "Direct + routed domain rule selected first");
        CHECK(appmode::SplitDnsProxySelectedRuleId(
                  {E(chrome, true, SplitAppMode::Direct),
                   CA(true, SplitAppMode::TcpOnly)}, {}) ==
                  "nekoray-split-catchall",
              "Everything-only selects catchall rule");
        CHECK(appmode::SplitDnsProxySelectedRuleId(
                  {E(chrome, true, SplitAppMode::UdpOnly),
                   CA(true, SplitAppMode::Full)}, {}) == "nekoray-split-0",
              "listed routed beats Everything (list order)");
        CHECK(appmode::SplitDnsProxySelectedRuleId(
                  {E(chrome, true, SplitAppMode::Direct),
                   CA(false, SplitAppMode::Full)}, {}).isEmpty(),
              "no routed entry: no selection");
        CHECK(appmode::SplitDnsProxySelectedRuleId(
                  {E(chrome, false, SplitAppMode::Full)}, {}).isEmpty(),
              "disabled routed: no selection");
    }
    // Checkbox OFF = explicit Direct; no routed = Direct;
    // pin failed = Direct. Override always null.
    {
        QList<AppRoutingEntry> apps = {E(chrome, true, SplitAppMode::Full),
                                       CA(false, SplitAppMode::Full)};
        appmode::ProxiFyreOptions off;
        off.dnsThroughSplit = false;
        auto cfgOff = appmode::BuildProxiFyreConfigJson(31000, apps, off, "C:\\N");
        CHECK(cfgOff.value("dns").toObject().value("mode").toString() == "Direct",
              "checkbox OFF: dns mode Direct");
        CHECK(cfgOff.value("dns").toObject().value("proxyId").toString() ==
                  "nekoray-split-0",
              "Direct still references existing real rule (GUI shape)");
        CHECK(cfgOff.value("dns").toObject().value("serverOverride").isNull(),
              "Direct: serverOverride null");
        auto cfgNone = appmode::BuildProxiFyreConfigJson(
            31000, {E(chrome, true, SplitAppMode::Direct),
                    CA(false, SplitAppMode::Full)},
            appmode::ProxiFyreOptions{}, "C:\\N");
        CHECK(cfgNone.value("dns").toObject().value("mode").toString() == "Direct",
              "no routed entry: dns mode Direct");
        appmode::ProxiFyreOptions pinFail;
        pinFail.dnsTunnelBootstrapOk = false;
        auto cfgPin = appmode::BuildProxiFyreConfigJson(31000, apps, pinFail, "C:\\N");
        CHECK(cfgPin.value("dns").toObject().value("mode").toString() == "Direct",
              "pin failed: dns mode Direct (no bootstrap loop)");
    }
    // Selection key: Apply must restart engine on any flip.
    {
        QList<AppRoutingEntry> both = {E(chrome, true, SplitAppMode::Full),
                                       E(brave, true, SplitAppMode::Full)};
        QList<AppRoutingEntry> braveOnly = {E(chrome, true, SplitAppMode::Direct),
                                            E(brave, true, SplitAppMode::Full)};
        appmode::ProxiFyreOptions on, off;
        off.dnsThroughSplit = false;
        CHECK(appmode::SplitDnsProxySelectionKey(both, on) == "nekoray-split-0",
              "key: first routed");
        CHECK(appmode::SplitDnsProxySelectionKey(braveOnly, on) == "nekoray-split-1",
              "key changes when first routed goes Direct");
        CHECK(appmode::SplitDnsProxySelectionKey(both, off) == "direct",
              "key: checkbox off = direct");
        CHECK(appmode::SplitDnsProxySelectionKey(both, on) !=
                  appmode::SplitDnsProxySelectionKey(both, off),
              "checkbox toggle changes key (engine restart)");
    }
    // Private core: selected slot port-53 -> dns-out.
    {
        QList<AppRoutingEntry> apps = {E(chrome, true, SplitAppMode::TcpOnly),
                                       E(brave, true, SplitAppMode::Direct),
                                       CA(false, SplitAppMode::Full)};
        QJsonObject cfg = QJsonDocument::fromJson(
            "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vmess\","
            "\"settings\":{\"vnext\":[{\"address\":\"203.0.113.7\",\"port\":443}]}}],"
            "\"routing\":{\"rules\":[]},\"inbounds\":[]}").object();
        auto out = appmode::MakeAppModeCoreConfig(
            cfg, false, 31000, apps, appmode::ProxiFyreOptions{});
        bool ok = false;
        for (auto v : out.value("routing").toObject().value("rules").toArray()) {
            auto o = v.toObject();
            if (o.value("port").toString() == "53" &&
                o.value("outboundTag").toString() == "dns-out") {
                auto tags = o.value("inboundTag").toArray();
                ok = tags.contains(QJsonValue("split-in-0")) &&
                     !tags.contains(QJsonValue("split-in-1"));
            }
        }
        CHECK(ok, "selected routed slot port53 -> dns-out, Direct slot excluded");
    }
    // Perfect/BUG markers: mod61 sole perfect.
    CHECK(appupdate::IsPerfectBuild("2.28-mod61"), "mod61 perfect");
    CHECK(!appupdate::IsPerfectBuild("2.28-mod62") &&
              !appupdate::IsPerfectBuild("2.28-mod53") &&
              !appupdate::IsPerfectBuild("2.28-mod42"),
          "only mod61 perfect");
    CHECK(appupdate::IsBugVersion("2.28-mod59") &&
              appupdate::IsBugVersion("2.28-mod60") &&
              !appupdate::IsBugVersion("2.28-mod61") &&
              !appupdate::IsBugVersion("2.28-mod62"),
          "BUG 59/60, not 61/62");

    // Source checks: checkbox, persistence, staged Apply,
    // adapter untouched, version/README/admin.
    const std::string dialog = Read(root + "/ui/dialog_app_mode.cpp");
    CHECK(Has(dialog, "DNS through Split config (ProxiFyre DNS Proxy)"),
          "checkbox exact label");
    CHECK(Has(dialog, "dnsThroughSplitCheck->setChecked(") &&
              Has(dialog, "appmode_dns_through_split"),
          "checkbox from persisted key");
    CHECK(Has(dialog, "appmode_dns_through_split != mw->appModeAppliedDnsThroughSplit"),
          "staged: dirty check includes checkbox");
    CHECK(Has(dialog, "DNS through Split config (ProxiFyre DNS Proxy) %1"),
          "staged: pending text includes checkbox");
    const std::string store = Read(root + "/main/NekoRay_DataStore.hpp");
    CHECK(Has(store, "bool appmode_dns_through_split = true"),
          "persisted default ON (new key)");
    CHECK(Has(Read(root + "/main/NekoRay.cpp"),
              "\"appmode_dns_through_split\""),
          "config item registered");
    const std::string ui = Read(root + "/ui/app_mode.cpp");
    CHECK(Has(ui, "options.dnsThroughSplit") &&
              Has(ui, "SplitDnsProxySelectionKey"),
          "params + engine-restart selection key wired");
    CHECK(Has(ui, "appModeAppliedDnsThroughSplit = ds->appmode_dns_through_split") &&
              Has(ui, "ds->appmode_dns_through_split = appModeAppliedDnsThroughSplit"),
          "applied snapshot/restore (Discard)");
    {
        const auto ensurePos = ui.find("void EnsureAdapterDns");
        const auto releasePos = ui.find("void ReleaseAdapterDns");
        CHECK(ensurePos != std::string::npos &&
                  releasePos != std::string::npos &&
                  ui.substr(ensurePos, releasePos - ensurePos)
                          .find("ApplyAdapterDns") == std::string::npos,
              "adapter DNS switch disabled (Ensure no-op)");
        CHECK(Has(ui, "DesiredAdapterDns") && Has(ui, "return false;"),
              "DesiredAdapterDns always false");
    }
    CHECK(Has(Read(root + "/nekoray_version.txt"), "2.28-mod62"), "version mod62");
    const std::string readme = Read(root + "/README.md");
    CHECK(Has(readme, "mod62 PRE-RELEASE") &&
              Has(readme, "Latest/stable/perfect = mod61") &&
              !Has(readme, "mod53 ⭐ PERFECT") &&
              !Has(readme, "mod62 ⭐"),
          "README mod62 pre-release, mod61 sole perfect");
    const std::string admin = Read(root + "/release_admin.txt");
    CHECK(Has(admin, "prerelease 2.28-mod62") &&
              Has(admin, "promote 2.28-mod61") &&
              Has(admin, "bug 2.28-mod60"),
          "admin prerelease62/promote61/bug60");
    std::printf("mod62 harness: %d/%d passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
