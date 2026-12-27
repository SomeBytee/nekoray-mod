// mod26: Split DNS respects system/adapter DNS.
// User case: adapter DNS = own AdGuard (public), Route DNS on,
// nslookup explicit server produced no AdGuard log because
// ProxiFyre serverOverride=1.1.1.1 + private-core dns-out
// hijack rewrote every query. Respect (default on) must omit
// both overrides; LAN/router DNS falls back to 1.1.1.1.
#include <QApplication>
#include <QDebug>
#include <QJsonArray>
#include <QJsonObject>

#include "main/AppMode.hpp"

using namespace NekoRay::appmode;
static int failures = 0, checks = 0;
#define CHECK(c, m) do { checks++; if (!(c)) { failures++; qWarning() << "FAIL:" << m; } else qInfo() << "ok:" << m; } while (0)

static QJsonObject V2Cfg() {
    return QJsonObject{
        {"inbounds", QJsonArray{}},
        {"outbounds", QJsonArray{
            QJsonObject{{"tag", "proxy"}, {"protocol", "vless"}},
            QJsonObject{{"tag", "dns-out"}, {"protocol", "dns"}},
            QJsonObject{{"tag", "bypass"}, {"protocol", "freedom"}},
        }},
        {"routing", QJsonObject{{"rules", QJsonArray{}}}},
        {"dns", QJsonObject{{"servers", QJsonArray{QJsonObject{{"address", "8.8.8.8"}}}}}},
    };
}
static QJsonObject BoxCfg() {
    return QJsonObject{
        {"inbounds", QJsonArray{}},
        {"outbounds", QJsonArray{
            QJsonObject{{"tag", "proxy"}, {"type", "vless"}},
            QJsonObject{{"tag", "dns-out"}, {"type", "dns"}},
        }},
        {"route", QJsonObject{{"rules", QJsonArray{}}}},
    };
}
static bool HasDnsOutRuleV2(const QJsonObject &cfg) {
    for (const auto &v : cfg.value("routing").toObject().value("rules").toArray())
        if (v.toObject().value("outboundTag").toString() == "dns-out") return true;
    return false;
}
static bool HasDnsOutRuleBox(const QJsonObject &cfg) {
    for (const auto &v : cfg.value("route").toObject().value("rules").toArray())
        if (v.toObject().value("outbound").toString() == "dns-out") return true;
    return false;
}

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    // reachability classification
    CHECK(IsDnsServerReachableViaTunnel("185.154.155.160"), "public AdGuard reachable");
    CHECK(IsDnsServerReachableViaTunnel("1.1.1.1"), "1.1.1.1 reachable");
    CHECK(!IsDnsServerReachableViaTunnel("192.168.1.1"), "LAN router not reachable");
    CHECK(!IsDnsServerReachableViaTunnel("10.0.0.1"), "private not reachable");
    CHECK(!IsDnsServerReachableViaTunnel("172.16.0.1"), "172.16 private");
    CHECK(IsDnsServerReachableViaTunnel("172.32.0.1"), "172.32 public");
    CHECK(!IsDnsServerReachableViaTunnel("100.64.0.1"), "CGNAT not reachable");
    CHECK(!IsDnsServerReachableViaTunnel("127.0.0.53"), "loopback stub not reachable");
    CHECK(!IsDnsServerReachableViaTunnel("169.254.1.1"), "link-local not reachable");
    CHECK(IsDnsServerReachableViaTunnel("2606:4700:4700::1111"), "global v6 reachable");
    CHECK(!IsDnsServerReachableViaTunnel("fe80::1"), "v6 link-local not reachable");
    CHECK(!IsDnsServerReachableViaTunnel("fd00::1"), "v6 ULA not reachable");
    CHECK(!IsDnsServerReachableViaTunnel(""), "empty not reachable");
    CHECK(!IsDnsServerReachableViaTunnel("dns.example.com"), "hostname not an IP");

    // resolution
    CHECK(ResolveDnsOverride(true, {"185.154.155.160"}).isEmpty(),
          "respect + public adapter DNS -> no override");
    CHECK(ResolveDnsOverride(true, {"192.168.1.1", "185.154.155.160"}).isEmpty(),
          "respect + any public -> no override");
    CHECK(ResolveDnsOverride(true, {"192.168.1.1"}) == "1.1.1.1",
          "respect + LAN only -> fallback 1.1.1.1");
    CHECK(ResolveDnsOverride(true, {}) == "1.1.1.1",
          "respect + none detected -> fallback 1.1.1.1");
    CHECK(ResolveDnsOverride(false, {"185.154.155.160"}) == "1.1.1.1",
          "respect off -> forced 1.1.1.1 (old behavior)");

    QList<NekoRay::AppRoutingEntry> apps = {{"Discord.exe", true}};
    // respect resolved: no serverOverride key at all
    ProxiFyreOptions respect;
    respect.dnsServerOverride = ResolveDnsOverride(true, {"185.154.155.160"});
    auto cfg = BuildProxiFyreConfigJson(20801, apps, respect, "C:/Nekoray");
    auto dns = cfg.value("dns").toObject();
    CHECK(dns.value("mode").toString() == "Proxy", "dns still Proxy (no leak)");
    CHECK(!dns.contains("serverOverride"), "serverOverride omitted when respecting");
    CHECK(respect.DnsPreserveDestination(), "preserve-destination derived");
    // forced: override present
    ProxiFyreOptions forced;
    forced.dnsRespectSystem = false;
    forced.dnsServerOverride = ResolveDnsOverride(false, {"185.154.155.160"});
    auto cfgF = BuildProxiFyreConfigJson(20801, apps, forced, "C:/Nekoray");
    CHECK(cfgF.value("dns").toObject().value("serverOverride").toString() == "1.1.1.1",
          "forced mode writes serverOverride 1.1.1.1");
    CHECK(!forced.DnsPreserveDestination(), "forced mode not preserve");
    // dns off: no dns section regardless
    ProxiFyreOptions off; off.dnsProxy = false;
    CHECK(!BuildProxiFyreConfigJson(20801, apps, off, "C:/N").contains("dns"),
          "dns off omits dns section");
    CHECK(!off.DnsPreserveDestination(), "dns off not preserve");

    // private core: preserve -> no dns-out hijack, both cores
    auto vPreserve = MakeAppModeCoreConfig(V2Cfg(), false, 32000, apps, true);
    CHECK(!HasDnsOutRuleV2(vPreserve), "v2ray preserve: no dns-out rule");
    auto vOld = MakeAppModeCoreConfig(V2Cfg(), false, 32000, apps, false);
    CHECK(HasDnsOutRuleV2(vOld), "v2ray forced: dns-out rule kept");
    auto sPreserve = MakeAppModeCoreConfig(BoxCfg(), true, 32001, apps, true);
    CHECK(!HasDnsOutRuleBox(sPreserve), "sing-box preserve: no dns-out rule");
    auto sOld = MakeAppModeCoreConfig(BoxCfg(), true, 32001, apps, false);
    CHECK(HasDnsOutRuleBox(sOld), "sing-box forced: dns-out rule kept");
    // sing-box sniff must not override DNS destination when preserving
    bool sniffOverride = true;
    for (const auto &v : sPreserve.value("inbounds").toArray())
        if (v.toObject().value("tag").toString() == "mixed-in")
            sniffOverride = v.toObject().value("sniff_override_destination").toBool();
    CHECK(!sniffOverride, "sing-box preserve: sniff_override_destination off");

    qInfo() << checks - failures << "/" << checks;
    return failures ? 1 : 0;
}
