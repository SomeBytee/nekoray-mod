// mod28: Split must never capture DNS globally.
// User case: Discord TCP-only in Split, Respect system DNS on,
// AdGuard log showed EVERY PC request with client = Split
// config exit. Cause: ProxiFyre dns Proxy mode is global
// (all processes incl. Dnscache); no per-app DNS mode exists
// and port 53 bypasses per-app rules in Direct mode.
// Fix: generated app-config.json NEVER contains a dns section
// or empty-appNames DNS rule, whatever legacy options say.
#include <QApplication>
#include <QDebug>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include "main/AppMode.hpp"

using namespace NekoRay::appmode;
static int failures = 0, checks = 0;
#define CHECK(c, m) do { checks++; if (!(c)) { failures++; qWarning() << "FAIL:" << m; } else qInfo() << "ok:" << m; } while (0)

static bool AnyEmptyRule(const QJsonObject &cfg) {
    for (const auto &v : cfg.value("proxies").toArray())
        if (v.toObject().value("appNames").toArray().isEmpty()) return true;
    return false;
}

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    // User's exact shape: Discord folder TCP-only, rest disabled.
    QList<NekoRay::AppRoutingEntry> apps = {
        {R"(C:\Users\SomeByte\AppData\Local\Discord)", true,
         NekoRay::SplitAppMode::TcpOnly},
        {R"(C:\Program Files (x86)\Steam\steam.exe)", false,
         NekoRay::SplitAppMode::Full},
    };
    for (bool legacyDns : {false, true}) {
        for (bool respect : {false, true}) {
            ProxiFyreOptions opt;
            opt.dnsProxy = legacyDns; // legacy setting, must be ignored
            opt.dnsRespectSystem = respect;
            opt.dnsServerOverride =
                ResolveDnsOverride(respect, {"185.154.155.160"});
            auto cfg = BuildProxiFyreConfigJson(20801, apps, opt, "C:/Nekoray");
            CHECK(!cfg.contains("dns"), "no global dns section ever");
            CHECK(!AnyEmptyRule(cfg), "no empty-appNames DNS rule");
            CHECK(cfg.value("proxies").toArray().size() == 1,
                  "only the selected Discord entry rule");
            auto rule = cfg.value("proxies").toArray().first().toObject();
            CHECK(rule.value("supportedProtocols").toArray() ==
                      QJsonArray{QStringLiteral("TCP")},
                  "Discord TCP-only unchanged (voice/DNS direct)");
            CHECK(!QString(QJsonDocument(cfg).toJson())
                       .contains("serverOverride"),
                  "no serverOverride anywhere");
        }
    }
    // Full/UDP entries: still no dns section; UDP rule exists
    // for app traffic (port 53 bypasses it in Direct mode).
    QList<NekoRay::AppRoutingEntry> full = {
        {"chrome.exe", true, NekoRay::SplitAppMode::Full},
        {"game.exe", true, NekoRay::SplitAppMode::UdpOnly},
        {"tool.exe", true, NekoRay::SplitAppMode::Direct},
    };
    ProxiFyreOptions opt;
    opt.dnsProxy = true;
    auto cfg = BuildProxiFyreConfigJson(23456, full, opt, "C:/Nekoray");
    CHECK(!cfg.contains("dns") && cfg.value("proxies").toArray().size() == 2,
          "full+udp+direct: entry rules only, no dns");
    CHECK(cfg.value("excludes").toArray().contains("tool.exe"),
          "direct entry excluded");
    // Respect still governs chained DNS destination only.
    ProxiFyreOptions respect;
    respect.dnsServerOverride = ResolveDnsOverride(true, {"185.154.155.160"});
    CHECK(respect.DnsPreserveDestination(),
          "respect + public adapter DNS preserves chained destination");
    ProxiFyreOptions forced;
    forced.dnsRespectSystem = false;
    forced.dnsServerOverride = ResolveDnsOverride(false, {"185.154.155.160"});
    CHECK(!forced.DnsPreserveDestination(), "respect off does not preserve");
    CHECK(ProxiFyreOptions{}.dnsProxy == false, "dnsProxy default off/deprecated");

    qInfo() << checks - failures << "/" << checks;
    return failures ? 1 : 0;
}
