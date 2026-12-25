// Test harness for the 2.28-mod4 additions (not part of the GUI build).
// Build (Linux, Qt5 dev + yaml-cpp), from the repo root:
//   rcc -name flags res/flags.qrc -o /tmp/flags_qrc.cpp
//   g++ -std=c++17 -fPIC -DNKR_NO_QUICKJS -I. -I../deps-built/include test/mod4_harness.cpp \
//       fmt/AbstractBean.cpp fmt/Bean2CoreObj_box.cpp fmt/Bean2CoreObj_ray.cpp \
//       fmt/Bean2External.cpp fmt/Bean2Link.cpp fmt/Link2Bean.cpp \
//       db/Database.cpp db/ConfigBuilder.cpp db/ProfileFilter.cpp sub/GroupUpdater.cpp \
//       sys/ExternalProcess.cpp main/HTTPRequestHelper.cpp \
//       main/NekoRay.cpp main/NekoRay_Utils.cpp main/QJS.cpp \
//       main/ProfileTools.cpp 3rdparty/base64.cpp /tmp/flags_qrc.cpp \
//       /tmp/moc_GroupUpdater.cpp /tmp/moc_HTTPRequestHelper.cpp \
//       ../build-yaml-host/libyaml-cpp.a \
//       $(pkg-config --cflags --libs Qt5Widgets Qt5Network) -o /tmp/mod4_harness
//   (moc sub/GroupUpdater.hpp and main/HTTPRequestHelper.hpp first)
// Run: QT_QPA_PLATFORM=offscreen /tmp/mod4_harness [output-dir]
#include <QApplication>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QTcpServer>

#include "db/ConfigBuilder.hpp"
#include "db/Database.hpp"
#include "fmt/includes.h"
#include "main/ProfileTools.hpp"

using namespace NekoRay::fmt;
namespace tools = NekoRay::tools;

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

static void writeFile(const QString &dir, const QString &name, const QString &content) {
    if (dir.isEmpty()) return;
    QFile f(dir + "/" + name);
    if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) f.write(content.toUtf8());
}

static QJsonObject inboundByTag(const QJsonObject &cfg, const QString &tag) {
    for (auto v: cfg["inbounds"].toArray()) {
        auto o = v.toObject();
        if (o["tag"].toString() == tag) return o;
    }
    return {};
}

static bool sniffingOkV2Ray(const QJsonObject &inbound) {
    auto s = inbound["sniffing"].toObject();
    if (!s["enabled"].toBool() || s["routeOnly"].toBool()) return false;
    auto dest = s["destOverride"].toArray();
    return dest.contains("fakedns") && dest.contains("http") &&
           dest.contains("tls") && dest.contains("quic");
}

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    Q_INIT_RESOURCE(flags);
    QString outDir = argc > 1 ? argv[1] : "";
    if (!outDir.isEmpty()) QDir().mkpath(outDir);
    MW_show_log = [](const QString &log) { qInfo() << "[log]" << log; };
    auto *ds = NekoRay::dataStore;
    ds->extraCore->Set("wireguard", "wgcore.exe");
    ds->extraCore->Set("amneziawg", "wgcore.exe");
    ds->extraCore->Set("openvpn", "ovpncore.exe");
    ds->extraCore->Set("xray", "xray.exe");
    ds->extraCore->Set("xray-legacy", "xray-legacy.exe");
    ds->extraCore->Set("hysteria2", "hysteria2.exe");
    ds->extraCore->Set("ssh", "sshcore.exe");

    // ---- 2. predefined defaults (fresh DataStore) ----
    CHECK(ds->inbound_http_port == 2081, "default HTTP inbound enabled 2081");
    CHECK(ds->theme == "3", "default theme blacksoft (3)");
    CHECK(ds->sub_insecure, "default sub_insecure on");
    CHECK(ds->skip_cert, "default skip_cert/allowInsecure on");
    CHECK(ds->remote_dns == "8.8.8.8", "default remote DNS exactly 8.8.8.8");
    CHECK(ds->dns_routing, "default DNS routing on");
    CHECK(ds->vpn_implementation == 1, "default VPN implementation System");
    CHECK(ds->vpn_mtu == 1500, "default VPN MTU 1500");
    CHECK(ds->fake_dns, "default FakeDNS on");
    CHECK(ds->remember_enable, "default remember last profile on");
    CHECK(ds->proxifier_compat, "default Proxifier compatibility on");
    CHECK(ds->sniffing_mode == NekoRay::SniffingMode::FOR_DESTINATION, "default sniffing FOR_DESTINATION");
    CHECK(NekoRay::coreType == NekoRay::CoreType::V2RAY, "default core V2Ray");

    // ---- 1. sniffing in generated configs ----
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
    auto makeAwg = [] {
        auto ent = NekoRay::ProfileManager::NewProxyEntity("amneziawg");
        auto *bean = ent->WireGuardBean();
        bean->name = "test awg";
        bean->amnezia = true;
        bean->serverAddress = "awg.example.com";
        bean->serverPort = 51821;
        bean->privateKey = "YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
        bean->peerPublicKey = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=";
        bean->addresses = "10.0.0.2/32";
        bean->jc = 4;
        return ent;
    };

    // v2ray, internal profile, fake_dns on
    {
        NekoRay::coreType = NekoRay::CoreType::V2RAY;
        ds->fake_dns = true;
        ds->proxifier_compat = true;
        auto r = NekoRay::BuildConfig(makeVless(), false, false);
        CHECK(r->error.isEmpty(), "v2ray internal build ok");
        CHECK(sniffingOkV2Ray(inboundByTag(r->coreConfig, "socks-in")), "v2ray socks-in sniffing destOverride");
        CHECK(sniffingOkV2Ray(inboundByTag(r->coreConfig, "http-in")), "v2ray http-in sniffing destOverride");
        auto dns = r->coreConfig["dns"].toObject();
        CHECK(dns["servers"].toArray()[0].toObject()["address"].toString() == "fakedns",
              "v2ray fake_dns dns server");
        writeFile(outDir, "v2ray-internal.json", QJsonObject2QString(r->coreConfig, true));
    }
    // v2ray, external AWG profile: sniffing on entry inbounds + mapping outbound
    {
        auto r = NekoRay::BuildConfig(makeAwg(), false, false);
        CHECK(r->error.isEmpty(), "v2ray awg build ok");
        CHECK(sniffingOkV2Ray(inboundByTag(r->coreConfig, "socks-in")), "v2ray awg socks-in sniffing");
        CHECK(sniffingOkV2Ray(inboundByTag(r->coreConfig, "http-in")), "v2ray awg http-in sniffing");
        CHECK(!r->exts.empty(), "v2ray awg external core present");
        writeFile(outDir, "v2ray-awg.json", QJsonObject2QString(r->coreConfig, true));
    }
    // v2ray, fake_dns off + user set DISABLE: proxifier_compat still forces
    {
        ds->fake_dns = false;
        ds->sniffing_mode = NekoRay::SniffingMode::DISABLE;
        ds->proxifier_compat = true;
        auto r = NekoRay::BuildConfig(makeVless(), false, false);
        CHECK(sniffingOkV2Ray(inboundByTag(r->coreConfig, "socks-in")), "proxifier_compat overrides DISABLE (socks)");
        CHECK(sniffingOkV2Ray(inboundByTag(r->coreConfig, "http-in")), "proxifier_compat overrides DISABLE (http)");
        auto dns = r->coreConfig["dns"].toObject();
        CHECK(dns["servers"].toArray()[0].toObject()["address"].toString() == "8.8.8.8",
              "v2ray remote DNS 8.8.8.8 plain accepted in config");
        writeFile(outDir, "v2ray-nofakedns.json", QJsonObject2QString(r->coreConfig, true));
    }
    // v2ray, proxifier off + DISABLE: no sniffing (explicit user choice)
    {
        ds->proxifier_compat = false;
        auto r = NekoRay::BuildConfig(makeVless(), false, false);
        CHECK(!inboundByTag(r->coreConfig, "socks-in").contains("sniffing"),
              "proxifier off + DISABLE = no sniffing (respected)");
        ds->proxifier_compat = true;
        ds->sniffing_mode = NekoRay::SniffingMode::FOR_DESTINATION;
        ds->fake_dns = true;
    }
    // sing-box: mixed + http + tun sniffing, remote DNS 8.8.8.8
    {
        NekoRay::coreType = NekoRay::CoreType::SING_BOX;
        ds->spmode_vpn = true;
        auto r = NekoRay::BuildConfig(makeAwg(), false, false);
        if (!r->error.isEmpty()) qWarning() << "sing-box build error:" << r->error;
        CHECK(r->error.isEmpty() || r->error.contains("geoip.db") || r->error.contains("geosite.db"), "sing-box awg build ok (geo assets absent in harness cwd is ok)");
        auto mixed = inboundByTag(r->coreConfig, "mixed-in");
        auto http = inboundByTag(r->coreConfig, "http-in");
        auto tun = inboundByTag(r->coreConfig, "tun-in");
        CHECK(mixed["sniff"].toBool() && mixed["sniff_override_destination"].toBool(), "sing-box mixed sniff+override");
        CHECK(http["type"].toString() == "http" && http["listen_port"].toInt() == 2081, "sing-box http-in exists 2081");
        CHECK(http["sniff"].toBool() && http["sniff_override_destination"].toBool(), "sing-box http sniff+override");
        CHECK(tun["sniff"].toBool() && tun["sniff_override_destination"].toBool(), "sing-box tun sniff+override");
        CHECK(tun["mtu"].toInt() == 1500 && tun["stack"].toString() == "system", "sing-box tun mtu1500/system");
        auto dns = r->coreConfig["dns"].toObject();
        bool remoteOk = false;
        for (auto v: dns["servers"].toArray()) {
            auto o = v.toObject();
            if (o["tag"].toString() == "dns-remote") remoteOk = o["address"].toString() == "8.8.8.8";
        }
        CHECK(remoteOk, "sing-box remote DNS 8.8.8.8");
        writeFile(outDir, "singbox-awg.json", QJsonObject2QString(r->coreConfig, true));
        ds->spmode_vpn = false;
        NekoRay::coreType = NekoRay::CoreType::V2RAY;
    }

    // ---- 6. flag emoji conversion ----
    {
        auto nl = QString::fromUtf8("\xF0\x9F\x87\xB3\xF0\x9F\x87\xB1 Netherlands");
        CHECK(tools::ContainsFlagEmoji(nl), "flag NL detected");
        CHECK(tools::FlagRichText(nl).contains("<img src=\":/flags/nl.png\""), "flag NL -> nl.png");
        auto de = QString::fromUtf8("\xF0\x9F\x87\xA9\xF0\x9F\x87\xAA");
        CHECK(tools::FlagRichText(de).contains(":/flags/de.png"), "flag DE -> de.png");
        auto ir = QString::fromUtf8("\xF0\x9F\x87\xAE\xF0\x9F\x87\xB7");
        CHECK(tools::FlagRichText(ir).contains(":/flags/ir.png"), "flag IR -> ir.png");
        auto us = QString::fromUtf8("US \xF0\x9F\x87\xBA\xF0\x9F\x87\xB8 server");
        auto usRich = tools::FlagRichText(us);
        CHECK(usRich.contains(":/flags/us.png") && usRich.startsWith("US "), "flag US mixed text");
        // invalid/unknown pair (ZZ has no flag file): text kept
        auto zz = QString::fromUtf8("\xF0\x9F\x87\xBF\xF0\x9F\x87\xBF nowhere");
        CHECK(!tools::FlagRichText(zz).contains("<img"), "flag ZZ unknown kept as text");
        // HTML escaping
        auto esc = tools::FlagRichText(QString::fromUtf8("\xF0\x9F\x87\xB3\xF0\x9F\x87\xB1 <b>&\"x\"</b>"));
        CHECK(esc.contains("&lt;b&gt;&amp;&quot;x&quot;"), "flag rich text HTML escaping");
        CHECK(!tools::ContainsFlagEmoji("plain name"), "no flag in plain name");
        CHECK(QFile::exists(":/flags/nl.png") && QFile::exists(":/flags/ir.png"), "flag resources embedded");
    }

    // ---- 8. DoH parsing + swap state machine + SNI preservation ----
    {
        auto ips = tools::ParseDohJson(
            R"({"Status":0,"Answer":[{"name":"example.com","type":1,"TTL":300,"data":"93.184.216.34"},)"
            R"({"name":"example.com","type":5,"TTL":300,"data":"alias.example.net."},)"
            R"({"name":"example.com","type":28,"TTL":300,"data":"2606:2800:220:1:248:1893:25c8:1946"},)"
            R"({"name":"example.com","type":1,"TTL":300,"data":"not-an-ip"}]})");
        CHECK(ips.size() == 2 && ips[0] == "93.184.216.34", "DoH JSON parse A+AAAA, skip CNAME/invalid");
        CHECK(tools::ParseDohJson("garbage").isEmpty(), "DoH JSON garbage -> empty");

        auto ent = makeVless();
        auto *bean = ent->TrojanVLESSBean();
        bean->stream->sni = "";
        bean->stream->network = "ws";
        bean->stream->host = "";
        bean->addr_domain = "example.com";
        bean->addr_ips = QStringList{"1.2.3.4", "5.6.7.8"};
        CHECK(tools::SwapStateLabel(bean) == "Domain", "swap label Domain");
        CHECK(tools::SwapBeanAddress(bean) == "1.2.3.4", "swap domain -> IP1");
        CHECK(bean->stream->sni == "example.com", "swap preserves SNI=domain");
        CHECK(bean->stream->host == "example.com", "swap preserves WS host=domain");
        CHECK(tools::SwapStateLabel(bean) == "IP 1/2", "swap label IP 1/2");
        CHECK(tools::SwapBeanAddress(bean) == "5.6.7.8", "swap IP1 -> IP2");
        CHECK(tools::SwapBeanAddress(bean) == "example.com", "swap IP2 -> domain");
        CHECK(tools::BeanDomain(bean) == "example.com", "bean domain remembered");

        // JSON roundtrip with new fields
        auto ent2 = NekoRay::ProfileManager::NewProxyEntity("vless");
        ent2->bean->FromJson(bean->ToJson());
        CHECK(ent2->bean->addr_domain == "example.com" && ent2->bean->addr_ips.size() == 2,
              "addr_domain/addr_ips JSON roundtrip");
        // old profile JSON without new fields loads fine
        auto oldJson = bean->ToJson();
        oldJson.remove("addr_domain");
        oldJson.remove("addr_ips");
        auto ent3 = NekoRay::ProfileManager::NewProxyEntity("vless");
        ent3->bean->FromJson(oldJson);
        CHECK(ent3->bean->addr_domain.isEmpty() && ent3->bean->addr_ips.isEmpty(),
              "old profile JSON without swap fields loads");

        // Hysteria2 SNI preservation
        auto hy2 = NekoRay::ProfileManager::NewProxyEntity("hysteria2");
        hy2->bean->serverAddress = "hy.example.com";
        hy2->bean->addr_domain = "hy.example.com";
        hy2->bean->addr_ips = QStringList{"9.9.9.9"};
        CHECK(tools::SwapBeanAddress(hy2->bean.data()) == "9.9.9.9", "hy2 swap to IP");
        CHECK(hy2->Hysteria2Bean()->sni == "hy.example.com", "hy2 SNI preserved");

        // DNSTT not swappable
        auto dnstt = NekoRay::ProfileManager::NewProxyEntity("dnstt");
        QString reason;
        CHECK(!tools::BeanAddressSwappable(dnstt->bean.data(), &reason) && !reason.isEmpty(),
              "dnstt swap skipped with reason");

        // OpenVPN remote rewrite + verify name
        auto ovpn = NekoRay::ProfileManager::NewProxyEntity("openvpn");
        auto *ob = ovpn->OpenVpnBean();
        ob->configText = "client\ndev tun\nremote vpn.example.com 1194 udp\n<ca>\nX\n</ca>\n";
        ob->serverAddress = "vpn.example.com";
        ob->addr_domain = "vpn.example.com";
        ob->addr_ips = QStringList{"8.8.4.4"};
        CHECK(tools::SwapBeanAddress(ob) == "8.8.4.4", "ovpn swap to IP");
        CHECK(ob->configText.contains("remote 8.8.4.4 1194 udp"), "ovpn remote rewritten");
        CHECK(ob->configText.contains("verify-x509-name vpn.example.com"), "ovpn verify name kept");
        CHECK(tools::SwapBeanAddress(ob) == "vpn.example.com", "ovpn swap back to domain");
        CHECK(ob->configText.contains("remote vpn.example.com 1194 udp"), "ovpn remote restored");
    }

    // ---- 4. speed math (mod5: real ping reverted, checks removed) ----
    {
        CHECK(qAbs(tools::Mbps(10000000, 1000) - 80.0) < 0.01, "Mbps math 10MB/1s=80");
        CHECK(tools::Mbps(0, 1000) == 0 && tools::Mbps(100, 0) == 0, "Mbps math zero guards");
        CHECK(tools::FormatMbps(85.24) == "85.2 Mbps", "FormatMbps 85.2");
        CHECK(tools::FormatMbps(0) == "-", "FormatMbps zero -> -");


        // display string
        auto ent = makeVless();
        ent->latency = 123;
        ent->speed_report = QString::fromUtf8("↓ 85.2 Mbps ↑ 40.1 Mbps");
        auto disp = ent->DisplayTestResult();
        CHECK(disp.contains("HTTP 123 ms") && !disp.contains("Ping") && disp.contains("85.2"),
              "DisplayTestResult HTTP+speed, no Ping (mod5 revert)");
    }

    qInfo() << "checks:" << checks << "failures:" << failures;
    return failures == 0 ? 0 : 1;
}
