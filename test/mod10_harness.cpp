// Test harness for 2.28-mod10: App Mode pure helpers
// (main/AppMode.hpp) — private-instance config rewrite for both
// cores, appcore JSON, exclusions, settings roundtrip via
// AppRoutingEntries. Build: tests/build-harness.sh mod10.
#include <QApplication>
#include <QDebug>
#include <QJsonArray>
#include <QJsonObject>

#include "main/AppMode.hpp"

static int failures = 0;
static int checks = 0;

#define CHECK(cond, msg)                                                                 \
    do {                                                                                 \
        checks++;                                                                        \
        if (!(cond)) {                                                                   \
            failures++;                                                                  \
            qWarning() << "FAIL:" << msg << "(line" << __LINE__ << ")";                  \
        } else {                                                                         \
            qInfo() << "ok:" << msg;                                                     \
        }                                                                                \
    } while (0)

static QJsonObject V2RayCfg() {
    return QJsonObject{
        {"inbounds", QJsonArray{
                         QJsonObject{{"tag", "socks-in"}, {"protocol", "socks"}, {"port", 2080}},
                         QJsonObject{{"tag", "http-in"}, {"protocol", "http"}, {"port", 2081}},
                         QJsonObject{{"tag", "proxy-mapping"}, {"protocol", "dokodemo-door"}, {"port", 31001}},
                     }},
        {"outbounds", QJsonArray{
                          QJsonObject{{"tag", "proxy"}, {"protocol", "vless"}},
                          QJsonObject{{"tag", "direct"}, {"protocol", "freedom"}},
                          QJsonObject{{"tag", "dns-out"}, {"protocol", "dns"}},
                      }},
        {"routing", QJsonObject{{"rules", QJsonArray{
                                              QJsonObject{{"type", "field"},
                                                          {"inboundTag", QJsonArray{"proxy-mapping"}},
                                                          {"outboundTag", "g-7"}},
                                              QJsonObject{{"type", "field"},
                                                          {"domain", QJsonArray{"geosite:cn"}},
                                                          {"outboundTag", "direct"}},
                                              QJsonObject{{"type", "field"},
                                                          {"process_name", QJsonArray{"chrome.exe"}},
                                                          {"outboundTag", "direct"}},
                                          }}}},
        {"api", QJsonObject{{"tag", "api"}}},
        {"stats", QJsonObject{}},
    };
}

static QJsonObject SingBoxCfg() {
    return QJsonObject{
        {"inbounds", QJsonArray{
                         QJsonObject{{"type", "mixed"}, {"tag", "mixed-in"}, {"listen_port", 2080}},
                         QJsonObject{{"type", "http"}, {"tag", "http-in"}, {"listen_port", 2081}},
                         QJsonObject{{"type", "tun"}, {"tag", "tun-in"}},
                         QJsonObject{{"type", "direct"}, {"tag", "proxy-mapping"}, {"listen_port", 31001}},
                     }},
        {"outbounds", QJsonArray{
                          QJsonObject{{"type", "vless"}, {"tag", "proxy"}},
                          QJsonObject{{"type", "direct"}, {"tag", "direct"}},
                          QJsonObject{{"type", "dns"}, {"tag", "dns-out"}},
                      }},
        {"route", QJsonObject{{"rules", QJsonArray{
                                            QJsonObject{{"inbound", QJsonArray{"proxy-mapping"}},
                                                        {"outbound", "g-7"}},
                                            QJsonObject{{"domain_suffix", QJsonArray{"cn"}},
                                                        {"outbound", "direct"}},
                                            QJsonObject{{"process_name", QJsonArray{"chrome.exe"}},
                                                        {"outbound", "direct"}},
                                        }},
                              {"final", "direct"},
                              {"auto_detect_interface", true}}},
        {"experimental", QJsonObject{{"clash_api", QJsonObject{{"external_controller", "127.0.0.1:9090"}}}}},
    };
}

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    using namespace NekoRay::appmode;

    // ---- V2Ray private config ----
    auto v = MakeAppModeCoreConfig(V2RayCfg(), false, 32000);
    auto vin = v["inbounds"].toArray();
    CHECK(vin.size() == 2, "v2ray: only mapping + private socks inbound");
    bool vSocks = false, vMap = false, vHttp = false;
    for (const auto &i: vin) {
        auto o = i.toObject();
        if (o["tag"] == "socks-in") vSocks = o["port"] == 32000 && o["listen"] == "127.0.0.1" &&
                                            o["settings"].toObject()["udp"] == true;
        if (o["tag"] == "proxy-mapping") vMap = true;
        if (o["tag"] == "http-in") vHttp = true;
    }
    CHECK(vSocks && vMap && !vHttp, "v2ray: private socks udp on hidden port, mapping kept, http dropped");
    auto vrules = v["routing"].toObject()["rules"].toArray();
    CHECK(vrules.size() == 3, "v2ray: mapping + dns + final proxy rules only");
    CHECK(vrules[0].toObject()["outboundTag"] == "g-7", "v2ray: chain mapping rule preserved first");
    CHECK(vrules[1].toObject()["outboundTag"] == "dns-out" && vrules[1].toObject()["port"] == "53",
          "v2ray: DNS hijack to dns-out");
    CHECK(vrules[2].toObject()["outboundTag"] == "proxy", "v2ray: everything else to proxy");
    CHECK(!v.contains("api") && !v.contains("stats"), "v2ray: api/stats not duplicated");

    // ---- sing-box private config ----
    auto s = MakeAppModeCoreConfig(SingBoxCfg(), true, 32001);
    auto sin = s["inbounds"].toArray();
    CHECK(sin.size() == 2, "sing-box: only mapping + private mixed inbound (no TUN!)");
    bool sMixed = false, sTun = false;
    for (const auto &i: sin) {
        auto o = i.toObject();
        if (o["tag"] == "mixed-in") sMixed = o["listen_port"] == 32001 && o["sniff"] == true &&
                                             o["sniff_override_destination"] == true;
        if (o["type"] == "tun") sTun = true;
    }
    CHECK(sMixed && !sTun, "sing-box: private mixed sniffing inbound, TUN removed");
    auto sroute = s["route"].toObject();
    auto srules = sroute["rules"].toArray();
    CHECK(srules.size() == 2 && sroute["final"] == "proxy",
          "sing-box: mapping + dns rules, final=proxy");
    CHECK(!s.contains("experimental") && !sroute.contains("auto_detect_interface"),
          "sing-box: clash api / auto-detect not duplicated");

    // ---- appcore JSON + exclusions ----
    QList<NekoRay::AppRoutingEntry> apps = {{"chrome.exe", true}, {"D:\\Games\\", true}, {"old.exe", false}};
    auto j = BuildAppCoreConfigJson(32000, apps, "C:/Nekoray/", 4242, "C:/Nekoray/config/appmode.log",
                                    "C:/Nekoray/config/appmode.stop", "C:/Nekoray/config/appmode.status");
    CHECK(j["socksAddr"] == "127.0.0.1:32000", "appcore json socksAddr");
    CHECK(j["apps"].toArray().size() == 3 && j["apps"].toArray()[2].toObject()["enabled"] == false,
          "appcore json apps with enabled flags");
    CHECK(j["parentPid"] == 4242 && j["dnsThroughTunnel"] == true, "appcore json parentPid + dns");
    CHECK(j["stopFile"].toString().endsWith("appmode.stop") &&
              j["statusFile"].toString().endsWith("appmode.status"),
          "appcore json stop/status files");
    auto excl = j["excludeExePaths"].toArray();
    bool hasGui = false, hasAppcore = false, hasWg = false;
    for (const auto &e: excl) {
        if (e == "C:/Nekoray/nekoray.exe") hasGui = true;
        if (e == "C:/Nekoray/appcore.exe") hasAppcore = true;
        if (e == "C:/Nekoray/wgcore.exe") hasWg = true;
    }
    CHECK(hasGui && hasAppcore && hasWg, "exclusions cover GUI + appcore + external cores");
    CHECK(EnabledAppCount(apps) == 2, "enabled count");

    // ---- settings roundtrip (#disabled: format) ----
    auto stored = NekoRay::SerializeAppRoutingEntries(apps);
    CHECK(stored.contains("#disabled: old.exe"), "disabled stored as #disabled: line");
    auto back = NekoRay::ParseAppRoutingEntries(stored);
    CHECK(back.size() == 3 && back[0].enabled && !back[2].enabled, "settings roundtrip");

    qInfo() << checks - failures << "/" << checks << "checks passed";
    return failures == 0 ? 0 : 1;
}
