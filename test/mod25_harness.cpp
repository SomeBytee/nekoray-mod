// Test harness for mod25: Reality profiles must run on the bundled
// Xray external core on every transport.
//
// Bug (real Windows, mod24): plain VLESS+Reality TCP (security=reality,
// pbk/sid, no flow) imported fine but showed HTTP Unavailable; log
// "V2Ray 5.3.0 started" + vless decode response header EOF. Only
// xhttp/httpupgrade/kcp (and VLESS encryption) were routed to the
// external Xray core; plain Reality stayed on the internal V2Ray
// 5.3.0 core, whose stream builder has no Reality at all (drops
// pbk/sid/spx and flow, dials plain TLS with allowInsecure), which a
// Reality server drops. Same configs worked in v2rayN (Xray core).
// Fix: any IsReality() profile (VLESS/Trojan/VMess, tcp/ws/grpc/
// httpupgrade/xhttp/kcp/http) NeedExternal=1 (mapping), so routing /
// TUN / System Proxy / Split chain / stats / ping keep working via
// the main core SOCKS mapping exactly like XHTTP profiles.
// Reality config carries no allowInsecure/insecure/alpn; fingerprint
// defaults chrome and V2Ray preset names are normalized; fp is kept
// on import/export for every transport; headerType=none is omitted.
//
// Build (Linux, Qt5 dev), from the repo root: same sources as
// test/mod1_harness.cpp with this file instead.
// Run: QT_QPA_PLATFORM=offscreen /tmp/mod25_harness [out-dir]
// Generated configs in out-dir can be checked with: xray run -test -c <file>
#include <QApplication>
#include <QDir>
#include <QFile>

#include "fmt/includes.h"

using namespace NekoRay::fmt;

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

static void writeFile(const QString &dir, const QString &name, const QString &content) {
    if (dir.isEmpty()) return;
    QFile f(dir + "/" + name);
    if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) f.write(content.toUtf8());
}

static QJsonObject streamOf(const ExternalBuildResult &ext) {
    auto cfg = QString2QJsonObject(ext.config_export);
    return cfg["outbounds"].toArray().first().toObject()["streamSettings"].toObject();
}

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    QString outDir = argc > 1 ? argv[1] : "";
    if (!outDir.isEmpty()) QDir().mkpath(outDir);
    NekoRay::dataStore->extraCore->Set("xray", "xray.exe");
    NekoRay::dataStore->extraCore->Set("xray-legacy", "xray-legacy.exe");
    const QString pbk = "ttydHOoTDM830M9UgE4n6Squ-tIAYMLzbnp4yDqlByM";
    const QString uuid = "bcaebf97-ad73-4409-bcd6-75bc9f56ef5e";

    // ---- exact failing shape: VLESS Reality TCP, allowInsecure=1,
    // headerType=none, no flow, no fp (synthetic values) ----
    {
        TrojanVLESSBean bean(TrojanVLESSBean::proxy_VLESS);
        auto link = QString("vless://%1@example.com:443?security=reality&sni=www.yahoo.com"
                            "&allowInsecure=1&encryption=none&pbk=%2&sid=99b8fd6ddc7d9bbd"
                            "&type=tcp&headerType=none#reality-tcp")
                        .arg(uuid, pbk);
        CHECK(bean.TryParseLink(link), "vless reality tcp parse");
        CHECK(bean.stream->IsReality(), "vless reality tcp IsReality");
        CHECK(bean.NeedExternal(true) == 1 && bean.NeedExternal(false) == 1,
              "vless reality tcp external mapping (was internal V2Ray)");
        CHECK(bean.DisplayCoreType() == "Xray", "vless reality tcp core Xray");
        auto ext = bean.BuildExternal(18082, 18083, 1);
        CHECK(ext.error.isEmpty() && ext.program == "xray.exe",
              "vless reality tcp current xray (not legacy)");
        auto stream = streamOf(ext);
        CHECK(stream["network"].toString() == "tcp", "cfg network tcp");
        CHECK(!stream.contains("tcpSettings"), "cfg headerType none omitted");
        CHECK(stream["security"].toString() == "reality", "cfg security reality");
        auto reality = stream["realitySettings"].toObject();
        CHECK(reality["serverName"].toString() == "www.yahoo.com", "cfg reality sni");
        CHECK(reality["publicKey"].toString() == pbk, "cfg reality pbk");
        CHECK(reality["shortId"].toString() == "99b8fd6ddc7d9bbd", "cfg reality sid");
        CHECK(reality["fingerprint"].toString() == "chrome", "cfg reality fp default chrome");
        CHECK(reality["spiderX"].toString() == "/", "cfg reality spx default /");
        CHECK(!ext.config_export.contains("allowInsecure") &&
                  !ext.config_export.contains("insecure") &&
                  !reality.contains("alpn"),
              "cfg reality no allowInsecure/insecure/alpn");
        writeFile(outDir, "generated-xray-vless-reality-tcp.json", ext.config_export);
        auto exported = bean.ToShareLink();
        CHECK(exported.contains("security=reality") && !exported.contains("allowInsecure"),
              "export reality without allowInsecure");
        TrojanVLESSBean bean2(TrojanVLESSBean::proxy_VLESS);
        CHECK(bean2.TryParseLink(exported) && bean2.NeedExternal(true) == 1,
              "export roundtrip still external");
    }

    // ---- VLESS Reality TCP + vision flow + fp + empty sid + spx ----
    {
        TrojanVLESSBean bean(TrojanVLESSBean::proxy_VLESS);
        auto link = QString("vless://%1@example.com:443?security=reality&type=tcp"
                            "&sni=www.microsoft.com&fp=firefox&pbk=%2&sid=&spx=/login"
                            "&flow=xtls-rprx-vision&alpn=h2#vision")
                        .arg(uuid, pbk);
        CHECK(bean.TryParseLink(link), "vision parse");
        CHECK(bean.stream->utlsFingerprint == "firefox", "vision fp kept on tcp import");
        CHECK(bean.NeedExternal(true) == 1, "vision external");
        auto ext = bean.BuildExternal(18082, 18083, 1);
        auto cfg = QString2QJsonObject(ext.config_export);
        auto outbound = cfg["outbounds"].toArray().first().toObject();
        CHECK(outbound["settings"].toObject()["flow"].toString() == "xtls-rprx-vision",
              "cfg flow preserved");
        auto reality = streamOf(ext)["realitySettings"].toObject();
        CHECK(reality["fingerprint"].toString() == "firefox", "cfg fp firefox");
        CHECK(!reality.contains("shortId"), "cfg empty sid omitted");
        CHECK(reality["spiderX"].toString() == "/login", "cfg spx preserved");
        writeFile(outDir, "generated-xray-vless-reality-vision.json", ext.config_export);
    }

    // ---- every transport x protocol Reality -> external ----
    for (const QString &net : {"tcp", "ws", "grpc", "httpupgrade", "xhttp", "http"}) {
        TrojanVLESSBean bean(TrojanVLESSBean::proxy_VLESS);
        auto link = QString("vless://%1@example.com:443?security=reality&type=%2"
                            "&sni=www.microsoft.com&fp=chrome&pbk=%3&sid=abcd1234"
                            "&path=%2Fp&host=cdn.example.com&serviceName=svc&authority=auth.example.com#t")
                        .arg(uuid, net, pbk);
        CHECK(bean.TryParseLink(link), qPrintable("vless reality " + net + " parse"));
        CHECK(bean.NeedExternal(true) == 1, qPrintable("vless reality " + net + " external"));
        auto ext = bean.BuildExternal(18082, 18083, 1);
        CHECK(ext.error.isEmpty() && streamOf(ext)["security"].toString() == "reality",
              qPrintable("vless reality " + net + " cfg"));
        writeFile(outDir, "generated-xray-vless-reality-" + net + ".json", ext.config_export);
    }
    {
        TrojanVLESSBean trojan(TrojanVLESSBean::proxy_Trojan);
        auto link = QString("trojan://secret@example.com:443?security=reality&type=ws"
                            "&path=%2Fws&host=cdn.example.com&sni=www.microsoft.com"
                            "&fp=safari&pbk=%1&sid=abcd#tj").arg(pbk);
        CHECK(trojan.TryParseLink(link) && trojan.NeedExternal(true) == 1,
              "trojan reality ws external");
        auto ext = trojan.BuildExternal(18082, 18083, 1);
        CHECK(streamOf(ext)["wsSettings"].toObject()["path"].toString() == "/ws",
              "trojan reality ws path");
        writeFile(outDir, "generated-xray-trojan-reality-ws.json", ext.config_export);
    }
    {
        VMessBean bean;
        QJsonObject n{{"v", "2"}, {"ps", "vm-reality"}, {"add", "example.com"},
                      {"port", "443"}, {"id", uuid}, {"aid", "0"}, {"net", "grpc"},
                      {"host", ""}, {"path", "svc"}, {"type", "none"}, {"scy", "auto"},
                      {"tls", "reality"}, {"sni", "www.microsoft.com"}, {"alpn", "h2"},
                      {"fp", "chrome"}, {"pbk", pbk}, {"sid", "abcd1234"}, {"spx", "/"}};
        auto link = "vmess://" + QJsonObject2QString(n, true).toUtf8().toBase64();
        CHECK(bean.TryParseLink(link), "vmess reality grpc parse");
        CHECK(bean.stream->header_type.isEmpty(), "vmess headerType none normalized");
        CHECK(bean.NeedExternal(true) == 1 && bean.DisplayCoreType() == "Xray",
              "vmess reality external");
        auto ext = bean.BuildExternal(18082, 18083, 1);
        CHECK(streamOf(ext)["security"].toString() == "reality", "vmess reality cfg");
        writeFile(outDir, "generated-xray-vmess-reality-grpc.json", ext.config_export);
        CHECK(!bean.ToShareLink().isEmpty(), "vmess reality export");
    }

    // ---- fingerprint preset normalization + missing pbk error ----
    {
        TrojanVLESSBean bean(TrojanVLESSBean::proxy_VLESS);
        bean.password = uuid;
        bean.serverAddress = "example.com";
        bean.serverPort = 443;
        bean.stream->security = "tls";
        bean.stream->reality_pbk = pbk;
        bean.stream->sni = "www.microsoft.com";
        bean.stream->utlsFingerprint = "chrome_100";
        auto reality = streamOf(bean.BuildExternal(18082, 18083, 1))["realitySettings"].toObject();
        CHECK(reality["fingerprint"].toString() == "chrome", "fp chrome_100 normalized");
        bean.stream->utlsFingerprint = "randomizedalpn";
        reality = streamOf(bean.BuildExternal(18082, 18083, 1))["realitySettings"].toObject();
        CHECK(reality["fingerprint"].toString() == "randomized", "fp randomizedalpn normalized");
        bean.stream->reality_pbk = "";
        bean.stream->security = "reality";
        auto ext = bean.BuildExternal(18082, 18083, 1);
        CHECK(!ext.error.isEmpty(), "reality missing pbk clear error");
    }

    // ---- non-Reality unchanged ----
    {
        TrojanVLESSBean bean(TrojanVLESSBean::proxy_VLESS);
        CHECK(bean.TryParseLink(QString("vless://%1@example.com:443?security=tls&type=tcp"
                                        "&sni=example.com#plain").arg(uuid)),
              "plain tls parse");
        CHECK(bean.NeedExternal(true) == 0, "plain tls stays internal");
        TrojanVLESSBean stale(TrojanVLESSBean::proxy_VLESS);
        stale.password = uuid;
        stale.stream->security = "";
        stale.stream->reality_pbk = pbk; // stale pbk, security off
        CHECK(!stale.stream->IsReality() && stale.NeedExternal(true) == 0,
              "stale pbk with security off stays internal");
    }

    qInfo() << QString("checks=%1 failures=%2").arg(checks).arg(failures);
    return failures == 0 ? 0 : 1;
}
