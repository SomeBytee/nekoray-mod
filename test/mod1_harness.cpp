// Test harness for the 2.28-mod1 protocol additions (not part of the GUI build).
// Build (Linux, Qt5 dev installed), from the repo root:
//   g++ -std=c++17 -fPIC -I. test/mod1_harness.cpp \
//       fmt/AbstractBean.cpp fmt/Bean2CoreObj_box.cpp fmt/Bean2CoreObj_ray.cpp fmt/Bean2External.cpp fmt/Bean2Link.cpp fmt/Link2Bean.cpp \
//       main/NekoRay.cpp main/NekoRay_Utils.cpp 3rdparty/base64.cpp \
//       $(pkg-config --cflags --libs Qt5Widgets Qt5Network) -o /tmp/mod1_harness
// Run: QT_QPA_PLATFORM=offscreen /tmp/mod1_harness [output-dir-for-generated-configs]
#include <QApplication>
#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QUrl>

#include "fmt/includes.h"

using namespace NekoRay::fmt;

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

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    QString outDir = argc > 1 ? argv[1] : "";
    if (!outDir.isEmpty()) QDir().mkpath(outDir);
    // external cores are looked up next to the exe; point the map at dummy
    // paths so BuildExternal returns a program name in this harness
    NekoRay::dataStore->extraCore->Set("hysteria2", "hysteria2.exe");
    NekoRay::dataStore->extraCore->Set("xray", "xray.exe");
    NekoRay::dataStore->extraCore->Set("ssh", "sshcore.exe");

    // ---- Hysteria2 link ----
    {
        Hysteria2Bean bean;
        auto link = QString("hy2://my%40pass@example.com:443/?insecure=1&obfs=salamander&obfs-password=obfs%20pw"
                            "&sni=cdn.example.com&pinSHA256=AA:BB:CC&upmbps=20&downmbps=100#My%20Hy2");
        CHECK(bean.TryParseLink(link), "hy2 parse");
        CHECK(bean.serverAddress == "example.com" && bean.serverPort == 443, "hy2 host/port");
        CHECK(bean.auth == "my@pass", "hy2 auth decoded");
        CHECK(bean.obfsType == "salamander" && bean.obfsPassword == "obfs pw", "hy2 obfs");
        CHECK(bean.sni == "cdn.example.com" && bean.allowInsecure, "hy2 sni/insecure");
        CHECK(bean.pinSHA256 == "AA:BB:CC", "hy2 pin");
        CHECK(bean.uploadMbps == 20 && bean.downloadMbps == 100, "hy2 bandwidth");
        CHECK(bean.name == "My Hy2", "hy2 name");

        auto exported = bean.ToShareLink();
        qInfo() << "hy2 exported:" << exported;
        Hysteria2Bean bean2;
        CHECK(bean2.TryParseLink(exported), "hy2 reparse exported");
        CHECK(bean2.auth == bean.auth && bean2.obfsPassword == bean.obfsPassword &&
                  bean2.serverAddress == bean.serverAddress && bean2.serverPort == bean.serverPort &&
                  bean2.pinSHA256 == bean.pinSHA256 && bean2.name == bean.name,
              "hy2 roundtrip fields");

        // direct external config (stat 2)
        auto ext = bean.BuildExternal(18082, 18083, 2);
        CHECK(ext.error.isEmpty() && ext.program == "hysteria2.exe", "hy2 BuildExternal program");
        auto cfg = QString2QJsonObject(ext.config_export);
        CHECK(cfg["server"].toString() == "example.com:443", "hy2 cfg server");
        CHECK(cfg["auth"].toString() == "my@pass", "hy2 cfg auth");
        CHECK(cfg["tls"].toObject()["sni"].toString() == "cdn.example.com", "hy2 cfg sni");
        CHECK(cfg["tls"].toObject()["insecure"].toBool(), "hy2 cfg insecure");
        CHECK(cfg["obfs"].toObject()["salamander"].toObject()["password"].toString() == "obfs pw", "hy2 cfg obfs");
        CHECK(cfg["bandwidth"].toObject()["up"].toString() == "20 mbps", "hy2 cfg bandwidth");
        CHECK(cfg["socks5"].toObject()["listen"].toString() == "127.0.0.1:18083", "hy2 cfg socks listen");
        CHECK(ext.arguments.contains("client") && ext.arguments.contains("--disable-update-check"), "hy2 cfg args");
        writeFile(outDir, "generated-hy2-client.json", ext.config_export);

        // mapping external config (stat 1): server becomes mapping port, sni kept
        auto extMap = bean.BuildExternal(18082, 18083, 1);
        auto cfgMap = QString2QJsonObject(extMap.config_export);
        CHECK(cfgMap["server"].toString() == "127.0.0.1:18082", "hy2 mapping cfg server");
        CHECK(cfgMap["tls"].toObject()["sni"].toString() == "cdn.example.com", "hy2 mapping cfg sni");
    }

    // ---- Hysteria2 port hopping link ----
    {
        Hysteria2Bean bean;
        CHECK(bean.TryParseLink("hysteria2://pass@example.com:20000-50000/?sni=example.com#hop"), "hy2 hop parse");
        CHECK(bean.hopPort == "20000-50000" && bean.serverPort == 20000, "hy2 hop range");
        CHECK(bean.NeedExternal(true) == 2, "hy2 hop first profile direct");
        CHECK(bean.NeedExternal(false) == -1, "hy2 hop in chain rejected");
        auto ext = bean.BuildExternal(18082, 18083, 2);
        auto cfg = QString2QJsonObject(ext.config_export);
        CHECK(cfg["server"].toString() == "example.com:20000-50000", "hy2 hop cfg server");
        CHECK(cfg["transport"].toObject()["udp"].toObject()["hopInterval"].toString() == "30s", "hy2 hop cfg interval");
        auto exported = bean.ToShareLink();
        qInfo() << "hy2 hop exported:" << exported;
        Hysteria2Bean bean2;
        CHECK(bean2.TryParseLink(exported) && bean2.hopPort == "20000-50000", "hy2 hop roundtrip");
    }

    // ---- VLESS XHTTP + Reality link ----
    {
        TrojanVLESSBean bean(TrojanVLESSBean::proxy_VLESS);
        auto extra = QString("{\"xmux\":{\"maxConcurrency\":\"16-32\"},\"xPaddingBytes\":\"100-1000\"}");
        auto link = QString("vless://bcaebf97-ad73-4409-bcd6-75bc9f56ef5e@example.com:443"
                            "?encryption=none&security=reality&type=xhttp&path=%2Fxhttp-path&host=cdn.example.com"
                            "&mode=packet-up&sni=www.microsoft.com&fp=chrome&pbk=ttydHOoTDM830M9UgE4n6Squ-tIAYMLzbnp4yDqlByM"
                            "&sid=abcd1234&spx=%2F&extra=%1#My%20XHTTP")
                        .arg(QString(QUrl::toPercentEncoding(extra)));
        CHECK(bean.TryParseLink(link), "vless xhttp parse");
        CHECK(bean.stream->network == "xhttp", "vless xhttp network");
        CHECK(bean.stream->path == "/xhttp-path" && bean.stream->host == "cdn.example.com", "vless xhttp path/host");
        CHECK(bean.stream->xhttp_mode == "packet-up", "vless xhttp mode");
        CHECK(bean.stream->xhttp_extra == extra, "vless xhttp extra decoded");
        CHECK(bean.stream->reality_pbk.startsWith("ttyd") && bean.stream->reality_sid == "abcd1234", "vless reality pbk/sid");
        CHECK(bean.stream->reality_spx == "/", "vless reality spx");
        CHECK(bean.stream->utlsFingerprint == "chrome", "vless fp");
        CHECK(bean.NeedExternal(true) == 1 && bean.NeedExternal(false) == 1, "vless xhttp need external");
        CHECK(bean.DisplayCoreType() == "Xray", "vless xhttp core type");

        auto ext = bean.BuildExternal(18082, 18081, 1);
        CHECK(ext.error.isEmpty() && ext.program == "xray.exe", "xray BuildExternal program");
        auto cfg = QString2QJsonObject(ext.config_export);
        auto outbound = cfg["outbounds"].toArray().first().toObject();
        CHECK(outbound["protocol"].toString() == "vless", "xray cfg protocol");
        auto settings = outbound["settings"].toObject();
        CHECK(settings["address"].toString() == "127.0.0.1" && settings["port"].toInt() == 18082, "xray cfg flat address/port");
        CHECK(settings["id"].toString() == "bcaebf97-ad73-4409-bcd6-75bc9f56ef5e", "xray cfg flat id");
        CHECK(!settings.contains("vnext"), "xray cfg no vnext wrapper");
        auto stream = outbound["streamSettings"].toObject();
        CHECK(stream["network"].toString() == "xhttp", "xray cfg network xhttp");
        auto xhttp = stream["xhttpSettings"].toObject();
        CHECK(xhttp["path"].toString() == "/xhttp-path" && xhttp["mode"].toString() == "packet-up", "xray cfg xhttpSettings");
        CHECK(xhttp["extra"].toObject()["xmux"].toObject()["maxConcurrency"].toString() == "16-32", "xray cfg xhttp extra object");
        CHECK(stream["security"].toString() == "reality", "xray cfg reality security");
        auto reality = stream["realitySettings"].toObject();
        CHECK(reality["serverName"].toString() == "www.microsoft.com", "xray cfg reality serverName");
        CHECK(reality["publicKey"].toString().startsWith("ttyd"), "xray cfg reality publicKey");
        auto inbound = cfg["inbounds"].toArray().first().toObject();
        CHECK(inbound["protocol"].toString() == "socks" && inbound["port"].toInt() == 18081, "xray cfg socks inbound");
        writeFile(outDir, "generated-xray-vless-xhttp-reality.json", ext.config_export);

        auto exported = bean.ToShareLink();
        qInfo() << "vless xhttp exported:" << exported;
        TrojanVLESSBean bean2(TrojanVLESSBean::proxy_VLESS);
        CHECK(bean2.TryParseLink(exported), "vless xhttp reparse exported");
        CHECK(bean2.stream->network == "xhttp" && bean2.stream->xhttp_mode == "packet-up" &&
                  bean2.stream->xhttp_extra == extra && bean2.stream->reality_spx == "/" &&
                  bean2.stream->host == "cdn.example.com",
              "vless xhttp roundtrip fields");
    }

    // ---- Trojan XHTTP + TLS with pcs ----
    {
        TrojanVLESSBean bean(TrojanVLESSBean::proxy_Trojan);
        auto link = QString("trojan://secret@example.com:443?security=tls&type=xhttp&path=%2Ftj&host=example.com"
                            "&mode=stream-one&sni=example.com&alpn=h2%2Chttp%2F1.1&pcs=aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899#TrojanX");
        CHECK(bean.TryParseLink(link), "trojan xhttp parse");
        CHECK(bean.stream->alpn == "h2,http/1.1", "trojan alpn");
        CHECK(bean.stream->pinned_peer_cert_sha256 == "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899", "trojan pcs");
        auto ext = bean.BuildExternal(18082, 18081, 1);
        auto cfg = QString2QJsonObject(ext.config_export);
        auto outbound = cfg["outbounds"].toArray().first().toObject();
        CHECK(outbound["settings"].toObject()["password"].toString() == "secret", "xray trojan flat password");
        auto tls = outbound["streamSettings"].toObject()["tlsSettings"].toObject();
        CHECK(tls["pinnedPeerCertSha256"].toString() == "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899", "xray tls pinnedPeerCertSha256");
        CHECK(!tls.contains("allowInsecure"), "xray tls no allowInsecure");
        writeFile(outDir, "generated-xray-trojan-xhttp-tls.json", ext.config_export);
    }

    // ---- VMess XHTTP (v2rayN json link) ----
    {
        QJsonObject n{{"v", "2"}, {"ps", "VMessX"}, {"add", "example.com"}, {"port", "443"},
                      {"id", "bcaebf97-ad73-4409-bcd6-75bc9f56ef5e"}, {"aid", "0"}, {"net", "xhttp"},
                      {"host", "cdn.example.com"}, {"path", "/vm"}, {"type", ""}, {"scy", "auto"},
                      {"tls", "tls"}, {"sni", "example.com"}, {"mode", "stream-up"}};
        auto link = "vmess://" + QJsonObject2QString(n, true).toUtf8().toBase64();
        VMessBean bean;
        CHECK(bean.TryParseLink(link), "vmess xhttp parse");
        CHECK(bean.stream->network == "xhttp" && bean.stream->xhttp_mode == "stream-up", "vmess xhttp fields");
        CHECK(bean.NeedExternal(true) == 1, "vmess xhttp need external");
        auto ext = bean.BuildExternal(18082, 18081, 1);
        auto cfg = QString2QJsonObject(ext.config_export);
        auto outbound = cfg["outbounds"].toArray().first().toObject();
        CHECK(outbound["protocol"].toString() == "vmess", "xray vmess protocol");
        // mod3: allowInsecure defaults on -> legacy Xray vnext format
        auto settings = outbound["settings"].toObject();
        auto vmessId = settings.contains("vnext")
                           ? settings["vnext"].toArray().first().toObject()["users"].toArray().first().toObject()["id"].toString()
                           : settings["id"].toString();
        CHECK(vmessId.startsWith("bcaebf97"), "xray vmess id");
        writeFile(outDir, "generated-xray-vmess-xhttp-tls.json", ext.config_export);
        VMessBean bean2;
        CHECK(bean2.TryParseLink(bean.ToShareLink()) && bean2.stream->network == "xhttp" &&
                  bean2.stream->xhttp_mode == "stream-up",
              "vmess xhttp roundtrip");
    }

    // ---- SSH link ----
    {
        SSHBean bean;
        auto link = QString("ssh://tester:s3cret%40pw@ssh.example.com:2222/"
                            "?hostKey=SHA256%3Aabc123&forward=8080%3Aexample.com%3A80#My%20SSH");
        CHECK(bean.TryParseLink(link), "ssh parse");
        CHECK(bean.username == "tester" && bean.password == "s3cret@pw", "ssh user/pass");
        CHECK(bean.serverAddress == "ssh.example.com" && bean.serverPort == 2222, "ssh host/port");
        CHECK(bean.hostKeyFingerprint == "SHA256:abc123", "ssh host key");
        CHECK(bean.localForwards == "8080:example.com:80", "ssh forward");
        CHECK(bean.NeedExternal(true) == 1, "ssh need external");

        auto ext = bean.BuildExternal(18082, 18084, 1);
        CHECK(ext.error.isEmpty() && ext.program == "sshcore.exe", "ssh BuildExternal program");
        auto cfg = QString2QJsonObject(ext.config_export);
        CHECK(cfg["listen"].toString() == "127.0.0.1:18084", "ssh cfg listen");
        CHECK(cfg["server"].toString() == "127.0.0.1:18082", "ssh cfg mapping server");
        CHECK(cfg["username"].toString() == "tester", "ssh cfg username");
        auto fwd = cfg["localForwards"].toArray().first().toObject();
        CHECK(fwd["listen"].toString() == "127.0.0.1:8080" && fwd["target"].toString() == "example.com:80",
              "ssh cfg forward parsed");
        writeFile(outDir, "generated-sshcore.json", ext.config_export);

        auto exported = bean.ToShareLink();
        qInfo() << "ssh exported:" << exported;
        SSHBean bean2;
        CHECK(bean2.TryParseLink(exported), "ssh reparse exported");
        CHECK(bean2.username == "tester" && bean2.password == "s3cret@pw" &&
                  bean2.hostKeyFingerprint == "SHA256:abc123" && bean2.localForwards == "8080:example.com:80",
              "ssh roundtrip fields");
    }

    // ---- old links still parse / stay internal ----
    {
        TrojanVLESSBean bean(TrojanVLESSBean::proxy_VLESS);
        CHECK(bean.TryParseLink("vless://bcaebf97-ad73-4409-bcd6-75bc9f56ef5e@example.com:443"
                                "?encryption=none&security=reality&type=tcp&sni=www.microsoft.com&fp=chrome"
                                "&pbk=ttydHOoTDM830M9UgE4n6Squ-tIAYMLzbnp4yDqlByM&sid=abcd&flow=xtls-rprx-vision#old"),
              "old vless reality tcp parse");
        CHECK(bean.NeedExternal(true) == 1, "mod25: plain reality tcp external xray");
        CHECK(bean.flow == "xtls-rprx-vision", "old vless flow");

        TrojanVLESSBean trojan(TrojanVLESSBean::proxy_Trojan);
        CHECK(trojan.TryParseLink("trojan://secret@example.com:443?security=tls&type=ws&path=%2Fws&host=example.com#old"),
              "old trojan ws parse");
        CHECK(trojan.NeedExternal(true) == 0, "old trojan stays internal");

        HysteriaBean hy1;
        CHECK(hy1.TryParseLink("hysteria://example.com:443?upmbps=100&downmbps=100&auth=pw&peer=example.com#old"),
              "old hysteria1 parse");

        NaiveBean naive;
        CHECK(naive.TryParseLink("naive+https://user:pass@example.com:443#old"), "old naive parse");
    }

    qInfo() << QString("checks=%1 failures=%2").arg(checks).arg(failures);
    return failures == 0 ? 0 : 1;
}
