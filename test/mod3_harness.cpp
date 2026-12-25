// Test harness for the 2.28-mod3 protocol additions (not part of the GUI build).
// Build (Linux, Qt5 dev + yaml-cpp), from the repo root:
//   g++ -std=c++17 -fPIC -I. -I../deps-built/include test/mod3_harness.cpp \
//       fmt/AbstractBean.cpp fmt/Bean2CoreObj_box.cpp fmt/Bean2CoreObj_ray.cpp \
//       fmt/Bean2External.cpp fmt/Bean2Link.cpp fmt/Link2Bean.cpp \
//       db/Database.cpp db/ConfigBuilder.cpp sub/GroupUpdater.cpp \
//       main/NekoRay.cpp main/NekoRay_Utils.cpp main/QJS.cpp 3rdparty/base64.cpp \
//       ../build-yaml-host/libyaml-cpp.a \
//       $(pkg-config --cflags --libs Qt5Widgets Qt5Network) -o /tmp/mod3_harness
// Run: QT_QPA_PLATFORM=offscreen /tmp/mod3_harness [output-dir]
#include <QApplication>
#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QUrl>

#include "db/Database.hpp"
#include "fmt/includes.h"
#include "sub/GroupUpdater.hpp"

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

static const char *WG_CONF = R"(# Name: My WG
[Interface]
PrivateKey = YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.0.0.2/32, fd00::2/128
DNS = 1.1.1.1, 8.8.8.8
MTU = 1280

[Peer]
PublicKey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=
PresharedKey = FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = wg.example.com:51820
PersistentKeepalive = 25
)";

static const char *AWG_CONF = R"([Interface]
PrivateKey = YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.0.0.2/32
DNS = 1.1.1.1
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 15
S3 = 10
S4 = 5
H1 = 123456789
H2 = 987654321
H3 = 111222333
H4 = 444555666
I1 = <b 0xc0><r 10>

[Peer]
PublicKey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=
AllowedIPs = 0.0.0.0/0
Endpoint = awg.example.com:51821
)";

static const char *OVPN_CONF = R"(client
dev tun
proto udp
remote vpn.example.com 1194 udp
remote backup.example.com 443 tcp
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
auth SHA256
cipher AES-256-GCM
data-ciphers AES-256-GCM:AES-128-GCM
verb 3
<ca>
-----BEGIN CERTIFICATE-----
MIIBszCCAVmgAwIBAgIUtest
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
MIIBszCCAVmgAwIBAgIUclient
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
MIIBszCCAVmgAwIBAgIUkey
-----END PRIVATE KEY-----
</key>
<tls-crypt>
-----BEGIN OpenVPN Static key V1-----
abcd
-----END OpenVPN Static key V1-----
</tls-crypt>
<auth-user-pass>
ovpnuser
ovpnpass
</auth-user-pass>
)";

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    QString outDir = argc > 1 ? argv[1] : "";
    if (!outDir.isEmpty()) QDir().mkpath(outDir);
    NekoRay::dataStore->extraCore->Set("wireguard", "wgcore.exe");
    NekoRay::dataStore->extraCore->Set("amneziawg", "wgcore.exe");
    NekoRay::dataStore->extraCore->Set("dnstt", "dnstt-client.exe");
    NekoRay::dataStore->extraCore->Set("slipstream", "slipstream-client.exe");
    NekoRay::dataStore->extraCore->Set("openvpn", "ovpncore.exe");
    NekoRay::dataStore->extraCore->Set("xray", "xray.exe");
    NekoRay::dataStore->extraCore->Set("xray-legacy", "xray-legacy.exe");
    NekoRay::dataStore->extraCore->Set("hysteria2", "hysteria2.exe");
    NekoRay::dataStore->extraCore->Set("ssh", "sshcore.exe");

    // ---- WireGuard conf ----
    {
        WireGuardBean bean;
        CHECK(bean.TryParseConfig(WG_CONF), "wg conf parse");
        CHECK(!bean.amnezia, "wg not amnezia");
        CHECK(bean.name == "My WG", "wg conf name");
        CHECK(bean.serverAddress == "wg.example.com" && bean.serverPort == 51820, "wg endpoint");
        CHECK(bean.addresses.contains("10.0.0.2/32") && bean.addresses.contains("fd00::2/128"), "wg addresses");
        CHECK(bean.dns.contains("1.1.1.1"), "wg dns");
        CHECK(bean.mtu == 1280 && bean.persistentKeepalive == 25, "wg mtu/keepalive");
        CHECK(!bean.presharedKey.isEmpty(), "wg psk");
        auto conf2 = bean.ToConfig();
        WireGuardBean bean2;
        CHECK(bean2.TryParseConfig(conf2), "wg conf roundtrip parse");
        CHECK(bean2.privateKey == bean.privateKey && bean2.peerPublicKey == bean.peerPublicKey &&
                  bean2.serverAddress == bean.serverAddress,
              "wg conf roundtrip fields");
        auto link = bean.ToShareLink();
        WireGuardBean bean3;
        CHECK(bean3.TryParseLink(link), "wg link roundtrip parse");
        CHECK(bean3.privateKey == bean.privateKey && bean3.peerPublicKey == bean.peerPublicKey &&
                  bean3.serverPort == 51820,
              "wg link roundtrip fields");
        auto ext = bean.BuildExternal(18082, 18083, 1);
        CHECK(ext.error.isEmpty() && ext.program == "wgcore.exe", "wg BuildExternal program");
        auto cfg = QString2QJsonObject(ext.config_export);
        CHECK(cfg["peers"].toArray()[0].toObject()["endpoint"].toString() == "127.0.0.1:18082", "wg cfg mapping endpoint");
        CHECK(cfg["listen"].toString() == "127.0.0.1:18083", "wg cfg listen");
        CHECK(cfg["address"].toArray().size() == 2, "wg cfg addresses");
        writeFile(outDir, "generated-wgcore.json", ext.config_export);
    }

    // ---- AmneziaWG conf ----
    {
        WireGuardBean bean;
        CHECK(bean.TryParseConfig(AWG_CONF), "awg conf parse");
        CHECK(bean.amnezia, "awg detected");
        CHECK(bean.jc == 4 && bean.jmin == 40 && bean.jmax == 70, "awg jc/jmin/jmax");
        CHECK(bean.s1 == 15 && bean.s2 == 15 && bean.s3 == 10 && bean.s4 == 5, "awg s1-s4");
        CHECK(bean.h1 == "123456789" && bean.h4 == "444555666", "awg h1-h4");
        CHECK(bean.i1.contains("<b 0xc0>"), "awg i1");
        auto ext = bean.BuildExternal(18082, 18083, 1);
        auto cfg = QString2QJsonObject(ext.config_export);
        CHECK(cfg.contains("awg"), "awg cfg amnezia");
        CHECK(cfg["awg"].toObject()["jc"].toInt() == 4, "awg cfg jc");
        CHECK(cfg["awg"].toObject()["i1"].toString().contains("<b 0xc0>"), "awg cfg i1");
        writeFile(outDir, "generated-wgcore-awg.json", ext.config_export);
        auto link = bean.ToShareLink();
        CHECK(link.startsWith("amneziawg://"), "awg link scheme");
        WireGuardBean bean2;
        CHECK(bean2.TryParseLink(link) && bean2.amnezia && bean2.jc == 4, "awg link roundtrip");
    }

    // ---- DNSTT ----
    {
        DnsttBean bean;
        auto link = QString("DNSTT://0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                            "@t.example.com:53?dns=8.8.8.8,1.1.1.1#My%20DNSTT");
        CHECK(bean.TryParseLink(link), "dnstt wild link parse");
        CHECK(bean.domain == "t.example.com", "dnstt domain");
        CHECK(bean.pubkey.length() == 64, "dnstt pubkey");
        CHECK(bean.resolver.startsWith("8.8.8.8"), "dnstt resolver");
        CHECK(bean.serverAddress == "8.8.8.8" && bean.serverPort == 53, "dnstt server=resolver");
        CHECK(bean.name == "My DNSTT", "dnstt name");
        CHECK(bean.allowInsecure, "dnstt allowInsecure default on");
        auto ext = bean.BuildExternal(18082, 18083, 1);
        CHECK(ext.program == "dnstt-client.exe", "dnstt program");
        CHECK(ext.arguments.contains("-udp") && ext.arguments.contains("127.0.0.1:18082"), "dnstt mapping resolver");
        CHECK(ext.arguments.contains("127.0.0.1:18083"), "dnstt listen");
        auto exported = bean.ToShareLink();
        DnsttBean bean2;
        CHECK(bean2.TryParseLink(exported) && bean2.domain == bean.domain && bean2.pubkey == bean.pubkey,
              "dnstt link roundtrip");
    }

    // ---- Slipstream ----
    {
        SlipstreamBean bean;
        auto link = QString("SLIPSTREAM://user:pass@s.example.com:53?dns=8.8.8.8,1.1.1.1#My%20Slip");
        CHECK(bean.TryParseLink(link), "slipstream wild link parse");
        CHECK(bean.domain == "s.example.com", "slipstream domain");
        CHECK(bean.socksUsername == "user" && bean.socksPassword == "pass", "slipstream socks auth");
        CHECK(bean.allowInsecure, "slipstream allowInsecure default on");
        auto ext = bean.BuildExternal(18082, 18083, 1);
        CHECK(ext.program == "slipstream-client.exe", "slipstream program");
        CHECK(ext.arguments.contains("--resolver") && ext.arguments.contains("127.0.0.1:18082"),
              "slipstream mapping resolver");
        CHECK(ext.arguments.contains("--tcp-listen-port") && ext.arguments.contains("18083"),
              "slipstream listen port");
        CHECK(!ext.arguments.contains("--cert"), "slipstream no cert pin by default (insecure)");
        auto exported = bean.ToShareLink();
        SlipstreamBean bean2;
        CHECK(bean2.TryParseLink(exported) && bean2.domain == bean.domain, "slipstream link roundtrip");
    }

    // ---- OpenVPN ----
    {
        OpenVpnBean bean;
        CHECK(bean.TryParseConfig(OVPN_CONF), "ovpn parse");
        CHECK(bean.serverAddress == "vpn.example.com" && bean.serverPort == 1194, "ovpn remote");
        CHECK(bean.proto == "udp", "ovpn proto");
        CHECK(bean.username == "ovpnuser" && bean.password == "ovpnpass", "ovpn inline auth");
        CHECK(bean.allowInsecure, "ovpn allowInsecure default on");
        auto ext = bean.BuildExternal(18082, 18083, 1);
        CHECK(ext.error.isEmpty() && ext.program == "ovpncore.exe", "ovpn BuildExternal program");
        auto cfg = QString2QJsonObject(ext.config_export);
        auto ep = cfg["endpoints"].toArray()[0].toObject();
        CHECK(ep["type"].toString() == "openvpn-client", "ovpn endpoint type");
        CHECK(ep["system"].toBool() == false, "ovpn userspace");
        auto srv = ep["servers"].toArray()[0].toObject();
        CHECK(srv["server"].toString() == "127.0.0.1" && srv["server_port"].toInt() == 18082,
              "ovpn mapping remote");
        CHECK(ep["username"].toString() == "ovpnuser", "ovpn cfg username");
        auto tls = ep["tls"].toObject();
        CHECK(tls["certificate"].toArray().size() == 1, "ovpn cfg ca");
        CHECK(tls["control_wrap"].toObject()["type"].toString() == "tls_crypt", "ovpn cfg tls-crypt");
        CHECK(tls["remote_certificate_tls"].toString() == "none", "ovpn insecure relaxes cert purpose");
        CHECK(ep["auth"].toString() == "SHA256", "ovpn cfg auth");
        writeFile(outDir, "generated-ovpn-singbox.json", ext.config_export);
        auto link = bean.ToShareLink();
        OpenVpnBean bean2;
        CHECK(bean2.TryParseLink(link) && bean2.serverAddress == "vpn.example.com", "ovpn link roundtrip");
    }

    // ---- allowInsecure defaults ----
    {
        TrojanVLESSBean bean(TrojanVLESSBean::proxy_VLESS);
        CHECK(bean.TryParseLink("vless://11111111-2222-3333-4444-555555555555@example.com:443"
                                "?type=xhttp&security=tls&path=/x&sni=example.com#t"),
              "vless xhttp parse");
        CHECK(bean.stream->allow_insecure, "vless allowInsecure default on");
        auto ext = bean.BuildExternal(18082, 18083, 1);
        CHECK(ext.program == "xray-legacy.exe", "vless insecure uses legacy xray");
        auto cfg = QString2QJsonObject(ext.config_export);
        auto tls = cfg["outbounds"].toArray()[0].toObject()["streamSettings"].toObject()["tlsSettings"].toObject();
        CHECK(tls["allowInsecure"].toBool(), "legacy xray allowInsecure true");
        auto settings = cfg["outbounds"].toArray()[0].toObject()["settings"].toObject();
        CHECK(settings.contains("vnext"), "legacy xray vnext format");
        writeFile(outDir, "generated-xray-legacy.json", ext.config_export);

        TrojanVLESSBean beanOff(TrojanVLESSBean::proxy_VLESS);
        CHECK(beanOff.TryParseLink("vless://11111111-2222-3333-4444-555555555555@example.com:443"
                                   "?type=xhttp&security=tls&path=/x&insecure=0#t"),
              "vless xhttp insecure=0 parse");
        CHECK(!beanOff.stream->allow_insecure, "vless explicit insecure=0 respected");
        // mod4: global skip_cert defaults ON, which also forces legacy xray;
        // turn it off to check the per-profile insecure=0 path
        NekoRay::dataStore->skip_cert = false;
        auto extOff = beanOff.BuildExternal(18082, 18083, 1);
        CHECK(extOff.program == "xray.exe", "vless secure uses current xray");
        NekoRay::dataStore->skip_cert = true;

        Hysteria2Bean hy2;
        CHECK(hy2.TryParseLink("hy2://pass@example.com:443#h"), "hy2 no insecure param parse");
        CHECK(hy2.allowInsecure, "hy2 allowInsecure default on");
        Hysteria2Bean hy2off;
        CHECK(hy2off.TryParseLink("hy2://pass@example.com:443?insecure=0#h"), "hy2 insecure=0 parse");
        CHECK(!hy2off.allowInsecure, "hy2 explicit insecure=0 respected");

        SSHBean ssh;
        CHECK(ssh.TryParseLink("ssh://user:pass@example.com:22#s"), "ssh parse");
        CHECK(ssh.insecureIgnoreHostKey, "ssh ignore host key default on");
        SSHBean sshPin;
        CHECK(sshPin.TryParseLink("ssh://user:pass@example.com:22?hostkey=SHA256:abc#s"), "ssh pinned parse");
        CHECK(!sshPin.insecureIgnoreHostKey, "ssh pinned host key respected");
    }

    // ---- import via RawUpdater (clipboard/file/subscription path) ----
    {
        auto countBefore = NekoRay::profileManager->profiles.size();
        NekoRay::sub::RawUpdater up;
        up.update(WG_CONF);
        CHECK(up.update_counter == 1, "import wg conf text");
        NekoRay::sub::RawUpdater up2;
        up2.update(AWG_CONF);
        CHECK(up2.update_counter == 1, "import awg conf text");
        NekoRay::sub::RawUpdater up3;
        up3.update(OVPN_CONF);
        CHECK(up3.update_counter == 1, "import ovpn text");
        // subscription body with new links
        NekoRay::sub::RawUpdater up4;
        up4.update("dnstt://t.example.com?pubkey=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                   "&dns=8.8.8.8#d1\n"
                   "slipstream://s.example.com?dns=1.1.1.1#s1\n"
                   "wireguard://YAnz5TF%2BlXXJte14tji3zlMNq%2Bhd2rYUIgJBgB3fBmk%3D@wg.example.com:51820"
                   "?publickey=HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw%3D&address=10.0.0.2/32#w1\n"
                   "dnst://t2.example.com/dnstt/socks?pubkey=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef&dns=9.9.9.9#d2\n");
        CHECK(up4.update_counter == 4, "import subscription new links");
        // base64 subscription
        auto b64 = QString("slipstream://s2.example.com?dns=8.8.4.4#sb64").toUtf8().toBase64();
        NekoRay::sub::RawUpdater up5;
        up5.update(b64);
        CHECK(up5.update_counter == 1, "import base64 subscription slipstream");
        // sing-box JSON wireguard outbound
        NekoRay::sub::RawUpdater up6;
        up6.update(R"({"outbounds":[{"type":"wireguard","tag":"sb-wg","server":"wg2.example.com","server_port":51820,)"
                   R"("private_key":"YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=","peer_public_key":"HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=",)"
                   R"("local_address":["10.0.0.2/32"],"mtu":1280}]})");
        CHECK(up6.update_counter == 1, "import sing-box json wireguard");
        // Clash YAML wireguard + amnezia
        NekoRay::sub::RawUpdater up7;
        up7.update(R"(proxies:
  - name: clash-wg
    type: wireguard
    server: wg3.example.com
    port: 51820
    ip: 10.0.0.2
    private-key: YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
    public-key: HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=
    dns: [1.1.1.1]
    mtu: 1280
    allowed-ips: ['0.0.0.0/0']
  - name: clash-awg
    type: wireguard
    server: awg3.example.com
    port: 51821
    ip: 10.0.0.3
    private-key: YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
    public-key: HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=
    amnezia-wg-option:
      jc: 4
      jmin: 40
      jmax: 70
      s1: 15
      s2: 15
      h1: 123456789
      h2: 987654321
      h3: 111222333
      h4: 444555666
)");
        CHECK(up7.update_counter == 2, "import clash wg+awg");
        // Amnezia vpn:// link
        QJsonObject amneziaJson;
        amneziaJson["description"] = "Amnezia Test";
        amneziaJson["containers"] = QJsonArray{QJsonObject{
            {"container", "amnezia-awg"},
            {"awg", QJsonObject{{"last_config", QString(AWG_CONF)}}},
        }};
        auto vpnLink = "vpn://" + QString(qCompress(QJsonDocument(amneziaJson).toJson(QJsonDocument::Compact))
                                              .toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
        NekoRay::sub::RawUpdater up8;
        up8.update(vpnLink);
        CHECK(up8.update_counter == 1, "import amnezia vpn:// link");
        qInfo() << "profiles added:" << (NekoRay::profileManager->profiles.size() - countBefore);
        // check imported types
        int wgCount = 0, awgCount = 0, ovpnCount = 0, dnsttCount = 0, slipCount = 0;
        for (auto ent: NekoRay::profileManager->profiles) {
            if (ent->type == "wireguard") wgCount++;
            else if (ent->type == "amneziawg") awgCount++;
            else if (ent->type == "openvpn") ovpnCount++;
            else if (ent->type == "dnstt") dnsttCount++;
            else if (ent->type == "slipstream") slipCount++;
        }
        qInfo() << "types wg/awg/ovpn/dnstt/slip:" << wgCount << awgCount << ovpnCount << dnsttCount << slipCount;
        CHECK(wgCount >= 3 && awgCount >= 3 && ovpnCount >= 1 && dnsttCount >= 2 && slipCount >= 2,
              "imported profile types");
    }

    qInfo() << "checks:" << checks << "failures:" << failures;
    return failures == 0 ? 0 : 1;
}
