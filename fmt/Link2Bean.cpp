#include "db/ProxyEntity.hpp"
#include "fmt/includes.h"

#include <QUrlQuery>
#include <QRegularExpression>

namespace NekoRay::fmt {

    // mod3: allowInsecure is ON by default for every added configuration.
    // Only an explicit 0/false/no in the link turns it off.
    inline bool ParseInsecureDefaultTrue(const QString &val) {
        auto v = val.trimmed().toLower();
        if (v == "0" || v == "false" || v == "no") return false;
        return true; // "1"/"true"/"" (absent) -> ON
    }

#define DECODE_V2RAY_N_1                                                                                                        \
    QString linkN = DecodeB64IfValid(SubStrBefore(SubStrAfter(link, "://"), "#"), QByteArray::Base64Option::Base64UrlEncoding); \
    if (linkN.isEmpty()) return false;                                                                                          \
    auto hasRemarks = link.contains("#");                                                                                       \
    if (hasRemarks) linkN += "#" + SubStrAfter(link, "#");                                                                      \
    auto url = QUrl("https://" + linkN);

    bool SocksHttpBean::TryParseLink(const QString &link) {
        if (!SubStrAfter(link, "://").contains(":")) {
            // v2rayN shit format
            DECODE_V2RAY_N_1

            if (hasRemarks) name = url.fragment(QUrl::FullyDecoded);
            serverAddress = url.host();
            serverPort = url.port();
            username = url.userName();
            password = url.password();
        } else {
            auto url = QUrl(link);
            if (!url.isValid()) return false;
            auto query = GetQuery(url);

            if (link.startsWith("socks4")) socks_http_type = type_Socks4;
            if (link.startsWith("http")) socks_http_type = type_HTTP;
            name = url.fragment(QUrl::FullyDecoded);
            serverAddress = url.host();
            serverPort = url.port();
            username = url.userName();
            password = url.password();
            if (serverPort == -1) serverPort = socks_http_type == type_HTTP ? 443 : 1080;

            stream->security = GetQueryValue(query, "security", "");
            stream->sni = GetQueryValue(query, "sni");

            if (link.startsWith("https")) stream->security = "tls";
        }
        return true;
    }

    bool TrojanVLESSBean::TryParseLink(const QString &link) {
        auto url = QUrl(link);
        if (!url.isValid()) return false;
        auto query = GetQuery(url);

        name = url.fragment(QUrl::FullyDecoded);
        serverAddress = url.host();
        serverPort = url.port();
        password = url.userName();
        if (serverPort == -1) serverPort = 443;

        // security
        stream->network = GetQueryValue(query, "type", "tcp").toLower();
        if (stream->network == "splithttp") stream->network = "xhttp";
        if (stream->network == "raw") stream->network = "tcp";
        stream->security = GetQueryValue(query, "security", "tls").replace("reality", "tls");
        auto sni1 = GetQueryValue(query, "sni");
        auto sni2 = GetQueryValue(query, "peer");
        if (!sni1.isEmpty()) stream->sni = sni1;
        if (!sni2.isEmpty()) stream->sni = sni2;
        stream->allow_insecure = ParseInsecureDefaultTrue(
            FIRST_OR_SECOND(query.queryItemValue("allowInsecure"), query.queryItemValue("insecure")));
        stream->reality_pbk = GetQueryValue(query, "pbk", "");
        stream->reality_sid = GetQueryValue(query, "sid", "");
        stream->reality_spx = GetQueryValue(query, "spx", "");
        stream->alpn = GetQueryValue(query, "alpn", "");
        stream->packet_encoding = GetQueryValue(query, "packetEncoding", "");
        stream->encryption = GetQueryValue(query, "encryption", "");
        stream->pinned_peer_cert_sha256 = GetQueryValue(query, "pcs", "");
        stream->verify_peer_cert_by_name = GetQueryValue(query, "vcn", "");
        stream->ech_config_list = QUrlQuery(url.query()).queryItemValue("ech", QUrl::FullyDecoded);
        // fp: always keep it. Reality (any transport) and XHTTP run on
        // the external Xray core and need the fingerprint; dropping it
        // for plain tcp/ws/grpc Reality was part of the mod24 failure.
        stream->utlsFingerprint = GetQueryValue(query, "fp", "");

        // type
        if (stream->network == "xhttp" || stream->network == "httpupgrade") {
            stream->path = GetQueryValue(query, "path", "");
            stream->host = GetQueryValue(query, "host", "");
            stream->xhttp_mode = GetQueryValue(query, "mode", "");
            // extra is URL-encoded JSON: decode the raw query item only,
            // so %26 etc. inside it do not break query parsing
            stream->xhttp_extra = QUrlQuery(url.query()).queryItemValue("extra", QUrl::FullyDecoded);
        } else if (stream->network == "kcp") {
            stream->header_type = GetQueryValue(query, "headerType", "");
            stream->path = GetQueryValue(query, "seed", "");
        } else if (stream->network == "ws") {
            stream->path = GetQueryValue(query, "path", "");
            stream->host = GetQueryValue(query, "host", "");
        } else if (stream->network == "http") {
            stream->path = GetQueryValue(query, "path", "");
            stream->host = GetQueryValue(query, "host", "").replace("|", ",");
        } else if (stream->network == "grpc") {
            stream->path = GetQueryValue(query, "serviceName", "");
            stream->host = FIRST_OR_SECOND(GetQueryValue(query, "authority", ""),
                                           GetQueryValue(query, "host", ""));
            stream->xhttp_mode = GetQueryValue(query, "mode", ""); // grpc multi
        } else if (stream->network == "tcp") {
            if (GetQueryValue(query, "headerType") == "http") {
                stream->header_type = "http";
                stream->host = GetQueryValue(query, "host", "");
                stream->path = GetQueryValue(query, "path", "");
            }
        }

        // protocol
        if (proxy_type == proxy_VLESS) {
            flow = GetQueryValue(query, "flow", "");
        }

        return !password.isEmpty();
    }

    bool ShadowSocksBean::TryParseLink(const QString &link) {
        if (SubStrBefore(link, "#").contains("@")) {
            // SS
            auto url = QUrl(link);
            if (!url.isValid()) return false;

            name = url.fragment(QUrl::FullyDecoded);
            serverAddress = url.host();
            serverPort = url.port();

            auto urlUserName = url.userName();
            QString method_password;
            if (urlUserName.contains(":")) {
                // 2022 format
                method_password = urlUserName;
            } else {
                // traditional format
                method_password = DecodeB64IfValid(urlUserName, QByteArray::Base64Option::Base64UrlEncoding);
            }
            if (method_password.isEmpty()) return false;
            method = SubStrBefore(method_password, ":");
            password = SubStrAfter(method_password, ":");

            auto query = GetQuery(url);
            plugin = query.queryItemValue("plugin").replace("simple-obfs;", "obfs-local;");
        } else {
            // v2rayN
            DECODE_V2RAY_N_1

            if (hasRemarks) name = url.fragment(QUrl::FullyDecoded);
            serverAddress = url.host();
            serverPort = url.port();
            method = url.userName();
            password = url.password();
        }
        return true;
    }

    bool VMessBean::TryParseLink(const QString &link) {
        // V2RayN Format
        auto linkN = DecodeB64IfValid(SubStrAfter(link, "vmess://"));
        if (!linkN.isEmpty()) {
            auto objN = QString2QJsonObject(linkN);
            if (objN.isEmpty()) return false;
            // REQUIRED
            uuid = objN["id"].toString();
            serverAddress = objN["add"].toString();
            serverPort = objN["port"].toVariant().toInt();
            // OPTIONAL
            name = objN["ps"].toString();
            aid = objN["aid"].toVariant().toInt();
            stream->host = objN["host"].toString();
            stream->path = objN["path"].toString();
            stream->sni = objN["sni"].toString();
            stream->header_type = objN["type"].toString();
            if (stream->header_type == "none") stream->header_type = "";
            auto net = objN["net"].toString().toLower();
            if (net == "splithttp") net = "xhttp";
            if (net == "raw") net = "tcp";
            if (!net.isEmpty()) stream->network = net;
            auto scy = objN["scy"].toString();
            if (!scy.isEmpty()) security = scy;
            // TLS (XTLS?)
            stream->security = objN["tls"].toString().replace("reality", "tls");
            stream->alpn = objN["alpn"].toString();
            stream->reality_pbk = objN["pbk"].toString();
            stream->reality_sid = objN["sid"].toString();
            stream->reality_spx = objN["spx"].toString();
            stream->xhttp_mode = objN["mode"].toString();
            if (objN["extra"].isObject()) {
                stream->xhttp_extra = QJsonObject2QString(objN["extra"].toObject(), true);
            } else {
                stream->xhttp_extra = objN["extra"].toString();
            }
            stream->utlsFingerprint = objN["fp"].toString();
            stream->allow_insecure = ParseInsecureDefaultTrue(
                FIRST_OR_SECOND(objN["insecure"].toVariant().toString(), objN["allowInsecure"].toVariant().toString()));
            // TODO quic & kcp
            return true;
        }

        // Std Format
        return false;
    }

    bool NaiveBean::TryParseLink(const QString &link) {
        auto url = QUrl(link);
        if (!url.isValid()) return false;

        protocol = url.scheme().replace("naive+", "");
        if (protocol != "https" && protocol != "quic") return false;

        name = url.fragment(QUrl::FullyDecoded);
        serverAddress = url.host();
        serverPort = url.port();
        allowInsecure = ParseInsecureDefaultTrue(
            FIRST_OR_SECOND(QUrlQuery(url.query()).queryItemValue("allowInsecure"),
                            QUrlQuery(url.query()).queryItemValue("insecure")));
        username = url.userName();
        password = url.password();

        return !(username.isEmpty() || password.isEmpty());
    }

    bool HysteriaBean::TryParseLink(const QString &link) {
        // https://hysteria.network/docs/uri-scheme/
        auto url = QUrl(link);
        auto query = QUrlQuery(url.query());
        if (url.host().isEmpty() || url.port() == -1 || !query.hasQueryItem("upmbps") || !query.hasQueryItem("downmbps")) return false;

        name = url.fragment();
        serverAddress = url.host();
        serverPort = url.port();
        serverAddress = url.host(); // default sni
        hopPort = query.queryItemValue("mport");
        obfsPassword = query.queryItemValue("obfsParam");
        allowInsecure = ParseInsecureDefaultTrue(query.queryItemValue("insecure"));
        uploadMbps = query.queryItemValue("upmbps").toInt();
        downloadMbps = query.queryItemValue("downmbps").toInt();

        auto protocolStr = (query.hasQueryItem("protocol") ? query.queryItemValue("protocol") : "udp").toLower();
        if (protocolStr == "faketcp") {
            protocol = fmt::HysteriaBean::hysteria_protocol_facktcp;
        } else if (protocolStr.startsWith("wechat")) {
            protocol = fmt::HysteriaBean::hysteria_protocol_wechat_video;
        }

        if (query.hasQueryItem("auth")) {
            authPayload = query.queryItemValue("auth");
            authPayloadType = fmt::HysteriaBean::hysteria_auth_string;
        }

        alpn = query.queryItemValue("alpn");
        sni = FIRST_OR_SECOND(query.queryItemValue("peer"), query.queryItemValue("sni"));

        connectionReceiveWindow = query.queryItemValue("recv_window").toInt();
        streamReceiveWindow = query.queryItemValue("recv_window_conn").toInt();

        return true;
    }


    bool Hysteria2Bean::TryParseLink(const QString &link) {
        // hy2://auth@host:port/?insecure=1&obfs=salamander&obfs-password=...&sni=...&pinSHA256=...#name
        // hysteria2:// is the same. Port may be a hopping range: host:20000-50000
        auto url = QUrl(link);
        // QUrl rejects a port-hopping range (host:20000-50000) as invalid,
        // so fall back to manual query/fragment parsing for those links
        auto query = url.isValid() ? QUrlQuery(url.query())
                                   : QUrlQuery(SubStrBefore(SubStrAfter(link, "?"), "#"));

        name = url.isValid() ? url.fragment(QUrl::FullyDecoded)
                             : QUrl::fromPercentEncoding(SubStrAfter(link, "#").toUtf8());
        if (!link.contains("#")) name = "";
        serverAddress = url.host();
        serverPort = url.port();

        if (serverAddress.isEmpty() || serverPort == -1) {
            // QUrl cannot parse a port range, parse the authority manually
            auto authority = SubStrBefore(SubStrBefore(SubStrAfter(link, "://"), "/"), "?");
            authority = SubStrBefore(authority, "#");
            if (authority.contains("@")) authority = SubStrAfter(authority, "@");
            auto hostPort = authority;
            QString portPart;
            if (hostPort.startsWith("[")) {
                serverAddress = SubStrBefore(SubStrAfter(hostPort, "["), "]");
                portPart = SubStrAfter(hostPort, "]:");
            } else if (hostPort.contains(":")) {
                serverAddress = SubStrBefore(hostPort, ":");
                portPart = SubStrAfter(hostPort, ":");
            } else {
                serverAddress = hostPort;
            }
            if (portPart.contains("-") || portPart.contains(",")) {
                hopPort = portPart;
                serverPort = portPart.split(QRegularExpression("[-,]")).first().toInt();
            } else if (!portPart.isEmpty()) {
                serverPort = portPart.toInt();
            }
        }
        if (serverAddress.isEmpty()) return false;
        if (serverPort <= 0) serverPort = 443;

        // auth is the userinfo ("password" or "user:password")
        if (url.isValid()) {
            auto user = url.userName(QUrl::FullyDecoded);
            auto pass = url.password(QUrl::FullyDecoded);
            auth = pass.isEmpty() ? user : user + ":" + pass;
        } else {
            auto authority = SubStrBefore(SubStrBefore(SubStrAfter(link, "://"), "/"), "?");
            authority = SubStrBefore(authority, "#");
            if (authority.contains("@")) {
                auth = QUrl::fromPercentEncoding(SubStrBefore(authority, "@").toUtf8());
            }
        }

        auto q = [&](const QString &key) { return query.queryItemValue(key, QUrl::FullyDecoded); };
        sni = q("sni");
        allowInsecure = ParseInsecureDefaultTrue(
            FIRST_OR_SECOND(q("insecure"), q("allowInsecure")));
        obfsType = q("obfs").toLower();
        obfsPassword = FIRST_OR_SECOND(q("obfs-password"), q("obfsPassword"));
        if (!obfsPassword.isEmpty() && obfsType.isEmpty()) obfsType = "salamander";
        pinSHA256 = FIRST_OR_SECOND(q("pinSHA256"), q("pinsha256"));
        if (!q("mport").isEmpty()) hopPort = q("mport");
        auto hopInt = FIRST_OR_SECOND(q("hopInterval"), q("hop-interval"));
        if (!hopInt.isEmpty()) hopInterval = hopInt.toInt();
        auto up = FIRST_OR_SECOND(q("upmbps"), q("up"));
        auto down = FIRST_OR_SECOND(q("downmbps"), q("down"));
        if (!up.isEmpty()) uploadMbps = up.split(" ").first().toInt();
        if (!down.isEmpty()) downloadMbps = down.split(" ").first().toInt();

        return true;
    }

    bool SSHBean::TryParseLink(const QString &link) {
        // ssh://user:password@host:22/?privateKey=/path/id_ed25519&passphrase=...&hostKey=SHA256:...&insecure=1#name
        auto url = QUrl(link);
        if (!url.isValid() || url.host().isEmpty()) return false;
        auto query = QUrlQuery(url.query());

        name = url.fragment(QUrl::FullyDecoded);
        serverAddress = url.host();
        serverPort = url.port() == -1 ? 22 : url.port();
        username = url.userName(QUrl::FullyDecoded);
        password = url.password(QUrl::FullyDecoded);

        auto q = [&](const QString &key) { return query.queryItemValue(key, QUrl::FullyDecoded); };
        privateKey = FIRST_OR_SECOND(q("privateKey"), q("key"));
        privateKeyPassphrase = FIRST_OR_SECOND(q("passphrase"), q("privateKeyPassphrase"));
        hostKeyFingerprint = FIRST_OR_SECOND(q("hostKey"), FIRST_OR_SECOND(q("hostkey"), FIRST_OR_SECOND(q("fingerprint"), q("hostKeyFingerprint"))));
        auto insecureVal = FIRST_OR_SECOND(q("insecure"), q("allowInsecure"));
        insecureIgnoreHostKey = hostKeyFingerprint.trimmed().isEmpty()
                                    ? ParseInsecureDefaultTrue(insecureVal)
                                    : (insecureVal == "1" || insecureVal.toLower() == "true");
        auto forwards = query.allQueryItemValues("forward", QUrl::FullyDecoded);
        if (!forwards.isEmpty()) localForwards = forwards.join("\n");

        return true;
    }


    // ===== WireGuard / AmneziaWG =====

    namespace {
        // split "host:port" / "[ipv6]:port" / "host" (port unchanged if absent)
        void SplitHostPort(const QString &in, QString &host, int &port) {
            auto t = in.trimmed();
            if (t.startsWith("[")) {
                host = SubStrBefore(SubStrAfter(t, "["), "]");
                auto rest = SubStrAfter(t, "]");
                if (rest.startsWith(":")) port = rest.mid(1).toInt();
            } else if (t.count(":") == 1) {
                host = SubStrBefore(t, ":");
                port = SubStrAfter(t, ":").toInt();
            } else {
                host = t; // bare host or bare IPv6
            }
        }

        QString QueryFirst(const QUrlQuery &q, std::initializer_list<const char *> keys) {
            for (auto k: keys) {
                auto v = q.queryItemValue(k, QUrl::FullyDecoded);
                if (!v.isEmpty()) return v;
            }
            return "";
        }
    } // namespace

    bool WireGuardBean::TryParseConfig(const QString &text) {
        // wg-quick / AmneziaWG .conf: [Interface] + [Peer] sections
        QString section;
        bool sawInterface = false, sawPeer = false;
        auto joinList = [](QString &dst, const QString &val) {
            auto v = val.trimmed();
            if (v.isEmpty()) return;
            if (!dst.isEmpty()) dst += ", ";
            dst += v;
        };
        for (auto rawLine: text.split("\n")) {
            auto line = rawLine.trimmed();
            if (line.isEmpty()) continue;
            if (line.startsWith("#") || line.startsWith(";")) {
                // "# Name: xxx" comment used by some generators
                auto c = line.mid(1).trimmed();
                if (name.isEmpty() && c.toLower().startsWith("name:")) name = c.mid(5).trimmed();
                continue;
            }
            if (line.startsWith("[") && line.contains("]")) {
                section = SubStrBefore(SubStrAfter(line, "["), "]").trimmed().toLower();
                if (section == "interface") sawInterface = true;
                if (section == "peer") {
                    if (sawPeer) break; // only first peer is used
                    sawPeer = true;
                }
                continue;
            }
            if (!line.contains("=")) continue;
            auto key = SubStrBefore(line, "=").trimmed().toLower();
            auto val = SubStrAfter(line, "=").trimmed();
            // strip trailing comment for plain values (keys are base64, no #)
            if (section == "interface") {
                if (key == "privatekey") privateKey = val;
                else if (key == "address") joinList(addresses, val);
                else if (key == "dns") joinList(dns, val);
                else if (key == "mtu") mtu = val.toInt();
                else if (key == "jc") { jc = val.toInt(); amnezia = true; }
                else if (key == "jmin") { jmin = val.toInt(); amnezia = true; }
                else if (key == "jmax") { jmax = val.toInt(); amnezia = true; }
                else if (key == "s1") { s1 = val.toInt(); amnezia = true; }
                else if (key == "s2") { s2 = val.toInt(); amnezia = true; }
                else if (key == "s3") { s3 = val.toInt(); amnezia = true; }
                else if (key == "s4") { s4 = val.toInt(); amnezia = true; }
                else if (key == "h1") { h1 = val; amnezia = true; }
                else if (key == "h2") { h2 = val; amnezia = true; }
                else if (key == "h3") { h3 = val; amnezia = true; }
                else if (key == "h4") { h4 = val; amnezia = true; }
                else if (key == "i1") { i1 = val; amnezia = true; }
                else if (key == "i2") { i2 = val; amnezia = true; }
                else if (key == "i3") { i3 = val; amnezia = true; }
                else if (key == "i4") { i4 = val; amnezia = true; }
                else if (key == "i5") { i5 = val; amnezia = true; }
                else if (key == "headerprotectionkey") { headerProtectionKey = val; amnezia = true; }
                else if (key == "contentpaddingaddition") { contentPaddingAddition = val; amnezia = true; }
                else if (key == "randomtrailers") { randomTrailers = val == "1" || val.toLower() == "true"; amnezia = true; }
                else if (key == "disablecookies") { disableCookies = val == "1" || val.toLower() == "true"; amnezia = true; }
                else if (key == "rekeyaftertime") { rekeyAfterTime = val; amnezia = true; }
                else if (key == "rekeytimeout") { rekeyTimeout = val; amnezia = true; }
                else if (key == "rejectaftertime") { rejectAfterTime = val; amnezia = true; }
                else if (key == "keepalivetimeout") { keepaliveTimeout = val; amnezia = true; }
                else if (key == "maxhandshakeattempts") { maxHandshakeAttempts = val; amnezia = true; }
                // ListenPort/Table/PostUp/... are ignored: userspace core
            } else if (section == "peer") {
                if (key == "publickey") peerPublicKey = val;
                else if (key == "presharedkey") presharedKey = val;
                else if (key == "allowedips") allowedIPs = val;
                else if (key == "endpoint") SplitHostPort(val, serverAddress, serverPort);
                else if (key == "persistentkeepalive") persistentKeepalive = val.toInt();
            }
        }
        return sawInterface && sawPeer && !privateKey.isEmpty() && !peerPublicKey.isEmpty() &&
               !serverAddress.isEmpty();
    }

    QString WireGuardBean::ToConfig() {
        QStringList lines;
        lines << "[Interface]";
        lines << "PrivateKey = " + privateKey;
        if (!addresses.isEmpty()) lines << "Address = " + addresses;
        if (!dns.isEmpty()) lines << "DNS = " + dns;
        if (mtu > 0) lines << "MTU = " + Int2String(mtu);
        if (amnezia) {
            if (jc > 0) lines << "Jc = " + Int2String(jc);
            if (jmin > 0) lines << "Jmin = " + Int2String(jmin);
            if (jmax > 0) lines << "Jmax = " + Int2String(jmax);
            if (s1 > 0) lines << "S1 = " + Int2String(s1);
            if (s2 > 0) lines << "S2 = " + Int2String(s2);
            if (s3 > 0) lines << "S3 = " + Int2String(s3);
            if (s4 > 0) lines << "S4 = " + Int2String(s4);
            if (!h1.isEmpty()) lines << "H1 = " + h1;
            if (!h2.isEmpty()) lines << "H2 = " + h2;
            if (!h3.isEmpty()) lines << "H3 = " + h3;
            if (!h4.isEmpty()) lines << "H4 = " + h4;
            if (!i1.isEmpty()) lines << "I1 = " + i1;
            if (!i2.isEmpty()) lines << "I2 = " + i2;
            if (!i3.isEmpty()) lines << "I3 = " + i3;
            if (!i4.isEmpty()) lines << "I4 = " + i4;
            if (!i5.isEmpty()) lines << "I5 = " + i5;
            if (!headerProtectionKey.isEmpty()) lines << "HeaderProtectionKey = " + headerProtectionKey;
            if (!contentPaddingAddition.isEmpty()) lines << "ContentPaddingAddition = " + contentPaddingAddition;
            if (randomTrailers) lines << "RandomTrailers = 1";
            if (disableCookies) lines << "DisableCookies = 1";
            if (!rekeyAfterTime.isEmpty()) lines << "RekeyAfterTime = " + rekeyAfterTime;
            if (!rekeyTimeout.isEmpty()) lines << "RekeyTimeout = " + rekeyTimeout;
            if (!rejectAfterTime.isEmpty()) lines << "RejectAfterTime = " + rejectAfterTime;
            if (!keepaliveTimeout.isEmpty()) lines << "KeepaliveTimeout = " + keepaliveTimeout;
            if (!maxHandshakeAttempts.isEmpty()) lines << "MaxHandshakeAttempts = " + maxHandshakeAttempts;
        }
        lines << "";
        lines << "[Peer]";
        lines << "PublicKey = " + peerPublicKey;
        if (!presharedKey.isEmpty()) lines << "PresharedKey = " + presharedKey;
        if (!allowedIPs.isEmpty()) lines << "AllowedIPs = " + allowedIPs;
        lines << "Endpoint = " + WrapIPV6Host(serverAddress) + ":" + Int2String(serverPort);
        if (persistentKeepalive > 0) lines << "PersistentKeepalive = " + Int2String(persistentKeepalive);
        return lines.join("\n") + "\n";
    }

    bool WireGuardBean::TryParseLink(const QString &link) {
        // wireguard://<privateKey>@host:port?publickey=..&address=..&dns=..#name
        // wg://, amneziawg://, awg:// are the same with extra jc/jmin/... params.
        auto scheme = SubStrBefore(link, "://").toLower();
        if (scheme == "amneziawg" || scheme == "awg") amnezia = true;
        // base64-of-.conf link: wireguard://<base64url conf>#name
        {
            auto blob = SubStrBefore(SubStrAfter(link, "://"), "#");
            if (!blob.contains("@") && !blob.contains("?")) {
                auto decoded = DecodeB64IfValid(blob, QByteArray::Base64Option::Base64UrlEncoding);
                if (decoded.isEmpty()) decoded = DecodeB64IfValid(blob);
                auto text = QString::fromUtf8(decoded);
                if (text.contains("[Interface]") && text.contains("[Peer]")) {
                    auto frag = SubStrAfter(link, "#");
                    if (TryParseConfig(text)) {
                        if (name.isEmpty() && !frag.isEmpty()) {
                            name = QUrl::fromPercentEncoding(frag.toUtf8());
                        }
                        return true;
                    }
                }
            }
        }
        auto url = QUrl(link);
        if (!url.isValid() || url.host().isEmpty()) return false;
        auto query = QUrlQuery(url.query());

        name = url.fragment(QUrl::FullyDecoded);
        serverAddress = url.host();
        serverPort = url.port() == -1 ? 51820 : url.port();
        privateKey = url.userName(QUrl::FullyDecoded);
        if (privateKey.isEmpty()) privateKey = QueryFirst(query, {"privatekey", "privateKey", "private-key", "private_key"});
        peerPublicKey = QueryFirst(query, {"publickey", "publicKey", "peerPublicKey", "peer-public-key", "peer_public_key", "public_key"});
        presharedKey = QueryFirst(query, {"presharedkey", "presharedKey", "pre-shared-key", "psk", "pre_shared_key", "preshared_key"});
        addresses = QueryFirst(query, {"address", "addresses", "ip", "localaddress", "local_address"});
        addresses.replace("-", ", "); // Throne dash-separated local_address
        dns = QueryFirst(query, {"dns", "dnsServers"});
        auto allowed = QueryFirst(query, {"allowedips", "allowedIPs", "allowed-ips"});
        if (!allowed.isEmpty()) allowedIPs = allowed;
        mtu = QueryFirst(query, {"mtu"}).toInt();
        persistentKeepalive = QueryFirst(query, {"persistentkeepalive", "persistentKeepalive", "keepalive", "keepAlive", "persistent_keepalive_interval", "persistent-keepalive"}).toInt();
        reserved = QueryFirst(query, {"reserved"});
        if (QueryFirst(query, {"enable_amnezia", "enableAmnezia"}).toLower() == "true") amnezia = true;
        if (QueryFirst(query, {"obfs"}).toLower() == "amneziawg") amnezia = true;
        // AmneziaWG params (any of them present -> amnezia profile)
        auto awgInt = [&](const char *k, int &dst) {
            auto v = query.queryItemValue(k, QUrl::FullyDecoded);
            if (!v.isEmpty()) { dst = v.toInt(); amnezia = true; }
        };
        auto awgStr = [&](const char *k, QString &dst) {
            auto v = query.queryItemValue(k, QUrl::FullyDecoded);
            if (!v.isEmpty()) { dst = v; amnezia = true; }
        };
        awgInt("jc", jc); awgInt("jmin", jmin); awgInt("jmax", jmax);
        awgInt("s1", s1); awgInt("s2", s2); awgInt("s3", s3); awgInt("s4", s4);
        awgStr("h1", h1); awgStr("h2", h2); awgStr("h3", h3); awgStr("h4", h4);
        awgStr("i1", i1); awgStr("i2", i2); awgStr("i3", i3); awgStr("i4", i4); awgStr("i5", i5);
        awgStr("header_protection_key", headerProtectionKey);
        awgStr("headerProtectionKey", headerProtectionKey);
        awgStr("content_padding_addition", contentPaddingAddition);
        awgStr("contentPaddingAddition", contentPaddingAddition);
        awgStr("rekey_after_time", rekeyAfterTime);
        awgStr("rekey_timeout", rekeyTimeout);
        awgStr("reject_after_time", rejectAfterTime);
        awgStr("keepalive_timeout", keepaliveTimeout);
        awgStr("max_handshake_attempts", maxHandshakeAttempts);
        if (QueryFirst(query, {"random_trailers", "randomTrailers"}) == "1") { randomTrailers = true; amnezia = true; }
        if (QueryFirst(query, {"disable_cookies", "disableCookies"}) == "1") { disableCookies = true; amnezia = true; }
        // Shadowrocket: obfsParam=<urlenc JSON {jc,jmin,...,h1}>
        auto obfsParam = QueryFirst(query, {"obfsParam", "obfs-param"});
        if (!obfsParam.isEmpty()) {
            auto obj = QString2QJsonObject(obfsParam);
            auto getS = [&](const char *k) { return obj[k].toVariant().toString(); };
            if (!getS("jc").isEmpty()) jc = getS("jc").toInt();
            if (!getS("jmin").isEmpty()) jmin = getS("jmin").toInt();
            if (!getS("jmax").isEmpty()) jmax = getS("jmax").toInt();
            if (!getS("s1").isEmpty()) s1 = getS("s1").toInt();
            if (!getS("s2").isEmpty()) s2 = getS("s2").toInt();
            if (!getS("s3").isEmpty()) s3 = getS("s3").toInt();
            if (!getS("s4").isEmpty()) s4 = getS("s4").toInt();
            h1 = getS("h1"); h2 = getS("h2"); h3 = getS("h3"); h4 = getS("h4");
            i1 = getS("i1"); i2 = getS("i2"); i3 = getS("i3"); i4 = getS("i4"); i5 = getS("i5");
            amnezia = true;
        }

        return !privateKey.isEmpty() && !peerPublicKey.isEmpty();
    }

    // ===== DNSTT =====

    void DnsttBean::SyncServerFromResolver() {
        auto r = resolver.trimmed();
        if (resolverType == "doh" || r.startsWith("https://") || r.startsWith("http://")) {
            resolverType = "doh";
            auto url = QUrl(r);
            if (!url.host().isEmpty()) {
                serverAddress = url.host();
                serverPort = url.port() == -1 ? 443 : url.port();
            }
            return;
        }
        if (r.isEmpty()) return;
        r = r.split(",").first().trimmed(); // single resolver only upstream
        int port = resolverType == "dot" ? 853 : 53;
        QString host;
        SplitHostPort(r, host, port);
        if (!host.isEmpty()) {
            serverAddress = host;
            serverPort = port;
        }
    }

    bool DnsttBean::TryParseJson(const QJsonObject &obj) {
        auto get = [&](std::initializer_list<const char *> keys) {
            for (auto k: keys) {
                if (obj.contains(k) && !obj[k].toString().isEmpty()) return obj[k].toString();
            }
            return QString();
        };
        name = get({"name", "remarks", "ps"});
        domain = get({"domain", "server", "host"});
        pubkey = get({"pubkey", "pubKey", "publicKey", "public_key", "key"});
        resolver = get({"resolver", "dns", "doh", "dot"});
        socksUsername = get({"socksUsername", "socks-user"});
        socksPassword = get({"socksPassword", "socks-pass"});
        if (resolver.isEmpty()) resolver = "8.8.8.8:53";
        resolverType = get({"resolverType", "resolver_type", "transport", "type"});
        if (resolverType == "dnstt" || resolverType.isEmpty()) {
            resolverType = resolver.startsWith("http") ? "doh" : "udp";
        }
        if (obj.contains("insecure")) {
            allowInsecure = ParseInsecureDefaultTrue(obj["insecure"].toVariant().toString());
        } else if (obj.contains("allowInsecure")) {
            allowInsecure = ParseInsecureDefaultTrue(obj["allowInsecure"].toVariant().toString());
        }
        SyncServerFromResolver();
        return !domain.isEmpty() && !pubkey.isEmpty();
    }

    bool DnsttBean::TryParseLink(const QString &link) {
        // dnstt://t.example.com?pubkey=<hex>&resolver=1.1.1.1:53&type=udp#name
        // dnstt://<pubkey>@t.example.com?resolver=https://dns.google/dns-query&type=doh
        auto url = QUrl(link);
        if (!url.isValid() || url.host().isEmpty()) return false;
        auto query = QUrlQuery(url.query());
        name = url.fragment(QUrl::FullyDecoded);
        domain = url.host();
        pubkey = url.userName(QUrl::FullyDecoded);
        auto qPub = QueryFirst(query, {"pubkey", "pubKey", "publicKey", "key"});
        if (!qPub.isEmpty()) pubkey = qPub;
        resolver = QueryFirst(query, {"resolver", "dns", "doh", "dot", "server"});
        if (resolver.isEmpty()) resolver = "8.8.8.8:53";
        socksUsername = QueryFirst(query, {"socksUsername", "socks-user"});
        socksPassword = QueryFirst(query, {"socksPassword", "socks-pass"});
        resolverType = QueryFirst(query, {"type", "transport", "resolverType", "resolver_type"}).toLower();
        if (resolverType.isEmpty()) resolverType = resolver.startsWith("http") ? "doh" : "udp";
        allowInsecure = ParseInsecureDefaultTrue(
            FIRST_OR_SECOND(query.queryItemValue("insecure"), query.queryItemValue("allowInsecure")));
        SyncServerFromResolver();
        return !domain.isEmpty() && !pubkey.isEmpty();
    }

    // ===== Slipstream =====

    void SlipstreamBean::SyncServerFromResolver() {
        auto r = resolver.trimmed().split(",").first().trimmed();
        if (r.isEmpty()) return;
        int port = 53;
        QString host;
        SplitHostPort(r, host, port);
        if (!host.isEmpty()) {
            serverAddress = host;
            serverPort = port;
        }
    }

    bool SlipstreamBean::TryParseJson(const QJsonObject &obj) {
        auto get = [&](std::initializer_list<const char *> keys) {
            for (auto k: keys) {
                if (obj.contains(k) && !obj[k].toString().isEmpty()) return obj[k].toString();
            }
            return QString();
        };
        name = get({"name", "remarks", "ps"});
        domain = get({"domain", "server", "host"});
        resolver = get({"resolver", "dns"});
        congestionControl = get({"congestionControl", "congestion-control", "cc"});
        certPin = get({"cert", "certPin", "pin"});
        socksUsername = get({"socksUsername", "socks-user"});
        socksPassword = get({"socksPassword", "socks-pass"});
        if (resolver.isEmpty()) resolver = "8.8.8.8:53";
        if (obj.contains("insecure")) {
            allowInsecure = ParseInsecureDefaultTrue(obj["insecure"].toVariant().toString());
        }
        SyncServerFromResolver();
        return !domain.isEmpty();
    }

    bool SlipstreamBean::TryParseLink(const QString &link) {
        // slipstream://t.example.com?resolver=1.1.1.1:53&cc=bbr#name
        auto url = QUrl(link);
        if (!url.isValid() || url.host().isEmpty()) return false;
        auto query = QUrlQuery(url.query());
        name = url.fragment(QUrl::FullyDecoded);
        domain = url.host();
        socksUsername = url.userName(QUrl::FullyDecoded);
        socksPassword = url.password(QUrl::FullyDecoded);
        resolver = QueryFirst(query, {"resolver", "dns", "server"});
        if (resolver.isEmpty()) resolver = "8.8.8.8:53";
        congestionControl = QueryFirst(query, {"cc", "congestionControl", "congestion-control"});
        certPin = QueryFirst(query, {"cert", "certPin", "pin"});
        authoritative = QueryFirst(query, {"authoritative", "auth"}).toLower() == "1" ||
                        QueryFirst(query, {"authoritative", "auth"}).toLower() == "true";
        keepAliveMs = QueryFirst(query, {"keepAlive", "keep-alive", "keepAliveMs"}).toInt();
        allowInsecure = ParseInsecureDefaultTrue(
            FIRST_OR_SECOND(query.queryItemValue("insecure"), query.queryItemValue("allowInsecure")));
        SyncServerFromResolver();
        return !domain.isEmpty();
    }

    // ===== OpenVPN =====

    bool OpenVpnBean::TryParseConfig(const QString &text) {
        auto t = text.trimmed();
        if (t.isEmpty()) return false;
        bool sawRemote = false, sawDev = false, sawClient = false, sawCa = false;
        QString authBlock;
        bool inAuth = false;
        for (auto rawLine: t.split("\n")) {
            auto line = rawLine.trimmed();
            auto lower = line.toLower();
            if (inAuth) {
                if (lower.startsWith("</auth-user-pass>")) {
                    inAuth = false;
                } else if (!line.isEmpty()) {
                    authBlock += line + "\n";
                }
                continue;
            }
            if (lower.startsWith("<auth-user-pass>")) { inAuth = true; continue; }
            if (lower.startsWith("<ca>") || lower.startsWith("ca ")) sawCa = true;
            if (lower.startsWith("#") || lower.startsWith(";")) continue;
            auto parts = line.split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);
            if (parts.isEmpty()) continue;
            auto kw = parts[0].toLower();
            if (kw == "remote" && parts.length() >= 2 && !sawRemote) {
                sawRemote = true;
                serverAddress = parts[1];
                serverPort = parts.length() >= 3 ? parts[2].toInt() : 1194;
                if (serverPort <= 0) serverPort = 1194;
                if (parts.length() >= 4) proto = parts[3].toLower().startsWith("tcp") ? "tcp" : "udp";
            } else if (kw == "proto" && parts.length() >= 2) {
                proto = parts[1].toLower().startsWith("tcp") ? "tcp" : "udp";
            } else if (kw == "dev") {
                sawDev = true;
            } else if (kw == "client" || kw == "tls-client" || kw == "pull") {
                sawClient = true;
            }
        }
        if (!sawRemote || !(sawDev || sawClient || sawCa)) return false;
        configText = t + "\n";
        auto authLines = authBlock.trimmed().split("\n");
        if (authLines.length() >= 1 && username.isEmpty()) username = authLines[0].trimmed();
        if (authLines.length() >= 2 && password.isEmpty()) password = authLines[1].trimmed();
        if (name.isEmpty()) name = serverAddress;
        return true;
    }

    bool OpenVpnBean::TryParseLink(const QString &link) {
        // openvpn://<base64url of .ovpn text>#name
        // openvpn://host:1194?config=<base64>&username=..&password=..&insecure=1#name
        auto rest = SubStrAfter(link, "://");
        auto frag = link.contains("#") ? QUrl::fromPercentEncoding(SubStrAfter(link, "#").toUtf8()) : QString();
        auto url = QUrl(link);
        auto query = QUrlQuery(url.query());
        auto cfgB64 = QueryFirst(query, {"config", "ovpn", "data"});
        if (cfgB64.isEmpty()) {
            // whole authority+path may be the base64 blob
            auto blob = SubStrBefore(SubStrBefore(rest, "#"), "?");
            if (!blob.contains(".") || blob.length() > 100) cfgB64 = blob;
        }
        if (!cfgB64.isEmpty()) {
            auto decoded = DecodeB64IfValid(cfgB64, QByteArray::Base64Option::Base64UrlEncoding);
            if (decoded.isEmpty()) decoded = DecodeB64IfValid(cfgB64);
            if (!decoded.isEmpty() && TryParseConfig(decoded)) {
                if (!frag.isEmpty()) name = frag;
                username = FIRST_OR_SECOND(QueryFirst(query, {"username", "user"}), username);
                password = FIRST_OR_SECOND(QueryFirst(query, {"password", "pass"}), password);
                allowInsecure = ParseInsecureDefaultTrue(
                    FIRST_OR_SECOND(query.queryItemValue("insecure"), query.queryItemValue("allowInsecure")));
                return true;
            }
        }
        return false;
    }

} // namespace NekoRay::fmt
