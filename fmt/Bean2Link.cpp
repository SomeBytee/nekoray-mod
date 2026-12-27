#include "db/ProxyEntity.hpp"
#include "fmt/includes.h"

#include <QUrlQuery>

namespace NekoRay::fmt {
    QString SocksHttpBean::ToShareLink() {
        QUrl url;
        if (socks_http_type == type_HTTP) { // http
            if (stream->security == "tls") {
                url.setScheme("https");
            } else {
                url.setScheme("http");
            }
        } else {
            url.setScheme(QString("socks%1").arg(socks_http_type));
        }
        if (!name.isEmpty()) url.setFragment(name);
        if (!username.isEmpty()) url.setUserName(username);
        if (!password.isEmpty()) url.setPassword(password);
        url.setHost(serverAddress);
        url.setPort(serverPort);
        return url.toString(QUrl::FullyEncoded);
    }

    QString TrojanVLESSBean::ToShareLink() {
        QUrl url;
        QUrlQuery query;
        url.setScheme(proxy_type == proxy_VLESS ? "vless" : "trojan");
        url.setUserName(password);
        url.setHost(serverAddress);
        url.setPort(serverPort);
        if (!name.isEmpty()) url.setFragment(name);

        //  security
        auto security = stream->security;
        if (security == "tls" && !stream->reality_pbk.trimmed().isEmpty()) security = "reality";
        query.addQueryItem("security", security);

        if (!stream->sni.isEmpty()) query.addQueryItem("sni", stream->sni);
        // Reality has no allowInsecure; exporting 1 misleads other clients.
        if (security != "reality")
            query.addQueryItem("allowInsecure", stream->allow_insecure ? "1" : "0");
        if (!stream->alpn.isEmpty()) query.addQueryItem("alpn", stream->alpn);
        if (!stream->utlsFingerprint.isEmpty()) {
            query.addQueryItem("fp", stream->utlsFingerprint);
        }
        if (!stream->packet_encoding.isEmpty()) query.addQueryItem("packetEncoding", stream->packet_encoding);
        if (proxy_type == proxy_VLESS && !stream->encryption.isEmpty()) {
            query.addQueryItem("encryption", stream->encryption);
        }
        if (!stream->pinned_peer_cert_sha256.isEmpty()) query.addQueryItem("pcs", stream->pinned_peer_cert_sha256);
        if (!stream->verify_peer_cert_by_name.isEmpty()) query.addQueryItem("vcn", stream->verify_peer_cert_by_name);
        if (!stream->ech_config_list.isEmpty()) query.addQueryItem("ech", stream->ech_config_list);

        if (security == "reality") {
            query.addQueryItem("pbk", stream->reality_pbk);
            query.addQueryItem("sid", stream->reality_sid);
            if (!stream->reality_spx.isEmpty()) query.addQueryItem("spx", stream->reality_spx);
        }

        // type
        query.addQueryItem("type", stream->network);

        if (stream->network == "xhttp" || stream->network == "httpupgrade") {
            if (!stream->path.isEmpty()) query.addQueryItem("path", stream->path);
            if (!stream->host.isEmpty()) query.addQueryItem("host", stream->host);
            if (stream->network == "xhttp") {
                if (!stream->xhttp_mode.isEmpty()) query.addQueryItem("mode", stream->xhttp_mode);
                if (!stream->xhttp_extra.trimmed().isEmpty()) query.addQueryItem("extra", stream->xhttp_extra.trimmed());
            }
        } else if (stream->network == "kcp") {
            if (!stream->header_type.isEmpty()) query.addQueryItem("headerType", stream->header_type);
            if (!stream->path.isEmpty()) query.addQueryItem("seed", stream->path);
        } else if (stream->network == "ws" || stream->network == "http") {
            if (!stream->path.isEmpty()) query.addQueryItem("path", stream->path);
            if (!stream->host.isEmpty()) query.addQueryItem("host", stream->host);
        } else if (stream->network == "grpc") {
            if (!stream->path.isEmpty()) query.addQueryItem("serviceName", stream->path);
            if (!stream->host.isEmpty()) query.addQueryItem("authority", stream->host);
            if (stream->xhttp_mode == "multi") query.addQueryItem("mode", "multi");
        } else if (stream->network == "tcp") {
            if (stream->header_type == "http") {
                query.addQueryItem("headerType", "http");
                query.addQueryItem("host", stream->host);
                if (!stream->path.isEmpty()) query.addQueryItem("path", stream->path);
            }
        }

        // protocol
        if (proxy_type == proxy_VLESS) {
            if (!flow.isEmpty()) {
                query.addQueryItem("flow", flow);
            }
        }

        url.setQuery(query);
        return url.toString(QUrl::FullyEncoded);
    }

    QString ShadowSocksBean::ToShareLink() {
        QUrl url;
        url.setScheme("ss");
        auto username = method + ":" + password;
        url.setUserName(username.toUtf8().toBase64(QByteArray::Base64Option::Base64UrlEncoding));
        url.setHost(serverAddress);
        url.setPort(serverPort);
        if (!name.isEmpty()) url.setFragment(name);
        QUrlQuery q;
        if (!plugin.isEmpty()) q.addQueryItem("plugin", plugin);
        if (!q.isEmpty()) url.setQuery(q);
        return url.toString(QUrl::FullyEncoded);
    }

    QString VMessBean::ToShareLink() {
        QJsonObject N{
            {"v", "2"},
            {"ps", name},
            {"add", serverAddress},
            {"port", Int2String(serverPort)},
            {"id", uuid},
            {"aid", Int2String(aid)},
            {"net", stream->network},
            {"host", stream->host},
            {"path", stream->path},
            {"type", stream->header_type},
            {"scy", security},
            {"tls", stream->security == "tls" ? (!stream->reality_pbk.isEmpty() ? "reality" : "tls") : ""},
            {"sni", stream->sni},
            {"alpn", stream->alpn},
            {"fp", stream->utlsFingerprint},
            {"pbk", stream->reality_pbk},
            {"sid", stream->reality_sid},
            {"spx", stream->reality_spx},
            {"mode", stream->xhttp_mode},
            {"extra", stream->xhttp_extra},
            {"insecure", (stream->IsReality() || !stream->allow_insecure) ? "0" : "1"},
        };
        return "vmess://" + QJsonObject2QString(N, true).toUtf8().toBase64();
    }

    QString NaiveBean::ToShareLink() {
        QUrl url;
        url.setScheme("naive+" + protocol);
        url.setUserName(username);
        url.setPassword(password);
        url.setHost(serverAddress);
        url.setPort(serverPort);
        QUrlQuery q;
        q.addQueryItem("insecure", allowInsecure ? "1" : "0");
        url.setQuery(q);
        if (!name.isEmpty()) url.setFragment(name);
        return url.toString(QUrl::FullyEncoded);
    }

    QString HysteriaBean::ToShareLink() {
        QUrl url;
        url.setScheme("hysteria");
        url.setHost(serverAddress);
        url.setPort(serverPort);
        QUrlQuery q;
        q.addQueryItem("upmbps", Int2String(uploadMbps));
        q.addQueryItem("downmbps", Int2String(downloadMbps));
        if (!obfsPassword.isEmpty()) {
            q.addQueryItem("obfs", "xplus");
            q.addQueryItem("obfsParam", obfsPassword);
        }
        if (authPayloadType == hysteria_auth_string) q.addQueryItem("auth", authPayload);
        if (protocol == hysteria_protocol_facktcp) q.addQueryItem("protocol", "faketcp");
        if (protocol == hysteria_protocol_wechat_video) q.addQueryItem("protocol", "wechat-video");
        if (!hopPort.trimmed().isEmpty()) q.addQueryItem("mport", hopPort);
        q.addQueryItem("insecure", allowInsecure ? "1" : "0");
        if (!sni.isEmpty()) q.addQueryItem("peer", sni);
        if (!alpn.isEmpty()) q.addQueryItem("alpn", alpn);
        if (connectionReceiveWindow > 0) q.addQueryItem("recv_window", Int2String(connectionReceiveWindow));
        if (streamReceiveWindow > 0) q.addQueryItem("recv_window_conn", Int2String(streamReceiveWindow));
        if (!q.isEmpty()) url.setQuery(q);
        if (!name.isEmpty()) url.setFragment(name);
        return url.toString(QUrl::FullyEncoded);
    }


    QString Hysteria2Bean::ToShareLink() {
        QUrl url;
        url.setScheme("hy2");
        if (!auth.isEmpty()) {
            // "user:password" auth keeps its colon, plain password is the username
            if (auth.contains(":")) {
                url.setUserName(SubStrBefore(auth, ":"));
                url.setPassword(SubStrAfter(auth, ":"));
            } else {
                url.setUserName(auth);
            }
        }
        url.setHost(serverAddress);
        QUrlQuery q;
        if (!sni.isEmpty()) q.addQueryItem("sni", sni);
        q.addQueryItem("insecure", allowInsecure ? "1" : "0");
        if (!obfsType.isEmpty() && !obfsPassword.isEmpty()) {
            q.addQueryItem("obfs", obfsType);
            q.addQueryItem("obfs-password", obfsPassword);
        }
        if (!pinSHA256.isEmpty()) q.addQueryItem("pinSHA256", pinSHA256);
        if (uploadMbps > 0) q.addQueryItem("upmbps", Int2String(uploadMbps));
        if (downloadMbps > 0) q.addQueryItem("downmbps", Int2String(downloadMbps));
        if (!q.isEmpty()) url.setQuery(q);
        if (!name.isEmpty()) url.setFragment(name);

        auto link = url.toString(QUrl::FullyEncoded);
        // port (or hopping range) goes after the host; QUrl cannot hold a range
        auto authorityEnd = link.indexOf("/", link.indexOf("://") + 3);
        auto queryStart = link.indexOf("?");
        auto insertAt = authorityEnd == -1 ? (queryStart == -1 ? link.length() : queryStart) : authorityEnd;
        auto portPart = hopPort.trimmed().isEmpty() ? Int2String(serverPort) : hopPort.trimmed();
        link.insert(insertAt, ":" + portPart);
        return link;
    }

    QString SSHBean::ToShareLink() {
        QUrl url;
        url.setScheme("ssh");
        if (!username.isEmpty()) url.setUserName(username);
        if (!password.isEmpty()) url.setPassword(password);
        url.setHost(serverAddress);
        url.setPort(serverPort);
        QUrlQuery q;
        // only export a key path, never PEM text, in a share link
        if (!privateKey.trimmed().isEmpty() && !privateKey.contains("PRIVATE KEY")) {
            q.addQueryItem("privateKey", privateKey.trimmed());
        }
        if (!hostKeyFingerprint.isEmpty()) q.addQueryItem("hostKey", hostKeyFingerprint);
        q.addQueryItem("insecure", insecureIgnoreHostKey ? "1" : "0");
        for (const auto &line: SplitLinesSkipSharp(localForwards)) {
            q.addQueryItem("forward", line.trimmed());
        }
        if (!q.isEmpty()) url.setQuery(q);
        if (!name.isEmpty()) url.setFragment(name);
        return url.toString(QUrl::FullyEncoded);
    }


    QString WireGuardBean::ToShareLink() {
        QUrl url;
        url.setScheme(amnezia ? "amneziawg" : "wireguard");
        url.setUserName(privateKey);
        url.setHost(serverAddress);
        url.setPort(serverPort);
        QUrlQuery q;
        q.addQueryItem("publickey", peerPublicKey);
        if (!presharedKey.isEmpty()) q.addQueryItem("presharedkey", presharedKey);
        if (!addresses.isEmpty()) q.addQueryItem("address", addresses);
        if (!dns.isEmpty()) q.addQueryItem("dns", dns);
        if (!allowedIPs.isEmpty()) q.addQueryItem("allowedips", allowedIPs);
        if (mtu > 0) q.addQueryItem("mtu", Int2String(mtu));
        if (persistentKeepalive > 0) q.addQueryItem("persistentkeepalive", Int2String(persistentKeepalive));
        if (!reserved.isEmpty()) q.addQueryItem("reserved", reserved);
        if (amnezia) {
            if (jc > 0) q.addQueryItem("jc", Int2String(jc));
            if (jmin > 0) q.addQueryItem("jmin", Int2String(jmin));
            if (jmax > 0) q.addQueryItem("jmax", Int2String(jmax));
            if (s1 > 0) q.addQueryItem("s1", Int2String(s1));
            if (s2 > 0) q.addQueryItem("s2", Int2String(s2));
            if (s3 > 0) q.addQueryItem("s3", Int2String(s3));
            if (s4 > 0) q.addQueryItem("s4", Int2String(s4));
            if (!h1.isEmpty()) q.addQueryItem("h1", h1);
            if (!h2.isEmpty()) q.addQueryItem("h2", h2);
            if (!h3.isEmpty()) q.addQueryItem("h3", h3);
            if (!h4.isEmpty()) q.addQueryItem("h4", h4);
            if (!i1.isEmpty()) q.addQueryItem("i1", i1);
            if (!i2.isEmpty()) q.addQueryItem("i2", i2);
            if (!i3.isEmpty()) q.addQueryItem("i3", i3);
            if (!i4.isEmpty()) q.addQueryItem("i4", i4);
            if (!i5.isEmpty()) q.addQueryItem("i5", i5);
        }
        url.setQuery(q);
        if (!name.isEmpty()) url.setFragment(name);
        return url.toString(QUrl::FullyEncoded);
    }

    QString DnsttBean::ToShareLink() {
        QUrl url;
        url.setScheme("dnstt");
        url.setHost(domain);
        QUrlQuery q;
        q.addQueryItem("pubkey", pubkey);
        if (!resolver.isEmpty()) q.addQueryItem("resolver", resolver);
        q.addQueryItem("type", resolverType);
        q.addQueryItem("insecure", allowInsecure ? "1" : "0");
        url.setQuery(q);
        if (!name.isEmpty()) url.setFragment(name);
        return url.toString(QUrl::FullyEncoded);
    }

    QString SlipstreamBean::ToShareLink() {
        QUrl url;
        url.setScheme("slipstream");
        url.setHost(domain);
        QUrlQuery q;
        if (!resolver.isEmpty()) q.addQueryItem("resolver", resolver);
        if (!congestionControl.isEmpty()) q.addQueryItem("cc", congestionControl);
        q.addQueryItem("insecure", allowInsecure ? "1" : "0");
        url.setQuery(q);
        if (!name.isEmpty()) url.setFragment(name);
        return url.toString(QUrl::FullyEncoded);
    }

    QString OpenVpnBean::ToShareLink() {
        // openvpn://<base64url .ovpn>#name (credentials stay out of the link
        // unless they are already inside the config text)
        auto b64 = QString(configText.toUtf8().toBase64(QByteArray::Base64Option::Base64UrlEncoding));
        auto link = "openvpn://" + b64;
        if (!name.isEmpty()) link += "#" + QString(QUrl::toPercentEncoding(name));
        return link;
    }

} // namespace NekoRay::fmt
