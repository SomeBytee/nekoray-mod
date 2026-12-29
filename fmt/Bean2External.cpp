#include "db/ProxyEntity.hpp"
#include "fmt/includes.h"

#include <QFile>
#include <QDir>
#include <QFileInfo>
#include <QUrl>
#include <QApplication>
#include <QRegularExpression>

#define WriteTempFile(fn, data)                                   \
    QDir dir;                                                     \
    if (!dir.exists("temp")) dir.mkdir("temp");                   \
    QFile f(QString("temp/") + fn);                               \
    bool ok = f.open(QIODevice::WriteOnly | QIODevice::Truncate); \
    if (ok) {                                                     \
        f.write(data);                                            \
    } else {                                                      \
        result.error = f.errorString();                           \
    }                                                             \
    f.close();                                                    \
    auto TempFile = QFileInfo(f).absoluteFilePath();

namespace NekoRay::fmt {
    // -1: Cannot use this config
    // 0: Internal
    // 1: Mapping External
    // 2: Direct External

    int NaiveBean::NeedExternal(bool isFirstProfile) {
        if (isFirstProfile) {
            if (dataStore->spmode_vpn) {
                return 1;
            }
            return 2;
        }
        return 1;
    }

    int HysteriaBean::NeedExternal(bool isFirstProfile) {
        auto hysteriaCore = [=] {
            if (isFirstProfile) {
                if (dataStore->spmode_vpn && protocol != hysteria_protocol_facktcp && hopPort.trimmed().isEmpty()) {
                    return 1;
                }
                return 2;
            } else {
                if (protocol == hysteria_protocol_facktcp || !hopPort.trimmed().isEmpty()) {
                    return -1;
                }
            }
            return 1;
        };

        if (IS_NEKO_BOX) {
            if (protocol == hysteria_protocol_udp && hopPort.trimmed().isEmpty()) {
                // sing-box support
                return 0;
            } else {
                // hysteria core support
                return hysteriaCore();
            }
        } else {
            return hysteriaCore();
        }
    }

    int CustomBean::NeedExternal(bool isFirstProfile) {
        if (core == "internal" || core == "internal-full") return 0;
        return 1;
    }

    ExternalBuildResult NaiveBean::BuildExternal(int mapping_port, int socks_port, int external_stat) {
        ExternalBuildResult result{dataStore->extraCore->Get("naive")};

        auto is_direct = external_stat == 2;
        auto domain_address = sni.isEmpty() ? serverAddress : sni;
        auto connect_address = is_direct ? serverAddress : "127.0.0.1";
        auto connect_port = is_direct ? serverPort : mapping_port;
        domain_address = WrapIPV6Host(domain_address);
        connect_address = WrapIPV6Host(connect_address);

        auto proxy_url = QUrl();
        proxy_url.setScheme(protocol);
        proxy_url.setUserName(username);
        proxy_url.setPassword(password);
        proxy_url.setPort(connect_port);
        proxy_url.setHost(domain_address);

        result.arguments += "--log";
        result.arguments += "--listen=socks://127.0.0.1:" + Int2String(socks_port);
        result.arguments += "--proxy=" + proxy_url.toString(QUrl::FullyEncoded);
        if (domain_address != connect_address)
            result.arguments += "--host-resolver-rules=MAP " + domain_address + " " + connect_address;
        if (insecure_concurrency > 0) result.arguments += "--insecure-concurrency=" + Int2String(insecure_concurrency);
        if (allowInsecure || dataStore->skip_cert) result.arguments += "--ignore-certificate-errors";
        if (!extra_headers.trimmed().isEmpty()) result.arguments += "--extra-headers=" + extra_headers;
        if (!certificate.trimmed().isEmpty()) {
            WriteTempFile("naive_" + GetRandomString(10) + ".crt", certificate.toUtf8());
            result.env += "SSL_CERT_FILE=" + TempFile;
        }

        auto config_export = QStringList{result.program};
        config_export += result.arguments;
        result.config_export = QStringList2Command(config_export);

        return result;
    }

    ExternalBuildResult HysteriaBean::BuildExternal(int mapping_port, int socks_port, int external_stat) {
        ExternalBuildResult result{dataStore->extraCore->Get("hysteria")};

        QJsonObject config;

        // determine server format
        auto is_direct = external_stat == 2;
        auto sniGen = sni;
        if (sni.isEmpty() && !IsIpAddress(serverAddress)) sniGen = serverAddress;

        auto server = serverAddress;
        if (!hopPort.trimmed().isEmpty()) {
            server = WrapIPV6Host(server) + ":" + hopPort;
        } else {
            server = WrapIPV6Host(server) + ":" + Int2String(serverPort);
        }
        config["server"] = is_direct ? server : "127.0.0.1:" + Int2String(mapping_port);

        // listen
        config["socks5"] = QJsonObject{
            {"listen", "127.0.0.1:" + Int2String(socks_port)},
        };

        // misc

        config["retry"] = 5;
        config["fast_open"] = true;
        config["lazy_start"] = true;
        config["obfs"] = obfsPassword;
        config["up_mbps"] = uploadMbps;
        config["down_mbps"] = downloadMbps;

        if (authPayloadType == hysteria_auth_base64) config["auth"] = authPayload;
        if (authPayloadType == hysteria_auth_string) config["auth_str"] = authPayload;

        if (protocol == hysteria_protocol_facktcp) config["protocol"] = "faketcp";
        if (protocol == hysteria_protocol_wechat_video) config["protocol"] = "wechat-video";

        if (!sniGen.isEmpty()) config["server_name"] = sniGen;
        if (!alpn.isEmpty()) config["alpn"] = alpn;

        if (!caText.trimmed().isEmpty()) {
            WriteTempFile("hysteria_" + GetRandomString(10) + ".crt", caText.toUtf8());
            config["ca"] = TempFile;
        }

        if (allowInsecure || dataStore->skip_cert) config["insecure"] = true;
        if (streamReceiveWindow > 0) config["recv_window_conn"] = streamReceiveWindow;
        if (connectionReceiveWindow > 0) config["recv_window"] = connectionReceiveWindow;
        if (disableMtuDiscovery) config["disable_mtu_discovery"] = true;
        config["hop_interval"] = hopInterval;

        //

        result.config_export = QJsonObject2QString(config, false);
        WriteTempFile("hysteria_" + GetRandomString(10) + ".json", result.config_export.toUtf8());
        result.arguments = QStringList{"--no-check", "-c", TempFile};

        return result;
    }


    // ===== Hysteria2 (external official hysteria v2 client) =====

    int Hysteria2Bean::NeedExternal(bool isFirstProfile) {
        if (!hopPort.trimmed().isEmpty()) {
            // port hopping needs a direct UDP connection to the whole range
            return isFirstProfile ? 2 : -1;
        }
        if (isFirstProfile) {
            // same as Hysteria v1: in VPN mode go through the mapping inbound
            // so the UDP traffic bypasses the TUN, otherwise connect directly
            return dataStore->spmode_vpn ? 1 : 2;
        }
        return 1;
    }

    ExternalBuildResult Hysteria2Bean::BuildExternal(int mapping_port, int socks_port, int external_stat) {
        ExternalBuildResult result{dataStore->extraCore->Get("hysteria2")};

        QJsonObject config;
        auto is_direct = external_stat == 2;

        auto server = WrapIPV6Host(serverAddress);
        if (!hopPort.trimmed().isEmpty()) {
            server += ":" + hopPort.trimmed();
        } else {
            server += ":" + Int2String(serverPort);
        }
        config["server"] = is_direct ? server : "127.0.0.1:" + Int2String(mapping_port);
        if (!auth.isEmpty()) config["auth"] = auth;

        // TLS
        QJsonObject tls;
        auto sniGen = sni;
        if (sniGen.isEmpty() && !IsIpAddress(serverAddress)) sniGen = serverAddress;
        if (!sniGen.isEmpty()) tls["sni"] = sniGen;
        if (allowInsecure || dataStore->skip_cert) tls["insecure"] = true;
        if (!pinSHA256.trimmed().isEmpty()) tls["pinSHA256"] = pinSHA256.trimmed();
        if (!caText.trimmed().isEmpty()) {
            WriteTempFile("hysteria2_" + GetRandomString(10) + ".crt", caText.toUtf8());
            tls["ca"] = TempFile;
        }
        if (!tls.isEmpty()) config["tls"] = tls;

        // obfs
        if (!obfsType.trimmed().isEmpty() && !obfsPassword.isEmpty()) {
            auto type = obfsType.trimmed().toLower();
            config["obfs"] = QJsonObject{
                {"type", type},
                {type, QJsonObject{{"password", obfsPassword}}},
            };
        }

        // bandwidth (0 = leave unset, BBR)
        QJsonObject bandwidth;
        if (uploadMbps > 0) bandwidth["up"] = Int2String(uploadMbps) + " mbps";
        if (downloadMbps > 0) bandwidth["down"] = Int2String(downloadMbps) + " mbps";
        if (!bandwidth.isEmpty()) config["bandwidth"] = bandwidth;

        if (!hopPort.trimmed().isEmpty() && hopInterval > 0) {
            config["transport"] = QJsonObject{
                {"type", "udp"},
                {"udp", QJsonObject{{"hopInterval", Int2String(hopInterval) + "s"}}},
            };
        }

        config["fastOpen"] = fastOpen;
        config["lazy"] = lazy;
        config["socks5"] = QJsonObject{
            {"listen", "127.0.0.1:" + Int2String(socks_port)},
        };

        result.config_export = QJsonObject2QString(config, false);
        WriteTempFile("hysteria2_" + GetRandomString(10) + ".json", result.config_export.toUtf8());
        result.arguments = QStringList{"client", "--disable-update-check", "-c", TempFile};

        return result;
    }

    // ===== SSH tunnel (external bundled sshcore) =====

    int SSHBean::NeedExternal(bool isFirstProfile) {
        Q_UNUSED(isFirstProfile)
        return 1; // always through mapping, so routing/TUN/chain keep working
    }

    ExternalBuildResult SSHBean::BuildExternal(int mapping_port, int socks_port, int external_stat) {
        ExternalBuildResult result{dataStore->extraCore->Get("ssh")};

        QJsonObject config;
        config["listen"] = "127.0.0.1:" + Int2String(socks_port);
        // mapping inbound forwards to the real SSH server (serverAddress:serverPort)
        config["server"] = external_stat == 2
                               ? WrapIPV6Host(serverAddress) + ":" + Int2String(serverPort)
                               : "127.0.0.1:" + Int2String(mapping_port);
        config["username"] = username;
        if (!password.isEmpty()) config["password"] = password;
        if (!privateKey.trimmed().isEmpty()) config["privateKey"] = privateKey;
        if (!privateKeyPassphrase.isEmpty()) config["privateKeyPassphrase"] = privateKeyPassphrase;
        if (!hostKeyFingerprint.trimmed().isEmpty()) config["hostKeyFingerprint"] = hostKeyFingerprint.trimmed();
        config["insecureIgnoreHostKey"] = insecureIgnoreHostKey || dataStore->skip_cert;

        // local forwards: "8080:example.com:80" or "127.0.0.1:8080:example.com:80"
        QJsonArray forwards;
        for (const auto &line: SplitLinesSkipSharp(localForwards)) {
            auto parts = line.trimmed().split(":");
            QString listen, target;
            if (parts.length() == 3) {
                listen = "127.0.0.1:" + parts[0];
                target = parts[1] + ":" + parts[2];
            } else if (parts.length() == 4) {
                listen = parts[0] + ":" + parts[1];
                target = parts[2] + ":" + parts[3];
            } else {
                result.error = "SSH local forward format error: " + line + " (use listenPort:targetHost:targetPort)";
                return result;
            }
            forwards += QJsonObject{{"listen", listen}, {"target", target}};
        }
        if (!forwards.isEmpty()) config["localForwards"] = forwards;

        result.config_export = QJsonObject2QString(config, false);
        WriteTempFile("ssh_" + GetRandomString(10) + ".json", result.config_export.toUtf8());
        result.arguments = QStringList{"-c", TempFile};

        return result;
    }

    // ===== XHTTP / VLESS encryption (external official Xray core) =====

    namespace {
        // Xray Reality/TLS fingerprint names are the short uTLS names.
        // Profiles imported under the V2Ray core may carry preset names
        // like chrome_100 / firefox_auto / randomizedalpn; map them to
        // the Xray name instead of handing Xray an unknown fingerprint.
        QString NormalizeXrayFingerprint(const QString &fp) {
            auto f = fp.trimmed().toLower();
            if (f.isEmpty()) return "chrome";
            if (f.startsWith("randomized")) return "randomized";
            if (f == "random") return "random";
            auto base = f.split('_').first();
            static const QStringList known = {"chrome", "firefox", "safari", "ios",
                                              "android", "edge", "360", "qq"};
            return known.contains(base) ? base : "chrome";
        }

        ExternalBuildResult BuildXrayExternal(AbstractBean *bean, const QString &protocol,
                                              const QString &idOrPassword, const QString &flow,
                                              int vmessAid, const QString &vmessSecurity,
                                              int mapping_port, int socks_port) {
            auto stream = GetStreamSettings(bean);
            // Xray >= 26.2 removed allowInsecure. Profiles that need it
            // (allow-insecure on, plain TLS, no cert pin) run on the bundled
            // legacy Xray v26.1.23, the newest build still supporting it,
            // so a self-signed server actually connects. Everything else
            // stays on the current Xray.
            bool useLegacyXray = stream->security == "tls" &&
                                 !stream->IsReality() &&
                                 (stream->allow_insecure || dataStore->skip_cert) &&
                                 stream->pinned_peer_cert_sha256.trimmed().isEmpty() &&
                                 stream->certificate.trimmed().isEmpty();
            ExternalBuildResult result{dataStore->extraCore->Get(useLegacyXray ? "xray-legacy" : "xray")};

            // outbound settings (address is the mapping inbound, which forwards
            // to the real server; SNI/Host/Reality below keep the real names)
            // flat settings format (Xray >= 26.12 removed vnext/servers wrappers);
            // legacy Xray still wants the vnext/servers wrappers
            QJsonObject settings;
            if (useLegacyXray) {
                if (protocol == "trojan") {
                    settings["servers"] = QJsonArray{QJsonObject{
                        {"address", "127.0.0.1"},
                        {"port", mapping_port},
                        {"password", idOrPassword},
                    }};
                } else {
                    QJsonObject user{{"id", idOrPassword.trimmed()}};
                    if (protocol == "vmess") {
                        user["alterId"] = vmessAid;
                        user["security"] = vmessSecurity.isEmpty() ? "auto" : vmessSecurity;
                    } else {
                        user["encryption"] = stream->encryption.isEmpty() ? "none" : stream->encryption;
                        if (!flow.isEmpty()) user["flow"] = flow;
                    }
                    settings["vnext"] = QJsonArray{QJsonObject{
                        {"address", "127.0.0.1"},
                        {"port", mapping_port},
                        {"users", QJsonArray{user}},
                    }};
                }
            } else {
                settings["address"] = "127.0.0.1";
                settings["port"] = mapping_port;
                if (protocol == "trojan") {
                    settings["password"] = idOrPassword;
                } else if (protocol == "vmess") {
                    settings["id"] = idOrPassword.trimmed();
                    settings["alterId"] = vmessAid;
                    settings["security"] = vmessSecurity.isEmpty() ? "auto" : vmessSecurity;
                } else { // vless
                    settings["id"] = idOrPassword.trimmed();
                    settings["encryption"] = stream->encryption.isEmpty() ? "none" : stream->encryption;
                    if (!flow.isEmpty()) settings["flow"] = flow;
                }
            }

            // stream settings
            QJsonObject streamSettings;
            streamSettings["network"] = stream->network.isEmpty() ? "tcp" : stream->network;
            if (stream->network == "xhttp") {
                QJsonObject xhttp;
                xhttp["path"] = stream->path.isEmpty() ? "/" : stream->path;
                if (!stream->host.isEmpty()) xhttp["host"] = stream->host;
                if (!stream->xhttp_mode.isEmpty()) xhttp["mode"] = stream->xhttp_mode;
                if (!stream->xhttp_extra.trimmed().isEmpty()) {
                    auto extra = QString2QJsonObject(stream->xhttp_extra.trimmed());
                    if (extra.isEmpty()) {
                        result.error = "XHTTP extra is not a valid JSON object";
                        return result;
                    }
                    xhttp["extra"] = extra;
                }
                streamSettings["xhttpSettings"] = xhttp;
            } else if (stream->network == "httpupgrade") {
                QJsonObject hu;
                if (!stream->path.isEmpty()) hu["path"] = stream->path;
                if (!stream->host.isEmpty()) hu["host"] = stream->host;
                streamSettings["httpupgradeSettings"] = hu;
            } else if (stream->network == "kcp") {
                QJsonObject kcp;
                if (!stream->header_type.isEmpty() && stream->header_type != "none")
                    kcp["header"] = QJsonObject{{"type", stream->header_type}};
                if (!stream->path.isEmpty()) kcp["seed"] = stream->path;
                streamSettings["kcpSettings"] = kcp;
            } else if (stream->network == "ws") {
                QJsonObject ws;
                if (!stream->path.isEmpty()) ws["path"] = stream->path;
                if (!stream->host.isEmpty()) ws["headers"] = QJsonObject{{"Host", stream->host}};
                if (stream->ws_early_data_length > 0) {
                    ws["maxEarlyData"] = stream->ws_early_data_length;
                    if (!stream->ws_early_data_name.isEmpty())
                        ws["earlyDataHeaderName"] = stream->ws_early_data_name;
                }
                streamSettings["wsSettings"] = ws;
            } else if (stream->network == "grpc") {
                QJsonObject grpc;
                if (!stream->path.isEmpty()) grpc["serviceName"] = stream->path;
                if (!stream->host.isEmpty()) grpc["authority"] = stream->host;
                if (stream->xhttp_mode == "multi") grpc["multiMode"] = true;
                streamSettings["grpcSettings"] = grpc;
            } else if (stream->network == "http") {
                QJsonObject http;
                if (!stream->path.isEmpty()) http["path"] = stream->path;
                if (!stream->host.isEmpty()) http["host"] = QList2QJsonArray(stream->host.split(","));
                streamSettings["httpSettings"] = http;
            } else if (stream->network == "tcp" && !stream->header_type.isEmpty() &&
                       stream->header_type != "none") {
                QJsonObject header{{"type", stream->header_type}};
                if (stream->header_type == "http") {
                    header["request"] = QJsonObject{
                        {"path", QList2QJsonArray(stream->path.split(","))},
                        {"headers", QJsonObject{{"Host", QList2QJsonArray(stream->host.split(","))}}},
                    };
                }
                streamSettings["tcpSettings"] = QJsonObject{{"header", header}};
            }

            if (stream->security == "tls" || stream->IsReality()) {
                auto serverName = stream->sni;
                if (serverName.isEmpty() && !IsIpAddress(bean->serverAddress)) serverName = bean->serverAddress;
                if (stream->IsReality()) {
                    // Reality has no allowInsecure: authentication is the
                    // pbk/sid handshake. allow_insecure / skip_cert (both
                    // default-on in this mod) must not leak into the config,
                    // and alpn is left to the uTLS fingerprint.
                    if (stream->reality_pbk.trimmed().isEmpty()) {
                        result.error = "Reality profile is missing its public key (pbk)";
                        return result;
                    }
                    streamSettings["security"] = "reality";
                    QJsonObject reality;
                    if (!serverName.isEmpty()) reality["serverName"] = serverName;
                    reality["fingerprint"] = NormalizeXrayFingerprint(stream->utlsFingerprint);
                    reality["publicKey"] = stream->reality_pbk.trimmed();
                    if (!stream->reality_sid.trimmed().isEmpty()) reality["shortId"] = stream->reality_sid.trimmed();
                    reality["spiderX"] = stream->reality_spx.isEmpty() ? "/" : stream->reality_spx;
                    streamSettings["realitySettings"] = reality;
                } else {
                    streamSettings["security"] = "tls";
                    QJsonObject tls;
                    if (!serverName.isEmpty()) tls["serverName"] = serverName;
                    if (useLegacyXray) tls["allowInsecure"] = true;
                    // On current Xray, cert pinning (pcs) / verify-by-name
                    // (vcn) replace allowInsecure.
                    if (!stream->pinned_peer_cert_sha256.trimmed().isEmpty()) {
                        tls["pinnedPeerCertSha256"] = stream->pinned_peer_cert_sha256.trimmed();
                    }
                    if (!stream->verify_peer_cert_by_name.trimmed().isEmpty()) {
                        tls["verifyPeerCertByName"] = stream->verify_peer_cert_by_name.trimmed();
                    }
                    if (!stream->ech_config_list.trimmed().isEmpty()) {
                        tls["echConfigList"] = stream->ech_config_list.trimmed();
                    }
                    if (!stream->alpn.trimmed().isEmpty()) tls["alpn"] = QList2QJsonArray(stream->alpn.split(","));
                    if (!stream->utlsFingerprint.isEmpty()) tls["fingerprint"] = stream->utlsFingerprint;
                    if (!stream->certificate.trimmed().isEmpty()) {
                        tls["disableSystemRoot"] = true;
                        tls["certificates"] = QJsonArray{QJsonObject{
                            {"usage", "verify"},
                            {"certificate", QList2QJsonArray(SplitLines(stream->certificate.trimmed()))},
                        }};
                    }
                    streamSettings["tlsSettings"] = tls;
                }
            }

            // mod53: destination hostnames handed to this
            // external core (sniffed SNI/Host from the private
            // Split core, or System Proxy) must re-resolve
            // through the tunnel, never adapter DNS -- with
            // no dns section Xray used the system resolver,
            // so a poisoned adapter answer for a CDN/avatar
            // domain (Twitch icons) was dialed as-is even
            // though the connection was routed. IP-literal
            // DoH dialed through the proxy outbound (mapping
            // inbound -> real server, pinned in Split) needs
            // no bootstrap lookup of its own.
            QJsonObject config{
                {"log", QJsonObject{{"loglevel", "warning"}}},
                {"dns", QJsonObject{
                            {"tag", "dns"},
                            {"servers", QJsonArray{QJsonObject{
                                            {"address", "https://8.8.8.8/dns-query"},
                                            {"queryStrategy", "UseIPv4"},
                                            {"fallbackStrategy", "disabled"},
                                        }}},
                            {"queryStrategy", "UseIPv4"},
                            {"fallbackStrategy", "disabled"},
                        }},
                {"routing", QJsonObject{
                                {"domainStrategy", "AsIs"},
                                {"rules", QJsonArray{QJsonObject{
                                              {"type", "field"},
                                              {"inboundTag", QJsonArray{"dns"}},
                                              {"outboundTag", "proxy"},
                                          }}},
                            }},
                {"inbounds", QJsonArray{QJsonObject{
                                 {"tag", "socks-in"},
                                 {"listen", "127.0.0.1"},
                                 {"port", socks_port},
                                 {"protocol", "socks"},
                                 {"settings", QJsonObject{{"auth", "noauth"}, {"udp", true}}},
                             }}},
                {"outbounds", QJsonArray{QJsonObject{
                                  {"tag", "proxy"},
                                  {"protocol", protocol},
                                  {"settings", settings},
                                  {"streamSettings", streamSettings},
                              }}},
            };

            result.config_export = QJsonObject2QString(config, false);
            WriteTempFile("xray_" + GetRandomString(10) + ".json", result.config_export.toUtf8());
            result.arguments = QStringList{"run", "-c", TempFile};
            // geoip.dat / geosite.dat live next to nekoray.exe
            result.env += "XRAY_LOCATION_ASSET=" + QApplication::applicationDirPath();

            return result;
        }
    } // namespace

    int TrojanVLESSBean::NeedExternal(bool isFirstProfile) {
        Q_UNUSED(isFirstProfile)
        return NeedXrayExternal() ? 1 : 0;
    }

    ExternalBuildResult TrojanVLESSBean::BuildExternal(int mapping_port, int socks_port, int external_stat) {
        Q_UNUSED(external_stat)
        return BuildXrayExternal(this, proxy_type == proxy_VLESS ? "vless" : "trojan",
                                 password, flow, 0, "", mapping_port, socks_port);
    }

    int VMessBean::NeedExternal(bool isFirstProfile) {
        Q_UNUSED(isFirstProfile)
        return NeedXrayExternal() ? 1 : 0;
    }

    ExternalBuildResult VMessBean::BuildExternal(int mapping_port, int socks_port, int external_stat) {
        Q_UNUSED(external_stat)
        return BuildXrayExternal(this, "vmess", uuid, "", aid, security, mapping_port, socks_port);
    }

    // ===== WireGuard / AmneziaWG (external bundled wgcore, userspace) =====

    int WireGuardBean::NeedExternal(bool isFirstProfile) {
        Q_UNUSED(isFirstProfile)
        return 1; // mapping: UDP endpoint traffic bypasses TUN / follows chain
    }

    ExternalBuildResult WireGuardBean::BuildExternal(int mapping_port, int socks_port, int external_stat) {
        ExternalBuildResult result{dataStore->extraCore->Get(amnezia ? "amneziawg" : "wireguard")};

        auto splitList = [](const QString &v) {
            QJsonArray arr;
            for (auto part: v.split(",")) {
                auto t = part.trimmed();
                if (!t.isEmpty()) arr += t;
            }
            return arr;
        };

        QJsonObject peer;
        peer["publicKey"] = peerPublicKey.trimmed();
        if (!presharedKey.trimmed().isEmpty()) peer["presharedKey"] = presharedKey.trimmed();
        peer["endpoint"] = external_stat == 2
                               ? WrapIPV6Host(serverAddress) + ":" + Int2String(serverPort)
                               : "127.0.0.1:" + Int2String(mapping_port);
        peer["allowedIPs"] = splitList(allowedIPs);
        // default keepalive 25: proxy profiles usually sit behind NAT
        peer["persistentKeepalive"] = Int2String(persistentKeepalive > 0 ? persistentKeepalive : 25);

        QJsonObject config;
        config["listen"] = "127.0.0.1:" + Int2String(socks_port);
        config["privateKey"] = privateKey.trimmed();
        config["address"] = splitList(addresses);
        config["dns"] = splitList(dns);
        if (mtu > 0) config["mtu"] = mtu;
        config["peers"] = QJsonArray{peer};
        if (!reserved.trimmed().isEmpty()) config["reserved"] = reserved.trimmed();
        if (amnezia) {
            QJsonObject awg;
            if (jc > 0) awg["jc"] = jc;
            if (jmin > 0) awg["jmin"] = jmin;
            if (jmax > 0) awg["jmax"] = jmax;
            if (s1 > 0) awg["s1"] = s1;
            if (s2 > 0) awg["s2"] = s2;
            if (s3 > 0) awg["s3"] = s3;
            if (s4 > 0) awg["s4"] = s4;
            if (!h1.trimmed().isEmpty()) awg["h1"] = h1.trimmed();
            if (!h2.trimmed().isEmpty()) awg["h2"] = h2.trimmed();
            if (!h3.trimmed().isEmpty()) awg["h3"] = h3.trimmed();
            if (!h4.trimmed().isEmpty()) awg["h4"] = h4.trimmed();
            if (!i1.trimmed().isEmpty()) awg["i1"] = i1.trimmed();
            if (!i2.trimmed().isEmpty()) awg["i2"] = i2.trimmed();
            if (!i3.trimmed().isEmpty()) awg["i3"] = i3.trimmed();
            if (!i4.trimmed().isEmpty()) awg["i4"] = i4.trimmed();
            if (!i5.trimmed().isEmpty()) awg["i5"] = i5.trimmed();
            if (!headerProtectionKey.trimmed().isEmpty()) awg["headerProtectionKey"] = headerProtectionKey.trimmed();
            if (!contentPaddingAddition.trimmed().isEmpty()) awg["contentPaddingAddition"] = contentPaddingAddition.trimmed();
            if (randomTrailers) awg["randomTrailers"] = true;
            if (disableCookies) awg["disableCookies"] = true;
            if (!rekeyAfterTime.trimmed().isEmpty()) awg["rekeyAfterTime"] = rekeyAfterTime.trimmed();
            if (!rekeyTimeout.trimmed().isEmpty()) awg["rekeyTimeout"] = rekeyTimeout.trimmed();
            if (!rejectAfterTime.trimmed().isEmpty()) awg["rejectAfterTime"] = rejectAfterTime.trimmed();
            if (!keepaliveTimeout.trimmed().isEmpty()) awg["keepaliveTimeout"] = keepaliveTimeout.trimmed();
            if (!maxHandshakeAttempts.trimmed().isEmpty()) awg["maxHandshakeAttempts"] = maxHandshakeAttempts.trimmed();
            config["awg"] = awg;
        }

        result.config_export = QJsonObject2QString(config, false);
        WriteTempFile("wg_" + GetRandomString(10) + ".json", result.config_export.toUtf8());
        result.arguments = QStringList{"-c", TempFile};
        return result;
    }


    // ===== DNSTT (external bundled dnstt-client) =====
    // dnstt-client is a plain TCP forwarder into the DNS tunnel; the
    // server side must forward to a SOCKS server (standard deployment),
    // so Nekoray's SOCKS outbound talks to the local listen port.

    int DnsttBean::NeedExternal(bool isFirstProfile) {
        // UDP resolver goes through the mapping inbound (TUN bypass/chain).
        // DoH/DoT need the real resolver host for TLS, so they connect
        // directly and only work as the main profile.
        if (resolverType == "doh" || resolverType == "dot") {
            return isFirstProfile ? 2 : -1;
        }
        return 1;
    }

    ExternalBuildResult DnsttBean::BuildExternal(int mapping_port, int socks_port, int external_stat) {
        ExternalBuildResult result{dataStore->extraCore->Get("dnstt")};
        if (domain.trimmed().isEmpty() || pubkey.trimmed().isEmpty()) {
            result.error = "DNSTT: domain and pubkey are required";
            return result;
        }
        QStringList args;
        if (resolverType == "doh") {
            args << "-doh" << resolver.trimmed();
        } else if (resolverType == "dot") {
            auto r = resolver.trimmed();
            if (!r.contains(":")) r += ":853";
            args << "-dot" << r;
        } else {
            args << "-udp" << (external_stat == 2
                                   ? WrapIPV6Host(serverAddress) + ":" + Int2String(serverPort)
                                   : "127.0.0.1:" + Int2String(mapping_port));
        }
        args << "-pubkey" << pubkey.trimmed();
        if (!extraArgs.trimmed().isEmpty()) {
            args += extraArgs.trimmed().split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);
        }
        args << domain.trimmed() << "127.0.0.1:" + Int2String(socks_port);
        result.arguments = args;
        auto config_export = QStringList{result.program};
        config_export += result.arguments;
        result.config_export = QStringList2Command(config_export);
        return result;
    }

    // ===== Slipstream (external bundled slipstream-client) =====

    int SlipstreamBean::NeedExternal(bool isFirstProfile) {
        Q_UNUSED(isFirstProfile)
        return 1; // UDP resolver through mapping inbound
    }

    ExternalBuildResult SlipstreamBean::BuildExternal(int mapping_port, int socks_port, int external_stat) {
        ExternalBuildResult result{dataStore->extraCore->Get("slipstream")};
        if (domain.trimmed().isEmpty()) {
            result.error = "Slipstream: domain is required";
            return result;
        }
        QStringList args;
        args << "--domain" << domain.trimmed();
        // first resolver goes through the mapping inbound; extra resolvers
        // would bypass routing/chain, so they are only used when direct
        auto resolvers = resolver.split(",");
        bool first = true;
        for (auto r: resolvers) {
            auto t = r.trimmed();
            if (t.isEmpty()) continue;
            if (!t.contains(":")) t += ":53";
            if (first && external_stat != 2) {
                t = "127.0.0.1:" + Int2String(mapping_port);
            } else if (external_stat != 2) {
                continue;
            }
            args << (authoritative && first ? "--authoritative" : "--resolver") << t;
            first = false;
        }
        if (first) { // no resolver set at all
            args << "--resolver" << (external_stat == 2 ? QString("8.8.8.8:53")
                                                        : "127.0.0.1:" + Int2String(mapping_port));
        }
        args << "--tcp-listen-port" << Int2String(socks_port);
        if (!congestionControl.trimmed().isEmpty()) {
            args << "-c" << congestionControl.trimmed();
        }
        if (keepAliveMs > 0) args << "-t" << Int2String(keepAliveMs);
        if (!certPin.trimmed().isEmpty() && !(allowInsecure || dataStore->skip_cert)) {
            // cert pinning only when allow-insecure is off; by default the
            // self-signed server cert is accepted (no --cert passed)
            if (certPin.contains("BEGIN CERTIFICATE")) {
                WriteTempFile("slipstream_" + GetRandomString(10) + ".pem", certPin.toUtf8());
                args << "--cert" << TempFile;
            } else {
                args << "--cert" << certPin.trimmed();
            }
        }
        if (!extraArgs.trimmed().isEmpty()) {
            args += extraArgs.trimmed().split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);
        }
        result.arguments = args;
        auto config_export = QStringList{result.program};
        config_export += result.arguments;
        result.config_export = QStringList2Command(config_export);
        return result;
    }


    // ===== OpenVPN (external bundled ovpncore = sing-box openvpn-client
    // endpoint, userspace netstack: no admin, no driver, no OS routes) =====

    int OpenVpnBean::NeedExternal(bool isFirstProfile) {
        Q_UNUSED(isFirstProfile)
        return 1; // server connection through mapping inbound
    }

    ExternalBuildResult OpenVpnBean::BuildExternal(int mapping_port, int socks_port, int external_stat) {
        ExternalBuildResult result{dataStore->extraCore->Get("openvpn")};
        if (configText.trimmed().isEmpty()) {
            result.error = "OpenVPN: config text is empty";
            return result;
        }

        // parse directives + inline blocks
        QMap<QString, QString> blocks; // ca/cert/key/tls-auth/...
        QVector<QStringList> directives;
        QString currentBlock;
        QStringList blockLines;
        for (auto rawLine: configText.split("\n")) {
            auto line = rawLine.trimmed();
            if (line.startsWith("<") && line.endsWith(">") && !line.startsWith("</")) {
                currentBlock = line.mid(1, line.length() - 2).toLower();
                blockLines.clear();
                continue;
            }
            if (!currentBlock.isEmpty()) {
                if (line.toLower() == "</" + currentBlock + ">") {
                    blocks[currentBlock] = blockLines.join("\n");
                    currentBlock.clear();
                } else {
                    blockLines << rawLine;
                }
                continue;
            }
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) continue;
            directives << line.split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);
        }

        auto getDir = [&](const QString &kw) -> QStringList {
            for (auto d: directives) {
                if (!d.isEmpty() && d[0].toLower() == kw) return d;
            }
            return {};
        };

        auto dev = getDir("dev");
        if (dev.length() >= 2 && dev[1].toLower().startsWith("tap")) {
            result.error = "OpenVPN: dev tap is not supported, only dev tun";
            return result;
        }

        QJsonObject endpoint;
        endpoint["type"] = "openvpn-client";
        endpoint["tag"] = "ovpn-out";
        endpoint["system"] = false;
        endpoint["redirect_gateway"] = true;

        // remotes
        QString defaultProto = "udp";
        auto protoDir = getDir("proto");
        if (protoDir.length() >= 2) defaultProto = protoDir[1].toLower().startsWith("tcp") ? "tcp" : "udp";
        QJsonArray servers;
        for (auto d: directives) {
            if (d.isEmpty() || d[0].toLower() != "remote" || d.length() < 2) continue;
            QJsonObject srv;
            srv["server"] = d[1];
            srv["server_port"] = d.length() >= 3 ? d[2].toInt() : 1194;
            auto net = d.length() >= 4 ? d[3].toLower() : defaultProto;
            srv["network"] = net.startsWith("tcp") ? "tcp" : "udp";
            servers += srv;
        }
        if (servers.isEmpty()) {
            result.error = "OpenVPN: no remote directive found";
            return result;
        }
        if (external_stat != 2) {
            // only the first remote, reached through the mapping inbound
            auto first = servers[0].toObject();
            first["server"] = "127.0.0.1";
            first["server_port"] = mapping_port;
            servers = QJsonArray{first};
        }
        endpoint["servers"] = servers;
        if (!getDir("remote-random").isEmpty()) endpoint["remote_random"] = true;

        if (!username.isEmpty()) endpoint["username"] = username;
        if (!password.isEmpty()) endpoint["password"] = password;

        bool insecure = allowInsecure || dataStore->skip_cert;

        if (blocks.contains("secret")) {
            endpoint["mode"] = "static_key";
            endpoint["static_key"] = QJsonArray{blocks["secret"]};
            auto ifconfig = getDir("ifconfig");
            if (ifconfig.length() >= 3) {
                endpoint["address"] = QJsonArray{ifconfig[1] + "/32"};
                endpoint["peer_address"] = ifconfig[2];
            }
            auto cipher = getDir("cipher");
            if (cipher.length() >= 2) endpoint["cipher"] = cipher[1];
        } else {
            QJsonObject tls;
            if (blocks.contains("ca")) tls["certificate"] = QJsonArray{blocks["ca"]};
            if (blocks.contains("extra-certs")) tls["certificate"] = QJsonArray{blocks.value("ca") + "\n" + blocks["extra-certs"]};
            if (blocks.contains("cert")) tls["client_certificate"] = QJsonArray{blocks["cert"]};
            if (blocks.contains("key")) tls["client_key"] = QJsonArray{blocks["key"]};

            // control channel wrapping
            QString wrapType, wrapKey, wrapDir;
            for (auto tag: {"tls-auth", "tls-crypt", "tls-crypt-v2"}) {
                if (blocks.contains(tag)) {
                    wrapType = QString(tag).replace("-", "_");
                    wrapKey = blocks[tag];
                }
                auto d = getDir(tag);
                if (d.length() >= 3 && QString(tag) == "tls-auth") {
                    wrapDir = d[2] == "1" ? "client" : (d[2] == "0" ? "server" : "");
                }
            }
            auto keyDir = getDir("key-direction");
            if (keyDir.length() >= 2) wrapDir = keyDir[1] == "1" ? "client" : (keyDir[1] == "0" ? "server" : wrapDir);
            if (!wrapType.isEmpty() && !wrapKey.isEmpty()) {
                QJsonObject wrap;
                wrap["type"] = wrapType;
                wrap["key"] = QJsonArray{wrapKey};
                if (wrapType == "tls_auth" && !wrapDir.isEmpty()) wrap["direction"] = wrapDir;
                tls["control_wrap"] = wrap;
            }

            if (insecure) {
                // allowInsecure: relax purpose/name/legacy checks.
                // The CA from the config still pins the server.
                tls["remote_certificate_tls"] = "none";
                tls["certificate_profile"] = "insecure";
                tls["version_min"] = "1.0";
            } else {
                auto verifyName = getDir("verify-x509-name");
                if (verifyName.length() >= 2) {
                    tls["server_name"] = verifyName[1];
                    if (verifyName.length() >= 3) tls["server_name_type"] = verifyName[2];
                }
                auto remoteCertTls = getDir("remote-cert-tls");
                if (remoteCertTls.length() >= 2) tls["remote_certificate_tls"] = remoteCertTls[1].toLower();
                auto remoteCertEku = getDir("remote-cert-eku");
                if (remoteCertEku.length() >= 2) {
                    tls.remove("remote_certificate_tls");
                    tls["remote_certificate_eku"] = remoteCertEku[1];
                }
                auto tlsVersionMin = getDir("tls-version-min");
                if (tlsVersionMin.length() >= 2) tls["version_min"] = tlsVersionMin[1];
            }
            endpoint["tls"] = tls;
        }

        // data channel options
        auto dataCiphers = getDir("data-ciphers");
        if (dataCiphers.length() >= 2) {
            QJsonArray arr;
            for (auto c: dataCiphers[1].split(":")) arr += c;
            endpoint["data_ciphers"] = arr;
        }
        auto fallback = getDir("data-ciphers-fallback");
        if (fallback.length() >= 2) endpoint["data_ciphers_fallback"] = fallback[1];
        auto cipher = getDir("cipher");
        if (cipher.length() >= 2 && !endpoint.contains("cipher") && fallback.isEmpty()) {
            endpoint["data_ciphers_fallback"] = cipher[1];
        }
        auto auth = getDir("auth");
        if (auth.length() >= 2) endpoint["auth"] = auth[1];
        auto compress = getDir("compress");
        if (compress.length() >= 2) endpoint["compression"] = compress[1];
        auto compLzo = getDir("comp-lzo");
        if (!compLzo.isEmpty()) endpoint["compression_lzo"] = compLzo.length() >= 2 ? compLzo[1] : "yes";
        auto reneg = getDir("reneg-sec");
        if (reneg.length() >= 2) {
            if (reneg[1].toInt() == 0) endpoint["renegotiate_disabled"] = true;
            else endpoint["renegotiate_interval"] = reneg[1] + "s";
        }
        auto ping = getDir("ping");
        if (ping.length() >= 2) endpoint["ping_interval"] = ping[1] + "s";
        auto pingRestart = getDir("ping-restart");
        if (pingRestart.length() >= 2) {
            if (pingRestart[1].toInt() == 0) endpoint["ping_restart_disabled"] = true;
            else endpoint["ping_restart"] = pingRestart[1] + "s";
        }
        auto exitNotify = getDir("explicit-exit-notify");
        if (!exitNotify.isEmpty()) endpoint["explicit_exit_notify"] = exitNotify.length() >= 2 ? exitNotify[1].toInt() : 1;
        auto mssfix = getDir("mssfix");
        if (mssfix.length() >= 2) endpoint["mss_fix"] = mssfix[1].toInt();
        auto fragment = getDir("fragment");
        if (fragment.length() >= 2) endpoint["fragment"] = fragment[1].toInt();
        auto tunMtu = getDir("tun-mtu");
        if (tunMtu.length() >= 2) endpoint["mtu"] = tunMtu[1].toInt();

        QJsonObject config;
        config["log"] = QJsonObject{{"level", "info"}};
        config["dns"] = QJsonObject{
            {"servers", QJsonArray{QJsonObject{
                            {"type", "openvpn"},
                            {"tag", "ovpn-dns"},
                            {"endpoint", "ovpn-out"},
                            {"accept_default_resolvers", true},
                            {"accept_search_domain", true},
                        }}},
            {"final", "ovpn-dns"},
        };
        config["inbounds"] = QJsonArray{QJsonObject{
            {"type", "socks"},
            {"tag", "socks-in"},
            {"listen", "127.0.0.1"},
            {"listen_port", socks_port},
        }};
        config["endpoints"] = QJsonArray{endpoint};
        config["route"] = QJsonObject{{"final", "ovpn-out"}};

        result.config_export = QJsonObject2QString(config, false);
        WriteTempFile("ovpn_" + GetRandomString(10) + ".json", result.config_export.toUtf8());
        result.arguments = QStringList{"run", "-c", TempFile};
        return result;
    }

    ExternalBuildResult CustomBean::BuildExternal(int mapping_port, int socks_port, int external_stat) {
        ExternalBuildResult result{dataStore->extraCore->Get(core)};

        result.arguments = command; // TODO split?

        for (int i = 0; i < result.arguments.length(); i++) {
            auto arg = result.arguments[i];
            arg = arg.replace("%mapping_port%", Int2String(mapping_port));
            arg = arg.replace("%socks_port%", Int2String(socks_port));
            arg = arg.replace("%server_addr%", serverAddress);
            arg = arg.replace("%server_port%", Int2String(serverPort));
            result.arguments[i] = arg;
        }

        if (!config_simple.trimmed().isEmpty()) {
            auto config = config_simple;
            config = config.replace("%mapping_port%", Int2String(mapping_port));
            config = config.replace("%socks_port%", Int2String(socks_port));
            config = config.replace("%server_addr%", serverAddress);
            config = config.replace("%server_port%", Int2String(serverPort));

            // suffix
            QString suffix;
            if (!config_suffix.isEmpty()) {
                suffix = "." + config_suffix;
            } else if (!QString2QJsonObject(config).isEmpty()) {
                // trojan-go: unsupported config format: xxx.tmp. use .yaml or .json instead.
                suffix = ".json";
            }

            // write config
            WriteTempFile("custom_" + GetRandomString(10) + suffix, config.toUtf8());
            for (int i = 0; i < result.arguments.count(); i++) {
                result.arguments[i] = result.arguments[i].replace("%config%", TempFile);
            }

            result.config_export = config;
        }

        return result;
    }
} // namespace NekoRay::fmt