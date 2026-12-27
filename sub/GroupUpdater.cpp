#include "db/Database.hpp"
#include "db/ProfileFilter.hpp"
#include "fmt/includes.h"
#include "fmt/Preset.hpp"
#include "main/QJS.hpp"
#include "main/HTTPRequestHelper.hpp"

#include "GroupUpdater.hpp"
#include <atomic>

#include <QDir>
#include <QFile>
#include <QInputDialog>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QUrlQuery>
#include <QApplication>
#include <QThread>

#ifndef NKR_NO_YAML

#include <yaml-cpp/yaml.h>

#endif

namespace NekoRay::sub {

    GroupUpdater *groupUpdater = new GroupUpdater;

    namespace {
        // mod5: run fn on the UI thread and wait (subscription update
        // runs on a worker thread but must stop/start the profile).
        void UiSync(const std::function<void()> &fn) {
            auto *app = QApplication::instance();
            if (app == nullptr || QThread::currentThread() == app->thread()) {
                fn();
            } else {
                QMetaObject::invokeMethod(app, fn, Qt::BlockingQueuedConnection);
            }
        }

        void SubUpdaterUiMessage(const QString &info) {
            UiSync([&] {
                if (MW_dialog_message_sync) {
                    MW_dialog_message_sync("SubUpdater", info);
                } else if (MW_dialog_message) {
                    MW_dialog_message("SubUpdater", info);
                }
            });
        }

        // Identity of a profile for running-profile rematch after a
        // full-replace update. Exact: type + full bean JSON.
        QString ExactIdentity(const QSharedPointer<ProxyEntity> &ent) {
            return ent->type + "|" + QString::fromUtf8(ent->bean->ToJsonBytes());
        }

        // Loose: ignore name and mod4 domain/IP swap state, so a
        // renamed or IP-swapped running profile still rematches.
        QString LooseIdentity(const QSharedPointer<ProxyEntity> &ent) {
            auto obj = ent->bean->ToJson();
            obj.remove("name");
            auto domain = obj.value("addr_domain").toString();
            auto ips = obj.value("addr_ips").toArray();
            if (!domain.isEmpty()) {
                for (const auto &ip: ips) {
                    if (obj.value("addr").toString() == ip.toString()) obj["addr"] = domain;
                }
            }
            obj.remove("addr_domain");
            obj.remove("addr_ips");
            return ent->type + "|" +
                   QString::fromUtf8(QJsonDocument(obj).toJson(QJsonDocument::Compact));
        }

        QSharedPointer<ProxyEntity> FindRematch(
            const QList<QSharedPointer<ProxyEntity>> &candidates,
            const QString &exact, const QString &loose) {
            for (const auto &ent: candidates) {
                if (ExactIdentity(ent) == exact) return ent;
            }
            for (const auto &ent: candidates) {
                if (LooseIdentity(ent) == loose) return ent;
            }
            return nullptr;
        }
    } // namespace

    void RawUpdater_FixEnt(const QSharedPointer<ProxyEntity> &ent) {
        if (ent == nullptr) return;
        auto stream = fmt::GetStreamSettings(ent->bean.get());
        if (stream == nullptr) return;
        // 1. "security"
        if (stream->security == "none" || stream->security == "0" || stream->security == "false") {
            stream->security = "";
        } else if (stream->security == "xtls" || stream->security == "1" || stream->security == "true") {
            stream->security = "tls";
        }
        // 2. TLS SNI: v2rayN config builder generate sni like this, so set sni here for their format.
        if (stream->security == "tls" && IsIpAddress(ent->bean->serverAddress) && (!stream->host.isEmpty()) && stream->sni.isEmpty()) {
            stream->sni = stream->host;
        }
    }


    // ===== mod3 import helpers (config text / JSON / Amnezia vpn://) =====

    namespace {
        QString InlineOvpnReferencedFiles(const QString &text, const QString &baseDir) {
            if (baseDir.isEmpty()) return text;
            QStringList out;
            for (auto line: text.split("\n")) {
                auto trimmed = line.trimmed();
                auto parts = trimmed.split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);
                bool inlined = false;
                if (parts.length() >= 2) {
                    auto kw = parts[0].toLower();
                    static const QStringList tags = {"ca", "cert", "key", "tls-auth", "tls-crypt", "extra-certs", "dh"};
                    if (tags.contains(kw) && !parts[1].startsWith("<")) {
                        auto fn = parts[1];
                        fn.remove('"').remove('\'');
                        QFile f(QDir(baseDir).filePath(fn));
                        if (!f.exists()) f.setFileName(fn);
                        if (f.open(QIODevice::ReadOnly)) {
                            out << "<" + kw + ">";
                            out << QString::fromUtf8(f.readAll()).trimmed();
                            out << "</" + kw + ">";
                            if (kw == "tls-auth" && parts.length() >= 3) {
                                out << "key-direction " + parts[2];
                            }
                            inlined = true;
                        }
                    }
                }
                if (!inlined) out << line;
            }
            return out.join("\n");
        }

        // recursively search JSON for a WireGuard .conf or .ovpn text
        // (Amnezia vpn:// links nest the config inside containers)
        QString FindConfigTextInJson(const QJsonValue &v, int depth = 0) {
            if (depth > 8) return "";
            if (v.isString()) {
                auto t = v.toString();
                if (t.contains("[Interface]") && t.contains("[Peer]")) return t;
                if (t.contains("remote ") && (t.contains("<ca>") || t.contains("dev tun") || t.contains("client"))) return t;
                // nested JSON string (Amnezia last_config)
                auto inner = QString2QJsonObject(t);
                if (!inner.isEmpty()) return FindConfigTextInJson(inner, depth + 1);
                return "";
            }
            if (v.isObject()) {
                for (auto key: v.toObject().keys()) {
                    auto r = FindConfigTextInJson(v.toObject()[key], depth + 1);
                    if (!r.isEmpty()) return r;
                }
            }
            if (v.isArray()) {
                for (auto item: v.toArray()) {
                    auto r = FindConfigTextInJson(item, depth + 1);
                    if (!r.isEmpty()) return r;
                }
            }
            return "";
        }

        QString JsonStringList(const QJsonValue &v) {
            if (v.isArray()) return QJsonArray2QListString(v.toArray()).join(", ");
            return v.toString();
        }

        // sing-box / generic JSON outbound -> profile entity (nullptr if unknown)
        QSharedPointer<ProxyEntity> EntFromJsonOutbound(const QJsonObject &obj) {
            auto type = obj["type"].toString().toLower();
            if (type == "wireguard" || type == "amneziawg" || type == "amnezia-wg") {
                auto ent = ProfileManager::NewProxyEntity(type == "wireguard" ? "wireguard" : "amneziawg");
                auto bean = ent->WireGuardBean();
                bean->name = obj["tag"].toString();
                if (bean->name.isEmpty()) bean->name = obj["name"].toString();
                bean->serverAddress = obj["server"].toString();
                bean->serverPort = obj["server_port"].toVariant().toInt();
                bean->privateKey = FIRST_OR_SECOND(obj["private_key"].toString(), obj["privateKey"].toString());
                bean->peerPublicKey = FIRST_OR_SECOND(obj["peer_public_key"].toString(), obj["public_key"].toString());
                bean->presharedKey = FIRST_OR_SECOND(obj["pre_shared_key"].toString(), obj["preshared_key"].toString());
                bean->addresses = JsonStringList(obj["local_address"]);
                if (bean->addresses.isEmpty()) bean->addresses = JsonStringList(obj["address"]);
                bean->dns = JsonStringList(obj["dns"]);
                bean->mtu = obj["mtu"].toVariant().toInt();
                bean->reserved = JsonStringList(obj["reserved"]);
                // endpoint style: peers[0]
                auto peers = obj["peers"].toArray();
                if (!peers.isEmpty()) {
                    auto peer = peers[0].toObject();
                    if (bean->serverAddress.isEmpty()) bean->serverAddress = peer["address"].toString();
                    if (bean->serverPort == 0) bean->serverPort = peer["port"].toVariant().toInt();
                    if (bean->peerPublicKey.isEmpty()) bean->peerPublicKey = peer["public_key"].toString();
                    if (bean->presharedKey.isEmpty()) bean->presharedKey = peer["pre_shared_key"].toString();
                    auto allowed = JsonStringList(peer["allowed_ips"]);
                    if (!allowed.isEmpty()) bean->allowedIPs = allowed;
                    bean->persistentKeepalive = peer["persistent_keepalive_interval"].toVariant().toInt();
                }
                // amnezia params may ride along in JSON
                auto awg = obj["amnezia"].toObject();
                if (awg.isEmpty()) awg = obj["amnezia-wg-option"].toObject();
                if (!awg.isEmpty()) {
                    bean->amnezia = true;
                    ent->type = "amneziawg";
                    bean->jc = awg["jc"].toVariant().toInt();
                    bean->jmin = awg["jmin"].toVariant().toInt();
                    bean->jmax = awg["jmax"].toVariant().toInt();
                    bean->s1 = awg["s1"].toVariant().toInt();
                    bean->s2 = awg["s2"].toVariant().toInt();
                    bean->s3 = awg["s3"].toVariant().toInt();
                    bean->s4 = awg["s4"].toVariant().toInt();
                    bean->h1 = awg["h1"].toVariant().toString();
                    bean->h2 = awg["h2"].toVariant().toString();
                    bean->h3 = awg["h3"].toVariant().toString();
                    bean->h4 = awg["h4"].toVariant().toString();
                }
                if (bean->serverPort == 0) bean->serverPort = 51820;
                if (bean->privateKey.isEmpty() || bean->peerPublicKey.isEmpty()) return nullptr;
                return ent;
            }
            if (type == "dnstt") {
                auto ent = ProfileManager::NewProxyEntity("dnstt");
                if (!ent->DnsttBean()->TryParseJson(obj)) return nullptr;
                return ent;
            }
            if (type == "slipstream") {
                auto ent = ProfileManager::NewProxyEntity("slipstream");
                if (!ent->SlipstreamBean()->TryParseJson(obj)) return nullptr;
                return ent;
            }
            if (type == "openvpn") {
                auto ent = ProfileManager::NewProxyEntity("openvpn");
                auto bean = ent->OpenVpnBean();
                bean->name = FIRST_OR_SECOND(obj["name"].toString(), obj["tag"].toString());
                bean->username = obj["username"].toString();
                bean->password = obj["password"].toString();
                auto cfg = FIRST_OR_SECOND(obj["config"].toString(), obj["configText"].toString());
                if (cfg.isEmpty() || !bean->TryParseConfig(cfg)) return nullptr;
                return ent;
            }
            return nullptr;
        }
    } // namespace

    void RawUpdater::update(const QString &str) {
        auto trimmed = str.trimmed();
        if (trimmed.isEmpty()) return;
        auto lower = trimmed.toLower();

        auto finishEnt = [&](const QSharedPointer<ProxyEntity> &ent) {
            if (ent == nullptr) return;
            if (ent->bean->name.isEmpty() && !import_name_hint.isEmpty()) {
                ent->bean->name = import_name_hint;
            }
            profileManager->AddProfile(ent, gid_add_to);
            update_counter++;
        };

        // WireGuard / AmneziaWG .conf text (clipboard, file, subscription).
        // Several conf blocks in one body are split and imported one by one.
        if (lower.contains("[interface]") && lower.contains("[peer]")) {
            auto blocks = trimmed.split(QRegularExpression("(?=\\[Interface\\])",
                                                         QRegularExpression::CaseInsensitiveOption),
                                        Qt::SkipEmptyParts);
            for (auto block: blocks) {
                if (!block.toLower().contains("[peer]")) continue;
                auto ent = ProfileManager::NewProxyEntity("wireguard");
                if (ent->WireGuardBean()->TryParseConfig(block)) {
                    if (ent->WireGuardBean()->amnezia) ent->type = "amneziawg";
                    finishEnt(ent);
                }
            }
            return;
        }

        // OpenVPN .ovpn text
        if ((lower.contains("\nremote ") || lower.startsWith("remote ")) &&
            (lower.contains("<ca>") || lower.contains("dev tun") || lower.contains("dev tap") ||
             lower.contains("\nclient") || lower.startsWith("client"))) {
            auto ent = ProfileManager::NewProxyEntity("openvpn");
            auto text = InlineOvpnReferencedFiles(trimmed, import_base_dir);
            if (ent->OpenVpnBean()->TryParseConfig(text)) {
                finishEnt(ent);
            }
            return;
        }

        // JSON: sing-box config / single outbound / generic objects
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            QJsonParseError err;
            auto doc = QJsonDocument::fromJson(trimmed.toUtf8(), &err);
            if (err.error == QJsonParseError::NoError) {
                int before = update_counter;
                if (doc.isObject()) {
                    auto obj = doc.object();
                    for (auto key: {"outbounds", "endpoints"}) {
                        for (auto item: obj[key].toArray()) {
                            finishEnt(EntFromJsonOutbound(item.toObject()));
                        }
                    }
                    if (update_counter == before) finishEnt(EntFromJsonOutbound(obj));
                    if (update_counter == before) {
                        // Amnezia-style nested config text
                        auto cfg = FindConfigTextInJson(obj);
                        if (!cfg.isEmpty()) update(cfg);
                    }
                } else if (doc.isArray()) {
                    for (auto item: doc.array()) {
                        finishEnt(EntFromJsonOutbound(item.toObject()));
                    }
                }
                if (update_counter > before) return;
            }
        }

        // Amnezia vpn:// link (base64 JSON with nested config)
        if (lower.startsWith("vpn://")) {
            auto blob = SubStrBefore(SubStrAfter(trimmed, "://"), "#");
            auto decoded = DecodeB64IfValid(blob, QByteArray::Base64Option::Base64UrlEncoding);
            if (decoded.isEmpty()) decoded = DecodeB64IfValid(blob);
            if (!decoded.isEmpty() && !decoded.trimmed().startsWith("{")) {
                // Amnezia app format: qCompress = 4-byte BE length + zlib(JSON)
                auto uncompressed = qUncompress(decoded);
                if (!uncompressed.isEmpty()) decoded = uncompressed;
            }
            if (!decoded.isEmpty()) {
                auto obj = QString2QJsonObject(decoded);
                auto cfg = obj.isEmpty() ? QString() : FindConfigTextInJson(obj);
                if (!cfg.isEmpty() && !obj.isEmpty()) {
                    auto dns1 = FIRST_OR_SECOND(obj["dns1"].toString(), QString("1.1.1.1"));
                    auto dns2 = FIRST_OR_SECOND(obj["dns2"].toString(), QString("8.8.8.8"));
                    cfg.replace("$PRIMARY_DNS", dns1).replace("$SECONDARY_DNS", dns2);
                }
                if (!cfg.isEmpty()) {
                    auto hint = import_name_hint;
                    if (hint.isEmpty() && !obj.isEmpty()) {
                        hint = FIRST_OR_SECOND(obj["description"].toString(), obj["name"].toString());
                    }
                    auto savedHint = import_name_hint;
                    import_name_hint = hint;
                    update(cfg);
                    import_name_hint = savedHint;
                    return;
                }
                // maybe the decoded body is itself links/conf
                update(QString::fromUtf8(decoded));
                return;
            }
        }

        // Base64 encoded subscription
        if (auto str2 = DecodeB64IfValid(str); !str2.isEmpty()) {
            update(str2);
            return;
        }

        // Clash
        if (str.contains("proxies:")) {
            updateClash(str);
            return;
        }

        // Multi line
        if (str.count("\n") > 0) {
            auto list = str.split("\n");
            for (const auto &str2: list) {
                update(str2.trimmed());
            }
            return;
        }

        QSharedPointer<ProxyEntity> ent;
        bool needFix = true;

        // Nekoray format
        if (str.startsWith("nekoray://")) {
            needFix = false;
            auto link = QUrl(str);
            if (!link.isValid()) return;
            ent = ProfileManager::NewProxyEntity(link.host());
            if (ent->bean->version == -114514) return;
            auto j = DecodeB64IfValid(link.fragment().toUtf8(), QByteArray::Base64UrlEncoding);
            if (j.isEmpty()) return;
            ent->bean->FromJsonBytes(j);
            MW_show_log("nekoray format: " + ent->bean->DisplayTypeAndName());
        }

        // SOCKS
        if (str.startsWith("socks5://") || str.startsWith("socks4://") ||
            str.startsWith("socks4a://") || str.startsWith("socks://")) {
            ent = ProfileManager::NewProxyEntity("socks");
            auto ok = ent->SocksHTTPBean()->TryParseLink(str);
            if (!ok) return;
        }

        // HTTP
        if (str.startsWith("http://") || str.startsWith("https://")) {
            ent = ProfileManager::NewProxyEntity("http");
            auto ok = ent->SocksHTTPBean()->TryParseLink(str);
            if (!ok) return;
        }

        // ShadowSocks
        if (str.startsWith("ss://")) {
            ent = ProfileManager::NewProxyEntity("shadowsocks");
            auto ok = ent->ShadowSocksBean()->TryParseLink(str);
            if (!ok) return;
        }

        // VMess
        if (str.startsWith("vmess://")) {
            ent = ProfileManager::NewProxyEntity("vmess");
            auto ok = ent->VMessBean()->TryParseLink(str);
            if (!ok) return;
        }

        // VLESS
        if (str.startsWith("vless://")) {
            ent = ProfileManager::NewProxyEntity("vless");
            auto ok = ent->TrojanVLESSBean()->TryParseLink(str);
            if (!ok) return;
        }

        // Trojan
        if (str.startsWith("trojan://")) {
            ent = ProfileManager::NewProxyEntity("trojan");
            auto ok = ent->TrojanVLESSBean()->TryParseLink(str);
            if (!ok) return;
        }

        // Naive
        if (str.startsWith("naive+")) {
            needFix = false;
            ent = ProfileManager::NewProxyEntity("naive");
            auto ok = ent->NaiveBean()->TryParseLink(str);
            if (!ok) return;
        }

        // Hysteria
        if (str.startsWith("hysteria://")) {
            needFix = false;
            ent = ProfileManager::NewProxyEntity("hysteria");
            auto ok = ent->HysteriaBean()->TryParseLink(str);
            if (!ok) return;
        }

        // Hysteria2
        if (str.startsWith("hy2://") || str.startsWith("hysteria2://")) {
            needFix = false;
            ent = ProfileManager::NewProxyEntity("hysteria2");
            auto ok = ent->Hysteria2Bean()->TryParseLink(str);
            if (!ok) return;
        }

        // SSH
        if (str.startsWith("ssh://")) {
            needFix = false;
            ent = ProfileManager::NewProxyEntity("ssh");
            auto ok = ent->SSHBean()->TryParseLink(str);
            if (!ok) return;
        }

        // WireGuard / AmneziaWG links
        if (lower.startsWith("wireguard://") || lower.startsWith("wg://") ||
            lower.startsWith("amneziawg://") || lower.startsWith("awg://")) {
            needFix = false;
            ent = ProfileManager::NewProxyEntity(
                (lower.startsWith("amneziawg://") || lower.startsWith("awg://")) ? "amneziawg" : "wireguard");
            auto ok = ent->WireGuardBean()->TryParseLink(str);
            if (!ok) return;
            if (ent->WireGuardBean()->amnezia) ent->type = "amneziawg";
        }

        // DNSTT
        if (lower.startsWith("dnstt://")) {
            needFix = false;
            ent = ProfileManager::NewProxyEntity("dnstt");
            auto ok = ent->DnsttBean()->TryParseLink(str);
            if (!ok) return;
        }

        // Slipstream
        if (lower.startsWith("slipstream://")) {
            needFix = false;
            ent = ProfileManager::NewProxyEntity("slipstream");
            auto ok = ent->SlipstreamBean()->TryParseLink(str);
            if (!ok) return;
        }

        // dnst://<domain>/<dnstt|slipstream>/<backend>?params (dnst-url-spec)
        if (lower.startsWith("dnst://")) {
            needFix = false;
            auto url = QUrl(str);
            auto parts = url.path().split("/", Qt::SkipEmptyParts);
            auto transport = parts.length() >= 1 ? parts[0].toLower() : "";
            auto query = url.query();
            auto frag = url.fragment(QUrl::FullyDecoded);
            QString rebuilt;
            if (transport == "dnstt") {
                rebuilt = "dnstt://" + url.host() + "?" + query;
                ent = ProfileManager::NewProxyEntity("dnstt");
                if (!ent->DnsttBean()->TryParseLink(rebuilt)) return;
                if (!frag.isEmpty()) ent->bean->name = frag;
            } else if (transport == "slipstream") {
                rebuilt = "slipstream://" + url.host() + "?" + query;
                ent = ProfileManager::NewProxyEntity("slipstream");
                if (!ent->SlipstreamBean()->TryParseLink(rebuilt)) return;
                if (!frag.isEmpty()) ent->bean->name = frag;
            } else {
                return;
            }
        }

        // OpenVPN link
        if (lower.startsWith("openvpn://")) {
            needFix = false;
            ent = ProfileManager::NewProxyEntity("openvpn");
            auto ok = ent->OpenVpnBean()->TryParseLink(str);
            if (!ok) return;
        }

        if (ent == nullptr) return;

        // Fix
        if (needFix) RawUpdater_FixEnt(ent);

        // End
        if (ent->bean->name.isEmpty() && !import_name_hint.isEmpty()) {
            ent->bean->name = import_name_hint;
        }
        profileManager->AddProfile(ent, gid_add_to);
        update_counter++;
    }

#ifndef NKR_NO_YAML

    QString Node2QString(const YAML::Node &n, const QString &def = "") {
        try {
            return n.as<std::string>().c_str();
        } catch (const YAML::Exception &ex) {
            qDebug() << ex.what();
            return def;
        }
    }

    QStringList Node2QStringList(const YAML::Node &n) {
        try {
            if (n.IsSequence()) {
                QStringList list;
                for (auto item: n) {
                    list << item.as<std::string>().c_str();
                }
                return list;
            } else {
                return {};
            }
        } catch (const YAML::Exception &ex) {
            qDebug() << ex.what();
            return {};
        }
    }

    int Node2Int(const YAML::Node &n, const int &def = 0) {
        try {
            return n.as<int>();
        } catch (const YAML::Exception &ex) {
            qDebug() << ex.what();
            return def;
        }
    }

    bool Node2Bool(const YAML::Node &n, const bool &def = false) {
        try {
            return n.as<bool>();
        } catch (const YAML::Exception &ex) {
            try {
                return n.as<int>();
            } catch (const YAML::Exception &ex2) {
                ex2.what();
            }
            qDebug() << ex.what();
            return def;
        }
    }

    // mod3: allowInsecure ON by default for added configs; only an
    // explicit skip-cert-verify: false in the subscription turns it off.
    bool NodeSkipCertVerify(const YAML::Node &proxy) {
        auto n = proxy["skip-cert-verify"];
        if (!n.IsDefined()) return true;
        return Node2Bool(n, true);
    }

    // NodeChild returns the first defined children or Null Node
    YAML::Node NodeChild(const YAML::Node &n, const std::list<std::string> &keys) {
        for (const auto &key: keys) {
            auto child = n[key];
            if (child.IsDefined()) return child;
        }
        return {};
    }

#endif

    // https://github.com/Dreamacro/clash/wiki/configuration
    void RawUpdater::updateClash(const QString &str) {
#ifndef NKR_NO_YAML
        try {
            auto proxies = YAML::Load(str.toStdString())["proxies"];
            for (auto proxy: proxies) {
                auto type = Node2QString(proxy["type"]);
                auto type_clash = type;

                if (type == "ss" || type == "ssr") type = "shadowsocks";
                if (type == "socks5") type = "socks";
                if (type == "amnezia-wg" || type == "amneziawg") type = "amneziawg";

                auto ent = ProfileManager::NewProxyEntity(type);
                if (ent->bean->version == -114514) continue;
                bool needFix = false;

                // common
                ent->bean->name = Node2QString(proxy["name"]);
                ent->bean->serverAddress = Node2QString(proxy["server"]);
                ent->bean->serverPort = Node2Int(proxy["port"]);

                if (type == "shadowsocks") {
                    auto bean = ent->ShadowSocksBean();
                    bean->method = Node2QString(proxy["cipher"]).replace("dummy", "none");
                    bean->password = Node2QString(proxy["password"]);
                    auto plugin_n = proxy["plugin"];
                    auto pluginOpts_n = proxy["plugin-opts"];
                    if (plugin_n.IsDefined() && pluginOpts_n.IsDefined()) {
                        QStringList ssPlugin;
                        auto plugin = Node2QString(plugin_n);
                        if (plugin == "obfs") {
                            ssPlugin << "obfs-local";
                            ssPlugin << "obfs=" + Node2QString(pluginOpts_n["mode"]);
                            ssPlugin << "obfs-host=" + Node2QString(pluginOpts_n["host"]);
                        } else if (plugin == "v2ray-plugin") {
                            auto mode = Node2QString(pluginOpts_n["mode"]);
                            auto host = Node2QString(pluginOpts_n["host"]);
                            auto path = Node2QString(pluginOpts_n["path"]);
                            ssPlugin << "v2ray-plugin";
                            if (!mode.isEmpty() && mode != "websocket") ssPlugin << "mode=" + mode;
                            if (Node2Bool(pluginOpts_n["tls"])) ssPlugin << "tls";
                            if (!host.isEmpty()) ssPlugin << "host=" + host;
                            if (!path.isEmpty()) ssPlugin << "path=" + path;
                            // clash only: skip-cert-verify
                            // clash only: headers
                            // clash: mux=?
                        }
                        bean->plugin = ssPlugin.join(";");
                    }
                    auto protocol_n = proxy["protocol"];
                    if (protocol_n.IsDefined()) {
                        continue; // SSR
                    }
                } else if (type == "socks" || type == "http") {
                    auto bean = ent->SocksHTTPBean();
                    bean->username = Node2QString(proxy["username"]);
                    bean->password = Node2QString(proxy["password"]);
                    if (Node2Bool(proxy["tls"])) bean->stream->security = "tls";
                    bean->stream->allow_insecure = NodeSkipCertVerify(proxy);
                } else if (type == "trojan" || type == "vless") {
                    needFix = true;
                    auto bean = ent->TrojanVLESSBean();
                    if (type == "vless") {
                        bean->flow = Node2QString(proxy["flow"]);
                        bean->password = Node2QString(proxy["uuid"]);
                    } else {
                        bean->password = Node2QString(proxy["password"]);
                    }
                    bean->stream->security = "tls";
                    bean->stream->network = Node2QString(proxy["network"], "tcp");
                    bean->stream->sni = FIRST_OR_SECOND(Node2QString(proxy["sni"]), Node2QString(proxy["servername"]));
                    bean->stream->allow_insecure = NodeSkipCertVerify(proxy);
                    bean->stream->utlsFingerprint = Node2QString(proxy["client-fingerprint"]);

                    // opts
                    auto ws = NodeChild(proxy, {"ws-opts", "ws-opt"});
                    if (ws.IsMap()) {
                        auto headers = ws["headers"];
                        for (auto header: headers) {
                            if (Node2QString(header.first).toLower() == "host") {
                                bean->stream->host = Node2QString(header.second);
                            }
                        }
                        bean->stream->path = Node2QString(ws["path"]);
                    }

                    auto grpc = NodeChild(proxy, {"grpc-opts", "grpc-opt"});
                    if (grpc.IsMap()) {
                        bean->stream->path = Node2QString(grpc["grpc-service-name"]);
                    }

                    auto reality = NodeChild(proxy, {"reality-opts"});
                    if (reality.IsMap()) {
                        bean->stream->reality_pbk = Node2QString(reality["public-key"]);
                        bean->stream->reality_sid = Node2QString(reality["short-id"]);
                    }

                    auto xhttp = NodeChild(proxy, {"xhttp-opts", "xhttp-opt"});
                    if (xhttp.IsMap()) {
                        bean->stream->network = "xhttp";
                        bean->stream->path = Node2QString(xhttp["path"]);
                        bean->stream->host = Node2QString(xhttp["host"]);
                        bean->stream->xhttp_mode = Node2QString(xhttp["mode"]);
                    }
                    auto alpn = Node2QStringList(proxy["alpn"]);
                    if (!alpn.isEmpty()) bean->stream->alpn = alpn.join(",");
                    bean->stream->encryption = Node2QString(proxy["encryption"]);
                } else if (type == "vmess") {
                    needFix = true;
                    auto bean = ent->VMessBean();
                    bean->uuid = Node2QString(proxy["uuid"]);
                    bean->aid = Node2Int(proxy["alterId"]);
                    bean->security = Node2QString(proxy["cipher"]);
                    bean->stream->network = Node2QString(proxy["network"], "tcp").replace("h2", "http");
                    bean->stream->sni = FIRST_OR_SECOND(Node2QString(proxy["sni"]), Node2QString(proxy["servername"]));
                    if (Node2Bool(proxy["tls"])) bean->stream->security = "tls";
                    bean->stream->allow_insecure = NodeSkipCertVerify(proxy);

                    // opts
                    auto ws = NodeChild(proxy, {"ws-opts", "ws-opt"});
                    if (ws.IsMap()) {
                        auto headers = ws["headers"];
                        for (auto header: headers) {
                            if (Node2QString(header.first).toLower() == "host") {
                                bean->stream->host = Node2QString(header.second);
                            }
                        }
                        bean->stream->path = Node2QString(ws["path"]);
                    }

                    auto grpc = NodeChild(proxy, {"grpc-opts", "grpc-opt"});
                    if (grpc.IsMap()) {
                        bean->stream->path = Node2QString(grpc["grpc-service-name"]);
                    }

                    auto h2 = NodeChild(proxy, {"h2-opts", "h2-opt"});
                    if (h2.IsMap()) {
                        auto hosts = h2["host"];
                        for (auto host: hosts) {
                            bean->stream->host = Node2QString(host);
                            break;
                        }
                        bean->stream->path = Node2QString(h2["path"]);
                    }

                    auto tcp_http = NodeChild(proxy, {"http-opts", "http-opt"});
                    if (tcp_http.IsMap()) {
                        bean->stream->network = "tcp";
                        bean->stream->header_type = "http";
                        auto headers = tcp_http["headers"];
                        for (auto header: headers) {
                            if (Node2QString(header.first).toLower() == "host") {
                                bean->stream->host = Node2QString(header.second[0]);
                            }
                            break;
                        }
                        auto paths = tcp_http["path"];
                        for (auto path: paths) {
                            bean->stream->path = Node2QString(path);
                            break;
                        }
                    }
                    auto xhttp = NodeChild(proxy, {"xhttp-opts", "xhttp-opt"});
                    if (xhttp.IsMap()) {
                        bean->stream->network = "xhttp";
                        bean->stream->path = Node2QString(xhttp["path"]);
                        bean->stream->host = Node2QString(xhttp["host"]);
                        bean->stream->xhttp_mode = Node2QString(xhttp["mode"]);
                    }
                    // Clash VMess Reality (same reality-opts as VLESS)
                    auto reality = NodeChild(proxy, {"reality-opts"});
                    if (reality.IsMap()) {
                        bean->stream->security = "tls";
                        bean->stream->reality_pbk = Node2QString(reality["public-key"]);
                        bean->stream->reality_sid = Node2QString(reality["short-id"]);
                    }
                    bean->stream->utlsFingerprint = Node2QString(proxy["client-fingerprint"]);
                    auto alpn = Node2QStringList(proxy["alpn"]);
                    if (!alpn.isEmpty()) bean->stream->alpn = alpn.join(",");
                } else if (type_clash == "hysteria2") {
                    auto bean = ent->Hysteria2Bean();
                    bean->auth = Node2QString(proxy["password"]);
                    bean->obfsType = Node2QString(proxy["obfs"]);
                    bean->obfsPassword = Node2QString(proxy["obfs-password"]);
                    if (!bean->obfsPassword.isEmpty() && bean->obfsType.isEmpty()) bean->obfsType = "salamander";
                    bean->sni = Node2QString(proxy["sni"]);
                    bean->allowInsecure = NodeSkipCertVerify(proxy);
                    bean->pinSHA256 = Node2QString(proxy["fingerprint"]);
                    bean->hopPort = Node2QString(proxy["ports"]);
                    auto upMbps = Node2QString(proxy["up"]).split(" ")[0].toInt();
                    auto downMbps = Node2QString(proxy["down"]).split(" ")[0].toInt();
                    if (upMbps > 0) bean->uploadMbps = upMbps;
                    if (downMbps > 0) bean->downloadMbps = downMbps;
                } else if (type_clash == "ssh") {
                    auto bean = ent->SSHBean();
                    bean->username = Node2QString(proxy["username"]);
                    bean->password = Node2QString(proxy["password"]);
                    bean->privateKey = Node2QString(proxy["private-key"]);
                    bean->privateKeyPassphrase = Node2QString(proxy["private-key-passphrase"]);
                    auto hostKeys = Node2QStringList(proxy["host-key"]);
                    if (!hostKeys.isEmpty()) {
                        bean->hostKeyFingerprint = hostKeys[0];
                        bean->insecureIgnoreHostKey = false; // pinned key is respected
                    }
                } else if (type_clash == "hysteria") {
                    auto bean = ent->HysteriaBean();

                    bean->allowInsecure = NodeSkipCertVerify(proxy);
                    auto alpn = Node2QStringList(proxy["alpn"]);
                    if (!alpn.isEmpty()) bean->alpn = alpn[0];
                    bean->sni = Node2QString(proxy["sni"]);

                    bean->name = Node2QString(proxy["name"]);
                    bean->serverAddress = Node2QString(proxy["server"]);
                    bean->serverPort = Node2Int(proxy["port"]);
                    if (bean->serverPort == 0) bean->hopPort = Node2QString(proxy["port"]);

                    auto auth_str = FIRST_OR_SECOND(Node2QString(proxy["auth_str"]), Node2QString(proxy["auth-str"]));
                    auto auth = Node2QString(proxy["auth"]);
                    if (!auth_str.isEmpty()) {
                        bean->authPayloadType = fmt::HysteriaBean::hysteria_auth_string;
                        bean->authPayload = auth_str;
                    }
                    if (!auth.isEmpty()) {
                        bean->authPayloadType = fmt::HysteriaBean::hysteria_auth_base64;
                        bean->authPayload = auth;
                    }

                    if (Node2Bool(proxy["disable_mtu_discovery"]) || Node2Bool(proxy["disable-mtu-discovery"])) bean->disableMtuDiscovery = true;
                    bean->streamReceiveWindow = Node2Int(proxy["recv-window"]);
                    bean->connectionReceiveWindow = Node2Int(proxy["recv-window-conn"]);

                    auto upMbps = Node2QString(proxy["up"]).split(" ")[0].toInt();
                    auto downMbps = Node2QString(proxy["down"]).split(" ")[0].toInt();
                    if (upMbps > 0) bean->uploadMbps = upMbps;
                    if (downMbps > 0) bean->downloadMbps = downMbps;
                } else if (type == "wireguard" || type == "amneziawg") {
                    auto bean = ent->WireGuardBean();
                    bean->privateKey = FIRST_OR_SECOND(Node2QString(proxy["private-key"]), Node2QString(proxy["private_key"]));
                    bean->peerPublicKey = FIRST_OR_SECOND(Node2QString(proxy["public-key"]), Node2QString(proxy["public_key"]));
                    bean->presharedKey = FIRST_OR_SECOND(Node2QString(proxy["pre-shared-key"]), Node2QString(proxy["preshared-key"]));
                    auto ip = Node2QString(proxy["ip"]);
                    auto ipv6 = Node2QString(proxy["ipv6"]);
                    bean->addresses = ip;
                    if (!ipv6.isEmpty()) bean->addresses += (bean->addresses.isEmpty() ? "" : ", ") + ipv6;
                    if (bean->addresses.isEmpty()) bean->addresses = Node2QStringList(proxy["address"]).join(", ");
                    bean->dns = Node2QStringList(proxy["dns"]).join(", ");
                    bean->mtu = Node2Int(proxy["mtu"]);
                    bean->reserved = Node2QStringList(proxy["reserved"]).join(",");
                    auto allowed = Node2QStringList(proxy["allowed-ips"]);
                    if (!allowed.isEmpty()) bean->allowedIPs = allowed.join(", ");
                    bean->persistentKeepalive = Node2Int(proxy["persistent-keepalive"]);
                    auto awg = NodeChild(proxy, {"amnezia-wg-option", "amnezia-wg-options", "amnezia"});
                    if (awg.IsMap()) {
                        bean->amnezia = true;
                        ent->type = "amneziawg";
                        bean->jc = Node2Int(awg["jc"]);
                        bean->jmin = Node2Int(awg["jmin"]);
                        bean->jmax = Node2Int(awg["jmax"]);
                        bean->s1 = Node2Int(awg["s1"]);
                        bean->s2 = Node2Int(awg["s2"]);
                        bean->s3 = Node2Int(awg["s3"]);
                        bean->s4 = Node2Int(awg["s4"]);
                        bean->h1 = Node2QString(awg["h1"]);
                        bean->h2 = Node2QString(awg["h2"]);
                        bean->h3 = Node2QString(awg["h3"]);
                        bean->h4 = Node2QString(awg["h4"]);
                        bean->i1 = Node2QString(awg["i1"]);
                        bean->i2 = Node2QString(awg["i2"]);
                        bean->i3 = Node2QString(awg["i3"]);
                        bean->i4 = Node2QString(awg["i4"]);
                        bean->i5 = Node2QString(awg["i5"]);
                        bean->headerProtectionKey = Node2QString(awg["header-protection-key"]);
                        bean->contentPaddingAddition = Node2QString(awg["content-padding-addition"]);
                        bean->randomTrailers = Node2Bool(awg["random-trailers"]);
                        bean->disableCookies = Node2Bool(awg["disable-cookies"]);
                        bean->rekeyAfterTime = Node2QString(awg["rekey-after-time"]);
                        bean->rekeyTimeout = Node2QString(awg["rekey-timeout"]);
                        bean->rejectAfterTime = Node2QString(awg["reject-after-time"]);
                        bean->keepaliveTimeout = Node2QString(awg["keepalive-timeout"]);
                        bean->maxHandshakeAttempts = Node2QString(awg["max-handshake-attempts"]);
                    }
                    // peers: [{server, port, public-key, allowed-ips, ...}]
                    auto peers = proxy["peers"];
                    if (peers.IsSequence() && peers.size() > 0) {
                        auto peer = peers[0];
                        if (bean->peerPublicKey.isEmpty()) bean->peerPublicKey = Node2QString(peer["public-key"]);
                        if (bean->presharedKey.isEmpty()) bean->presharedKey = Node2QString(peer["pre-shared-key"]);
                        auto pserver = Node2QString(peer["server"]);
                        if (!pserver.isEmpty()) bean->serverAddress = pserver;
                        auto pport = Node2Int(peer["port"]);
                        if (pport > 0) bean->serverPort = pport;
                        auto pallowed = Node2QStringList(peer["allowed-ips"]);
                        if (!pallowed.isEmpty()) bean->allowedIPs = pallowed.join(", ");
                        auto preserved = Node2QStringList(peer["reserved"]);
                        if (!preserved.isEmpty()) bean->reserved = preserved.join(",");
                    }
                    if (type == "amneziawg") bean->amnezia = true;
                    if (bean->privateKey.isEmpty() || bean->peerPublicKey.isEmpty()) continue;
                } else if (type_clash == "dnstt") {
                    auto bean = ent->DnsttBean();
                    bean->domain = FIRST_OR_SECOND(Node2QString(proxy["domain"]), Node2QString(proxy["server"]));
                    bean->pubkey = FIRST_OR_SECOND(Node2QString(proxy["pubkey"]), Node2QString(proxy["public-key"]));
                    bean->resolver = FIRST_OR_SECOND(Node2QString(proxy["resolver"]), Node2QString(proxy["dns"]));
                    if (bean->resolver.isEmpty()) bean->resolver = "8.8.8.8:53";
                    bean->resolverType = Node2QString(proxy["resolver-type"], bean->resolver.startsWith("http") ? "doh" : "udp");
                    bean->allowInsecure = NodeSkipCertVerify(proxy);
                    bean->SyncServerFromResolver();
                    if (bean->domain.isEmpty() || bean->pubkey.isEmpty()) continue;
                } else if (type_clash == "slipstream") {
                    auto bean = ent->SlipstreamBean();
                    bean->domain = FIRST_OR_SECOND(Node2QString(proxy["domain"]), Node2QString(proxy["server"]));
                    bean->resolver = FIRST_OR_SECOND(Node2QString(proxy["resolver"]), Node2QString(proxy["dns"]));
                    if (bean->resolver.isEmpty()) bean->resolver = "8.8.8.8:53";
                    bean->congestionControl = Node2QString(proxy["congestion-control"]);
                    bean->allowInsecure = NodeSkipCertVerify(proxy);
                    bean->SyncServerFromResolver();
                    if (bean->domain.isEmpty()) continue;
                } else if (type_clash == "openvpn") {
                    auto bean = ent->OpenVpnBean();
                    bean->username = Node2QString(proxy["username"]);
                    bean->password = Node2QString(proxy["password"]);
                    bean->allowInsecure = NodeSkipCertVerify(proxy);
                    auto cfg = FIRST_OR_SECOND(Node2QString(proxy["config"]), Node2QString(proxy["config-text"]));
                    if (cfg.isEmpty()) {
                        auto decoded = DecodeB64IfValid(Node2QString(proxy["config-base64"]),
                                                        QByteArray::Base64Option::Base64UrlEncoding);
                        cfg = QString::fromUtf8(decoded);
                    }
                    auto user = bean->username, pass = bean->password;
                    auto insecure = bean->allowInsecure;
                    if (cfg.isEmpty() || !bean->TryParseConfig(cfg)) continue;
                    bean->username = user;
                    bean->password = pass;
                    bean->allowInsecure = insecure;
                } else {
                    continue;
                }

                if (needFix) RawUpdater_FixEnt(ent);
                profileManager->AddProfile(ent, gid_add_to);
                update_counter++;
            }
        } catch (const YAML::Exception &ex) {
            runOnUiThread([=] {
                MessageBoxWarning("YAML Exception", ex.what());
            });
        }
#endif
    }

    // 在新的 thread 运行
    void GroupUpdater::AsyncUpdate(const QString &str, int _sub_gid, const std::function<void()> &finish) {
        auto content = str.trimmed();
        bool asURL = false;

        if (_sub_gid < 0 && (content.startsWith("http://") || content.startsWith("https://"))) {
            auto items = QStringList{QObject::tr("As Subscription"), QObject::tr("As link")};
            bool ok;
            auto a = QInputDialog::getItem(nullptr,
                                           QObject::tr("url detected"),
                                           QObject::tr("%1\nHow to update?").arg(content),
                                           items, 0, false, &ok);
            if (!ok) return;
            if (items.indexOf(a) == 0) asURL = true;
        }

        // mod6: single-flight. Concurrent updates (button + manage
        // groups + clipboard) mutated profileManager from several
        // worker threads at once while the UI read it.
        static std::atomic<bool> updating{false};
        if (updating.exchange(true)) {
            MW_show_log(QObject::tr("[Subscription] Update already in progress, ignoring."));
            if (finish != nullptr) runOnUiThread(finish);
            return;
        }
        runOnNewThread([=] {
            Update(str, _sub_gid, asURL);
            updating = false;
            emit asyncUpdateCallback(_sub_gid);
            // mod6: finish callbacks touch UI / start the next group
            // update; they must not run on the worker thread.
            if (finish != nullptr) runOnUiThread(finish);
        });
    }

    void GroupUpdater::Update(const QString &_str, int _sub_gid, bool _not_sub_as_url) {
        // 创建 rawUpdater
        NekoRay::dataStore->imported_count = 0;
        auto rawUpdater = std::make_unique<RawUpdater>();
        rawUpdater->gid_add_to = _sub_gid;

        // 准备
        QString sub_user_info;
        bool asURL = _sub_gid >= 0 || _not_sub_as_url; // 把 _str 当作 url 处理（下载内容）
        auto content = _str.trimmed();
        auto group = profileManager->GetGroup(_sub_gid);
        if (group != nullptr && group->archive) return;

        // 网络请求
        if (asURL) {
            auto groupName = group == nullptr ? content : group->name;
            MW_show_log(">>>>>>>> " + QObject::tr("Requesting subscription: %1").arg(groupName));

            auto resp = NetworkRequestHelper::HttpGet(content);
            if (!resp.error.isEmpty()) {
                MW_show_log("<<<<<<<< " + QObject::tr("Requesting subscription %1 error: %2").arg(groupName, resp.error + "\n" + resp.data));
                return;
            }

            content = resp.data;
            sub_user_info = NetworkRequestHelper::GetHeader(resp.header, "Subscription-UserInfo");

            MW_show_log("<<<<<<<< " + QObject::tr("Subscription request fininshed: %1").arg(groupName));
        }

        QList<QSharedPointer<ProxyEntity>> in;  // before update
        QList<QSharedPointer<ProxyEntity>> out; // after update (panel order)

        // mod5: snapshot old profiles + running/remembered identity.
        // Nothing is deleted yet: parse first, so a broken/empty panel
        // response cannot wipe the group.
        int runningOldId = -1;
        QString runningExact, runningLoose, runningName;
        int rememberOldId = -1;
        QString rememberExact, rememberLoose;
        int appModeOldId = -1; // mod10
        QString appModeExact, appModeLoose;
        if (group != nullptr) {
            in = group->Profiles();
            for (const auto &ent: in) {
                if (ent->id == dataStore->started_id) {
                    runningOldId = ent->id;
                    runningExact = ExactIdentity(ent);
                    runningLoose = LooseIdentity(ent);
                    runningName = ent->bean->DisplayTypeAndName();
                }
                if (ent->id == dataStore->remember_id) {
                    rememberOldId = ent->id;
                    rememberExact = ExactIdentity(ent);
                    rememberLoose = LooseIdentity(ent);
                }
                if (ent->id == dataStore->appmode_profile_id) {
                    appModeOldId = ent->id;
                    appModeExact = ExactIdentity(ent);
                    appModeLoose = LooseIdentity(ent);
                }
            }
        }

        // hook.js
        auto source = qjs::ReadHookJS();
        if (!source.isEmpty()) {
            qjs::QJS js(source);
            auto js_result = js.EvalFunction("hook.hook_import", content);
            if (content != js_result) {
                MW_show_log("hook.js modified your import content.");
                content = js_result;
            }
        }

        // Parse and add new profiles (fresh ids, exact panel order,
        // duplicates kept as listed).
        rawUpdater->update(content);

        if (group != nullptr) {
            ProfileFilter::OnlyInSrc_ByPointer(group->Profiles(), in, out);

            if (out.isEmpty()) {
                MW_show_log("<<<<<<<< " + QObject::tr(
                    "Change of %1: subscription returned no valid profiles, keeping existing %2 profile(s).")
                    .arg(group->name).arg(in.length()));
                MW_dialog_message("SubUpdater", "finish-dingyue");
                return;
            }

            // Stop the running profile if it is in this group, so it
            // can be deleted and rematched to its fresh copy.
            bool wasRunning = runningOldId >= 0;
            if (wasRunning) {
                MW_show_log(QObject::tr("[Subscription] Stopping running profile %1 for full-replace update...")
                                .arg(runningName));
                SubUpdaterUiMessage("stop-running");
                if (dataStore->started_id == runningOldId) {
                    // No UI to stop it (or stop failed): clear the id
                    // so deletion is not silently skipped.
                    dataStore->started_id = -1919;
                }
            }

            // Full replace: remove every old profile in the group,
            // even unchanged ones. Fresh entries lose latency/traffic/
            // speed results by design (user asked for complete removal
            // and re-listing in panel order).
            int removed = 0;
            for (const auto &ent: in) {
                profileManager->DeleteProfile(ent->id);
                removed++;
            }

            // Panel order is the new order (fresh ids already ascend
            // in panel order; write group order explicitly too).
            group->order.clear();
            for (const auto &ent: out) group->order.push_back(ent->id);
            group->last_update = QDateTime::currentSecsSinceEpoch();
            group->info = sub_user_info;
            group->Save();

            MW_show_log("<<<<<<<< " + QObject::tr(
                "Change of %1: removed %2 old profile(s), added %3 profile(s) in panel order.")
                .arg(group->name).arg(removed).arg(out.length()));

            // mod5: remap chain profiles (any group) that referenced
            // replaced ids, by identity, so chains keep working.
            {
                QMap<int, int> idRemap;
                for (const auto &oldEnt: in) {
                    auto match = FindRematch(out, ExactIdentity(oldEnt), LooseIdentity(oldEnt));
                    if (match != nullptr) idRemap[oldEnt->id] = match->id;
                }
                if (!idRemap.isEmpty()) {
                    for (const auto &ent: profileManager->profiles) {
                        if (ent->type != "chain") continue;
                        auto *chain = ent->ChainBean();
                        bool changed = false;
                        for (auto &cid: chain->list) {
                            if (idRemap.contains(cid)) {
                                cid = idRemap[cid];
                                changed = true;
                            }
                        }
                        if (changed) ent->Save();
                    }
                }
            }

            // Rematch remembered profile (when not the running one).
            if (rememberOldId >= 0 && rememberOldId != runningOldId) {
                auto match = FindRematch(out, rememberExact, rememberLoose);
                dataStore->remember_id = match != nullptr ? match->id : -1919;
                dataStore->Save();
                MW_show_log(match != nullptr
                                ? QObject::tr("[Subscription] Remembered profile rematched to new entry #%1.")
                                      .arg(match->id)
                                : QObject::tr("[Subscription] Remembered profile is no longer in the panel; cleared."));
            }

            // mod10: rematch App Mode selected profile.
            if (appModeOldId >= 0) {
                auto match = FindRematch(out, appModeExact, appModeLoose);
                dataStore->appmode_profile_id = match != nullptr ? match->id : -1919;
                if (match != nullptr) dataStore->appmode_profile_name = match->bean->name;
                dataStore->Save();
                MW_show_log(match != nullptr
                                ? QObject::tr("[Subscription] Split connection config rematched to new entry #%1.")
                                      .arg(match->id)
                                : QObject::tr("[Subscription] Split connection config is no longer in the "
                                              "panel; pick another in Split connection."));
            }

            // Restart the running profile's fresh copy, if still present.
            if (wasRunning) {
                auto match = FindRematch(out, runningExact, runningLoose);
                if (match != nullptr) {
                    MW_show_log(QObject::tr("[Subscription] Restarting %1 as new entry #%2.")
                                    .arg(match->bean->DisplayTypeAndName()).arg(match->id));
                    SubUpdaterUiMessage("start-profile," + Int2String(match->id));
                } else {
                    MW_show_log(QObject::tr("[Subscription] Running profile %1 is no longer in the panel; "
                                            "stopped and not restarted.").arg(runningName));
                    if (dataStore->remember_id == runningOldId) {
                        dataStore->remember_id = -1919;
                        dataStore->Save();
                    }
                }
            }

            MW_dialog_message("SubUpdater", "finish-dingyue");
        } else {
            NekoRay::dataStore->imported_count = rawUpdater->update_counter;
            MW_dialog_message("SubUpdater", "finish");
        }
    }
} // namespace NekoRay::sub
