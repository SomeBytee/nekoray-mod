#pragma once

// mod10: App Mode (per-app full tunnel, Netch ProcessMode style).
// mod16: the Split connection engine is ProxiFyre v2.12.0 (Windows
// Packet Filter / NDISRD driver), replacing the WinDivert appcore
// engine of mod10-15. The appcore source stays in go/cmd/appcore
// for the WinDivert track, but nothing in the GUI uses or embeds it.
//
// Pure helpers, harness-tested:
//  - MakeAppModeCoreConfig: rewrite a normal BuildConfig result into
//    a PRIVATE instance config: localhost SOCKS inbounds on hidden
//    ports, no HTTP/TUN/custom inbounds, routing reduced to
//    chain-mapping + mod31 capture-then-sniff rules (see
//    main/SplitStats.hpp for the exact order) + final proxy.
//    Domain/IP/app/Microsoft rules of the main instance do NOT apply
//    here: traffic that reaches this instance is, by definition,
//    selected-app traffic that must go through the selected profile
//    (deliberate direct exceptions: loopback/link-local always,
//    private/LAN without a sniffed domain while the LAN checkbox
//    is on).
//  - BuildProxiFyreConfigJson: app-config.json for the engine.
//    mod62: the dns section replicates the working
//    ProxiFyre GUI configuration exactly. Checkbox ON
//    (default) + any routed entry: mode "Proxy", proxyId =
//    the FIRST routed real rule (its endpoint is that
//    entry's private relay port, so queries reach the
//    private core slot whose port-53 rule sends them to
//    dns-out through the pinned Split config, resolver
//    1.1.1.1 -- NOT the main connection's SOCKS, which the
//    standalone GUI used; Split DNS must follow the Split
//    config even when it differs from main), and
//    serverOverride EMPTY (null, as the GUI writes it; the
//    mod54-61 synthetic fake-app rule + relay-base endpoint
//    + 1.1.1.1 override are gone). Adapter DNS is left
//    completely untouched (the mod55 adapter switch is
//    disabled; the GUI setup that works never touches it).
//    Checkbox OFF, no routed entry, or unpinnable server
//    hostname: mode "Direct" (conventional DNS stays on
//    the adapter/system resolver). Windows conventional
//    DNS is owned by Dnscache (svchost.exe), not by the
//    routed app, so engine DNS policy is global: while
//    Proxy mode is on, Direct/unlisted programs'
//    conventional DNS queries may also be tunneled; their
//    traffic itself stays direct/untouched, and
//    Everything off still captures no unlisted traffic.
//    Engine bypassLan is always false so selected
//    apps' private destinations are captured; LAN-direct
//    lives in the private core instead.
//  - VerifyProxiFyreFiles: pinned-hash check of proxifyre/.

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMap>
#include <QString>
#include <QStringList>
#include <QUrl>

#include <mutex>

#include "main/AppRoutingEntries.hpp"
#include "main/SplitStats.hpp"

namespace NekoRay::appmode {

    inline bool IsMappingTag(const QString &tag) { return tag.endsWith(QStringLiteral("-mapping")); }

    // Split options (panel checkboxes + legacy stored values).
    struct ProxiFyreOptions {
        bool includeChildren = true; // route descendants of matched apps too
        // mod31: the old "Route DNS through tunnel" checkbox is
        // gone and this stored value is IGNORED (kept only so old
        // settings/harnesses load unchanged).
        bool dnsProxy = false;
        // mod62: "DNS through Split config (ProxiFyre DNS
        // Proxy)" checkbox, default ON, persisted as
        // appmode_dns_through_split (a NEW key, so the
        // default is truly ON even where the legacy
        // appmode_dns_proxy value was migrated off).
        // ON + any routed entry = engine dns mode Proxy via
        // the first routed real rule, empty serverOverride,
        // adapter DNS untouched. OFF = dns mode Direct.
        bool dnsThroughSplit = true;
        // "Keep LAN destinations direct" checkbox. mod31
        // semantics: implemented in the PRIVATE CORE (private/
        // LAN destination with no sniffed domain -> direct),
        // never as engine bypassLan (always false, so a
        // poisoned private answer for a selected app is still
        // captured and rescued by sniffing). Off = private
        // destinations are proxied too; loopback/link-local
        // stay direct either way.
        bool bypassLan = true;
        // Legacy mod26-28 fields, accepted and ignored since
        // mod29/mod31 (the mod28 harness still exercises them):
        // "respect system DNS" never reaches the engine config.
        bool dnsRespectSystem = true; // legacy default, ignored
        // mod43 domain/IP rules (empty = mod42 exactly).
        QList<SplitDomainRule> domainRules;
        // mod53 bootstrap pinning: Split config server
        // hostname(s) pre-resolved via system/adapter DNS
        // BEFORE engine capture starts (ui/app_mode.cpp),
        // pinned to IPs in the private core so dns-out /
        // captured DNS never depends on resolving the proxy
        // server through the tunnel itself (bootstrap loop:
        // Everything Full/TcpOnly DNS -> dns-out -> VMess
        // whose server hostname lookup was captured too).
        // bootstrapHosts = every server hostname found (even
        // unpinned, for the direct-DNS fallback rule);
        // bootstrapPins = host -> resolved IP.
        QStringList bootstrapHosts;
        QMap<QString, QString> bootstrapPins;
        // False when a server hostname could not be
        // pre-resolved (system DNS and the mod54 DoH
        // fallback both failed): engine DNS Proxy stays OFF
        // this session (no bootstrap loop), TCP routing +
        // SNI rescue still work, clear log tells the user.
        bool dnsTunnelBootstrapOk = true;
        QString dnsServerOverride;
        bool DnsPreserveDestination() const {
            return dnsRespectSystem && !dnsServerOverride.isEmpty();
        }
    };

    // Legacy mod26-28 helper, kept for stored-settings/harness
    // compatibility; the result is never written to the engine
    // config (mod62 serverOverride is always empty/null).
    inline QString ResolveDnsOverride(bool respectSystemDns,
                                      const QStringList &adapterDnsServers) {
        if (respectSystemDns && !adapterDnsServers.isEmpty())
            return adapterDnsServers.first();
        return QStringLiteral("1.1.1.1");
    }

    // Resolver conventional DNS is forwarded to, over TCP
    // through the Split profile (private-core dns-out
    // outbound). mod62: this is NOT written as the engine
    // serverOverride -- the working ProxiFyre GUI leaves
    // that field empty (null), so the engine preserves the
    // originally queried server and the private core's
    // port-53 rule decides (dns-out, resolver 1.1.1.1); no
    // query reaches the adapter resolver either way.
    inline QString SplitDnsOutAddress() { return QStringLiteral("1.1.1.1"); }
    inline QString DnsProxyServerOverride() { return QString(); }
    // Legacy mod54-61 synthetic DNS-only rule id/appName.
    // mod62 no longer emits it: dns.proxyId selects the
    // first routed REAL rule, exactly like the ProxiFyre
    // GUI's proxy dropdown. Kept only so old harnesses and
    // logs referencing the names still resolve.
    inline QString SplitDnsRuleId() {
        return QStringLiteral("nekoray-split-dns");
    }
    inline QString SplitDnsRuleAppName() {
        return QStringLiteral("nekoray-split-dns-only.invalid.exe");
    }


    // ---- mod53 Split bootstrap pinning ----
    // The Split profile's own server hostname must never be
    // resolved through the tunnel it bootstraps. With
    // Everything DNS capture on, the core's lookup of e.g. a
    // VMess server hostname was itself captured into dns-out,
    // which dials through that same VMess outbound: lookup
    // fails forever, nothing routes (unchecking UDP "fixed"
    // it by disabling DNS capture). Fix: pre-resolve server
    // hostname(s) via system/adapter DNS before capture
    // starts (ui/app_mode.cpp, refreshed on every start /
    // live apply / new generation) and pin the IP in the
    // private core outbound + mapping inbounds, keeping
    // SNI/Host/authority names exactly as configured. Only
    // the server hostname itself is looked up on adapter DNS
    // (same as the main config's domainListDNSDirect);
    // routed user traffic still re-resolves through the
    // tunnel and never touches adapter DNS.
    inline bool SplitIsIpLiteral(const QString &host) {
        auto h = host.trimmed();
        if (h.startsWith('[') && h.endsWith(']')) h = h.mid(1, h.length() - 2);
        return !QHostAddress(h).isNull();
    }
    // A dial-address value worth pre-resolving: a hostname,
    // not an IP, localhost, URL, wildcard or geo rule.
    inline bool SplitIsBootstrapHostname(const QString &value) {
        const auto h = value.trimmed();
        if (h.isEmpty() || h.length() > 253) return false;
        if (h.compare(QStringLiteral("localhost"), Qt::CaseInsensitive) == 0)
            return false;
        if (SplitIsIpLiteral(h)) return false;
        for (const QChar c : h) {
            if (!(c.isLetterOrNumber() || c == '.' || c == '-' || c == '_'))
                return false;
        }
        return h.front().isLetterOrNumber();
    }
    // mod54 pin hardening: a system-DNS answer that is
    // loopback/private/link-local/CGNAT/multicast/unspecified
    // for a public server hostname is exactly the poisoned/
    // filtered shape (127.0.0.1, private) -- or a genuine LAN
    // server. It is never trusted silently: ui/app_mode.cpp
    // tries IP-literal DoH fallback first and only keeps
    // such an answer when DoH also fails (LAN case), with a
    // warning log. Public answers pin as before (mod53).
    inline bool SplitPinIpLooksPoisoned(const QString &ip) {
        QHostAddress addr(ip.trimmed());
        if (addr.isNull()) return true;
        if (addr.isLoopback() || addr.isMulticast() ||
            addr.isBroadcast() || addr.isLinkLocal()) return true;
        bool ok = false;
        const quint32 v4 = addr.toIPv4Address(&ok);
        if (ok) {
            const quint32 a = (v4 >> 24) & 0xff, b = (v4 >> 16) & 0xff;
            if (a == 0 || a == 10 || a == 127) return true;
            if (a == 172 && b >= 16 && b <= 31) return true;
            if (a == 192 && b == 168) return true;
            if (a == 169 && b == 254) return true;
            if (a == 100 && b >= 64 && b <= 127) return true; // CGNAT
            if (a >= 224) return true;
            return false;
        }
        const QString s = ip.trimmed().toLower();
        return s == QStringLiteral("::") || s == QStringLiteral("::1") ||
               s.startsWith(QStringLiteral("fe8")) ||
               s.startsWith(QStringLiteral("fe9")) ||
               s.startsWith(QStringLiteral("fea")) ||
               s.startsWith(QStringLiteral("feb")) ||
               s.startsWith(QStringLiteral("fc")) ||
               s.startsWith(QStringLiteral("fd")) ||
               s.startsWith(QStringLiteral("ff"));
    }
    // IP-literal DoH (dns-json) endpoints for the pin
    // fallback: no hostname lookup needed to reach them, and
    // they bypass the adapter resolver entirely. Only the
    // Split server hostname is queried, only when system
    // DNS failed or returned a poisoned-looking answer.
    inline QStringList SplitBootstrapDohUrls(const QString &host) {
        const QString name =
            QString::fromUtf8(QUrl::toPercentEncoding(host.trimmed()));
        QStringList urls;
        for (const auto &base : {QStringLiteral("https://8.8.8.8/dns-query"),
                                 QStringLiteral("https://1.1.1.1/dns-query"),
                                 QStringLiteral("https://8.8.4.4/dns-query")})
            urls << base + QStringLiteral("?name=") + name +
                        QStringLiteral("&type=A");
        return urls;
    }
    // First A (then AAAA) answer from a dns-json response, or
    // "" when none/unparseable. CNAME answers are skipped:
    // the resolver already followed them into A records.
    inline QString SplitParseDohJson(const QByteArray &body) {
        const auto doc = QJsonDocument::fromJson(body);
        if (!doc.isObject()) return QString();
        QString aaaa;
        for (const auto &v : doc.object().value(QStringLiteral("Answer")).toArray()) {
            const auto ans = v.toObject();
            const int type = ans.value(QStringLiteral("type")).toInt();
            const QString data = ans.value(QStringLiteral("data")).toString().trimmed();
            if (data.isEmpty() || QHostAddress(data).isNull()) continue;
            if (type == 1) return data;
            if (type == 28 && aaaa.isEmpty()) aaaa = data;
        }
        return aaaa;
    }
    // Host part of an endpoint value "host:port" /
    // "[v6]:port" / bare host; "" when not endpoint-shaped.
    inline QString SplitEndpointHost(const QString &value, QString *portOut = nullptr) {
        const auto v = value.trimmed();
        if (v.startsWith('[')) {
            const int close = v.indexOf(']');
            if (close < 0) return QString();
            if (portOut != nullptr)
                *portOut = v.mid(close + 1).startsWith(':') ? v.mid(close + 2) : QString();
            return v.mid(1, close - 1);
        }
        const int colon = v.lastIndexOf(':');
        if (colon > 0) {
            bool ok = false;
            v.mid(colon + 1).toInt(&ok);
            if (ok) {
                if (portOut != nullptr) *portOut = v.mid(colon + 1);
                return v.left(colon);
            }
        }
        if (portOut != nullptr) *portOut = QString();
        return v;
    }
    // Collect server hostnames from a generated core config
    // (outbound server/address, mapping inbound override)
    // or an external core's JSON config (server/endpoint).
    // SNI/Host keys are deliberately NOT collected: they are
    // names to keep, not addresses to dial.
    inline void SplitCollectBootstrapHosts(const QJsonValue &v, QStringList &out) {
        if (v.isObject()) {
            const auto obj = v.toObject();
            for (auto it = obj.begin(); it != obj.end(); ++it) {
                const QString key = it.key();
                if ((key == QStringLiteral("server") ||
                     key == QStringLiteral("address") ||
                     key == QStringLiteral("override_address") ||
                     key == QStringLiteral("endpoint")) &&
                    it.value().isString()) {
                    const QString host = SplitEndpointHost(it.value().toString());
                    if (SplitIsBootstrapHostname(host) &&
                        !out.contains(host, Qt::CaseInsensitive))
                        out << host;
                }
                SplitCollectBootstrapHosts(it.value(), out);
            }
        } else if (v.isArray()) {
            for (const auto &e : v.toArray()) SplitCollectBootstrapHosts(e, out);
        }
    }
    inline QStringList SplitBootstrapHostsIn(const QJsonObject &cfg) {
        QStringList out;
        SplitCollectBootstrapHosts(cfg, out);
        return out;
    }
    // Pin one dial-address value; returns changed.
    inline bool SplitPinAddressValue(QString &value,
                                     const QMap<QString, QString> &pins) {
        QString port;
        const QString host = SplitEndpointHost(value, &port);
        QString ip;
        for (auto it = pins.begin(); it != pins.end(); ++it)
            if (it.key().compare(host, Qt::CaseInsensitive) == 0) ip = it.value();
        if (ip.isEmpty()) return false;
        const QString ipHost = ip.contains(':') ? QStringLiteral("[%1]").arg(ip) : ip;
        value = port.isEmpty() ? ip : ipHost + QStringLiteral(":") + port;
        return true;
    }
    inline int SplitPinBootstrapWalk(QJsonValue &v,
                                     const QMap<QString, QString> &pins) {
        int changed = 0;
        if (v.isObject()) {
            auto obj = v.toObject();
            for (auto it = obj.begin(); it != obj.end(); ++it) {
                const QString key = it.key();
                QJsonValue child = it.value();
                if ((key == QStringLiteral("server") ||
                     key == QStringLiteral("address") ||
                     key == QStringLiteral("override_address") ||
                     key == QStringLiteral("endpoint")) &&
                    child.isString()) {
                    QString value = child.toString();
                    if (SplitPinAddressValue(value, pins)) {
                        child = value;
                        changed++;
                    }
                } else {
                    changed += SplitPinBootstrapWalk(child, pins);
                }
                obj[key] = child;
            }
            v = obj;
        } else if (v.isArray()) {
            auto arr = v.toArray();
            for (int i = 0; i < arr.size(); i++) {
                QJsonValue child = arr[i];
                changed += SplitPinBootstrapWalk(child, pins);
                arr[i] = child;
            }
            v = arr;
        }
        return changed;
    }
    // Server hostname an outbound dials (before pinning), or
    // "" for IP/loopback/external-SOCKS outbounds.
    inline QString SplitOutboundServerHost(const QJsonObject &outbound, bool isSingBox) {
        QString value;
        if (isSingBox) {
            value = outbound.value(QStringLiteral("server")).toString();
        } else {
            const auto settings = outbound.value(QStringLiteral("settings")).toObject();
            value = settings.value(QStringLiteral("address")).toString();
            if (value.isEmpty())
                for (const auto &k : {QStringLiteral("servers"), QStringLiteral("vnext")}) {
                    const auto arr = settings.value(k).toArray();
                    if (!arr.isEmpty())
                        value = arr.first().toObject().value(QStringLiteral("address")).toString();
                    if (!value.isEmpty()) break;
                }
        }
        const QString host = SplitEndpointHost(value);
        return SplitIsBootstrapHostname(host) ? host : QString();
    }
    // Pin every bootstrap hostname in a private core config
    // (proxy + split-entry copies + chain hops + mapping
    // inbounds). SNI/Host/authority that were implicit in
    // the server hostname are made explicit first, so TLS
    // and CDN routing keep the real name while the dial
    // goes to the pinned IP. Returns pin count.
    inline int PinSplitBootstrap(QJsonObject &cfg, bool isSingBox,
                                 const QMap<QString, QString> &pins) {
        if (pins.isEmpty()) return 0;
        auto outbounds = cfg.value(QStringLiteral("outbounds")).toArray();
        for (int i = 0; i < outbounds.size(); i++) {
            auto ob = outbounds[i].toObject();
            const QString host = SplitOutboundServerHost(ob, isSingBox);
            if (host.isEmpty()) continue;
            bool pinned = false;
            for (auto it = pins.begin(); it != pins.end(); ++it)
                if (it.key().compare(host, Qt::CaseInsensitive) == 0) pinned = true;
            if (!pinned) continue;
            if (isSingBox) {
                auto tls = ob.value(QStringLiteral("tls")).toObject();
                if (!tls.isEmpty() &&
                    tls.value(QStringLiteral("server_name")).toString().trimmed().isEmpty()) {
                    tls[QStringLiteral("server_name")] = host;
                    ob[QStringLiteral("tls")] = tls;
                }
                auto transport = ob.value(QStringLiteral("transport")).toObject();
                const QString type = transport.value(QStringLiteral("type")).toString();
                if (type == QStringLiteral("ws")) {
                    auto headers = transport.value(QStringLiteral("headers")).toObject();
                    if (headers.value(QStringLiteral("Host")).toString().isEmpty()) {
                        headers[QStringLiteral("Host")] = host;
                        transport[QStringLiteral("headers")] = headers;
                        ob[QStringLiteral("transport")] = transport;
                    }
                } else if (type == QStringLiteral("http") &&
                           transport.value(QStringLiteral("host")).toArray().isEmpty()) {
                    transport[QStringLiteral("host")] = QJsonArray{host};
                    ob[QStringLiteral("transport")] = transport;
                }
            } else {
                auto stream = ob.value(QStringLiteral("streamSettings")).toObject();
                if (!stream.isEmpty()) {
                    for (const auto &k : {QStringLiteral("tlsSettings"),
                                          QStringLiteral("realitySettings")}) {
                        auto sec = stream.value(k).toObject();
                        if (stream.contains(k) &&
                            sec.value(QStringLiteral("serverName")).toString().trimmed().isEmpty()) {
                            sec[QStringLiteral("serverName")] = host;
                            stream[k] = sec;
                        }
                    }
                    auto utls = stream.value(QStringLiteral("utlsSettings")).toObject();
                    if (!utls.isEmpty()) {
                        auto tls = utls.value(QStringLiteral("tlsConfig")).toObject();
                        if (tls.value(QStringLiteral("serverName")).toString().trimmed().isEmpty()) {
                            tls[QStringLiteral("serverName")] = host;
                            utls[QStringLiteral("tlsConfig")] = tls;
                            stream[QStringLiteral("utlsSettings")] = utls;
                        }
                    }
                    auto ws = stream.value(QStringLiteral("wsSettings")).toObject();
                    if (!ws.isEmpty()) {
                        auto headers = ws.value(QStringLiteral("headers")).toObject();
                        if (headers.value(QStringLiteral("Host")).toString().isEmpty()) {
                            headers[QStringLiteral("Host")] = host;
                            ws[QStringLiteral("headers")] = headers;
                            stream[QStringLiteral("wsSettings")] = ws;
                        }
                    }
                    auto http = stream.value(QStringLiteral("httpSettings")).toObject();
                    if (!http.isEmpty() &&
                        http.value(QStringLiteral("host")).toArray().isEmpty()) {
                        http[QStringLiteral("host")] = QJsonArray{host};
                        stream[QStringLiteral("httpSettings")] = http;
                    }
                    for (const auto &k : {QStringLiteral("grpcSettings"),
                                          QStringLiteral("xhttpSettings"),
                                          QStringLiteral("httpupgradeSettings")}) {
                        auto sec = stream.value(k).toObject();
                        const QString nameKey = k == QStringLiteral("grpcSettings")
                                                    ? QStringLiteral("authority")
                                                    : QStringLiteral("host");
                        if (!sec.isEmpty() && sec.value(nameKey).toString().isEmpty()) {
                            sec[nameKey] = host;
                            stream[k] = sec;
                        }
                    }
                    ob[QStringLiteral("streamSettings")] = stream;
                }
            }
            outbounds[i] = ob;
        }
        cfg[QStringLiteral("outbounds")] = outbounds;
        QJsonValue root = cfg;
        const int changed = SplitPinBootstrapWalk(root, pins);
        cfg = root.toObject();
        return changed;
    }
    // Pin an external core's JSON config text (direct
    // Hysteria/Hysteria2/SSH/WG/OpenVPN/Xray shapes):
    // server/endpoint/address dial values only, SNI keys
    // (sni/server_name/host) untouched. Returns the pinned
    // text, or "" when not JSON / nothing changed.
    inline QString PinSplitBootstrapExternalJson(const QString &text,
                                                 const QMap<QString, QString> &pins) {
        if (pins.isEmpty()) return QString();
        QJsonParseError err;
        const auto doc = QJsonDocument::fromJson(text.toUtf8(), &err);
        if (err.error != QJsonParseError::NoError || !doc.isObject()) return QString();
        QJsonValue root = doc.object();
        if (SplitPinBootstrapWalk(root, pins) == 0) return QString();
        return QString::fromUtf8(
            QJsonDocument(root.toObject()).toJson(QJsonDocument::Compact));
    }
    // isSingBox: coreConfig was generated by BuildConfigSingBox.
    // apps = the Split entry snapshot for this session, in slot
    // order (mod45: list position = slot; pass a padded
    // snapshot + explicit span for live edits). The "proxy"
    // outbound is duplicated per entry position
    // (split-entry-<slot>) for real per-entry statistics and
    // mode enforcement (see main/SplitStats.hpp). Empty apps =
    // no duplicates, everything unattributed on "proxy".
    // mod31: options.bypassLan is the LAN checkbox, implemented
    // here in the private core; options.dnsProxy (legacy) is
    // ignored -- mod62 DNS Proxy is the dnsThroughSplit
    // checkbox + SplitDnsProxyNeeded (engine side).
    // Rule order: chain-mapping, [V2Ray core-DNS dials], port 53
    // -> dns-out (base inbound + routed entries both
    // protocols; mod62 engine DNS forwards via the first
    // routed entry's slot),
    // loopback/link-local -> bypass, domain/IP rules, sniffed
    // domain -> entry/bypass, private/LAN no-domain -> bypass
    // (LAN checkbox on), per-entry inbound enforcement,
    // process fallback, final proxy (base inbound only in
    // practice: every slot inbound is decided earlier).
    // The private resolver is explicit and remote-only, so a
    // sniffed hostname is re-resolved through the tunnel and
    // never through the adapter resolver that produced the
    // (possibly poisoned) answer the app arrived with.
    // span = allocated port span (base + span-1 slot/headroom
    // inbounds). Pass it explicitly with a padded snapshot;
    // span <= 0 derives SplitPortSpan(apps) (unpadded apps).
    inline QJsonObject MakeAppModeCoreConfig(QJsonObject cfg, bool isSingBox, int socksPort,
                                             const QList<AppRoutingEntry> &appsIn,
                                             const ProxiFyreOptions &options,
                                             int span) {
        // mod52: Everything ON -> disabled listed slots
        // enforce the Everything mode (chain/stale-capture
        // traffic); Everything OFF -> apps unchanged (mod50).
        const QList<AppRoutingEntry> apps = SplitCoreEffectiveApps(appsIn);
        // mod53: pin pre-resolved server IP(s) before entry
        // duplication, so proxy + every split-entry copy +
        // chain hop + mapping inbound dial the IP and never
        // resolve the server hostname through dns-out/the
        // tunnel (bootstrap loop). SNI/Host kept (see
        // PinSplitBootstrap).
        PinSplitBootstrap(cfg, isSingBox, options.bootstrapPins);
        // Duplicate before rewriting rules; if there is no proxy
        // outbound to duplicate, entry rules must not be emitted
        // (they would reference missing outbounds).
        const bool entryOutbounds = splitstats::AddSplitEntryOutbounds(cfg, apps);
        bool hasProxy = false;
        for (const auto &v: cfg.value(QStringLiteral("outbounds")).toArray()) {
            if (v.toObject().value(QStringLiteral("tag")).toString() ==
                QStringLiteral("proxy"))
                hasProxy = true;
        }
        // Ensure the two outbounds the mod31 rules target exist
        // with exactly our shape, whatever the main builder (or a
        // custom config) emitted: dns-out forwards a selected
        // app's own port-53 query over TCP through the profile
        // to SplitDnsOutAddress(); bypass is the direct outbound
        // for loopback/LAN. An existing dns-out is replaced when
        // there is a proxy to chain through (the builder's
        // 8.8.8.8 shape must not survive); without a proxy an
        // existing dns-out is kept as-is and none is invented.
        bool hasDnsOut = false;
        {
            auto outbounds = cfg.value(QStringLiteral("outbounds")).toArray();
            QJsonArray kept;
            bool hasBypass = false;
            for (const auto &v: outbounds) {
                const auto tag = v.toObject().value(QStringLiteral("tag")).toString();
                if (tag == QStringLiteral("bypass")) hasBypass = true;
                if (tag == QStringLiteral("dns-out")) {
                    hasDnsOut = true;
                    if (hasProxy) continue; // replaced below
                }
                kept += v;
            }
            if (!hasBypass) {
                kept += isSingBox
                            ? QJsonObject{{QStringLiteral("type"), QStringLiteral("direct")},
                                          {QStringLiteral("tag"), QStringLiteral("bypass")}}
                            : QJsonObject{{QStringLiteral("protocol"), QStringLiteral("freedom")},
                                          {QStringLiteral("tag"), QStringLiteral("bypass")},
                                          // mod43: direct dials hostname via
                                          // system resolver, never Split DNS.
                                          {QStringLiteral("settings"),
                                           QJsonObject{{QStringLiteral("domainStrategy"),
                                                        QStringLiteral("AsIs")}}}};
            }
            if (hasProxy) {
                hasDnsOut = true;
                if (isSingBox) {
                    kept += QJsonObject{{QStringLiteral("type"), QStringLiteral("dns")},
                                        {QStringLiteral("tag"), QStringLiteral("dns-out")}};
                } else {
                    kept += QJsonObject{
                        {QStringLiteral("protocol"), QStringLiteral("dns")},
                        {QStringLiteral("tag"), QStringLiteral("dns-out")},
                        {QStringLiteral("settings"),
                         QJsonObject{{QStringLiteral("network"), QStringLiteral("tcp")},
                                     {QStringLiteral("port"), 53},
                                     {QStringLiteral("address"), SplitDnsOutAddress()},
                                     {QStringLiteral("userLevel"), 1}}},
                        {QStringLiteral("proxySettings"),
                         QJsonObject{{QStringLiteral("tag"), QStringLiteral("proxy")},
                                     {QStringLiteral("transportLayer"), true}}},
                    };
                }
            }
            cfg[QStringLiteral("outbounds")] = kept;
        }
        // No FakeDNS pool in the private instance: selected apps
        // must see/be rescued from real answers, not fake IPs.
        cfg.remove(QStringLiteral("fakedns"));

        // Inbounds: keep chain-mapping inbounds, drop everything else,
        // add our private SOCKS inbound(s). Sniffing override is
        // ON in both cores (mod31): the sniffed hostname replaces
        // the destination, so the entry outbound dials by name
        // and re-resolves through the tunnel. No fakedns override.
        QJsonArray inbounds;
        for (const auto &v: cfg.value(QStringLiteral("inbounds")).toArray()) {
            auto obj = v.toObject();
            if (IsMappingTag(obj.value(QStringLiteral("tag")).toString())) inbounds += obj;
        }
        if (span <= 0) span = splitstats::SplitPortSpan(apps);
        if (isSingBox) {
            auto makeInbound = [&](const QString &tag, int port) {
                return QJsonObject{
                    {QStringLiteral("type"), QStringLiteral("mixed")},
                    {QStringLiteral("tag"), tag},
                    {QStringLiteral("listen"), QStringLiteral("127.0.0.1")},
                    {QStringLiteral("listen_port"), port},
                    {QStringLiteral("sniff"), true},
                    {QStringLiteral("sniff_override_destination"), true},
                };
            };
            inbounds += makeInbound(QStringLiteral("mixed-in"), socksPort);
            // mod23 per-entry inbounds (attribution by port).
            for (int i = 0; i < span - 1; i++) {
                inbounds += makeInbound(splitstats::SplitEntryInboundTag(i),
                                        splitstats::SplitEntryPort(socksPort, i));
            }
        } else {
            auto makeInbound = [&](const QString &tag, int port) {
                return QJsonObject{
                    {QStringLiteral("tag"), tag},
                    {QStringLiteral("protocol"), QStringLiteral("socks")},
                    {QStringLiteral("listen"), QStringLiteral("127.0.0.1")},
                    {QStringLiteral("port"), port},
                    {QStringLiteral("settings"), QJsonObject{{QStringLiteral("udp"), true}}},
                    {QStringLiteral("sniffing"),
                     QJsonObject{
                         {QStringLiteral("enabled"), true},
                         {QStringLiteral("destOverride"),
                          QJsonArray{QStringLiteral("http"), QStringLiteral("tls"),
                                     QStringLiteral("quic")}},
                         {QStringLiteral("metadataOnly"), false},
                         {QStringLiteral("routeOnly"), false},
                     }},
                };
            };
            inbounds += makeInbound(QStringLiteral("socks-in"), socksPort);
            // mod23 per-entry inbounds (attribution by port).
            for (int i = 0; i < span - 1; i++) {
                inbounds += makeInbound(splitstats::SplitEntryInboundTag(i),
                                        splitstats::SplitEntryPort(socksPort, i));
            }
        }
        cfg[QStringLiteral("inbounds")] = inbounds;

        if (isSingBox) {
            QJsonArray rules;
            auto route = cfg.value(QStringLiteral("route")).toObject();
            // 1. Chain-mapping rules, unchanged precedence.
            for (const auto &v: route.value(QStringLiteral("rules")).toArray()) {
                auto rule = v.toObject();
                bool mapping = false;
                for (const auto &in: rule.value(QStringLiteral("inbound")).toArray()) {
                    if (IsMappingTag(in.toString())) mapping = true;
                }
                if (mapping) rules += rule;
            }
            // 3. Port-53 -> dns-out (mod62: engine DNS Proxy
            // forwards via the first routed entry's slot;
            // routed entries both protocols; Direct app-own
            // DNS bypasses).
            if (hasDnsOut)
                for (const auto &rule : splitstats::SplitDnsPortRulesSingBox(
                         apps, span, options.domainRules))
                    rules += rule;
            // 4. mod52: localhost by NAME always direct, then
            // domain/IP rules and sniffed-domain rescue BEFORE
            // loopback/LAN CIDR-direct: a filtered adapter-DNS
            // answer (127.0.0.1/private) for a routed CDN/
            // avatar domain must not bypass -- the sniffed
            // hostname is re-resolved through the Split
            // config, never adapter DNS. Only Direct decisions
            // (Direct entry/protocol/domain rule) bypass to
            // system/adapter DNS. Genuine loopback IP-literal
            // (no sniffed domain) still hits CIDR-direct below.
            rules += QJsonObject{
                {QStringLiteral("inbound"),
                 splitstats::SplitAllInboundTags(QStringLiteral("mixed-in"), span)},
                {QStringLiteral("domain_suffix"),
                 QJsonArray{QStringLiteral("localhost")}},
                {QStringLiteral("outbound"), QStringLiteral("bypass")},
            };
            for (const auto &rule: splitstats::SplitDomainRulesSingBox(
                     apps, span, entryOutbounds, options.domainRules))
                rules += rule;
            for (const auto &rule: splitstats::SplitSniffedDomainRulesSingBox(
                     apps, span, entryOutbounds, options.domainRules))
                rules += rule;
            // 5. Loopback/link-local/multicast IP-literal direct.
            rules += splitstats::SplitCidrDirectRuleSingBox(
                splitstats::SplitAlwaysDirectCidrs(), span);
            // 6. Private/LAN, no sniffed domain -> direct.
            if (options.bypassLan) {
                rules += splitstats::SplitCidrDirectRuleSingBox(
                    splitstats::SplitLanDirectCidrs(), span);
            }
            // 7. Per-entry inbound attribution + mod45 mode
            // enforcement (always emitted; routed -> entry or
            // proxy, everything else -> bypass).
            for (const auto &rule: splitstats::SplitEntryInboundRulesSingBox(
                     apps, span, options.domainRules, entryOutbounds)) {
                rules += rule;
            }
            // 8. Process fallback on the base inbound (mod22).
            if (entryOutbounds) {
                for (const auto &rule: splitstats::SplitEntryRulesSingBox(apps)) {
                    rules += rule;
                }
            }
            route[QStringLiteral("rules")] = rules;
            // 9. Final: everything else through the profile.
            route[QStringLiteral("final")] = QStringLiteral("proxy");
            route.remove(QStringLiteral("auto_detect_interface"));
            if (route.contains(QStringLiteral("default_domain_resolver")))
                route[QStringLiteral("default_domain_resolver")] =
                    QStringLiteral("dns-remote");
            cfg[QStringLiteral("route")] = route;
            cfg.remove(QStringLiteral("experimental"));
            // Remote-only resolver: one DoH server detoured
            // through the profile, IPv4 only, final. No
            // dns-direct/dns-local/underlying server and no DNS
            // rules survive from the main config, so nothing in
            // the private instance can resolve through the
            // adapter. IP-literal DoH (8.8.8.8, whose certificate
            // covers the IP) needs no address_resolver, which
            // would otherwise be a local-resolution back door.
            QJsonObject remote{
                {QStringLiteral("tag"), QStringLiteral("dns-remote")},
                {QStringLiteral("address"),
                 QStringLiteral("https://8.8.8.8/dns-query")},
                {QStringLiteral("strategy"), QStringLiteral("ipv4_only")},
            };
            if (hasProxy) remote[QStringLiteral("detour")] = QStringLiteral("proxy");
            QJsonArray dnsServers{remote};
            QJsonArray dnsRules;
            // mod53 bootstrap fallback: the Split server
            // hostname itself (only that name) resolves via
            // underlying/adapter DNS, never through the
            // profile it bootstraps. Normally unused: the
            // outbound is pinned to a pre-resolved IP. This
            // covers a failed pre-resolution (routed-apps
            // mode still works; Everything DNS tunnel is
            // disabled then, see dnsTunnelBootstrapOk).
            if (!options.bootstrapHosts.isEmpty()) {
                dnsServers += QJsonObject{
                    {QStringLiteral("tag"), QStringLiteral("dns-direct")},
                    {QStringLiteral("address"), QStringLiteral("underlying://0.0.0.0")},
                    {QStringLiteral("detour"), QStringLiteral("bypass")},
                };
                dnsRules += QJsonObject{
                    {QStringLiteral("domain"),
                     QJsonArray::fromStringList(options.bootstrapHosts)},
                    {QStringLiteral("server"), QStringLiteral("dns-direct")}};
            }
            if (HasEnabledSplitDomainRules(options.domainRules)) {
                // mod43: direct domains resolve via underlying
                // (system/adapter) DNS, routed via dns-remote.
                // Routed patterns first so a domain routed in
                // one scope is never resolved direct.
                if (options.bootstrapHosts.isEmpty())
                    dnsServers += QJsonObject{
                        {QStringLiteral("tag"), QStringLiteral("dns-direct")},
                        {QStringLiteral("address"), QStringLiteral("underlying://0.0.0.0")},
                        {QStringLiteral("detour"), QStringLiteral("bypass")},
                    };
                QStringList routedSuffixes, directSuffixes;
                SplitDnsSuffixes(options.domainRules, routedSuffixes, directSuffixes);
                if (!routedSuffixes.isEmpty())
                    dnsRules += QJsonObject{{QStringLiteral("domain_suffix"), QJsonArray::fromStringList(routedSuffixes)},
                                            {QStringLiteral("server"), QStringLiteral("dns-remote")}};
                if (!directSuffixes.isEmpty())
                    dnsRules += QJsonObject{{QStringLiteral("domain_suffix"), QJsonArray::fromStringList(directSuffixes)},
                                            {QStringLiteral("server"), QStringLiteral("dns-direct")}};
            }
            QJsonObject dnsObj{
                {QStringLiteral("servers"), dnsServers},
                {QStringLiteral("final"), QStringLiteral("dns-remote")},
                {QStringLiteral("strategy"), QStringLiteral("ipv4_only")},
            };
            if (!dnsRules.isEmpty()) dnsObj[QStringLiteral("rules")] = dnsRules;
            cfg[QStringLiteral("dns")] = dnsObj;
        } else {
            QJsonArray rules;
            auto routing = cfg.value(QStringLiteral("routing")).toObject();
            // 1. Chain-mapping rules, unchanged precedence.
            for (const auto &v: routing.value(QStringLiteral("rules")).toArray()) {
                auto rule = v.toObject();
                bool mapping = false;
                for (const auto &in: rule.value(QStringLiteral("inboundTag")).toArray()) {
                    if (IsMappingTag(in.toString())) mapping = true;
                }
                if (mapping) rules += rule;
            }
            // 2. The core's own DNS dials (DoH to dns.google)
            //    through the profile, never a default outbound.
            if (hasProxy) {
                rules += QJsonObject{
                    {QStringLiteral("type"), QStringLiteral("field")},
                    {QStringLiteral("inboundTag"), QJsonArray{QStringLiteral("dns")}},
                    {QStringLiteral("outboundTag"), QStringLiteral("proxy")},
                };
            }
            // 3. Port-53 -> dns-out (mod54, as sing-box above).
            if (hasDnsOut)
                for (const auto &rule : splitstats::SplitDnsPortRulesV2Ray(
                         apps, span, options.domainRules))
                    rules += rule;
            // 4. mod52: localhost by NAME always direct, then
            // domain/IP + sniffed-domain rescue BEFORE CIDR
            // direct (filtered 127.0.0.1/private adapter-DNS
            // answers for routed domains re-resolve through
            // the Split config; see sing-box branch above).
            rules += QJsonObject{
                {QStringLiteral("type"), QStringLiteral("field")},
                {QStringLiteral("inboundTag"),
                 splitstats::SplitAllInboundTags(QStringLiteral("socks-in"), span)},
                {QStringLiteral("domain"),
                 QJsonArray{QStringLiteral("domain:localhost")}},
                {QStringLiteral("outboundTag"), QStringLiteral("bypass")},
            };
            for (const auto &rule: splitstats::SplitDomainRulesV2Ray(
                     apps, span, entryOutbounds, options.domainRules))
                rules += rule;
            for (const auto &rule: splitstats::SplitSniffedDomainRulesV2Ray(
                     apps, span, entryOutbounds, options.domainRules))
                rules += rule;
            // 5. Loopback/link-local/multicast IP-literal direct.
            rules += splitstats::SplitCidrDirectRuleV2Ray(
                splitstats::SplitAlwaysDirectCidrs(), span);
            // 6. Private/LAN, no sniffed domain -> direct.
            if (options.bypassLan) {
                rules += splitstats::SplitCidrDirectRuleV2Ray(
                    splitstats::SplitLanDirectCidrs(), span);
            }
            // 7. Per-entry inbound attribution + mod45 enforcement.
            for (const auto &rule: splitstats::SplitEntryInboundRulesV2Ray(
                     apps, span, options.domainRules, entryOutbounds)) {
                rules += rule;
            }
            // 8. Process fallback on the base inbound (mod22).
            if (entryOutbounds) {
                for (const auto &rule: splitstats::SplitEntryRulesV2Ray(apps)) {
                    rules += rule;
                }
            }
            // 9. Final: everything else on a Split inbound
            //    through the profile (explicit for every inbound,
            //    not only the base port).
            rules += QJsonObject{
                {QStringLiteral("type"), QStringLiteral("field")},
                {QStringLiteral("inboundTag"),
                 splitstats::SplitAllInboundTags(QStringLiteral("socks-in"), span)},
                {QStringLiteral("outboundTag"), QStringLiteral("proxy")},
            };
            routing[QStringLiteral("rules")] = rules;
            // AsIs: routing must not resolve sniffed domains to
            // IPs first (that reintroduces the answer we are
            // rescuing from, and the sniffed-domain rule needs
            // the name). Linear matcher: the sniffed-domain rule
            // is a regexp, which the mph matcher cannot evaluate.
            routing[QStringLiteral("domainStrategy")] = QStringLiteral("AsIs");
            routing[QStringLiteral("domainMatcher")] = QStringLiteral("linear");
            cfg[QStringLiteral("routing")] = routing;
            // Remote-only resolver: one DoH server, IPv4 only,
            // fallback disabled, no localhost/fakedns server and
            // no per-domain server lists from the main config
            // (except the mod53 server-hostname bootstrap
            // fallback below). Dialed through the profile via
            // the inboundTag "dns" rule above. IP-literal DoH
            // (8.8.8.8, certificate covers the IP, mod53): a
            // dns.google hostname would itself need resolving
            // before the tunnel exists.
            QJsonArray dnsServers{QJsonObject{
                {QStringLiteral("address"), QStringLiteral("https://8.8.8.8/dns-query")},
                {QStringLiteral("queryStrategy"), QStringLiteral("UseIPv4")},
                {QStringLiteral("fallbackStrategy"), QStringLiteral("disabled")},
            }};
            if (HasEnabledSplitDomainRules(options.domainRules)) {
                // mod43/52: direct domains -> localhost (system/
                // adapter DNS); routed domains -> DoH via
                // profile, routed FIRST (prepend direct, then
                // routed, so routed wins any overlap; direct
                // suffixes under a routed suffix are dropped
                // by SplitDnsSuffixes). Adapter DNS is used
                // only for Direct decisions.
                QStringList routedSuffixes, directSuffixes;
                SplitDnsSuffixes(options.domainRules, routedSuffixes, directSuffixes);
                QStringList routedDomains, directDomains;
                for (const auto &d : routedSuffixes) routedDomains << QStringLiteral("domain:") + d;
                for (const auto &d : directSuffixes) directDomains << QStringLiteral("domain:") + d;
                if (!directDomains.isEmpty())
                    dnsServers.prepend(QJsonObject{
                        {QStringLiteral("address"), QStringLiteral("localhost")},
                        {QStringLiteral("domains"), QJsonArray::fromStringList(directDomains)},
                        {QStringLiteral("fallbackStrategy"), QStringLiteral("disabled")},
                    });
                if (!routedDomains.isEmpty())
                    dnsServers.prepend(QJsonObject{
                        {QStringLiteral("address"), QStringLiteral("https://8.8.8.8/dns-query")},
                        {QStringLiteral("domains"), QJsonArray::fromStringList(routedDomains)},
                        {QStringLiteral("queryStrategy"), QStringLiteral("UseIPv4")},
                        {QStringLiteral("fallbackStrategy"), QStringLiteral("disabled")},
                    });
            }
            if (!options.bootstrapHosts.isEmpty()) {
                // mod53 bootstrap fallback, FIRST server: only
                // the Split server hostname(s) resolve via
                // localhost/system DNS; every routed name
                // still goes to the remote DoH through the
                // profile. Normally unused (pinned IP).
                QStringList fullHosts;
                for (const auto &h : options.bootstrapHosts)
                    fullHosts << QStringLiteral("full:") + h;
                dnsServers.prepend(QJsonObject{
                    {QStringLiteral("address"), QStringLiteral("localhost")},
                    {QStringLiteral("domains"), QJsonArray::fromStringList(fullHosts)},
                    {QStringLiteral("fallbackStrategy"), QStringLiteral("disabled")},
                });
            }
            cfg[QStringLiteral("dns")] = QJsonObject{
                {QStringLiteral("tag"), QStringLiteral("dns")},
                {QStringLiteral("servers"), dnsServers},
                {QStringLiteral("queryStrategy"), QStringLiteral("UseIPv4")},
                {QStringLiteral("fallbackStrategy"), QStringLiteral("disabled")},
            };
            // The main instance's API inbound must not be
            // duplicated by the private instance. mod22: stats
            // counters ARE wanted here (per-entry statistics via
            // the daemon's gRPC QueryStats, no network API), so
            // keep/add the outbound stats policy instead of
            // stripping it as mod10-21 did.
            cfg.remove(QStringLiteral("api"));
            auto policy = cfg.value(QStringLiteral("policy")).toObject();
            auto policySystem = policy.value(QStringLiteral("system")).toObject();
            policySystem[QStringLiteral("statsOutboundDownlink")] = true;
            policySystem[QStringLiteral("statsOutboundUplink")] = true;
            policy[QStringLiteral("system")] = policySystem;
            cfg[QStringLiteral("policy")] = policy;
            cfg[QStringLiteral("stats")] = QJsonObject();
        }
        return cfg;
    }

    // Unpadded-apps overload (span derived from apps).
    inline QJsonObject MakeAppModeCoreConfig(QJsonObject cfg, bool isSingBox, int socksPort,
                                             const QList<AppRoutingEntry> &apps,
                                             const ProxiFyreOptions &options) {
        return MakeAppModeCoreConfig(cfg, isSingBox, socksPort, apps, options, 0);
    }

    // Back-compat overload (default options: LAN-direct on).
    inline QJsonObject MakeAppModeCoreConfig(QJsonObject cfg, bool isSingBox, int socksPort,
                                             const QList<AppRoutingEntry> &apps) {
        return MakeAppModeCoreConfig(cfg, isSingBox, socksPort, apps, ProxiFyreOptions{});
    }

    // Back-compat overload (no entry snapshot: no duplicates,
    // no per-entry rules, all traffic unattributed).
    inline QJsonObject MakeAppModeCoreConfig(QJsonObject cfg, bool isSingBox, int socksPort) {
        return MakeAppModeCoreConfig(cfg, isSingBox, socksPort, {});
    }

    // mod22 no-refresh: minimal direct config for the permanent
    // private instance while Split is OFF. Same private SOCKS
    // inbound on the fixed port, everything to bypass/direct, no
    // profile needed. Chained split-app traffic from the main
    // core/sidecar therefore goes direct on the user's own
    // internet, exactly as if Split had never been enabled,
    // without the main config ever changing. Split ON reloads
    // this same daemon (gRPC Stop+Start) with the selected
    // profile config on the same port; Split OFF reloads this.
    // Explicit-span form for padded snapshots (inbounds must
    // match the allocated span while Split is off too).
    inline QJsonObject MakeSplitDirectCoreConfig(bool isSingBox, int socksPort,
                                                 const QList<AppRoutingEntry> &apps,
                                                 int span) {
        if (span <= 0) span = splitstats::SplitPortSpan(apps);
        if (isSingBox) {
            return QJsonObject{
                {QStringLiteral("log"),
                 QJsonObject{{QStringLiteral("level"), QStringLiteral("warning")}}},
                {QStringLiteral("dns"),
                 QJsonObject{{QStringLiteral("servers"),
                              QJsonArray{QJsonObject{
                                  {QStringLiteral("tag"), QStringLiteral("dns-direct")},
                                  // Same underlying resolver the main
                                  // sing-box config uses for direct DNS.
                                  {QStringLiteral("address"),
                                   QStringLiteral("underlying://0.0.0.0")},
                                  {QStringLiteral("detour"), QStringLiteral("bypass")},
                              }}},
                             {QStringLiteral("final"), QStringLiteral("dns-direct")}}},
                {QStringLiteral("inbounds"), [&] {
                     QJsonArray inbounds{QJsonObject{
                         {QStringLiteral("type"), QStringLiteral("mixed")},
                         {QStringLiteral("tag"), QStringLiteral("mixed-in")},
                         {QStringLiteral("listen"), QStringLiteral("127.0.0.1")},
                         {QStringLiteral("listen_port"), socksPort},
                         {QStringLiteral("sniff"), true},
                         {QStringLiteral("sniff_override_destination"), true},
                     }};
                     // mod23 entry ports listen too (chained
                     // traffic goes direct while Split is off).
                     for (int i = 0; i < span - 1; i++) {
                         inbounds += QJsonObject{
                             {QStringLiteral("type"), QStringLiteral("mixed")},
                             {QStringLiteral("tag"),
                              splitstats::SplitEntryInboundTag(i)},
                             {QStringLiteral("listen"), QStringLiteral("127.0.0.1")},
                             {QStringLiteral("listen_port"),
                              splitstats::SplitEntryPort(socksPort, i)},
                             {QStringLiteral("sniff"), true},
                             {QStringLiteral("sniff_override_destination"), true},
                         };
                     }
                     return inbounds;
                 }()},
                {QStringLiteral("outbounds"),
                 QJsonArray{
                     QJsonObject{{QStringLiteral("type"), QStringLiteral("direct")},
                                 {QStringLiteral("tag"), QStringLiteral("bypass")}},
                     QJsonObject{{QStringLiteral("type"), QStringLiteral("direct")},
                                 {QStringLiteral("tag"), QStringLiteral("direct")}},
                     QJsonObject{{QStringLiteral("type"), QStringLiteral("block")},
                                 {QStringLiteral("tag"), QStringLiteral("block")}},
                     QJsonObject{{QStringLiteral("type"), QStringLiteral("dns")},
                                 {QStringLiteral("tag"), QStringLiteral("dns-out")}},
                 }},
                {QStringLiteral("route"),
                 QJsonObject{
                     {QStringLiteral("rules"),
                      QJsonArray{QJsonObject{
                          {QStringLiteral("protocol"), QStringLiteral("dns")},
                          {QStringLiteral("outbound"), QStringLiteral("dns-out")},
                      }}},
                     {QStringLiteral("final"), QStringLiteral("bypass")},
                 }},
            };
        }
        return QJsonObject{
            {QStringLiteral("log"),
             QJsonObject{{QStringLiteral("loglevel"), QStringLiteral("warning")}}},
            {QStringLiteral("inbounds"), [&] {
                 QJsonArray inbounds{QJsonObject{
                     {QStringLiteral("tag"), QStringLiteral("socks-in")},
                     {QStringLiteral("protocol"), QStringLiteral("socks")},
                     {QStringLiteral("listen"), QStringLiteral("127.0.0.1")},
                     {QStringLiteral("port"), socksPort},
                     {QStringLiteral("settings"),
                      QJsonObject{{QStringLiteral("udp"), true}}},
                     {QStringLiteral("sniffing"),
                      QJsonObject{
                          {QStringLiteral("enabled"), true},
                          {QStringLiteral("destOverride"),
                           QJsonArray{QStringLiteral("http"), QStringLiteral("tls"),
                                      QStringLiteral("quic")}},
                          {QStringLiteral("metadataOnly"), false},
                          {QStringLiteral("routeOnly"), false},
                      }},
                 }};
                 for (int i = 0; i < span - 1; i++) {
                     inbounds += QJsonObject{
                         {QStringLiteral("tag"), splitstats::SplitEntryInboundTag(i)},
                         {QStringLiteral("protocol"), QStringLiteral("socks")},
                         {QStringLiteral("listen"), QStringLiteral("127.0.0.1")},
                         {QStringLiteral("port"),
                          splitstats::SplitEntryPort(socksPort, i)},
                         {QStringLiteral("settings"),
                          QJsonObject{{QStringLiteral("udp"), true}}},
                         {QStringLiteral("sniffing"),
                          QJsonObject{
                              {QStringLiteral("enabled"), true},
                              {QStringLiteral("destOverride"),
                               QJsonArray{QStringLiteral("http"),
                                          QStringLiteral("tls"),
                                          QStringLiteral("quic")}},
                              {QStringLiteral("metadataOnly"), false},
                              {QStringLiteral("routeOnly"), false},
                          }},
                     };
                 }
                 return inbounds;
             }()},
            {QStringLiteral("outbounds"),
             QJsonArray{
                 QJsonObject{{QStringLiteral("protocol"), QStringLiteral("freedom")},
                             {QStringLiteral("tag"), QStringLiteral("bypass")}},
                 QJsonObject{{QStringLiteral("protocol"), QStringLiteral("freedom")},
                             {QStringLiteral("tag"), QStringLiteral("direct")}},
                 QJsonObject{{QStringLiteral("protocol"), QStringLiteral("blackhole")},
                             {QStringLiteral("tag"), QStringLiteral("block")}},
             }},
            {QStringLiteral("routing"),
             QJsonObject{
                 {QStringLiteral("domainStrategy"), QStringLiteral("AsIs")},
                 {QStringLiteral("rules"),
                  QJsonArray{QJsonObject{
                      {QStringLiteral("type"), QStringLiteral("field")},
                      {QStringLiteral("inboundTag"), [&] {
                           QJsonArray tags{QStringLiteral("socks-in")};
                           for (int i = 0; i < span - 1; i++)
                               tags += splitstats::SplitEntryInboundTag(i);
                           return tags;
                       }()},
                      {QStringLiteral("outboundTag"), QStringLiteral("bypass")},
                  }}},
             }},
            {QStringLiteral("policy"),
             QJsonObject{{QStringLiteral("system"),
                          QJsonObject{
                              {QStringLiteral("statsOutboundDownlink"), true},
                              {QStringLiteral("statsOutboundUplink"), true},
                          }}}},
            {QStringLiteral("stats"), QJsonObject()},
        };
    }

    inline QJsonObject MakeSplitDirectCoreConfig(bool isSingBox, int socksPort,
                                                 const QList<AppRoutingEntry> &apps = {}) {
        return MakeSplitDirectCoreConfig(isSingBox, socksPort, apps, 0);
    }

    inline QStringList BundledCoreExeNames() {
        return {QStringLiteral("nekoray.exe"), QStringLiteral("nekoray_core.exe"),
                QStringLiteral("nekobox_core.exe"), QStringLiteral("appcore.exe"),
                QStringLiteral("hysteria.exe"), QStringLiteral("hysteria2.exe"),
                QStringLiteral("xray.exe"), QStringLiteral("xray-legacy.exe"),
                QStringLiteral("sshcore.exe"), QStringLiteral("wgcore.exe"),
                QStringLiteral("dnstt-client.exe"), QStringLiteral("slipstream-client.exe"),
                QStringLiteral("ovpncore.exe"), QStringLiteral("naive.exe"),
                QStringLiteral("updater.exe"), QStringLiteral("launcher.exe")};
    }

    // ---- ProxiFyre engine (mod16) ----

    // Legacy id of the removed global-DNS rule (mod25/mod29);
    // mod31 never emits it. Kept so old references still compile.
    inline QString ProxiFyreRuleId() { return QStringLiteral("nekoray-split"); }
    // Legacy mod19 rule ids, kept for reference; mod45 emits
    // per-slot nekoray-split-<i> rules only (superset capture,
    // core enforcement), no partial/Direct engine rules.
    inline QString ProxiFyreTcpRuleId() { return QStringLiteral("nekoray-split-tcp"); }
    inline QString ProxiFyreUdpRuleId() { return QStringLiteral("nekoray-split-udp"); }
    inline QString ProxiFyreDirName() { return QStringLiteral("proxifyre"); }
    inline QString DriverMsiFileName() {
        return QStringLiteral("Windows.Packet.Filter.3.6.2.1.x64.msi");
    }
    inline QString VcRedistFileName() { return QStringLiteral("VC_redist.x64.exe"); }
    // Neither installer is bundled (mod16): the Windows Packet
    // Filter driver MSI (the free driver tier grants no
    // redistribution rights) and the VC++ redistributable are both
    // downloaded on install from their official sources, like
    // ProxiFyre's own online setup, cached under
    // config/proxifyre-driver/, and verified against the pinned
    // size + SHA-256 (and Authenticode signature) in the panel
    // before either is ever run elevated. The VC URL is
    // Microsoft's content-addressed download for exactly this
    // build (the hash is in the path), reached via
    // https://aka.ms/vs/17/release/vc_redist.x64.exe.
    inline QString DriverMsiDownloadUrl() {
        return QStringLiteral("https://github.com/wiresock/ndisapi/releases/"
                              "download/v3.6.2/Windows.Packet.Filter.3.6.2.1.x64.msi");
    }
    inline qint64 DriverMsiSizeBytes() { return 819200; } // ~0.8 MB
    inline QString DriverMsiSha256() {
        return QStringLiteral("9c388c0b7f189f7fa98720bae2caecf7d64f30910838b80b438ecf8956b8502c");
    }
    inline QString VcRedistSha256() {
        return QStringLiteral("cc0ff0eb1dc3f5188ae6300faef32bf5beeba4bdd6e8e445a9184072096b713b");
    }
    inline QString VcRedistDownloadUrl() {
        return QStringLiteral("https://download.visualstudio.microsoft.com/download/pr/"
                              "ced55bd0-7b56-4221-832d-ba87f2f40e8c/"
                              "cc0ff0eb1dc3f5188ae6300faef32bf5beeba4bdd6e8e445a9184072096b713b/"
                              "VC_redist.x64.exe");
    }
    inline qint64 VcRedistSizeBytes() { return 25635768; } // ~24.5 MB
    // Inbound firewall rules for the portable console engine. The
    // ProxiFyre MSI normally creates these for its installed
    // ProxiFyre.exe (the engine listens on dynamic redirect
    // ports); our portable copy needs the equivalent, scoped to
    // our exe path. Created during Install driver, removed during
    // Uninstall driver, via one elevated netsh batch (one UAC
    // prompt). Pure string builders, harness-tested.
    inline QString FirewallRuleNameTcp() {
        return QStringLiteral("Nekoray Split Connection (ProxiFyre TCP)");
    }
    inline QString FirewallRuleNameUdp() {
        return QStringLiteral("Nekoray Split Connection (ProxiFyre UDP)");
    }
    // Batch script (CRLF) adding (add=true) or deleting both
    // rules. exePathNative is the native-separator full path of
    // proxifyre/ProxiFyre.exe. Deletes of absent rules are
    // ignored; a failed add exits nonzero so the panel can warn
    // (warning, not fatal: the driver itself is already in).
    inline QString BuildFirewallBatchScript(const QString &exePathNative, bool add) {
        QStringList lines;
        lines << QStringLiteral("@echo off");
        lines << QStringLiteral("netsh advfirewall firewall delete rule name=\"%1\" >nul 2>&1")
                     .arg(FirewallRuleNameTcp());
        lines << QStringLiteral("netsh advfirewall firewall delete rule name=\"%1\" >nul 2>&1")
                     .arg(FirewallRuleNameUdp());
        if (add) {
            lines << QStringLiteral("netsh advfirewall firewall add rule name=\"%1\" "
                                    "dir=in action=allow protocol=TCP profile=any "
                                    "enable=yes program=\"%2\"")
                         .arg(FirewallRuleNameTcp(), exePathNative);
            lines << QStringLiteral("if errorlevel 1 exit /b 1");
            lines << QStringLiteral("netsh advfirewall firewall add rule name=\"%1\" "
                                    "dir=in action=allow protocol=UDP profile=any "
                                    "enable=yes program=\"%2\"")
                         .arg(FirewallRuleNameUdp(), exePathNative);
            lines << QStringLiteral("if errorlevel 1 exit /b 2");
        }
        lines << QStringLiteral("exit /b 0");
        return lines.join(QStringLiteral("\r\n")) + QStringLiteral("\r\n");
    }

    // Files the payload in proxifyre/ must contain to start at all.
    // The driver MSI and the VC redist are deliberately NOT in
    // this list: neither is bundled, both are downloaded on
    // demand by Install driver (see DriverMsiDownloadUrl /
    // VcRedistDownloadUrl) and cached under config/.
    inline QStringList RequiredProxiFyreFiles() {
        return {QStringLiteral("ProxiFyre.exe"), QStringLiteral("socksify.dll"),
                QStringLiteral("ProxiFyre.Configuration.dll"),
                QStringLiteral("Newtonsoft.Json.dll"), QStringLiteral("NLog.dll"),
                QStringLiteral("Topshelf.dll"), QStringLiteral("ProxiFyre.exe.config"),
                QStringLiteral("NLog.config")};
    }
    inline QStringList MissingProxiFyreFiles(const QString &proxifyreDir) {
        QStringList missing;
        for (const auto &name: RequiredProxiFyreFiles()) {
            if (!QFile::exists(proxifyreDir + "/" + name)) missing << name;
        }
        return missing;
    }

    // Map one stored entry to a ProxiFyre appNames value, or "" to
    // skip it (disabled / empty). Matching semantics (ProxiFyre
    // 2.12): no slash = whole exe name, case-insensitive; slash
    // without wildcard = substring of the full path; slash with
    // wildcard = whole-path pattern, "C:\Games\**" = folder and
    // subfolders.
    inline QString ProxiFyreAppNameForEntry(const AppRoutingEntry &e) {
        if (!e.enabled) return QString();
        if (IsSplitCatchAllScope(e.text)) return QString(); // mod51 handled last
        auto text = e.text.trimmed();
        if (text.length() > 2 && text.startsWith('"') && text.endsWith('"')) {
            text = text.mid(1, text.length() - 2).trimmed();
        }
        bool explicitFolder = false;
        if (text.startsWith(QStringLiteral("folder:"), Qt::CaseInsensitive)) {
            explicitFolder = true;
            text = text.mid(7).trimmed();
        }
        if (text.isEmpty()) return QString();
        const bool hasSlash = text.contains('\\') || text.contains('/');
        if (!hasSlash) {
            // Bare name matches the whole exe name. An explicit
            // folder with no path ("folder:Games") becomes the
            // substring form "Games\", which matches any path
            // containing that folder segment.
            if (!explicitFolder) return text;
            if (text.length() == 2 && text[1] == ':')
                return text + QStringLiteral("\\**"); // folder:C:
            return text + QStringLiteral("\\");
        }
        auto native = text;
        native.replace('/', '\\');
        const auto kind = explicitFolder ? AppRoutingEntryKind::Folder
                                         : ClassifyAppRoutingEntry(text);
        if (kind == AppRoutingEntryKind::Path) {
            // Full exe path: substring form. A complete path is a
            // substring of exactly itself, so this is precise.
            return native;
        }
        // Folder. Absolute (drive or UNC) -> anchored pattern
        // "X:\path\**". Root drive "C:\" -> "C:\**" (not "C:**",
        // which would be a different, unanchored pattern).
        QString folder = native;
        while (folder.length() > 3 && folder.endsWith('\\')) folder.chop(1);
        const bool isDriveRoot = folder.length() == 3 && folder[1] == ':' && folder[2] == '\\';
        const bool isDriveOnly = folder.length() == 2 && folder[1] == ':';
        const bool isAbsolute = isDriveRoot || isDriveOnly ||
                                (folder.length() > 2 && folder[1] == ':' && folder[2] == '\\') ||
                                folder.startsWith(QStringLiteral("\\\\"));
        if (!isAbsolute) {
            // Relative folder: a "**" pattern would need an anchor
            // and would never match, so keep the substring form
            // (trailing slash), which matches that folder segment
            // anywhere in the path, subfolders included.
            if (!folder.endsWith('\\')) folder += '\\';
            return folder;
        }
        if (isDriveOnly) return folder + QStringLiteral("\\**");
        if (isDriveRoot) return folder + QStringLiteral("**");
        return folder + QStringLiteral("\\**");
    }

    // Excludes win over every rule and stop includeChildren
    // inheritance. Name-form excludes are SUBSTRING matches on the
    // file name, so every entry here is a full "name.exe" (never a
    // bare stem like "xray", which would also exclude e.g.
    // "xray-helper.exe" the user may want tunneled). Nekoray, its
    // cores and ProxiFyre itself must never be captured, or the
    // tunnel would loop through itself. appDir is accepted for
    // symmetry with the config builder; name-form excludes
    // deliberately cover the cores wherever they were launched
    // from (a path-form exclude would miss a core started from a
    // copied folder).
    inline QStringList ProxiFyreExcludes(const QString &appDir) {
        Q_UNUSED(appDir);
        QStringList out;
        auto names = BundledCoreExeNames();
        names << QStringLiteral("ProxiFyre.exe");
        for (const auto &name: names) {
            bool seen = false;
            for (const auto &o: out)
                if (o.compare(name, Qt::CaseInsensitive) == 0) seen = true;
            if (!seen) out << name;
        }
        return out;
    }

    // mod62: the real engine rule the DNS Proxy forwards
    // through -- the first entry (list order) that is
    // DNS-routed (enabled routed mode, or Direct carrying
    // an enabled routed domain rule; Everything counts at
    // its bottom position) and actually emits a capture
    // rule. Its endpoint is that entry's private relay
    // port (base+1+slot), whose private-core slot sends
    // port 53 to dns-out through the Split config. This
    // mirrors the ProxiFyre GUI, where the DNS proxy
    // dropdown selects an existing real proxy rule; the
    // only deliberate difference is the endpoint: the GUI
    // setup pointed at the MAIN connection's SOCKS
    // (127.0.0.1:25000), Split must point at the Split
    // config's private core, or DNS would follow the main
    // config (and break when main is off/different).
    // Empty = no real routed rule exists (DNS stays
    // Direct; never invent a synthetic rule).
    inline QString SplitDnsProxySelectedRuleId(
            const QList<AppRoutingEntry> &apps,
            const QList<SplitDomainRule> &domainRules,
            const QMap<QString, int> &slotMap = {}) {
        for (int i = 0; i < apps.size(); i++) {
            if (!splitstats::SplitEntryDnsRouted(apps[i], domainRules))
                continue;
            if (IsSplitCatchAllScope(apps[i].text))
                return QStringLiteral("nekoray-split-catchall");
            if (ProxiFyreAppNameForEntry(apps[i]).isEmpty()) continue;
            const int slot = slotMap.value(AppRoutingEntryKey(apps[i].text), i);
            return QStringLiteral("nekoray-split-%1").arg(slot);
        }
        return QString();
    }
    // Effective engine DNS selection for live-Apply change
    // detection: "direct" when the checkbox is off or no
    // routed entry exists, else the selected rule id. Any
    // change (checkbox toggle, first routed entry becoming
    // Direct/disabled/removed, a Direct entry gaining a
    // routed domain rule ahead of the selected one, ...)
    // must restart the engine, or dns.proxyId would keep
    // pointing at a slot whose port-53 rule no longer
    // routes to dns-out. Pin state is handled separately
    // (bootstrapPinFailed flip).
    inline QString SplitDnsProxySelectionKey(
            const QList<AppRoutingEntry> &apps,
            const ProxiFyreOptions &options,
            const QMap<QString, int> &slotMap = {}) {
        if (!options.dnsThroughSplit ||
            !SplitDnsProxyNeeded(apps, options.domainRules))
            return QStringLiteral("direct");
        const auto id = SplitDnsProxySelectedRuleId(
            apps, options.domainRules, slotMap);
        return id.isEmpty() ? QStringLiteral("direct") : id;
    }

    // app-config.json for the portable engine folder. mod45
    // superset capture: one rule per entry (disabled, Direct
    // and partial included) to its slot port base+1+i, always
    // TCP+UDP, NO Direct excludes. The private core enforces
    // the real mode per slot (non-routed protocols bypass,
    // domain rules earlier), so live mode/enabled/domain edits
    // reload only the private config, never the engine. Cost:
    // a Direct/disabled app's traffic now detours through the
    // engine + private core bypass instead of never being
    // captured (still direct egress, system DNS for its DNS).
    // options.domainRules affects only the DNS decision
    // (Direct entry + routed domain rule counts as routed).
    // mod62: dns section always (when a proxy rule exists
    // to reference), GUI-shaped: mode Proxy + first routed
    // real rule + empty serverOverride when the checkbox
    // is on and a routed entry exists; mode Direct
    // otherwise (checkbox off / no routed entry / pin
    // failed).
    // Never an empty-appNames rule except Everything itself.
    // bypassLan is always false so selected apps' private
    // destinations (incl. a poisoned private-range DNS
    // answer) are captured; LAN-direct is reimplemented in
    // the private core (see MakeAppModeCoreConfig).
    // Non-selected apps match no traffic rule and are never
    // captured (their conventional DNS queries may still be
    // tunneled by the global DNS Proxy -- honest scope, see
    // SplitDnsProxyNeeded). Known limit: fragmented IPv6 UDP
    // is not redirected and passes direct.
    inline QJsonObject BuildProxiFyreConfigJson(int socksPort,
                                                const QList<AppRoutingEntry> &apps,
                                                const ProxiFyreOptions &options,
                                                const QString &appDir,
                                                const QMap<QString, int> &slotMap = {}) {
        // mod52: capture port = stable core slot (slotMap),
        // NOT list position. List order changes (drag
        // priority, added/removed rules) while slots stay;
        // using list position sent Everything traffic to the
        // wrong slot whenever other rules existed/reordered.
        auto slotFor = [&](const AppRoutingEntry &e, int index) {
            return slotMap.value(AppRoutingEntryKey(e.text), index);
        };
        // One rule PER ENTRY (slot = list position), each to
        // the entry's own private inbound port (base+1+i), so
        // the private core attributes and enforces by inbound
        // port. (The engine dials the SOCKS itself; process
        // attribution inside the core only ever sees
        // ProxiFyre.exe.) All superset entries are Full, so
        // SplitEntryRuleOrder reduces to specificity (exact
        // exe > folder > name, snapshot order on ties),
        // matching the main-chain superset snapshot: an exact
        // Direct/disabled exe inside a Full folder wins its own
        // slot and bypasses in the core, and an exact Full exe
        // inside a Direct folder routes (specificity, not mode,
        // decides overlaps now). Child processes inherit their
        // parent entry's rule/port. Filler/empty entries emit
        // no rule; their slot inbound bypasses in the core.
        const auto superset = splitstats::SplitCaptureSupersetApps(apps);
        auto makeRule = [&](const QString &id, const QJsonArray &appNames,
                            const QJsonArray &protocols, int port) {
            return QJsonObject{
                {QStringLiteral("id"), id},
                {QStringLiteral("appNames"), appNames},
                {QStringLiteral("includeChildren"), options.includeChildren},
                {QStringLiteral("socks5ProxyEndpoint"),
                 QStringLiteral("127.0.0.1:%1").arg(port)},
                {QStringLiteral("supportedProtocols"), protocols},
                {QStringLiteral("supportedAddressFamilies"),
                 QJsonArray{QStringLiteral("IPv4"), QStringLiteral("IPv6")}},
            };
        };
        QJsonArray proxies;
        const bool catchAllOn = SplitCatchAllEnabled(apps);
        for (const int i: SplitEntryRuleOrder(superset)) {
            // mod52: Everything ON ignores enabled own rules
            // (their rule here wins first-match) and treats a
            // disabled listed rule as not there -- no capture
            // rule, so it falls through to the catch-all rule
            // below. Everything OFF: disabled entries keep
            // their superset rule exactly as mod50 (captured
            // to their slot, bypassed in the core, untouched).
            if (catchAllOn && !apps[i].enabled &&
                !IsSplitCatchAllScope(apps[i].text)) continue;
            const auto name = ProxiFyreAppNameForEntry(superset[i]);
            if (name.isEmpty()) continue;
            proxies += makeRule(
                QStringLiteral("nekoray-split-%1").arg(slotFor(apps[i], i)),
                QJsonArray{name},
                QJsonArray{QStringLiteral("TCP"), QStringLiteral("UDP")},
                splitstats::SplitEntryPort(socksPort, slotFor(apps[i], i)));
        }
        // mod51 catch-all ("Everything else"): explicit empty
        // appNames is ProxiFyre's catch-all, MUST be last (first
        // match wins, so enabled listed apps keep their own
        // slot and Everything ignores them; disabled listed
        // apps have no rule above, mod52, so Everything
        // controls them). Only emitted when enabled in the
        // ORIGINAL snapshot -- off means Everything is
        // completely not there, exactly mod50. Excludes
        // (Nekoray/cores) still win.
        for (int i = 0; i < apps.size(); i++) {
            if (IsSplitCatchAllScope(apps[i].text) && apps[i].enabled) {
                proxies += makeRule(
                    QStringLiteral("nekoray-split-catchall"),
                    QJsonArray{QString()},
                    QJsonArray{QStringLiteral("TCP"), QStringLiteral("UDP")},
                    splitstats::SplitEntryPort(socksPort, slotFor(apps[i], i)));
            }
        }
        // Excludes are ONLY Nekoray/cores/ProxiFyre itself
        // (loop prevention; they win over every rule, incl. a
        // user entry naming a core exe). No Direct/disabled
        // entry excludes anymore (mod45 superset).
        QJsonArray excludes;
        for (const auto &name: ProxiFyreExcludes(appDir)) excludes += name;
        // mod62 DNS, replicating the working ProxiFyre GUI
        // setup exactly: mode "Proxy", proxyId = first
        // routed REAL rule (selected above; its endpoint is
        // that entry's private relay port -> private-core
        // slot -> port-53 -> dns-out through the pinned
        // Split config), serverOverride EMPTY (null, as
        // the GUI/sample config writes it -- the originally
        // queried server is preserved and the private core
        // decides, so no query reaches the adapter
        // resolver/AdGuard). Adapter DNS is never touched
        // (mod55 switch disabled). Checkbox off, no routed
        // entry, or pin failure (dnsTunnelBootstrapOk=false,
        // bootstrap-loop avoidance) = mode "Direct":
        // conventional DNS stays on the adapter/system
        // resolver. Honest scope: engine DNS policy is
        // global and Dnscache queries cannot be attributed
        // per app, so in Proxy mode Direct/unlisted
        // programs' conventional DNS queries may also be
        // tunneled; their traffic itself stays direct and
        // Everything OFF still captures no unlisted traffic.
        const QString dnsRuleId = SplitDnsProxySelectedRuleId(
            apps, options.domainRules, slotMap);
        const bool dnsProxyOn = options.dnsThroughSplit &&
                                options.dnsTunnelBootstrapOk &&
                                SplitDnsProxyNeeded(apps, options.domainRules) &&
                                !dnsRuleId.isEmpty() &&
                                !proxies.isEmpty();
        // mod31 invariants: bypassLan always
        // false (LAN-direct lives in the private core; the
        // checkbox value in options.bypassLan must NOT reach
        // the engine or poisoned private answers escape capture
        // again, the mod28 bug).
        QJsonObject cfg{
            {QStringLiteral("logLevel"), QStringLiteral("Info")},
            {QStringLiteral("bypassLan"), false},
            {QStringLiteral("proxies"), proxies},
            {QStringLiteral("excludes"), excludes},
        };
        if (!proxies.isEmpty()) {
            // Direct mode still references an existing rule
            // (the GUI/sample shape); it is simply unused.
            const QString proxyId = dnsRuleId.isEmpty()
                ? proxies.first().toObject().value(QStringLiteral("id")).toString()
                : dnsRuleId;
            cfg[QStringLiteral("dns")] = QJsonObject{
                {QStringLiteral("mode"),
                 dnsProxyOn ? QStringLiteral("Proxy")
                            : QStringLiteral("Direct")},
                {QStringLiteral("proxyId"), proxyId},
                {QStringLiteral("serverOverride"), QJsonValue()},
            };
        }
        return cfg;
    }

    // ---- Windows Packet Filter (NDISRD) driver version ----

    struct DriverVersion {
        int part[4] = {0, 0, 0, 0};
        bool valid = false;
        QString toString() const {
            return QStringLiteral("%1.%2.%3.%4")
                .arg(part[0]).arg(part[1]).arg(part[2]).arg(part[3]);
        }
    };

    // Parse "3.6.2.1" (also comma form "3, 6, 2, 1" as some
    // version resources spell it). Missing trailing parts are 0;
    // anything that is not 1-4 leading numbers is invalid.
    inline DriverVersion ParseDriverVersion(const QString &text) {
        DriverVersion v;
        auto t = text.trimmed();
        t.replace(',', '.');
        t.replace(' ', QString());
        if (t.isEmpty()) return v;
        const auto pieces = t.split('.');
        if (pieces.size() > 4) return v;
        for (int i = 0; i < pieces.size(); i++) {
            bool ok = false;
            const int n = pieces[i].toInt(&ok);
            if (!ok || n < 0 || n > 65535) return DriverVersion();
            v.part[i] = n;
        }
        v.valid = true;
        return v;
    }

    // From VS_FIXEDFILEINFO dwFileVersionMS/LS.
    inline DriverVersion DriverVersionFromFileVersion(quint32 ms, quint32 ls) {
        DriverVersion v;
        v.part[0] = int(ms >> 16);
        v.part[1] = int(ms & 0xFFFF);
        v.part[2] = int(ls >> 16);
        v.part[3] = int(ls & 0xFFFF);
        v.valid = true;
        return v;
    }

    inline int CompareDriverVersion(const DriverVersion &a, const DriverVersion &b) {
        for (int i = 0; i < 4; i++) {
            if (a.part[i] != b.part[i]) return a.part[i] < b.part[i] ? -1 : 1;
        }
        return 0;
    }

    // Range the official ProxiFyre installer accepts: the driver
    // must be at least 3.6.1.0 and below 4.0.0.0.
    inline bool IsDriverVersionCompatible(const DriverVersion &v) {
        if (!v.valid) return false;
        return CompareDriverVersion(v, ParseDriverVersion(QStringLiteral("3.6.1.0"))) >= 0 &&
               CompareDriverVersion(v, ParseDriverVersion(QStringLiteral("4.0.0.0"))) < 0;
    }

    // .NET Framework 4.7.2+ <=> Release >= 461808 in
    // HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full.
    inline bool IsNetFramework472OrLater(int release) { return release >= 461808; }

    // mod17: the engine payload is NOT embedded in nekoray.exe
    // (mod16 did that and Defender flagged the exe). It ships as
    // a plain proxifyre/ folder beside nekoray.exe; where the
    // ZIP cannot carry it (CI packaging), the Split panel
    // downloads the official ProxiFyre v2.12.0 x64 ZIP once,
    // verifies pinned size + SHA-256, and installs the payload
    // files into proxifyre/ — same download-on-install pattern
    // as the driver MSI. Official files, unmodified (AGPL-3.0;
    // LICENSE + NOTICE travel with the payload). Pinned SHA-256:
    inline QString ProxiFyreZipFileName() {
        return QStringLiteral("ProxiFyre-v2.12.0-x64.zip");
    }
    inline QString ProxiFyreZipDownloadUrl() {
        return QStringLiteral("https://github.com/wiresock/proxifyre/"
                              "releases/download/v2.12.0/"
                              "ProxiFyre-v2.12.0-x64.zip");
    }
    inline qint64 ProxiFyreZipSizeBytes() { return 1924412; } // ~1.8 MB
    inline QString ProxiFyreZipSha256() {
        return QStringLiteral("183487eb09737e3bf460aaa0f02d46d32c2011e97662efd263bf23d7753ecc5c");
    }
    inline QString ProxiFyreFileSha256(const QString &name) {
        if (name == QStringLiteral("ProxiFyre.exe"))
            return QStringLiteral("148f51c28569ac0987c1102209883d7b988b14a4d28a1d327a1091c333a3814e");
        if (name == QStringLiteral("socksify.dll"))
            return QStringLiteral("e0d0ecc7a23a05aba1b66717776ec34e69bb0edbe7170433a943a979d688c5a4");
        if (name == QStringLiteral("ProxiFyre.Configuration.dll"))
            return QStringLiteral("d735e229b5296f0f48457b44d7affa1dc300d6f9e12f8d4a021202da78548586");
        if (name == QStringLiteral("Newtonsoft.Json.dll"))
            return QStringLiteral("e1e27af7b07eeedf5ce71a9255f0422816a6fc5849a483c6714e1b472044fa9d");
        if (name == QStringLiteral("NLog.dll"))
            return QStringLiteral("4b1d3cf9f1f3c4a6ead141243069162172e9ef48ba1a9bf4f7ccd618b8194b5c");
        if (name == QStringLiteral("Topshelf.dll"))
            return QStringLiteral("bd70a5832124e36840452ff46e442efa0a09a4ceba842aea72c79b2d322d7fe8");
        if (name == QStringLiteral("ProxiFyre.exe.config"))
            return QStringLiteral("feb7b159597d51a915d659a56599aa74d8b2104056b9e77f7fd9e1992600eeb4");
        if (name == QStringLiteral("NLog.config"))
            return QStringLiteral("59bab15613e5f02c878c6bd2360f3169d324e888de0dc4645f7c5960012e0da0");
        if (name == QStringLiteral("app-config.sample.json"))
            return QStringLiteral("2374fce043dab17e6cd813f83653c4363f22c50e2b6054893361af59953b8ad8");
        if (name == QStringLiteral("LICENSE-ProxiFyre-AGPL-3.0.txt"))
            return QStringLiteral("8486a10c4393cee1c25392769ddd3b2d6c242d6ec7928e1414efff7dfb2f07ef");
        if (name == QStringLiteral("NOTICE-ProxiFyre.txt"))
            return QStringLiteral("6221296d133522d215a6a9a178228ef722480c449212c0b0f8ab31c81b6e7094");
        return QString();
    }
    // Payload files that must sit in proxifyre/ (the 9 official
    // engine files + AGPL LICENSE + NOTICE). ProxiFyreUI files
    // from the official ZIP are deliberately not installed.
    inline QStringList ProxiFyrePayloadFiles() {
        return {QStringLiteral("ProxiFyre.exe"), QStringLiteral("socksify.dll"), QStringLiteral("ProxiFyre.Configuration.dll"), QStringLiteral("Newtonsoft.Json.dll"), QStringLiteral("NLog.dll"), QStringLiteral("Topshelf.dll"), QStringLiteral("ProxiFyre.exe.config"), QStringLiteral("NLog.config"), QStringLiteral("app-config.sample.json"), QStringLiteral("LICENSE-ProxiFyre-AGPL-3.0.txt"), QStringLiteral("NOTICE-ProxiFyre.txt")};
    }

    // Names of payload files in <appDir>/proxifyre/ that are
    // missing or do not match their pinned SHA-256. Empty = the
    // engine folder is complete and exactly the official build.
    // Read-only: nothing is extracted or written here (mod17).
    // mod61 fast Apply: hashes are cached by path+size+mtime,
    // so repeated Start/Apply prechecks do not re-hash the
    // ~4 MB payload every time; a changed file (size or mtime)
    // is always re-hashed.
    // LICENSE/NOTICE are not required to start (a downloaded
    // payload may carry only the NOTICE source offer); when
    // LICENSE is present its hash must match, NOTICE is ours
    // and may legitimately differ, so it is not hash-checked.
    inline QStringList VerifyProxiFyreFiles(const QString &appDir) {
        QStringList bad;
        const QString dir = appDir + "/" + ProxiFyreDirName();
        for (const auto &name: ProxiFyrePayloadFiles()) {
            QFile f(dir + "/" + name);
            if (!f.open(QIODevice::ReadOnly)) {
                if (name != QStringLiteral("LICENSE-ProxiFyre-AGPL-3.0.txt") &&
                    name != QStringLiteral("NOTICE-ProxiFyre.txt"))
                    bad << name;
                continue;
            }
            if (name == QStringLiteral("NOTICE-ProxiFyre.txt")) continue;
            const QFileInfo info(f);
            const QString cacheKey = info.absoluteFilePath() +
                                     QStringLiteral("|") +
                                     QString::number(info.size()) +
                                     QStringLiteral("|") +
                                     QString::number(info.lastModified()
                                                         .toMSecsSinceEpoch());
            static std::mutex hashCacheMutex;
            static QMap<QString, QString> hashCache;
            QString sha;
            {
                std::lock_guard<std::mutex> lock(hashCacheMutex);
                sha = hashCache.value(cacheKey);
            }
            if (sha.isEmpty()) {
                sha = QString::fromLatin1(QCryptographicHash::hash(
                                              f.readAll(),
                                              QCryptographicHash::Sha256)
                                              .toHex());
                std::lock_guard<std::mutex> lock(hashCacheMutex);
                if (hashCache.size() > 64) hashCache.clear();
                hashCache[cacheKey] = sha;
            }
            if (sha != ProxiFyreFileSha256(name)) bad << name;
        }
        return bad;
    }

    // mod61 fast Apply: incremental engine-log polling.
    // Snapshot() records each log file's size before launch;
    // Poll() reads ONLY bytes appended since the last poll
    // (mod55 re-read up to 1 MB from the snapshot offset and
    // re-listed both directories every 25 ms). A short tail
    // is kept so a needle split across two appends is still
    // found. Directory listing is refreshed only when the
    // caller asks (new log file may appear after launch).
    struct EngineLogTail {
        QMap<QString, qint64> offsets;
        QString tail;

        static QStringList LogFiles(const QString &proxifyreDir) {
            QStringList files;
            for (const auto &dirPath :
                 {proxifyreDir + QStringLiteral("/logs"),
                  proxifyreDir}) {
                QDir dir(dirPath);
                for (const auto &info : dir.entryInfoList(
                         {QStringLiteral("*.log"),
                          QStringLiteral("*.txt")},
                         QDir::Files))
                    files << info.absoluteFilePath();
            }
            return files;
        }
        void Snapshot(const QString &proxifyreDir) {
            offsets.clear();
            tail.clear();
            for (const auto &path : LogFiles(proxifyreDir))
                offsets[path] = QFileInfo(path).size();
        }
        bool Poll(const QString &proxifyreDir, const QString &needle,
                  bool refreshList) {
            if (refreshList || offsets.isEmpty()) {
                for (const auto &path : LogFiles(proxifyreDir))
                    if (!offsets.contains(path)) offsets[path] = 0;
            }
            for (auto it = offsets.begin(); it != offsets.end();
                 ++it) {
                const qint64 size = QFileInfo(it.key()).size();
                if (size < it.value()) it.value() = 0; // rotated
                if (size <= it.value()) continue;
                QFile f(it.key());
                if (!f.open(QIODevice::ReadOnly)) continue;
                f.seek(it.value());
                const QByteArray chunk =
                    f.read(qMin<qint64>(size - it.value(),
                                        4 * 1024 * 1024));
                it.value() += chunk.size();
                const QString text =
                    tail + QString::fromUtf8(chunk);
                if (text.contains(needle)) return true;
                tail = needle.size() > 1
                           ? text.right(needle.size() - 1)
                           : QString();
            }
            return false;
        }
    };

    inline int EnabledAppCount(const QList<AppRoutingEntry> &apps) {
        int n = 0;
        for (const auto &e: apps)
            if (e.enabled) n++;
        return n;
    }

    // mod19: enabled entries that are not Full (partial/direct).
    inline int EnabledPartialCount(const QList<AppRoutingEntry> &apps) {
        int n = 0;
        for (const auto &e: apps)
            if (e.enabled && e.mode != SplitAppMode::Full) n++;
        return n;
    }

    // mod15: log-line batcher for the App Mode processes (private
    // core, engine, external cores). Their output used to go
    // line-by-line into the GUI log document from readyRead
    // handlers, which saturated the UI thread under traffic (every
    // relayed connection logs). The session worker now feeds raw
    // chunks here and flushes the collected lines to the GUI at
    // most ~4x/sec. Pure logic, harness-tested: partial lines are
    // held until completed, pending lines are capped (oldest
    // dropped, counted, and reported on the next flush), and very
    // long lines are truncated.
    struct LogLineBatcher {
        static constexpr int kMaxPendingLines = 200;
        static constexpr int kMaxLineChars = 2000;

        QString partial; // incomplete trailing line, no prefix yet
        QStringList pending;
        int dropped = 0;

        void AddChunk(const QString &prefix, const QString &chunk) {
            if (chunk.isEmpty()) return;
            QString text = partial + chunk;
            partial.clear();
            const auto lines = text.split('\n');
            for (int i = 0; i < lines.size(); i++) {
                QString line = lines[i];
                if (i == lines.size() - 1) {
                    // No trailing newline: keep for the next chunk
                    // (unless the chunk ended exactly at a newline,
                    // in which case this is empty).
                    partial = line;
                    break;
                }
                AddLine(prefix, line);
            }
            // A single unterminated flood must not grow unbounded.
            if (partial.size() > kMaxLineChars * 4) {
                AddLine(prefix, partial.left(kMaxLineChars));
                partial.clear();
            }
        }

        void AddLine(const QString &prefix, QString line) {
            line = line.trimmed();
            if (line.isEmpty()) return;
            if (line.size() > kMaxLineChars) line = line.left(kMaxLineChars) + QStringLiteral("...");
            pending << prefix + line;
            while (pending.size() > kMaxPendingLines) {
                pending.removeFirst();
                dropped++;
            }
        }

        // Flush any held partial line (process exit / teardown).
        void FlushPartial(const QString &prefix) {
            if (!partial.trimmed().isEmpty()) AddLine(prefix, partial);
            partial.clear();
        }

        bool HasPending() const { return !pending.isEmpty() || dropped > 0; }

        // Take everything pending as one multi-line block for a
        // single show_log_impl call. Empty when nothing is pending.
        QString TakeBlock() {
            if (!HasPending()) return QString();
            QStringList out;
            if (dropped > 0) {
                out << QStringLiteral("[AppMode] (%1 log line(s) dropped to keep the GUI responsive)")
                           .arg(dropped);
                dropped = 0;
            }
            out += pending;
            pending.clear();
            return out.join('\n');
        }
    };

} // namespace NekoRay::appmode
