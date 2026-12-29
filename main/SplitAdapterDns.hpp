#pragma once

// mod55 stronger Split DNS: while Split runs with routed
// entries, point the physical adapters' DNS at a local
// DNS listener (127.0.0.1:53 / ::1:53) that forwards every
// query through the private Split core (SOCKS -> relay
// base -> port-53 rule -> dns-out through the pinned Split
// config, resolver 1.1.1.1).
//
// Why: mod54's ProxiFyre DNS Proxy still leaked on the
// user's PC (Chromium routed, custom adapter DNS/AdGuard
// kept receiving queries, Twitch icons broken). Dnscache
// queries apparently were not all intercepted by the
// engine. If the adapter itself points at 127.0.0.1,
// Dnscache has nowhere else to go: queries cannot escape
// to the adapter resolver/AdGuard at all.
//
// Safety order (no bootstrap loop, no dead DNS):
//   1. Split server hostname is pre-resolved + pinned
//      FIRST (mod53/54, before capture). Pin failed ->
//      adapter DNS is NOT switched this session.
//   2. Private core + engine are running.
//   3. Local listener binds 127.0.0.1:53 (bind failure ->
//      no adapter change, ProxiFyre DNS Proxy fallback).
//   4. Self-test query through listener -> private core
//      dns-out must answer (failure -> no adapter change).
//   5. Exact adapter snapshot persisted (DataStore +
//      logs/adapter-dns-snapshot.json + marker) BEFORE
//      any change, then elevated netsh sets DNS, then
//      re-snapshot verifies 127.0.0.1/::1, cache flushed.
// Restore on Split stop / live-apply to no-routed / exit:
// exact static lists back, or DHCP/automatic where that
// was the original mode, verified by re-snapshot, cache
// flushed. Crash/kill: snapshot+marker survive, next
// program start restores before anything else (Split
// never auto-starts). UAC declined at apply: Split keeps
// running with ProxiFyre DNS Proxy only, loud log. UAC
// declined at restore: snapshot/marker kept, loud log
// with the original servers, retried next start.
//
// Scope: every Up adapter with a gateway or DNS servers,
// except loopback and nekoray-tun (VPN TUN DNS is managed
// separately, mod36). Direct/unlisted programs' DNS also
// goes through the tunnel listener while Split runs
// (Dnscache is global; documented + logged); their
// traffic itself stays direct/untouched.

#include <QByteArray>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QList>
#include <QRegularExpression>
#include <QString>
#include <QStringList>

#include <atomic>
#include <memory>

namespace NekoRay::splitdns {

    struct AdapterDns {
        QString alias;
        QString guid;
        bool v4Static = false; // false = DHCP/automatic
        QStringList v4Servers; // static list, or DHCP list when !v4Static
        bool v6Static = false;
        QStringList v6Servers;
    };

    inline QStringList SplitServers(const QString &text) {
        QStringList out;
        for (const auto &part :
             text.split(QRegularExpression(QStringLiteral("[,;\\s]+")),
                        Qt::SkipEmptyParts)) {
            const auto server = part.trimmed();
            if (!server.isEmpty() && !out.contains(server)) out << server;
        }
        return out;
    }

    inline QString SnapshotToJson(const QList<AdapterDns> &snapshot) {
        QJsonArray arr;
        for (const auto &a : snapshot) {
            QJsonObject o;
            o["alias"] = a.alias;
            o["guid"] = a.guid;
            o["v4Static"] = a.v4Static;
            o["v4Servers"] = QJsonArray::fromStringList(a.v4Servers);
            o["v6Static"] = a.v6Static;
            o["v6Servers"] = QJsonArray::fromStringList(a.v6Servers);
            arr << o;
        }
        return QString::fromUtf8(
            QJsonDocument(arr).toJson(QJsonDocument::Compact));
    }

    inline QList<AdapterDns> ParseSnapshotJson(const QString &json) {
        QList<AdapterDns> out;
        const auto doc = QJsonDocument::fromJson(json.toUtf8());
        // PowerShell ConvertTo-Json emits a bare object for
        // a single adapter; accept both shapes. Raw
        // PowerShell rows carry v4Static/v4Dhcp strings.
        QJsonArray arr;
        if (doc.isArray()) arr = doc.array();
        else if (doc.isObject()) arr << doc.object();
        for (const auto &value : arr) {
            const auto o = value.toObject();
            AdapterDns a;
            a.alias = o.value("alias").toString().trimmed();
            a.guid = o.value("guid").toString().trimmed();
            if (a.alias.isEmpty()) continue;
            if (o.contains("v4Servers")) {
                a.v4Static = o.value("v4Static").toBool();
                for (const auto &v : o.value("v4Servers").toArray())
                    a.v4Servers << v.toString();
                a.v6Static = o.value("v6Static").toBool();
                for (const auto &v : o.value("v6Servers").toArray())
                    a.v6Servers << v.toString();
            } else {
                const auto v4Static = SplitServers(o.value("v4Static").toString());
                const auto v6Static = SplitServers(o.value("v6Static").toString());
                a.v4Static = !v4Static.isEmpty();
                a.v4Servers = a.v4Static
                                  ? v4Static
                                  : SplitServers(o.value("v4Dhcp").toString());
                a.v6Static = !v6Static.isEmpty();
                a.v6Servers = a.v6Static
                                  ? v6Static
                                  : SplitServers(o.value("v6Dhcp").toString());
            }
            out << a;
        }
        return out;
    }

    inline QString DescribeSnapshot(const QList<AdapterDns> &snapshot) {
        if (snapshot.isEmpty()) return QStringLiteral("(no adapters)");
        QStringList parts;
        for (const auto &a : snapshot) {
            parts << QStringLiteral("%1: IPv4 DNS %2 [%3], IPv6 DNS %4 [%5]")
                         .arg(a.alias,
                              a.v4Static ? QStringLiteral("static")
                                         : QStringLiteral("DHCP/automatic"),
                              a.v4Servers.isEmpty()
                                  ? QStringLiteral("none")
                                  : a.v4Servers.join(QStringLiteral(", ")),
                              a.v6Static ? QStringLiteral("static")
                                         : QStringLiteral("DHCP/automatic"),
                              a.v6Servers.isEmpty()
                                  ? QStringLiteral("none")
                                  : a.v6Servers.join(QStringLiteral(", ")));
        }
        return parts.join(QStringLiteral("; "));
    }

    // Exact-restore verification: same adapters, same
    // static/DHCP mode, same static server lists in order.
    // DHCP server lists may legitimately change (lease
    // renewal), so only the mode is compared there.
    inline bool SnapshotRestoredEqual(const QList<AdapterDns> &before,
                                      const QList<AdapterDns> &after) {
        if (before.size() != after.size()) return false;
        for (const auto &b : before) {
            const AdapterDns *match = nullptr;
            for (const auto &a : after)
                if (a.alias.compare(b.alias, Qt::CaseInsensitive) == 0)
                    match = &a;
            if (match == nullptr) return false;
            if (match->v4Static != b.v4Static ||
                match->v6Static != b.v6Static)
                return false;
            if (b.v4Static && match->v4Servers != b.v4Servers) return false;
            if (b.v6Static && match->v6Servers != b.v6Servers) return false;
        }
        return true;
    }

    inline bool SnapshotPointsAtLocal(const QList<AdapterDns> &snapshot,
                                      bool checkV6) {
        if (snapshot.isEmpty()) return false;
        for (const auto &a : snapshot) {
            if (!a.v4Static || a.v4Servers != QStringList{QStringLiteral("127.0.0.1")})
                return false;
            if (checkV6 &&
                (!a.v6Static || a.v6Servers != QStringList{QStringLiteral("::1")}))
                return false;
        }
        return true;
    }

    inline QString BatQuote(const QString &s) {
        auto t = s;
        t.replace('"', QString());
        return QStringLiteral("\"") + t + QStringLiteral("\"");
    }

    inline QString BuildApplyScript(const QList<AdapterDns> &snapshot,
                                    const QString &logPath, bool setV6) {
        QStringList lines;
        lines << QStringLiteral("@echo off");
        lines << QStringLiteral("set LOG=") + BatQuote(logPath);
        lines << QStringLiteral("echo === Nekoray Split adapter DNS apply === > %LOG%");
        for (const auto &a : snapshot) {
            lines << QStringLiteral("netsh interface ipv4 set dnsservers name=%1 source=static address=127.0.0.1 register=primary validate=no >> %LOG% 2>&1")
                         .arg(BatQuote(a.alias));
            if (setV6)
                lines << QStringLiteral("netsh interface ipv6 set dnsservers name=%1 source=static address=::1 register=primary validate=no >> %LOG% 2>&1")
                             .arg(BatQuote(a.alias));
        }
        lines << QStringLiteral("ipconfig /flushdns >> %LOG% 2>&1");
        lines << QStringLiteral("echo NEKORAY_SPLITDNS_DONE >> %LOG%");
        return lines.join(QStringLiteral("\r\n")) + QStringLiteral("\r\n");
    }

    inline QString BuildRestoreScript(const QList<AdapterDns> &snapshot,
                                      const QString &logPath) {
        QStringList lines;
        lines << QStringLiteral("@echo off");
        lines << QStringLiteral("set LOG=") + BatQuote(logPath);
        lines << QStringLiteral("echo === Nekoray Split adapter DNS restore === > %LOG%");
        for (const auto &a : snapshot) {
            if (a.v4Static && !a.v4Servers.isEmpty()) {
                lines << QStringLiteral("netsh interface ipv4 set dnsservers name=%1 source=static address=%2 register=primary validate=no >> %LOG% 2>&1")
                             .arg(BatQuote(a.alias), a.v4Servers.first());
                for (int i = 1; i < a.v4Servers.size(); i++)
                    lines << QStringLiteral("netsh interface ipv4 add dnsservers name=%1 address=%2 index=%3 validate=no >> %LOG% 2>&1")
                                 .arg(BatQuote(a.alias), a.v4Servers[i],
                                      QString::number(i + 1));
            } else {
                lines << QStringLiteral("netsh interface ipv4 set dnsservers name=%1 source=dhcp >> %LOG% 2>&1")
                             .arg(BatQuote(a.alias));
            }
            if (a.v6Static && !a.v6Servers.isEmpty()) {
                lines << QStringLiteral("netsh interface ipv6 set dnsservers name=%1 source=static address=%2 register=primary validate=no >> %LOG% 2>&1")
                             .arg(BatQuote(a.alias), a.v6Servers.first());
                for (int i = 1; i < a.v6Servers.size(); i++)
                    lines << QStringLiteral("netsh interface ipv6 add dnsservers name=%1 address=%2 index=%3 validate=no >> %LOG% 2>&1")
                                 .arg(BatQuote(a.alias), a.v6Servers[i],
                                      QString::number(i + 1));
            } else {
                lines << QStringLiteral("netsh interface ipv6 set dnsservers name=%1 source=dhcp >> %LOG% 2>&1")
                             .arg(BatQuote(a.alias));
            }
        }
        lines << QStringLiteral("ipconfig /flushdns >> %LOG% 2>&1");
        lines << QStringLiteral("echo NEKORAY_SPLITDNS_DONE >> %LOG%");
        return lines.join(QStringLiteral("\r\n")) + QStringLiteral("\r\n");
    }

    // ---- DNS packet helpers (pure) ----

    inline QString DnsQueryName(const QByteArray &packet,
                                quint16 *qtypeOut = nullptr) {
        if (qtypeOut) *qtypeOut = 0;
        if (packet.size() < 13) return QString();
        int pos = 12;
        QStringList labels;
        while (pos < packet.size()) {
            const int len = quint8(packet[pos]);
            if (len == 0) {
                pos++;
                break;
            }
            if (len > 63 || pos + 1 + len > packet.size())
                return QString();
            labels << QString::fromUtf8(packet.mid(pos + 1, len));
            pos += 1 + len;
        }
        if (qtypeOut && pos + 1 < packet.size())
            *qtypeOut = quint16((quint8(packet[pos]) << 8) |
                                quint8(packet[pos + 1]));
        return labels.join('.');
    }

    inline QString DnsTypeName(quint16 qtype) {
        switch (qtype) {
            case 1: return QStringLiteral("A");
            case 2: return QStringLiteral("NS");
            case 5: return QStringLiteral("CNAME");
            case 12: return QStringLiteral("PTR");
            case 15: return QStringLiteral("MX");
            case 16: return QStringLiteral("TXT");
            case 28: return QStringLiteral("AAAA");
            case 33: return QStringLiteral("SRV");
            case 65: return QStringLiteral("HTTPS");
            default: return QStringLiteral("TYPE%1").arg(qtype);
        }
    }

    inline QByteArray BuildServfail(const QByteArray &query) {
        if (query.size() < 12) return QByteArray();
        QByteArray response = query;
        // QR=1, opcode copied, RD copied, RA=1, RCODE=2.
        response[2] = char(0x80 | (quint8(query[2]) & 0x79));
        response[3] = char(0x82);
        // ANCOUNT/NSCOUNT/ARCOUNT = 0 (keep QDCOUNT+question).
        response[6] = response[7] = response[8] = response[9] =
            response[10] = response[11] = 0;
        return response;
    }

    inline QByteArray BuildDnsQuery(quint16 id, const QString &name,
                                    quint16 qtype = 1) {
        QByteArray packet;
        packet.append(char(id >> 8)).append(char(id & 0xFF));
        packet.append(char(0x01)).append(char(0x00)); // RD
        packet.append(char(0)).append(char(1));       // QDCOUNT
        packet.append(6, char(0));
        for (const auto &label : name.split('.')) {
            packet.append(char(label.size()));
            packet.append(label.toUtf8());
        }
        packet.append(char(0));
        packet.append(char(qtype >> 8)).append(char(qtype & 0xFF));
        packet.append(char(0)).append(char(1)); // IN
        return packet;
    }

    // Local DNS listener forwarding through the private
    // core SOCKS (relay base port) to 1.1.1.1:53, where
    // the private core's port-53 rule sends it dns-out
    // through the pinned Split config. Implemented in
    // main/SplitAdapterDns.cpp (own threads, blocking
    // sockets; safe from the Split worker thread).
    class LocalDnsListener {
    public:
        LocalDnsListener();
        ~LocalDnsListener();
        LocalDnsListener(const LocalDnsListener &) = delete;
        LocalDnsListener &operator=(const LocalDnsListener &) = delete;

        // Bind 127.0.0.1:53 UDP+TCP (required) and
        // ::1:53 (optional, reported via v6Ok).
        bool start(int socksPort, QString *errorOut, bool *v6OkOut);
        void stop();
        bool running() const { return running_.load(); }
        void setSocksPort(int port) { socksPort_.store(port); }
        int socksPort() const { return socksPort_.load(); }

    private:
        struct Impl;
        std::shared_ptr<Impl> impl_; // shared: detached query threads keep it alive
        std::atomic<bool> running_{false};
        std::atomic<int> socksPort_{0};
    };

    // Forward one raw DNS query via SOCKS5 TCP to
    // 1.1.1.1:53 through the private core. Empty on
    // failure. Also used for the pre-switch self-test.
    QByteArray ForwardDnsQuery(int socksPort, const QByteArray &query,
                               int timeoutMs = 5000);
    bool SelfTest(int socksPort, QString *detailOut);

    // Windows lifecycle (other platforms: log + no-op).
    // Apply: snapshot -> persist -> elevated netsh ->
    // verify. Caller must have pin + listener + self-test
    // done first (see header comment).
    bool ApplyAdapterDns(bool setV6, QString *errorOut);
    bool RestoreAdapterDns(QString *errorOut);
    void RecoverOnStartup();
    bool AdapterDnsApplied();

} // namespace NekoRay::splitdns
