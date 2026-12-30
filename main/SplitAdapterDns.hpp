#pragma once

// mod56 fake-IP on top of mod55: see main/SplitFakeIp.hpp.
// The listener below no longer tunnels every query: it
// attributes the query to a process (source port -> PID ->
// exe path, Windows extended TCP/UDP table) and decides:
//   attributable routed app  -> fake A/AAAA (TTL 60),
//     HTTPS/SVCB NODATA; the relay rewrites the fake dest
//     back to the hostname, the private core dials by name
//     through the pinned Split config (Proxifier-style
//     "Resolve hostnames through proxy").
//   attributable Direct/unlisted app -> real answer from
//     the ORIGINAL adapter resolver, untouched (no tunnel,
//     no fake): its traffic and DNS stay exactly as before.
//   Dnscache / unattributable -> mod55 behavior (real
//     answer via private-core dns-out) while Everything is
//     off; fake when Everything routed is on (unlisted
//     programs are routed then). A direct-only domain rule
//     still wins over the unattributable fake.
//   Split server (bootstrap/pin) hostname, localhost/LAN
//     names and Nekoray's own processes -> never faked,
//     original resolver. The pin itself is unchanged.
// The fake map persists across live Apply and is cleared
// on Stop after adapter restore + resolver-cache flush.
//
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
// separately, mod36). mod56: attributable Direct/unlisted
// DNS is answered by the original adapter resolver
// untouched; only unattributable Dnscache queries tunnel
// (Everything off) or fake (Everything routed on).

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

#include "main/SplitDomainRules.hpp"
#include "main/SplitFakeIp.hpp"

namespace NekoRay::splitdns {

    struct AdapterDns {
        QString alias;
        QString guid;
        bool v4Static = false; // false = DHCP/automatic
        QStringList v4Servers; // static list, or DHCP list when !v4Static
        bool v6Static = false;
        QStringList v6Servers;
        // mod60: family actually bound (unicast address
        // present). A bound family with NO DNS servers
        // still must be switched/restored explicitly --
        // Windows can fall back to another resolver for
        // it, and restore must not leave 127.0.0.1 behind.
        // An unbound family (IPv6 unticked) is ignored.
        bool v4Bound = false;
        bool v6Bound = false;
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
            o["v4Bound"] = a.v4Bound;
            o["v6Bound"] = a.v6Bound;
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
                // Legacy snapshots have no bound flags:
                // bound = servers were present (old behavior).
                a.v4Bound = o.contains("v4Bound")
                                ? o.value("v4Bound").toBool()
                                : !a.v4Servers.isEmpty();
                a.v6Bound = o.contains("v6Bound")
                                ? o.value("v6Bound").toBool()
                                : !a.v6Servers.isEmpty();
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
                a.v4Bound = !a.v4Servers.isEmpty();
                a.v6Bound = !a.v6Servers.isEmpty();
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
                                  : a.v6Servers.join(QStringLiteral(", "))) +
                         QStringLiteral(" [bound v4=%1 v6=%2]")
                             .arg(a.v4Bound ? "yes" : "no",
                                  a.v6Bound ? "yes" : "no");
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
        // mod60: every BOUND family (or family reporting
        // servers) must point exactly at the local listener.
        // mod58 ignored empty families, which also ignored
        // a bound family with no servers -- that family
        // could still resolve via fallback/poisoned DNS
        // (Brave) while verification claimed success.
        // Truly unbound families (no unicast, no servers)
        // cannot leak and are ignored. When the IPv6
        // listener is unavailable (checkV6=false) any
        // non-local IPv6 DNS is a leak, not a pass.
        bool anyLocal = false;
        for (const auto &a : snapshot) {
            if (a.v4Bound || !a.v4Servers.isEmpty()) {
                if (!a.v4Static || a.v4Servers != QStringList{QStringLiteral("127.0.0.1")})
                    return false;
                anyLocal = true;
            }
            if (checkV6 && (a.v6Bound || !a.v6Servers.isEmpty())) {
                if (!a.v6Static || a.v6Servers != QStringList{QStringLiteral("::1")})
                    return false;
                anyLocal = true;
            }
            if (!checkV6 && !a.v6Servers.isEmpty() &&
                a.v6Servers != QStringList{QStringLiteral("::1")})
                return false; // IPv6 DNS leak, listener down
        }
        return anyLocal;
    }

    inline QString BatQuote(const QString &s) {
        auto t = s;
        t.replace('"', QString());
        return QStringLiteral("\"") + t + QStringLiteral("\"");
    }

    // One netsh line with one in-script retry and a loud
    // per-adapter/family result in the script log.
    inline void AppendNetsh(QStringList &lines, const QString &cmd,
                            const QString &label) {
        lines << cmd + QStringLiteral(" >> %LOG% 2>&1");
        lines << QStringLiteral("if errorlevel 1 ") + cmd +
                     QStringLiteral(" >> %LOG% 2>&1");
        lines << QStringLiteral("echo %1 errorlevel=%ERRORLEVEL% >> %LOG%")
                     .arg(label);
    }
    inline QString BuildApplyScript(const QList<AdapterDns> &snapshot,
                                    const QString &logPath, bool setV6) {
        QStringList lines;
        lines << QStringLiteral("@echo off");
        lines << QStringLiteral("set LOG=") + BatQuote(logPath);
        lines << QStringLiteral("echo === Nekoray Split adapter DNS apply === > %LOG%");
        for (const auto &a : snapshot) {
            if (a.v4Bound || !a.v4Servers.isEmpty()) {
                AppendNetsh(lines,
                    QStringLiteral("netsh interface ipv4 set dnsservers name=%1 source=static address=127.0.0.1 register=primary validate=no")
                        .arg(BatQuote(a.alias)),
                    QStringLiteral("apply-ipv4"));
                lines << QStringLiteral("netsh interface ipv4 show dnsservers name=%1 >> %LOG% 2>&1")
                             .arg(BatQuote(a.alias));
            }
            if (setV6 && (a.v6Bound || !a.v6Servers.isEmpty())) {
                AppendNetsh(lines,
                    QStringLiteral("netsh interface ipv6 set dnsservers name=%1 source=static address=::1 register=primary validate=no")
                        .arg(BatQuote(a.alias)),
                    QStringLiteral("apply-ipv6"));
                lines << QStringLiteral("netsh interface ipv6 show dnsservers name=%1 >> %LOG% 2>&1")
                             .arg(BatQuote(a.alias));
            }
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
            } else if (a.v4Bound || !a.v4Servers.isEmpty()) {
                // mod60: bound-but-empty original was
                // DHCP/automatic with no servers; restoring
                // source=dhcp removes our 127.0.0.1 exactly.
                AppendNetsh(lines,
                    QStringLiteral("netsh interface ipv4 set dnsservers name=%1 source=dhcp")
                        .arg(BatQuote(a.alias)),
                    QStringLiteral("restore-ipv4-dhcp"));
            }
            if (a.v6Static && !a.v6Servers.isEmpty()) {
                lines << QStringLiteral("netsh interface ipv6 set dnsservers name=%1 source=static address=%2 register=primary validate=no >> %LOG% 2>&1")
                             .arg(BatQuote(a.alias), a.v6Servers.first());
                for (int i = 1; i < a.v6Servers.size(); i++)
                    lines << QStringLiteral("netsh interface ipv6 add dnsservers name=%1 address=%2 index=%3 validate=no >> %LOG% 2>&1")
                                 .arg(BatQuote(a.alias), a.v6Servers[i],
                                      QString::number(i + 1));
            } else if (a.v6Bound || !a.v6Servers.isEmpty()) {
                AppendNetsh(lines,
                    QStringLiteral("netsh interface ipv6 set dnsservers name=%1 source=dhcp")
                        .arg(BatQuote(a.alias)),
                    QStringLiteral("restore-ipv6-dhcp"));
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
            case 64: return QStringLiteral("SVCB");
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



    // ---- mod60 public-answer guard (pure) ----
    // Routed/tunnel answers must be REAL public addresses:
    // never poisoned (10.10.34.35), private, loopback,
    // link-local, CGNAT, documentation or fake-IP ranges.
    // Newer Brave/Chromium block private answers for public
    // pages (local-network access), so handing one through
    // breaks the site even with SNI rescue behind it.
    inline bool IsPublicDnsRdata(quint16 qtype, const QByteArray &r) {
        if (qtype == 1 && r.size() == 4) {
            const int a = quint8(r[0]), b = quint8(r[1]);
            if (a == 0 || a == 10 || a == 127) return false;
            if (a == 100 && b >= 64 && b <= 127) return false;
            if (a == 169 && b == 254) return false;
            if (a == 172 && b >= 16 && b <= 31) return false;
            if (a == 192 && (b == 168 || b == 0 || b == 88)) return false;
            if (a == 198 && (b == 18 || b == 19 || b == 51)) return false;
            if (a == 203 && b == 0) return false;
            if (a >= 224) return false;
            return true;
        }
        if (qtype == 28 && r.size() == 16) {
            const int a = quint8(r[0]), b = quint8(r[1]);
            bool allZero = true;
            for (char c : r) if (c != 0) allZero = false;
            if (allZero) return false;
            if (a == 0xFF) return false;                 // multicast
            if ((a & 0xFE) == 0xFC) return false;        // ULA fc00::/7
            if (a == 0xFE && (b & 0xC0) == 0x80) return false; // link-local
            if (a == 0x20 && b == 0x01 && quint8(r[2]) == 0x0D &&
                quint8(r[3]) == 0xB8) return false;      // documentation
            if (a == 0x01 && b == 0) return false;       // 100::/64 discard-ish
            // IPv4-mapped ::ffff:a.b.c.d judged by the v4 part.
            bool mapped = quint8(r[10]) == 0xFF && quint8(r[11]) == 0xFF;
            for (int i = 0; i < 10; i++) if (r[i] != 0) mapped = false;
            if (mapped) return IsPublicDnsRdata(1, r.mid(12, 4));
            if (a == 0 && b == 0) return false;          // ::1 / unspecified-ish
            return true;
        }
        return false;
    }
    // Skip a (possibly compressed) DNS name; -1 on error.
    inline int DnsNameEnd(const QByteArray &pkt, int pos) {
        while (pos < pkt.size()) {
            const int len = quint8(pkt[pos]);
            if (len == 0) return pos + 1;
            if ((len & 0xC0) == 0xC0) return pos + 2 <= pkt.size() ? pos + 2 : -1;
            if (len > 63 || pos + 1 + len > pkt.size()) return -1;
            pos += 1 + len;
        }
        return -1;
    }
    // Filter A/AAAA answers to public addresses only.
    // Authority/additional sections are dropped (hints in
    // additional could reintroduce private addresses).
    // Returns empty when answers existed but none public
    // (poisoned) or the packet is unparsable; *removedOut
    // counts dropped private A/AAAA records.
    inline QByteArray FilterPublicDnsAnswers(const QByteArray &response,
                                             int *removedOut = nullptr,
                                             QStringList *keptOut = nullptr) {
        if (removedOut) *removedOut = 0;
        if (keptOut) keptOut->clear();
        if (response.size() < 12) return QByteArray();
        const int qd = (quint8(response[4]) << 8) | quint8(response[5]);
        const int an = (quint8(response[6]) << 8) | quint8(response[7]);
        int pos = 12;
        for (int i = 0; i < qd; i++) {
            pos = DnsNameEnd(response, pos);
            if (pos < 0 || pos + 4 > response.size()) return QByteArray();
            pos += 4;
        }
        const int questionEnd = pos;
        QByteArray kept;
        int keptCount = 0, addrSeen = 0, addrKept = 0;
        for (int i = 0; i < an; i++) {
            const int start = pos;
            pos = DnsNameEnd(response, pos);
            if (pos < 0 || pos + 10 > response.size()) return QByteArray();
            const quint16 type = quint16((quint8(response[pos]) << 8) |
                                         quint8(response[pos + 1]));
            const int rdlen = (quint8(response[pos + 8]) << 8) |
                              quint8(response[pos + 9]);
            pos += 10;
            if (pos + rdlen > response.size()) return QByteArray();
            const QByteArray rdata = response.mid(pos, rdlen);
            pos += rdlen;
            if (type == 1 || type == 28) {
                addrSeen++;
                if (!IsPublicDnsRdata(type, rdata)) {
                    if (removedOut) (*removedOut)++;
                    continue;
                }
                addrKept++;
                if (keptOut) {
                    if (type == 1 && rdlen == 4)
                        *keptOut << QStringLiteral("%1.%2.%3.%4")
                            .arg(quint8(rdata[0])).arg(quint8(rdata[1]))
                            .arg(quint8(rdata[2])).arg(quint8(rdata[3]));
                    else
                        *keptOut << QStringLiteral("(ipv6)");
                }
            }
            kept += response.mid(start, pos - start);
            keptCount++;
        }
        if (addrSeen > 0 && addrKept == 0) return QByteArray(); // poisoned
        QByteArray out = response.left(questionEnd) + kept;
        out[6] = char(keptCount >> 8);
        out[7] = char(keptCount & 0xFF);
        out[8] = out[9] = out[10] = out[11] = 0; // drop NS/AR
        return out;
    }

    // ---- mod56 fake-IP policy (pure, harness-tested) ----

    enum class DnsDecision {
        Fake,         // fake A/AAAA, HTTPS/SVCB NODATA
        RealOriginal, // original adapter resolver, untouched
        RealTunnel,   // mod55: private-core dns-out real answer
    };
    inline QString DnsDecisionName(DnsDecision d) {
        return d == DnsDecision::Fake
                   ? QStringLiteral("fake-ip")
                   : d == DnsDecision::RealOriginal
                         ? QStringLiteral("real-original-adapter")
                         : QStringLiteral("real-tunnel-dns-out");
    }

    // Who sent the query, as far as the listener can tell.
    // App = source port resolved to a process exe path
    // (candidatePaths = own exe + ancestors when
    // includeChildren is on). Dnscache = svchost / system
    // resolver service: the real owner is unknowable.
    // Own = Nekoray / its cores / ProxiFyre. Unknown =
    // attribution failed (treated like Dnscache).
    struct DnsAttribution {
        enum class Kind { App, Dnscache, Own, Unknown };
        Kind kind = Kind::Unknown;
        QStringList candidatePaths; // exe paths, self first
        int pid = 0;
        QString Describe() const {
            switch (kind) {
                case Kind::App:
                    return candidatePaths.isEmpty()
                               ? QStringLiteral("app(pid %1)").arg(pid)
                               : QStringLiteral("app %1 (pid %2)")
                                     .arg(candidatePaths.first())
                                     .arg(pid);
                case Kind::Dnscache:
                    return QStringLiteral("dnscache-unattributable");
                case Kind::Own:
                    return QStringLiteral("own-process");
                default:
                    return QStringLiteral("unknown-unattributable");
            }
        }
    };

    struct FakeIpPolicy {
        // mod58: Chrome Local Network Access treats 198.18.0.0/15
        // as loopback and blocks it for public pages.
        bool allowFake = true;
        QList<AppRoutingEntry> apps;       // incl. @catchall
        QList<SplitDomainRule> domainRules; // effective rules
        QStringList bootstrapHosts;         // never faked
        QStringList originalServers;        // adapter resolver(s)
        std::shared_ptr<splitfakeip::FakeIpMap> map;
        bool includeChildren = true;
    };

    // Entry text normalized for matching: quotes/folder:
    // stripped, '/' -> '\', lower-case, no trailing slash.
    inline QString NormalizeEntryPath(QString text) {
        text = text.trimmed();
        if (text.length() > 2 && text.startsWith('"') &&
            text.endsWith('"'))
            text = text.mid(1, text.length() - 2).trimmed();
        if (text.startsWith(QStringLiteral("folder:"),
                            Qt::CaseInsensitive))
            text = text.mid(7).trimmed();
        text = text.toLower().replace('/', '\\');
        while (text.length() > 3 && text.endsWith('\\'))
            text.chop(1);
        return text;
    }
    // Does one exe path match one Split entry? Same
    // semantics as the engine capture rules: bare name =
    // whole exe name, full path = exact path, folder =
    // path under that folder. Score: exact path 3, folder
    // 2, bare name 1, no match 0 (specificity order).
    inline int EntryMatchScore(const AppRoutingEntry &entry,
                               const QString &exePath) {
        const QString path = NormalizeEntryPath(exePath);
        const QString text = NormalizeEntryPath(entry.text);
        if (path.isEmpty() || text.isEmpty() ||
            IsSplitCatchAllScope(entry.text))
            return 0;
        const QString fileName = path.section('\\', -1);
        if (!text.contains('\\'))
            return fileName == text ? 1 : 0;
        const auto kind = ClassifyAppRoutingEntry(entry.text);
        if (kind == AppRoutingEntryKind::Path)
            return path == text ? 3 : 0;
        // Folder: absolute folder prefix, or a relative
        // folder segment anywhere in the path.
        if (text.length() > 2 && text[1] == ':')
            return path.startsWith(text + '\\') ? 2 : 0;
        return path.contains('\\' + text + '\\') ||
                       path.startsWith(text + '\\')
                   ? 2
                   : 0;
    }
    // Best entry for an exe path (specificity, then list
    // order). Disabled entries only match when Everything
    // is off (then they mean Direct/unlisted); with
    // Everything on a disabled entry is "not there" and
    // falls through to the catch-all, exactly like capture.
    inline const AppRoutingEntry *MatchEntryForExe(
        const QList<AppRoutingEntry> &apps,
        const QStringList &candidatePaths) {
        const bool catchAllOn = SplitCatchAllEnabled(apps);
        const AppRoutingEntry *best = nullptr;
        int bestScore = 0;
        for (const auto &path : candidatePaths) {
            for (const auto &e : apps) {
                if (IsSplitCatchAllScope(e.text)) continue;
                if (catchAllOn && !e.enabled) continue;
                const int score = EntryMatchScore(e, path);
                if (score > bestScore) {
                    bestScore = score;
                    best = &e;
                }
            }
            if (best != nullptr) return best; // self before ancestors
        }
        return best;
    }
    // Domain-rule mode for (entry, hostname), mirroring the
    // private-core rule order: per-app rules first, then
    // expanded global-group rules, then global rules; first
    // match in list order wins. No match -> entry mode.
    inline SplitAppMode DomainModeForEntry(
        const AppRoutingEntry &entry, const QString &hostname,
        const QList<SplitDomainRule> &rules) {
        const QString host = hostname.trimmed().toLower();
        for (int pass = 0; pass < 3; pass++) {
            for (const auto &r : rules) {
                if (!r.enabled || r.isIp()) continue;
                const bool applies =
                    SplitDomainRuleAppliesTo(r, entry);
                if (!applies) continue;
                const int rulePass = r.scope.isEmpty()
                                         ? 2
                                         : r.fromGlobalGroup ? 1 : 0;
                if (rulePass != pass) continue;
                const QString suffix = r.domainSuffix().toLower();
                if (host == suffix ||
                    host.endsWith(QStringLiteral(".") + suffix))
                    return r.mode;
            }
        }
        return entry.mode;
    }
    // Any enabled Direct domain rule covering hostname with
    // no routed rule covering it (unattributable guard: a
    // name the user explicitly made Direct must not fake
    // just because Everything is on).
    inline bool DirectOnlyDomainRule(
        const QString &hostname,
        const QList<SplitDomainRule> &rules) {
        const QString host = hostname.trimmed().toLower();
        bool direct = false;
        for (const auto &r : rules) {
            if (!r.enabled || r.isIp()) continue;
            const QString suffix = r.domainSuffix().toLower();
            if (host == suffix ||
                host.endsWith(QStringLiteral(".") + suffix)) {
                if (r.mode == SplitAppMode::Direct) direct = true;
                else return false; // routed somewhere: routed wins
            }
        }
        return direct;
    }
    inline bool IsBootstrapHost(const QString &hostname,
                                const QStringList &bootstrapHosts) {
        const QString host = hostname.trimmed().toLower();
        for (const auto &b : bootstrapHosts)
            if (host == b.trimmed().toLower()) return true;
        return false;
    }

    // The mod56 decision. hostname = query name.
    inline DnsDecision DecideDnsUngated(const FakeIpPolicy &policy,
                                        const DnsAttribution &who,
                                        const QString &hostname) {
        const QString host = hostname.trimmed().toLower();
        // Bootstrap/pin hostname and non-fakeable names
        // (localhost, LAN suffixes, IP literals) always
        // resolve on the original adapter resolver.
        if (IsBootstrapHost(host, policy.bootstrapHosts) ||
            !splitfakeip::IsFakeableHostname(host.toStdString()))
            return DnsDecision::RealOriginal;
        if (who.kind == DnsAttribution::Kind::Own)
            return DnsDecision::RealOriginal;
        if (who.kind == DnsAttribution::Kind::App) {
            const AppRoutingEntry *entry =
                MatchEntryForExe(policy.apps, who.candidatePaths);
            if (entry != nullptr) {
                if (!entry->enabled)
                    return DnsDecision::RealOriginal;
                const SplitAppMode mode = DomainModeForEntry(
                    *entry, host, policy.domainRules);
                return mode == SplitAppMode::Direct
                           ? DnsDecision::RealOriginal
                           : DnsDecision::Fake;
            }
            // Unlisted app: Everything decides.
            const AppRoutingEntry *catchAll =
                SplitCatchAllEntry(policy.apps);
            if (catchAll == nullptr || !catchAll->enabled)
                return DnsDecision::RealOriginal;
            const SplitAppMode mode = DomainModeForEntry(
                *catchAll, host, policy.domainRules);
            return mode == SplitAppMode::Direct
                       ? DnsDecision::RealOriginal
                       : DnsDecision::Fake;
        }
        // Dnscache / unknown: unattributable. Everything
        // routed on -> fake (unlisted programs route; a
        // listed Direct program's connection is captured to
        // its slot, the relay rewrites the hostname, and the
        // core bypass resolves it direct -- unless a
        // direct-only domain rule says otherwise, checked
        // here). Everything off/Direct -> mod55 real tunnel
        // answer, never fake, never adapter.
        const AppRoutingEntry *catchAll =
            SplitCatchAllEntry(policy.apps);
        if (catchAll != nullptr && catchAll->enabled &&
            catchAll->mode != SplitAppMode::Direct &&
            !DirectOnlyDomainRule(host, policy.domainRules))
            return DnsDecision::Fake;
        return DnsDecision::RealTunnel;
    }

    // mod58: with fake-IP off, a would-be fake becomes a real
    // answer through the tunnel; SNI sniffing still dials by name.
    inline DnsDecision DecideDns(const FakeIpPolicy &policy,
                                 const DnsAttribution &who,
                                 const QString &hostname) {
        const DnsDecision d = DecideDnsUngated(policy, who, hostname);
        return d == DnsDecision::Fake && !policy.allowFake
                   ? DnsDecision::RealTunnel
                   : d;
    }

    // ---- fake / NODATA response synthesis (pure) ----

    // Offset just past the question section, or -1.
    inline int DnsQuestionEnd(const QByteArray &query) {
        if (query.size() < 12) return -1;
        const int qd = (quint8(query[4]) << 8) | quint8(query[5]);
        if (qd < 1) return -1;
        int pos = 12;
        while (pos < query.size()) {
            const int len = quint8(query[pos]);
            if (len == 0) {
                pos++;
                break;
            }
            if (len > 63 || pos + 1 + len > query.size())
                return -1;
            pos += 1 + len;
        }
        if (pos + 4 > query.size()) return -1;
        return pos + 4; // qtype + qclass
    }
    inline quint16 DnsQueryClass(const QByteArray &query) {
        const int end = DnsQuestionEnd(query);
        if (end < 0) return 0;
        return quint16((quint8(query[end - 2]) << 8) |
                       quint8(query[end - 1]));
    }
    // Response skeleton: ID + RD copied, QR/RA set, RCODE 0,
    // question copied verbatim, counts set by caller.
    inline QByteArray BuildDnsResponseSkeleton(
        const QByteArray &query, int answerCount) {
        const int end = DnsQuestionEnd(query);
        if (end < 0) return QByteArray();
        QByteArray response = query.left(end);
        response[2] = char(0x80 | (quint8(query[2]) & 0x01)); // QR+RD
        response[3] = char(0x80);                             // RA
        response[4] = char(0);
        response[5] = char(1); // QDCOUNT
        response[6] = char(answerCount >> 8);
        response[7] = char(answerCount & 0xFF);
        response[8] = response[9] = response[10] = response[11] = 0;
        return response;
    }
    // Fake A (qtype 1) / AAAA (28) answer, TTL 60.
    inline QByteArray BuildFakeDnsResponse(const QByteArray &query,
                                           quint16 qtype,
                                           uint32_t fakeIndex) {
        if (fakeIndex == 0 || (qtype != 1 && qtype != 28))
            return QByteArray();
        QByteArray response = BuildDnsResponseSkeleton(query, 1);
        if (response.isEmpty()) return response;
        const std::string rdata =
            qtype == 1 ? splitfakeip::FakeIpv4Bytes(fakeIndex)
                       : splitfakeip::FakeIpv6Bytes(fakeIndex);
        response.append(char(0xC0)).append(char(0x0C)); // name ptr
        response.append(char(qtype >> 8)).append(char(qtype & 0xFF));
        response.append(char(0)).append(char(1)); // IN
        const quint32 ttl = splitfakeip::kFakeTtlSeconds;
        response.append(char(ttl >> 24)).append(char(ttl >> 16));
        response.append(char(ttl >> 8)).append(char(ttl & 0xFF));
        response.append(char(rdata.size() >> 8));
        response.append(char(rdata.size() & 0xFF));
        response.append(rdata.data(), int(rdata.size()));
        return response;
    }
    // NODATA: NOERROR, zero answers (HTTPS/SVCB for a fake
    // name must not leak real hints/ECH).
    inline QByteArray BuildNodataResponse(const QByteArray &query) {
        return BuildDnsResponseSkeleton(query, 0);
    }
    // Reverse PTR for a fake address -> original hostname.
    // Query name is the in-addr.arpa / ip6.arpa form.
    inline QByteArray BuildFakePtrResponse(const QByteArray &query,
                                           const QString &hostname) {
        QByteArray response = BuildDnsResponseSkeleton(query, 1);
        if (response.isEmpty() || hostname.isEmpty())
            return QByteArray();
        QByteArray rdata;
        for (const auto &label : hostname.split('.')) {
            rdata.append(char(label.size()));
            rdata.append(label.toUtf8());
        }
        rdata.append(char(0));
        response.append(char(0xC0)).append(char(0x0C));
        response.append(char(0)).append(char(12)); // PTR
        response.append(char(0)).append(char(1));  // IN
        const quint32 ttl = splitfakeip::kFakeTtlSeconds;
        response.append(char(ttl >> 24)).append(char(ttl >> 16));
        response.append(char(ttl >> 8)).append(char(ttl & 0xFF));
        response.append(char(rdata.size() >> 8));
        response.append(char(rdata.size() & 0xFF));
        response += rdata;
        return response;
    }
    // Hostname a reverse query asks about, via the fake
    // map; "" when the reverse name is not a mapped fake.
    inline QString FakeHostForReverseQuery(
        const QString &qname,
        const splitfakeip::FakeIpMap &map) {
        const QString name = qname.trimmed().toLower();
        if (name.endsWith(QStringLiteral(".in-addr.arpa"))) {
            const auto parts =
                name.left(name.size() - 13).split('.');
            if (parts.size() != 4) return QString();
            std::string bytes;
            for (int i = 3; i >= 0; i--) {
                bool ok = false;
                const int v = parts[i].toInt(&ok);
                if (!ok || v < 0 || v > 255) return QString();
                bytes.push_back(char(v));
            }
            return QString::fromStdString(
                map.HostForFakeBytes(1, bytes.data(), bytes.size()));
        }
        if (name.endsWith(QStringLiteral(".ip6.arpa"))) {
            const auto nibbles =
                name.left(name.size() - 9).split('.');
            if (nibbles.size() != 32) return QString();
            std::string bytes(16, char(0));
            for (int i = 0; i < 32; i++) {
                bool ok = false;
                const int v = nibbles[31 - i].toInt(&ok, 16);
                if (!ok || v < 0 || v > 15) return QString();
                if (i % 2 == 0) bytes[i / 2] = char(v << 4);
                else bytes[i / 2] = char(bytes[i / 2] | v);
            }
            return QString::fromStdString(
                map.HostForFakeBytes(4, bytes.data(), bytes.size()));
        }
        return QString();
    }
    // Original-resolver server list from an adapter
    // snapshot: static + DHCP lists, v4 first, deduped,
    // never our own listener (loop guard).
    inline QStringList OriginalServersFromSnapshot(
        const QList<AdapterDns> &snapshot) {
        QStringList out;
        for (int family = 0; family < 2; family++) {
            for (const auto &a : snapshot) {
                const QStringList &servers =
                    family == 0 ? a.v4Servers : a.v6Servers;
                for (const auto &server : servers) {
                    const QString s = server.trimmed();
                    if (s.isEmpty() || s == QStringLiteral("127.0.0.1") ||
                        s == QStringLiteral("::1"))
                        continue;
                    if (!out.contains(s, Qt::CaseInsensitive))
                        out << s;
                }
            }
        }
        return out;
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
        void setSocksPort(int port); // mod60: updates impl_ too
        int socksPort() const { return socksPort_.load(); }
        // mod56: fake-IP policy (apps/rules/bootstrap/
        // original servers/map). Set before start and on
        // every live Apply; the map object itself persists
        // across Apply (see SplitFakeIp.hpp).
        void setPolicy(const FakeIpPolicy &policy);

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
    // mod56: forward one raw DNS query directly to the
    // ORIGINAL adapter resolver(s), untouched (Direct /
    // unlisted / bootstrap / own-process answers). UDP
    // first, TCP on truncation/failure. Empty on failure.
    QByteArray ForwardDnsQueryOriginal(const QStringList &servers,
                                       const QByteArray &query,
                                       int timeoutMs = 2500);
    // Current adapter snapshot (Win32 GetAdaptersAddresses
    // + registry, no PowerShell) and its original-resolver
    // server list. Empty on other platforms / no adapter.
    QList<AdapterDns> CurrentAdapterSnapshot();
    QStringList CurrentOriginalDnsServers();
    // Flush the Windows resolver cache in-process
    // (DnsFlushResolverCache, dnsapi.dll); false when
    // unavailable (caller falls back to ipconfig).
    bool FlushResolverCache();

    // Windows lifecycle (other platforms: log + no-op).
    // Apply: snapshot -> persist -> elevated netsh ->
    // verify. Caller must have pin + listener + self-test
    // done first (see header comment).
    bool ApplyAdapterDns(bool setV6, QString *errorOut);
    bool RestoreAdapterDns(QString *errorOut);
    void RecoverOnStartup();
    bool AdapterDnsApplied();

} // namespace NekoRay::splitdns
