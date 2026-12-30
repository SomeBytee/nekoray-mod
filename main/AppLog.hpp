#pragma once

// mod55: solid continuous log system in the program folder.
//
//   <program folder>/logs/
//     app-YYYY-MM-DD.log          app + UI log lines, events,
//                                 settings/Split snapshots
//     core-YYYY-MM-DD.log         main core, Split private
//                                 core, external cores and the
//                                 ProxiFyre engine output
//     connections-YYYY-MM-DD.log  one line per new connection
//                                 seen in the cores' connection
//                                 lists (see limits below)
//     settings-snapshot.json      latest redacted snapshot
//     split-snapshot.txt          latest Split rules snapshot
//     session-running.marker      exists while a session runs
//     last-clean-exit.txt         written on clean exit
//
// Every line is timestamped (local time, milliseconds) and
// flushed to disk immediately (open/append/flush/close per
// write), so a crash or kill loses at most the line being
// written. Daily files plus a size cap (10 MiB: the current
// file is renamed with a timestamp suffix and a fresh one
// started) and keep-N pruning (14 files per channel) bound
// the total size.
//
// SECRETS: every line and snapshot passes Redact() first.
// Passwords, tokens, UUIDs, keys, share links, URL userinfo,
// Authorization/Bearer values and long opaque tokens are
// replaced with <redacted>. Settings snapshots are built
// from an allowlist in ui/mainwindow.cpp (no profile
// credentials, no subscription URLs) and then redacted
// again structurally. Nothing in this file ever writes a
// raw settings/profile file into the logs.
//
// Crash markers: Init() writes session-running.marker; a
// clean exit removes it and writes last-clean-exit.txt. If
// the marker already exists at Init(), the previous session
// did not exit cleanly (crash/kill/power loss) and that is
// logged loudly with the previous session's start info.
// The second-instance wake-up path never calls Init(), so
// it cannot fake an unclean shutdown; -many disables the
// marker (two live instances would share it).
//
// Connection-log limits (honest): the cores' connection
// list (ListConnections) reports ID/Dest/RDest/Start/End/
// Tag only -- no owning process, and the v2ray core omits
// dns-out/direct tags and caps the list at 100 entries.
// App/rule attribution therefore comes from the outbound
// tag (split-entry-<slot> maps to the Split row) and from
// matching the destination against the effective Split
// domain rules; TCP/UDP comes from the Dest prefix when
// present. Very short connections between ~1 s polls can
// be missed. Direct traffic that never enters a core
// (unlisted apps, Direct rows bypassing capture) is not
// seen at all and is never invented here.

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QMutex>
#include <QMutexLocker>
#include <QRegularExpression>
#include <QString>
#include <QStringList>

#include <algorithm>
#include <cstdint>

#include "main/SplitRowMeta.hpp"

namespace NekoRay::applog {

    inline QString Redacted() { return QStringLiteral("<redacted>"); }

    // Replace every secret-shaped substring with <redacted>.
    // Applied to ALL log lines and snapshot text, whatever
    // the source (core output included: a core can echo a
    // config fragment with a UUID/password in an error).
    inline QString Redact(QString text) {
        static const QRegularExpression shareLink(
            QStringLiteral(R"(\b(vmess|vless|trojan|ss|ssr|hysteria2|hysteria|hy2|tuic|wireguard|wg|ssh|openvpn|dnstt|slipstream)://\S+)"),
            QRegularExpression::CaseInsensitiveOption);
        text.replace(shareLink, QStringLiteral(R"(\1://<redacted>)"));

        static const QRegularExpression urlUserinfo(
            QStringLiteral(R"(\b([a-z][a-z0-9+.-]*://)[^/@\s:]+(?::[^/@\s]*)?@)"),
            QRegularExpression::CaseInsensitiveOption);
        text.replace(urlUserinfo, QStringLiteral(R"(\1<redacted>@)"));

        static const QRegularExpression bearer(
            QStringLiteral(R"(\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+)"),
            QRegularExpression::CaseInsensitiveOption);
        text.replace(bearer, QStringLiteral(R"(\1 <redacted>)"));

        static const QString keys = QStringLiteral(
            "password|passwd|pwd|core[_-]?token|access[_-]?token|"
            "refresh[_-]?token|token|secret|api[_-]?key|access[_-]?key|"
            "private[_-]?key|public[_-]?key|pre[_-]?shared[_-]?key|psk|"
            "uuid|credential|authorization|auth|short[_-]?id|sid");
        static const QRegularExpression jsonSecret(
            QStringLiteral(R"RE(("(?:)RE") + keys +
                QStringLiteral(R"RE()"[ \t]*:[ \t]*")[^"]*("))RE"),
            QRegularExpression::CaseInsensitiveOption);
        text.replace(jsonSecret, QStringLiteral(R"(\1<redacted>\2)"));

        static const QRegularExpression kvSecret(
            QStringLiteral(R"((\b(?:)") + keys +
                QStringLiteral(R"()\b[ \t]*[:=][ \t]*)("[^"]*"|'[^']*'|[^\s,;\]]+))"),
            QRegularExpression::CaseInsensitiveOption);
        text.replace(kvSecret, QStringLiteral(R"(\1<redacted>)"));

        static const QRegularExpression argSecret(
            QStringLiteral(R"((--?(?:token|password|passwd|secret|api[-_]?key|private[-_]?key)[ \t]+)\S+)"),
            QRegularExpression::CaseInsensitiveOption);
        text.replace(argSecret, QStringLiteral(R"(\1<redacted>)"));

        static const QRegularExpression uuid(
            QStringLiteral(R"(\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b)"));
        text.replace(uuid, Redacted());

        // Long opaque tokens: hex (hashes/keys) and base64
        // (WireGuard/Reality keys are 43 chars + '='). File
        // paths and hostnames contain separators/dots, so
        // they do not match as one token.
        static const QRegularExpression longHex(
            QStringLiteral(R"(\b[0-9a-fA-F]{32,}\b)"));
        text.replace(longHex, Redacted());
        static const QRegularExpression longBase64(
            QStringLiteral(R"(\b(?=[A-Za-z0-9+/]*[0-9])(?=[A-Za-z0-9+/]*[A-Za-z])[A-Za-z0-9+/]{40,}={0,2}\b)"));
        text.replace(longBase64, Redacted());
        return text;
    }

    inline bool IsSecretKey(const QString &key) {
        QString k = key.toLower();
        k.remove('-').remove('_').remove(' ');
        if (k.contains(QStringLiteral("password")) ||
            k.contains(QStringLiteral("passwd")) || k == QStringLiteral("pwd") ||
            k.contains(QStringLiteral("token")) ||
            k.contains(QStringLiteral("secret")) ||
            k.contains(QStringLiteral("apikey")) ||
            k.contains(QStringLiteral("accesskey")) ||
            k.contains(QStringLiteral("privatekey")) ||
            k.contains(QStringLiteral("publickey")) ||
            k.contains(QStringLiteral("preshared")) ||
            k == QStringLiteral("psk") ||
            k.contains(QStringLiteral("uuid")) ||
            k.contains(QStringLiteral("credential")) ||
            k == QStringLiteral("auth") || k.endsWith(QStringLiteral("auth")) ||
            k == QStringLiteral("authorization") ||
            k == QStringLiteral("shortid") || k == QStringLiteral("sid") ||
            k == QStringLiteral("key") || k.endsWith(QStringLiteral("key")) ||
            k.contains(QStringLiteral("subscription")) ||
            k.contains(QStringLiteral("sharelink")) ||
            k.endsWith(QStringLiteral("url")) || k == QStringLiteral("link"))
            return true;
        return false;
    }

    inline QJsonValue RedactJsonValue(const QJsonValue &value,
                                      const QString &key = QString()) {
        if (IsSecretKey(key)) return Redacted();
        if (value.isObject()) {
            QJsonObject out;
            const auto obj = value.toObject();
            for (auto it = obj.begin(); it != obj.end(); ++it)
                out[it.key()] = RedactJsonValue(it.value(), it.key());
            return out;
        }
        if (value.isArray()) {
            QJsonArray out;
            for (const auto &v : value.toArray()) out << RedactJsonValue(v);
            return out;
        }
        if (value.isString()) return Redact(value.toString());
        return value;
    }

    inline QString SnapshotJsonString(const QJsonObject &raw) {
        return QString::fromUtf8(
            QJsonDocument(RedactJsonValue(raw).toObject())
                .toJson(QJsonDocument::Indented));
    }

    // Parse a stored custom-JSON string for a snapshot:
    // redacted structure, or an omission marker. Never the
    // raw string (it can carry credentials).
    inline QJsonValue RedactedCustomJson(const QString &stored) {
        if (stored.trimmed().isEmpty()) return QStringLiteral("<empty>");
        const auto doc = QJsonDocument::fromJson(stored.toUtf8());
        if (doc.isNull()) return QStringLiteral("<omitted: unparsable custom JSON>");
        if (doc.isObject()) return RedactJsonValue(doc.object());
        if (doc.isArray()) return RedactJsonValue(doc.array());
        return QStringLiteral("<omitted: custom JSON scalar>");
    }

    inline QString ModeName(SplitAppMode mode) {
        return mode == SplitAppMode::Full     ? QStringLiteral("Full (TCP+UDP routed)")
               : mode == SplitAppMode::TcpOnly ? QStringLiteral("TCP-only (UDP direct)")
               : mode == SplitAppMode::UdpOnly ? QStringLiteral("UDP-only (TCP direct)")
                                               : QStringLiteral("Direct");
    }

    // Full Split rules snapshot: rows in panel/priority
    // order, mode/Dom per row, domain rules, groups,
    // Everything catch-all, effective (expanded) rules,
    // DNS decision, selected config name/protocol only.
    inline QString SplitSnapshotText(
        const QString &appsStored, const QString &rulesStored,
        const QString &groupsStored, const QString &rowMetaStored,
        bool catchAllEnabled, const QString &catchAllMode,
        const QString &configName, const QString &configProtocol,
        bool splitRunning, bool systemProxy, bool vpn,
        bool dnsThroughSplit = true) { // mod62 checkbox
        const auto apps = ParseAppRoutingEntries(appsStored);
        const auto groups = ParseSplitDomainGroups(groupsStored);
        const auto rules = ParseSplitDomainRules(rulesStored);
        const auto meta = ParseSplitRowMeta(rowMetaStored);
        QList<AppRoutingEntry> withCatchAll = apps;
        withCatchAll << AppRoutingEntry{SplitCatchAllScope(), catchAllEnabled,
                                        ParseSplitDomainMode(catchAllMode)};
        const auto effective = EffectiveSplitDomainRulesForApps(
            rulesStored, groupsStored, rowMetaStored, withCatchAll);

        QStringList lines;
        lines << QStringLiteral("Split rules snapshot");
        lines << QStringLiteral("selected config: %1 (protocol: %2) -- name/protocol only, no credentials")
                     .arg(configName.isEmpty() ? QStringLiteral("(none)") : configName,
                          configProtocol.isEmpty() ? QStringLiteral("(unknown)") : configProtocol);
        lines << QStringLiteral("state: Split %1, System Proxy %2, VPN %3")
                     .arg(splitRunning ? QStringLiteral("RUNNING") : QStringLiteral("stopped"),
                          systemProxy ? QStringLiteral("on") : QStringLiteral("off"),
                          vpn ? QStringLiteral("on") : QStringLiteral("off"));
        const bool dnsNeeded = SplitDnsProxyNeeded(withCatchAll, effective);
        const bool dnsTunnel = dnsThroughSplit && dnsNeeded;
        lines << QStringLiteral("DNS decision: %1")
                     .arg(!dnsThroughSplit
                              ? QStringLiteral("checkbox OFF: engine dns mode Direct, "
                                               "conventional DNS stays on adapter/system "
                                               "DNS untouched. Routed hostnames re-resolve "
                                               "through the tunnel; Direct decisions use "
                                               "adapter/system DNS.")
                          : dnsTunnel
                              ? QStringLiteral("checkbox ON: engine dns mode Proxy via the "
                                               "first routed real rule, empty serverOverride, "
                                               "adapter DNS untouched; conventional DNS "
                                               "tunneled through the Split config (dns-out, "
                                               "resolver 1.1.1.1; Dnscache queries are global, "
                                               "Direct/unlisted DNS may also tunnel, their "
                                               "traffic stays direct). Routed hostnames "
                                               "re-resolve through the tunnel; Direct "
                                               "decisions use adapter/system DNS.")
                              : QStringLiteral("checkbox ON but no routed entry: engine dns "
                                               "mode Direct, conventional DNS stays on "
                                               "adapter/system DNS untouched. Routed domain "
                                               "hostnames (if any) re-resolve through the "
                                               "tunnel; Direct decisions use adapter/system "
                                               "DNS."));

        // Rows in panel order: saved order first, then
        // unordered apps, then groups; Everything last.
        struct Row {
            QString scope; // app text or @group:Name
            bool isGroup = false;
            bool enabled = true;
            SplitAppMode mode = SplitAppMode::Full;
            int order = -1;
            int seq = 0;
        };
        QList<Row> rows;
        int seq = 0;
        for (const auto &e : apps) {
            Row r;
            r.scope = e.text;
            r.enabled = e.enabled;
            r.mode = e.mode;
            r.order = SplitMetaFor(meta, e.text).order;
            r.seq = seq++;
            rows << r;
        }
        for (const auto &g : groups) {
            Row r;
            r.scope = SplitDomainGroupScope(g.name);
            r.isGroup = true;
            r.enabled = g.enabled;
            r.order = SplitMetaFor(meta, r.scope).order;
            r.seq = seq++;
            rows << r;
        }
        std::stable_sort(rows.begin(), rows.end(), [](const Row &a, const Row &b) {
            if ((a.order >= 0) != (b.order >= 0)) return a.order >= 0;
            if (a.order != b.order) return a.order < b.order;
            return a.seq < b.seq;
        });

        lines << QStringLiteral("rows (priority order, top first; a global group only "
                                "affects app rows BELOW it whose Dom is OFF or row is Direct):");
        if (rows.isEmpty()) lines << QStringLiteral("  (no app/folder/group rows)");
        int priority = 0;
        for (const auto &r : rows) {
            priority++;
            const auto m = SplitMetaFor(meta, r.scope);
            QString kind = r.isGroup ? QStringLiteral("global domain group")
                                     : ClassifyAppRoutingEntry(r.scope) == AppRoutingEntryKind::Folder
                                           ? QStringLiteral("folder")
                                       : ClassifyAppRoutingEntry(r.scope) == AppRoutingEntryKind::Path
                                           ? QStringLiteral("app path")
                                           : QStringLiteral("app name");
            QString line = QStringLiteral("  #%1 [%2] %3%4 enabled=%5 mode=%6 tcp=%7 udp=%8 Dom=%9")
                               .arg(priority)
                               .arg(kind, r.scope,
                                    m.customName.isEmpty()
                                        ? QString()
                                        : QStringLiteral(" (\"%1\")").arg(m.customName),
                                    r.enabled ? QStringLiteral("yes") : QStringLiteral("no"),
                                    r.isGroup ? QStringLiteral("(domains carry modes)")
                                              : ModeName(r.mode),
                                    r.isGroup ? QStringLiteral("-")
                                              : SplitModeTcpViaConfig(r.mode) ? QStringLiteral("routed")
                                                                              : QStringLiteral("direct"),
                                    r.isGroup ? QStringLiteral("-")
                                              : SplitModeUdpViaConfig(r.mode) ? QStringLiteral("routed")
                                                                              : QStringLiteral("direct"),
                                    m.domainsOn ? QStringLiteral("on") : QStringLiteral("off"));
            if (!r.isGroup && r.enabled) {
                AppRoutingEntry entry{r.scope, r.enabled, r.mode};
                line += QStringLiteral(" effective-capture=%1")
                            .arg(ModeName(SplitEffectiveCaptureMode(entry, effective)));
            }
            lines << line;
            int shown = 0;
            for (const auto &rule : rules) {
                const bool mine = r.isGroup
                                      ? rule.scope.compare(r.scope, Qt::CaseInsensitive) == 0
                                      : !IsSplitDomainGroupScope(rule.scope) &&
                                            AppRoutingEntryKey(rule.scope) ==
                                                AppRoutingEntryKey(r.scope);
                if (!mine) continue;
                shown++;
                lines << QStringLiteral("      domain rule: %1 mode=%2 enabled=%3 dns=%4")
                             .arg(rule.pattern, ModeName(rule.mode),
                                  rule.enabled ? QStringLiteral("yes") : QStringLiteral("no"),
                                  rule.mode == SplitAppMode::Direct
                                      ? QStringLiteral("adapter/system")
                                      : QStringLiteral("tunnel"));
            }
            if (shown == 0)
                lines << QStringLiteral("      domain rules: (none)");
        }
        lines << QStringLiteral("  #%1 [Everything else catch-all, always bottom] "
                                "enabled=%2 mode=%3 tcp=%4 udp=%5 Dom=%6")
                     .arg(priority + 1)
                     .arg(catchAllEnabled ? QStringLiteral("yes") : QStringLiteral("no"),
                          ModeName(ParseSplitDomainMode(catchAllMode)),
                          SplitModeTcpViaConfig(ParseSplitDomainMode(catchAllMode))
                              ? QStringLiteral("routed")
                              : QStringLiteral("direct"),
                          SplitModeUdpViaConfig(ParseSplitDomainMode(catchAllMode))
                              ? QStringLiteral("routed")
                              : QStringLiteral("direct"),
                          SplitMetaFor(meta, SplitCatchAllScope()).domainsOn
                              ? QStringLiteral("on")
                              : QStringLiteral("off"));
        for (const auto &rule : rules) {
            if (!IsSplitCatchAllScope(rule.scope)) continue;
            lines << QStringLiteral("      domain rule: %1 mode=%2 enabled=%3 dns=%4")
                         .arg(rule.pattern, ModeName(rule.mode),
                              rule.enabled ? QStringLiteral("yes") : QStringLiteral("no"),
                              rule.mode == SplitAppMode::Direct
                                  ? QStringLiteral("adapter/system")
                                  : QStringLiteral("tunnel"));
        }

        lines << QStringLiteral("global domain groups: %1")
                     .arg(groups.isEmpty() ? QStringLiteral("(none)") : QString());
        for (const auto &g : groups)
            lines << QStringLiteral("  group \"%1\" enabled=%2")
                         .arg(g.name, g.enabled ? QStringLiteral("yes") : QStringLiteral("no"));

        lines << QStringLiteral("effective domain/IP rules (after group expansion, "
                                "Dom on/off and priority; per-app beats global):");
        if (effective.isEmpty()) lines << QStringLiteral("  (none)");
        for (const auto &rule : effective) {
            lines << QStringLiteral("  scope=%1 pattern=%2 mode=%3 enabled=%4 origin=%5 dns=%6")
                         .arg(rule.scope.isEmpty() ? QStringLiteral("(global)") : rule.scope,
                              rule.pattern, ModeName(rule.mode),
                              rule.enabled ? QStringLiteral("yes") : QStringLiteral("no"),
                              rule.fromGlobalGroup ? QStringLiteral("global group")
                                                   : QStringLiteral("per-app"),
                              rule.mode == SplitAppMode::Direct
                                  ? QStringLiteral("adapter/system")
                                  : QStringLiteral("tunnel"));
        }
        return Redact(lines.join('\n'));
    }

    // ---- connection log formatting (pure) ----

    inline QString ConnectionDecision(const QString &tag) {
        const QString t = tag.trimmed().toLower();
        if (t == QStringLiteral("block")) return QStringLiteral("blocked");
        if (t == QStringLiteral("dns-out")) return QStringLiteral("dns-tunnel");
        if (t == QStringLiteral("bypass") || t == QStringLiteral("direct") ||
            t.startsWith(QStringLiteral("direct")))
            return QStringLiteral("direct");
        if (t == QStringLiteral("proxy") || t.startsWith(QStringLiteral("split-entry-")) ||
            t.startsWith(QStringLiteral("split-")) || t.contains(QStringLiteral("proxy")))
            return QStringLiteral("routed");
        return QStringLiteral("routed(tag=%1)").arg(tag);
    }

    inline QString ConnectionDnsDecision(const QString &decision,
                                         const QString &dest) {
        if (decision == QStringLiteral("dns-tunnel"))
            return QStringLiteral("tunnel (dns-out through Split config)");
        if (dest.contains(QStringLiteral(":53")) &&
            (dest.endsWith(QStringLiteral(":53")) ||
             dest.contains(QStringLiteral(":53 "))))
            return decision == QStringLiteral("direct")
                       ? QStringLiteral("adapter/system (direct port-53)")
                       : QStringLiteral("tunnel (routed port-53)");
        if (decision == QStringLiteral("direct"))
            return QStringLiteral("adapter/system");
        if (decision == QStringLiteral("blocked"))
            return QStringLiteral("n/a (blocked)");
        return QStringLiteral("tunnel (hostname re-resolved through config; "
                              "conventional DNS per Split DNS decision)");
    }

    // Host part of a Dest like tcp:example.com:443 /
    // udp:1.2.3.4:53 / [::1]:443. Empty when unparsable.
    inline QString ConnectionDestHost(const QString &dest) {
        QString d = dest.trimmed();
        if (d.startsWith(QStringLiteral("tcp:"), Qt::CaseInsensitive) ||
            d.startsWith(QStringLiteral("udp:"), Qt::CaseInsensitive))
            d = d.mid(4);
        if (d.startsWith('[')) {
            const int close = d.indexOf(']');
            return close > 0 ? d.mid(1, close - 1) : d;
        }
        const int colon = d.lastIndexOf(':');
        if (colon > 0) d = d.left(colon);
        return d.trimmed().toLower();
    }

    inline QString ConnectionProtocol(const QString &dest) {
        if (dest.startsWith(QStringLiteral("tcp:"), Qt::CaseInsensitive))
            return QStringLiteral("TCP");
        if (dest.startsWith(QStringLiteral("udp:"), Qt::CaseInsensitive))
            return QStringLiteral("UDP");
        return QStringLiteral("unknown(core list has no protocol field)");
    }

    // First effective domain/IP rule matching dest host.
    inline QString MatchDomainRule(const QList<SplitDomainRule> &effective,
                                   const QString &dest) {
        const QString host = ConnectionDestHost(dest);
        if (host.isEmpty()) return QString();
        for (const auto &r : effective) {
            if (!r.enabled) continue;
            const QString suffix = r.domainSuffix().toLower();
            const bool match = r.isIp()
                                   ? host == r.pattern.toLower() ||
                                         host.startsWith(r.pattern.section('/', 0, 0))
                                   : host == suffix ||
                                         host.endsWith(QStringLiteral(".") + suffix);
            if (match)
                return QStringLiteral("%1 %2 (scope %3, %4)")
                    .arg(r.pattern, ModeName(r.mode),
                         r.scope.isEmpty() ? QStringLiteral("global") : r.scope,
                         r.fromGlobalGroup ? QStringLiteral("global group")
                                           : QStringLiteral("per-app"));
        }
        return QString();
    }

    inline QString FormatConnectionLine(const QString &source,
                                        const QJsonObject &item,
                                        const QString &appRule,
                                        const QString &matchedRule) {
        const QString tag = item.value(QStringLiteral("Tag")).toString();
        const QString dest = item.value(QStringLiteral("Dest")).toString();
        const QString rdest = item.value(QStringLiteral("RDest")).toString();
        const QString decision = ConnectionDecision(tag);
        const qint64 start = item.value(QStringLiteral("Start")).toVariant().toLongLong();
        const qint64 end = item.value(QStringLiteral("End")).toVariant().toLongLong();
        QString line =
            QStringLiteral("conn source=%1 id=%2 app/rule=%3 dest=%4%5 proto=%6 "
                           "decision=%7 outbound=%8 rule-matched=%9 dns=%10 start=%11%12")
                .arg(source,
                     QString::number(item.value(QStringLiteral("ID")).toVariant().toLongLong()),
                     appRule.isEmpty()
                         ? QStringLiteral("unknown(core list has no process field)")
                         : appRule,
                     dest.isEmpty() ? QStringLiteral("(empty)") : dest,
                     rdest.isEmpty() || rdest == dest
                         ? QString()
                         : QStringLiteral(" route-dest=") + rdest,
                     ConnectionProtocol(dest), decision,
                     tag.isEmpty() ? QStringLiteral("(empty)") : tag,
                     matchedRule.isEmpty() ? QStringLiteral("none(domain-rule match)")
                                           : matchedRule,
                     ConnectionDnsDecision(decision, dest),
                     start > 0 ? QDateTime::fromSecsSinceEpoch(start)
                                     .toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"))
                               : QStringLiteral("unknown"),
                     end > 0 ? QStringLiteral(" end=") +
                                   QDateTime::fromSecsSinceEpoch(end)
                                       .toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"))
                             : QString());
        return Redact(line);
    }

    // ---- stored (uncompressed) ZIP writer for diagnostics ----

    inline quint32 Crc32(const QByteArray &data) {
        static quint32 table[256];
        static bool ready = false;
        if (!ready) {
            for (quint32 i = 0; i < 256; i++) {
                quint32 c = i;
                for (int k = 0; k < 8; k++)
                    c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
                table[i] = c;
            }
            ready = true;
        }
        quint32 crc = 0xFFFFFFFFu;
        for (const unsigned char ch : data)
            crc = table[(crc ^ ch) & 0xFF] ^ (crc >> 8);
        return crc ^ 0xFFFFFFFFu;
    }

    struct ZipEntry {
        QString name; // forward slashes
        QByteArray data;
    };

    inline bool WriteStoredZip(const QString &path,
                               const QList<ZipEntry> &entries,
                               QString *errorOut = nullptr) {
        QFile out(path);
        if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            if (errorOut) *errorOut = out.errorString();
            return false;
        }
        auto put16 = [&out](quint16 v) {
            const char b[2] = {char(v & 0xFF), char((v >> 8) & 0xFF)};
            out.write(b, 2);
        };
        auto put32 = [&out](quint32 v) {
            const char b[4] = {char(v & 0xFF), char((v >> 8) & 0xFF),
                               char((v >> 16) & 0xFF), char((v >> 24) & 0xFF)};
            out.write(b, 4);
        };
        struct Central {
            QByteArray name;
            quint32 crc, size, offset;
        };
        QList<Central> centrals;
        for (const auto &e : entries) {
            const QByteArray name = e.name.toUtf8();
            const quint32 crc = Crc32(e.data);
            const quint32 offset = quint32(out.pos());
            put32(0x04034b50); // local file header
            put16(20);         // version needed
            put16(0x0800);     // UTF-8 names
            put16(0);          // stored
            put16(0);          // time
            put16(0x21);       // date 1980-01-01
            put32(crc);
            put32(quint32(e.data.size()));
            put32(quint32(e.data.size()));
            put16(quint16(name.size()));
            put16(0); // extra
            out.write(name);
            out.write(e.data);
            centrals << Central{name, crc, quint32(e.data.size()), offset};
        }
        const quint32 centralStart = quint32(out.pos());
        for (const auto &c : centrals) {
            put32(0x02014b50); // central directory
            put16(20);
            put16(20);
            put16(0x0800);
            put16(0);
            put16(0);
            put16(0x21);
            put32(c.crc);
            put32(c.size);
            put32(c.size);
            put16(quint16(c.name.size()));
            put16(0); // extra
            put16(0); // comment
            put16(0); // disk
            put16(0); // internal attrs
            put32(0); // external attrs
            put32(c.offset);
            out.write(c.name);
        }
        const quint32 centralSize = quint32(out.pos()) - centralStart;
        put32(0x06054b50); // end of central directory
        put16(0);
        put16(0);
        put16(quint16(centrals.size()));
        put16(quint16(centrals.size()));
        put32(centralSize);
        put32(centralStart);
        put16(0);
        out.flush();
        const bool ok = out.error() == QFileDevice::NoError;
        out.close();
        if (!ok && errorOut) *errorOut = out.errorString();
        return ok;
    }

    // ---- the logger ----

    struct LoggerState {
        QMutex mutex;
        QString programDir;
        QString logsDir;
        QString version;
        QString initError;
        bool initialized = false;
        bool useMarker = true;
        bool previousUnclean = false;
        QString previousMarker;
        qint64 maxBytes = 10 * 1024 * 1024;
        int keepFiles = 14;
    };
    inline LoggerState &State() {
        static LoggerState state;
        return state;
    }

    inline QString LogsDir() {
        QMutexLocker lock(&State().mutex);
        return State().logsDir;
    }
    inline bool PreviousUnclean() {
        QMutexLocker lock(&State().mutex);
        return State().previousUnclean;
    }
    inline QString InitError() {
        QMutexLocker lock(&State().mutex);
        return State().initError;
    }
    // Harness only: shrink rotation limits.
    inline void SetLimitsForTest(qint64 maxBytes, int keepFiles) {
        QMutexLocker lock(&State().mutex);
        State().maxBytes = maxBytes;
        State().keepFiles = keepFiles;
    }
    // Harness only: forget state WITHOUT clean-exit marking
    // (simulates a crash: the marker file stays behind).
    inline void ResetForTest() {
        QMutexLocker lock(&State().mutex);
        auto &s = State();
        s.initialized = false;
        s.logsDir.clear();
        s.programDir.clear();
        s.previousUnclean = false;
        s.previousMarker.clear();
        s.initError.clear();
    }

    inline QString ChannelFileName(const QString &channel,
                                   const QDateTime &when) {
        return QStringLiteral("%1-%2.log")
            .arg(channel, when.toString(QStringLiteral("yyyy-MM-dd")));
    }

    inline void PruneChannelLocked(const QString &channel) {
        auto &s = State();
        QDir dir(s.logsDir);
        auto names = dir.entryList({channel + QStringLiteral("-*.log")},
                                   QDir::Files);
        // Deterministic newest-first by name: daily file
        // (channel-YYYY-MM-DD.log) sorts after same-day
        // rotated files (channel-YYYY-MM-DD-HHmmss-zzz.log)
        // because '.' > '-', and rotated names embed their
        // timestamp. mtime ties within one second would
        // otherwise prune the live daily file.
        std::sort(names.begin(), names.end(),
                  [](const QString &a, const QString &b) { return a > b; });
        for (int i = s.keepFiles; i < names.size(); i++)
            QFile::remove(s.logsDir + '/' + names[i]);
    }

    // Caller holds the mutex.
    inline void WriteLocked(const QString &channel, const QString &message) {
        auto &s = State();
        if (!s.initialized || s.logsDir.isEmpty()) return;
        const QString clean = Redact(message);
        const QDateTime now = QDateTime::currentDateTime();
        QStringList stamped;
        for (const auto &line : clean.split('\n')) {
            if (line.trimmed().isEmpty() && clean.contains('\n')) continue;
            stamped << QStringLiteral("[%1] [%2] %3")
                           .arg(now.toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz")),
                                channel, line);
        }
        if (stamped.isEmpty()) return;
        const QByteArray bytes = (stamped.join('\n') + '\n').toUtf8();
        const QString fileName = ChannelFileName(channel, now);
        const QString path = s.logsDir + '/' + fileName;
        const QFileInfo info(path);
        bool didRotate = false;
        if (info.exists() && info.size() > 0 &&
            info.size() + bytes.size() > s.maxBytes) {
            // Size rotation: rename current file aside with a
            // timestamp suffix, start a fresh daily file.
            QString rotated;
            for (int i = 0; i < 100; i++) {
                rotated = s.logsDir + '/' + channel + '-' +
                          now.toString(QStringLiteral("yyyy-MM-dd-HHmmss-zzz")) +
                          (i ? QStringLiteral("-%1").arg(i) : QString()) +
                          QStringLiteral(".log");
                if (!QFile::exists(rotated)) break;
            }
            didRotate = QFile::rename(path, rotated);
        }
        QFile file(path);
        if (file.open(QIODevice::Append)) {
            file.write(bytes);
            file.flush(); // continuous flush: crash-safe
            file.close();
        }
        // Prune AFTER the fresh daily file exists, so the
        // channel never holds more than keepFiles files.
        if (didRotate) PruneChannelLocked(channel);
    }

    inline void Write(const QString &channel, const QString &message) {
        QMutexLocker lock(&State().mutex);
        WriteLocked(channel, message);
    }
    inline void Event(const QString &message) { Write(QStringLiteral("app"), message); }
    inline void Core(const QString &message) { Write(QStringLiteral("core"), message); }
    inline void Connection(const QString &message) {
        Write(QStringLiteral("connections"), message);
    }

    // Latest snapshot files beside the logs (redacted).
    inline void WriteSnapshotFile(const QString &name, const QString &content) {
        QMutexLocker lock(&State().mutex);
        auto &s = State();
        if (!s.initialized || s.logsDir.isEmpty()) return;
        QFile file(s.logsDir + '/' + name);
        if (file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            file.write(Redact(content).toUtf8());
            file.flush();
            file.close();
        }
    }

    // Start logging. programDir = folder beside the exe.
    // Returns the logs folder (empty on failure).
    inline QString Init(const QString &programDir, const QString &version,
                        bool useMarker = true) {
        QMutexLocker lock(&State().mutex);
        auto &s = State();
        if (s.initialized && s.programDir == programDir) return s.logsDir;
        s.programDir = programDir;
        s.version = version;
        s.useMarker = useMarker;
        s.previousUnclean = false;
        s.previousMarker.clear();
        s.initError.clear();
        QString dir = programDir + QStringLiteral("/logs");
        if (!QDir().mkpath(dir)) {
            // Program folder not writable: fall back to
            // config/logs (still in the program folder in
            // portable mode) rather than logging nothing.
            const QString fallback = programDir + QStringLiteral("/config/logs");
            if (QDir().mkpath(fallback)) {
                s.initError = QStringLiteral("logs/ not writable, using config/logs");
                dir = fallback;
            } else {
                s.initError = QStringLiteral("cannot create logs folder in program folder");
                s.logsDir.clear();
                s.initialized = true;
                return QString();
            }
        }
        s.logsDir = dir;
        s.initialized = true;
        const QString marker = dir + QStringLiteral("/session-running.marker");
        if (useMarker && QFile::exists(marker)) {
            QFile prev(marker);
            if (prev.open(QIODevice::ReadOnly))
                s.previousMarker = QString::fromUtf8(prev.readAll()).trimmed();
            s.previousUnclean = true;
        }
        const QDateTime now = QDateTime::currentDateTime();
        if (useMarker) {
            QFile file(marker);
            if (file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                file.write(QStringLiteral("session start %1 pid %2 version %3\n")
                               .arg(now.toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz")),
                                    QString::number(QCoreApplication::applicationPid()),
                                    version)
                               .toUtf8());
                file.flush();
                file.close();
            }
        }
        for (const auto &channel :
             {QStringLiteral("app"), QStringLiteral("core"),
              QStringLiteral("connections")})
            PruneChannelLocked(channel);
        WriteLocked(QStringLiteral("app"),
                    QStringLiteral("=== SESSION START version=%1 pid=%2 logs=%3 "
                                   "(daily files, %4 MiB cap, keep %5 per channel, "
                                   "secrets redacted) ===")
                        .arg(version,
                             QString::number(QCoreApplication::applicationPid()),
                             dir, QString::number(s.maxBytes / (1024 * 1024)),
                             QString::number(s.keepFiles)));
        if (s.previousUnclean) {
            WriteLocked(QStringLiteral("app"),
                        QStringLiteral("=== PREVIOUS SESSION DID NOT EXIT CLEANLY "
                                       "(crash/kill/power loss). Previous marker: %1 ===")
                            .arg(s.previousMarker.isEmpty()
                                     ? QStringLiteral("(empty)")
                                     : s.previousMarker));
        }
        if (!s.initError.isEmpty())
            WriteLocked(QStringLiteral("app"),
                        QStringLiteral("[logs] WARNING: %1").arg(s.initError));
        return dir;
    }

    // Clean exit: marker removed, clean-exit file written.
    inline void Shutdown() {
        QMutexLocker lock(&State().mutex);
        auto &s = State();
        if (!s.initialized) return;
        WriteLocked(QStringLiteral("app"),
                    QStringLiteral("=== SESSION CLEAN EXIT ==="));
        if (s.useMarker && !s.logsDir.isEmpty()) {
            QFile file(s.logsDir + QStringLiteral("/last-clean-exit.txt"));
            if (file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                file.write(QDateTime::currentDateTime()
                               .toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz\n"))
                               .toUtf8());
                file.flush();
                file.close();
            }
            QFile::remove(s.logsDir + QStringLiteral("/session-running.marker"));
        }
        s.initialized = false;
    }

    // Diagnostics ZIP in the program folder: recent log
    // tails (re-redacted), redacted settings + Split
    // snapshots, optional engine log folder tails.
    // Returns the zip path, empty on failure.
    inline QString ExportDiagnostics(const QString &settingsSnapshotJson,
                                     const QString &splitSnapshotText,
                                     const QString &extraLogDir = QString(),
                                     QString *errorOut = nullptr) {
        QString programDir, logsDir, version;
        {
            QMutexLocker lock(&State().mutex);
            programDir = State().programDir;
            logsDir = State().logsDir;
            version = State().version;
        }
        if (programDir.isEmpty() || logsDir.isEmpty()) {
            if (errorOut) *errorOut = QStringLiteral("logging is not initialized");
            return QString();
        }
        Event(QStringLiteral("[logs] Exporting diagnostics ZIP..."));
        QList<ZipEntry> entries;
        const QString stamp =
            QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss"));
        entries << ZipEntry{
            QStringLiteral("README-diagnostics.txt"),
            QStringLiteral("Nekoray %1 diagnostics, exported %2.\n"
                           "Logs are redacted (passwords/tokens/UUIDs/keys removed) "
                           "but still contain app names, domains/IPs and settings; "
                           "share only with someone you trust.\n"
                           "Each log file is tail-capped at 1 MiB in this ZIP.\n"
                           "Connection log limits: core list has no process field, "
                           "omits dns-out/direct (v2ray), caps at 100 entries per "
                           "poll; short connections between polls can be missed; "
                           "direct traffic that never enters a core is not seen.\n")
                .arg(version, stamp)
                .toUtf8()};
        entries << ZipEntry{QStringLiteral("settings-snapshot.json"),
                            Redact(settingsSnapshotJson).toUtf8()};
        entries << ZipEntry{QStringLiteral("split-snapshot.txt"),
                            Redact(splitSnapshotText).toUtf8()};
        auto addTails = [&entries](const QString &dirPath,
                                   const QString &prefix) {
            QDir dir(dirPath);
            const auto infos = dir.entryInfoList(
                {QStringLiteral("*.log"), QStringLiteral("*.txt")},
                QDir::Files, QDir::Time);
            int added = 0;
            for (const auto &info : infos) {
                if (added >= 21) break; // newest 7 per channel-ish
                QFile file(info.absoluteFilePath());
                if (!file.open(QIODevice::ReadOnly)) continue;
                const qint64 cap = 1024 * 1024;
                QByteArray data;
                if (file.size() > cap) {
                    file.seek(file.size() - cap);
                    data = QByteArray("...[tail only, earlier part omitted]...\n") +
                           file.readAll();
                } else {
                    data = file.readAll();
                }
                entries << ZipEntry{prefix + info.fileName(),
                                    Redact(QString::fromUtf8(data)).toUtf8()};
                added++;
            }
        };
        addTails(logsDir, QStringLiteral("logs/"));
        if (!extraLogDir.isEmpty()) addTails(extraLogDir, QStringLiteral("proxifyre-logs/"));
        const QString zipPath = programDir +
                                QStringLiteral("/nekoray-diagnostics-%1.zip").arg(stamp);
        QString err;
        if (!WriteStoredZip(zipPath, entries, &err)) {
            if (errorOut) *errorOut = err;
            Event(QStringLiteral("[logs] Diagnostics export FAILED: %1").arg(err));
            return QString();
        }
        Event(QStringLiteral("[logs] Diagnostics ZIP written: %1").arg(zipPath));
        return zipPath;
    }

} // namespace NekoRay::applog
