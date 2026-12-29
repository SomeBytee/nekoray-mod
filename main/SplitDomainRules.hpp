#pragma once
// mod43: Split connection domain/IP rules.
// Global rules apply to every captured Split app; per-app rules
// (scope = app/folder entry text) apply only on that entry's
// private inbound, so Chrome rules never touch Brave.
// Priority: per-app > global > app/folder mode.
// Stored in appmode_domain_rules (new key; older builds ignore
// it), one rule per line, tab separated:
//   scope \t mode(full|tcp|udp|direct) \t pattern
// scope empty = global. Disabled: "#disabled: " prefix.
// Pattern: domain, *.domain (suffix), IP, or CIDR.
#include <QList>
#include <QRegularExpression>
#include <QString>
#include <QStringList>
#include "main/AppRoutingEntries.hpp"

namespace NekoRay {

    struct SplitDomainRule {
        QString scope;   // empty = global, else app entry text
        QString pattern; // normalized domain / IP / CIDR
        bool enabled = true;
        SplitAppMode mode = SplitAppMode::Full;
        bool isIp() const {
            return pattern.contains(':') ||
                   QRegularExpression(QStringLiteral("^\\d{1,3}(\\.\\d{1,3}){3}(/\\d{1,2})?$"))
                       .match(pattern).hasMatch();
        }
        // Suffix used for domain matching (*.x and x both suffix).
        QString domainSuffix() const {
            auto p = pattern;
            if (p.startsWith(QStringLiteral("*."))) p = p.mid(2);
            if (p.startsWith('.')) p = p.mid(1);
            return p;
        }
    };

    inline QString NormalizeSplitDomainPattern(QString text) {
        text = text.trimmed().toLower();
        if (text.contains(QStringLiteral("://"))) text = text.section(QStringLiteral("://"), 1);
        text = text.section('/', 0, 0).section('?', 0, 0);
        // Strip :port (not IPv6 / CIDR).
        if (text.count(':') == 1 && !text.contains('/')) text = text.section(':', 0, 0);
        while (text.endsWith('.')) text.chop(1);
        return text.trimmed();
    }

    inline QString SplitDomainModeName(SplitAppMode m) {
        return m == SplitAppMode::TcpOnly ? QStringLiteral("tcp")
               : m == SplitAppMode::UdpOnly ? QStringLiteral("udp")
               : m == SplitAppMode::Direct  ? QStringLiteral("direct")
                                            : QStringLiteral("full");
    }

    inline QList<SplitDomainRule> ParseSplitDomainRules(const QString &stored) {
        QList<SplitDomainRule> rules;
        for (auto line : stored.split(QRegularExpression(QStringLiteral("[\\r\\n]")))) {
            line = line.trimmed();
            if (line.isEmpty()) continue;
            bool enabled = true;
            if (line.startsWith(QStringLiteral("#disabled:"), Qt::CaseInsensitive)) {
                enabled = false;
                line = line.mid(10).trimmed();
            } else if (line.startsWith('#')) continue;
            auto parts = line.split('\t');
            if (parts.size() < 3) continue;
            SplitDomainRule r;
            r.scope = parts[0].trimmed();
            r.enabled = enabled;
            auto m = parts[1].trimmed().toLower();
            r.mode = m == QStringLiteral("tcp")    ? SplitAppMode::TcpOnly
                     : m == QStringLiteral("udp")  ? SplitAppMode::UdpOnly
                     : m == QStringLiteral("direct") ? SplitAppMode::Direct
                                                     : SplitAppMode::Full;
            r.pattern = NormalizeSplitDomainPattern(parts.mid(2).join(QStringLiteral("\t")));
            if (!r.pattern.isEmpty()) rules << r;
        }
        return rules;
    }

    inline QString SerializeSplitDomainRules(const QList<SplitDomainRule> &rules) {
        QStringList lines;
        for (const auto &r : rules) {
            QString line = r.scope + "\t" + SplitDomainModeName(r.mode) + "\t" + r.pattern;
            if (!r.enabled) line = QStringLiteral("#disabled: ") + line;
            lines << line;
        }
        return lines.join("\n");
    }

    inline bool HasEnabledSplitDomainRules(const QList<SplitDomainRule> &rules) {
        for (const auto &r : rules) if (r.enabled) return true;
        return false;
    }

    inline bool SplitDomainRuleAppliesTo(const SplitDomainRule &r,
                                         const AppRoutingEntry &entry) {
        return r.enabled &&
               (r.scope.isEmpty() ||
                AppRoutingEntryKey(r.scope) == AppRoutingEntryKey(entry.text));
    }

    // Protocols ProxiFyre/main-chain must capture for an entry:
    // app routed protocols union applicable routed domain-rule
    // protocols. Direct domain exceptions need no extra capture
    // (already captured by the app mode). No rules = app mode.
    inline SplitAppMode SplitEffectiveCaptureMode(
        const AppRoutingEntry &entry, const QList<SplitDomainRule> &rules) {
        bool tcp = SplitModeTcpViaConfig(entry.mode);
        bool udp = SplitModeUdpViaConfig(entry.mode);
        for (const auto &r : rules) {
            if (!SplitDomainRuleAppliesTo(r, entry)) continue;
            tcp = tcp || SplitModeTcpViaConfig(r.mode);
            udp = udp || SplitModeUdpViaConfig(r.mode);
        }
        return SplitModeFromProtocols(tcp, udp);
    }

    // Entries with effective capture modes, for engine + chain
    // snapshot. Original modes stay in appmode_apps.
    inline QList<AppRoutingEntry> SplitEntriesWithEffectiveModes(
        QList<AppRoutingEntry> entries, const QList<SplitDomainRule> &rules) {
        if (!HasEnabledSplitDomainRules(rules)) return entries;
        for (auto &e : entries) if (e.enabled) e.mode = SplitEffectiveCaptureMode(e, rules);
        return entries;
    }

} // namespace NekoRay
