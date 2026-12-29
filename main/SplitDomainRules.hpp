#pragma once
// mod43: Split connection domain/IP rules.
// Global rules apply to every captured Split app; per-app rules
// (scope = app/folder entry text) apply only on that entry's
// private inbound, so Chrome rules never touch Brave.
// Priority: per-app > global > app/folder mode.
// Stored in appmode_domain_rules (new key; older builds ignore
// it), one rule per line, tab separated:
//   scope \t mode(full|tcp|udp|direct) \t pattern
// Disabled: "#disabled: " prefix.
// Pattern: domain, *.domain (suffix), IP, or CIDR.
//
// mod44: global rules live in named domain groups, shown as
// rows in the Apps-to-tunnel list. A group rule's stored scope
// is "@group:<Name>"; the groups themselves are stored in
// appmode_domain_groups, one per line:
//   name \t mode(full|tcp|udp|direct)
// ("#disabled: " prefix = disabled group). The group's
// enable/mode caps its rules: effective rule mode is the
// intersection of group mode and rule mode, and a disabled
// group's rules are dropped. mod43 global rules (empty scope)
// migrate to "@group:Global" with an enabled Full group named
// "Global" created if absent. Consumers must use
// EffectiveSplitDomainRules(), which normalizes group rules
// back to empty (global) scope, so the mod43 builders and
// capture logic keep their exact priority/DNS behavior.
#include <QList>
#include <QRegularExpression>
#include <QString>
#include <QStringList>
#include "main/AppRoutingEntries.hpp"

namespace NekoRay {

    struct SplitDomainRule {
        QString scope;   // app entry text, or "@group:<Name>" (mod44);
                         // empty only in effective (global) rules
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

    // mod44: a named global domain group (row in the Split list).
    struct SplitDomainGroup {
        QString name;
        bool enabled = true;
        SplitAppMode mode = SplitAppMode::Full;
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

    inline SplitAppMode ParseSplitDomainMode(const QString &text) {
        const auto m = text.trimmed().toLower();
        return m == QStringLiteral("tcp")      ? SplitAppMode::TcpOnly
               : m == QStringLiteral("udp")    ? SplitAppMode::UdpOnly
               : m == QStringLiteral("direct") ? SplitAppMode::Direct
                                               : SplitAppMode::Full;
    }

    // mod44 group scope helpers.
    inline QString SplitDomainGroupScope(const QString &name) {
        return QStringLiteral("@group:") + name.trimmed();
    }
    inline bool IsSplitDomainGroupScope(const QString &scope) {
        return scope.startsWith(QStringLiteral("@group:"), Qt::CaseInsensitive);
    }
    inline QString SplitDomainGroupNameFromScope(const QString &scope) {
        return IsSplitDomainGroupScope(scope) ? scope.mid(7).trimmed() : QString();
    }

    // Protocol-set intersection: the cap a group applies to a
    // rule. Direct on either side (or Tcp x Udp) = Direct, so a
    // Direct group turns its rules into Direct exceptions and
    // they never route through the Split config.
    inline SplitAppMode SplitModeIntersection(SplitAppMode a, SplitAppMode b) {
        return SplitModeFromProtocols(SplitModeTcpViaConfig(a) && SplitModeTcpViaConfig(b),
                                      SplitModeUdpViaConfig(a) && SplitModeUdpViaConfig(b));
    }

    inline QList<SplitDomainRule> ParseSplitDomainRules(const QString &stored) {
        QList<SplitDomainRule> rules;
        for (auto line : stored.split(QRegularExpression(QStringLiteral("[\\r\\n]")))) {
            // mod44 fix: never trimmed() the whole line — a
            // global rule's empty scope is a LEADING TAB
            // ("\tfull\tx.com"), and trimming it made mod43
            // global rules unparseable (added, saved, then
            // never shown/applied).
            if (line.trimmed().isEmpty()) continue;
            bool enabled = true;
            const auto trimmed = line.trimmed();
            if (trimmed.startsWith(QStringLiteral("#disabled:"), Qt::CaseInsensitive)) {
                enabled = false;
                line = trimmed.mid(10); // keep any tab after the prefix
            } else if (trimmed.startsWith('#')) continue;
            auto parts = line.split('\t');
            if (parts.size() < 3) continue;
            SplitDomainRule r;
            r.scope = parts[0].trimmed();
            r.enabled = enabled;
            r.mode = ParseSplitDomainMode(parts[1]);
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

    // mod44: appmode_domain_groups lines "name \t mode",
    // "#disabled: " prefix for a disabled group. Duplicate
    // names (case-insensitive) collapse to the first.
    inline QList<SplitDomainGroup> ParseSplitDomainGroups(const QString &stored) {
        QList<SplitDomainGroup> groups;
        for (auto line : stored.split(QRegularExpression(QStringLiteral("[\\r\\n]")))) {
            line = line.trimmed();
            if (line.isEmpty()) continue;
            bool enabled = true;
            if (line.startsWith(QStringLiteral("#disabled:"), Qt::CaseInsensitive)) {
                enabled = false;
                line = line.mid(10).trimmed();
            } else if (line.startsWith('#')) continue;
            auto parts = line.split('\t');
            SplitDomainGroup g;
            g.name = parts[0].trimmed();
            if (IsSplitDomainGroupScope(g.name)) g.name = SplitDomainGroupNameFromScope(g.name);
            if (g.name.isEmpty()) continue;
            g.enabled = enabled;
            g.mode = parts.size() >= 2 ? ParseSplitDomainMode(parts[1]) : SplitAppMode::Full;
            bool duplicate = false;
            for (const auto &existing : groups)
                if (existing.name.compare(g.name, Qt::CaseInsensitive) == 0) duplicate = true;
            if (!duplicate) groups << g;
        }
        return groups;
    }

    inline QString SerializeSplitDomainGroups(const QList<SplitDomainGroup> &groups) {
        QStringList lines;
        for (const auto &g : groups) {
            QString line = g.name + "\t" + SplitDomainModeName(g.mode);
            if (!g.enabled) line = QStringLiteral("#disabled: ") + line;
            lines << line;
        }
        return lines.join("\n");
    }

    // mod44 migration: mod43 empty-scope (global) rules move to
    // "@group:Global"; an enabled Full "Global" group is created
    // if any such rules exist and the group is absent (an
    // existing Global group keeps its enable/mode, so disabling
    // it later is never undone by re-migration). Returns true
    // when anything changed (caller persists both keys).
    inline bool MigrateSplitDomainRules(QList<SplitDomainRule> &rules,
                                        QList<SplitDomainGroup> &groups) {
        bool changed = false;
        bool hadGlobal = false;
        for (auto &r : rules) {
            if (r.scope.isEmpty()) {
                r.scope = SplitDomainGroupScope(QStringLiteral("Global"));
                hadGlobal = true;
                changed = true;
            }
        }
        if (hadGlobal) {
            bool exists = false;
            for (const auto &g : groups)
                if (g.name.compare(QStringLiteral("Global"), Qt::CaseInsensitive) == 0)
                    exists = true;
            if (!exists) {
                groups.prepend(SplitDomainGroup{QStringLiteral("Global"), true,
                                                SplitAppMode::Full});
                changed = true;
            }
        }
        return changed;
    }

    // mod44: the rules every consumer (private config, capture
    // modes, main-chain exclusion) must use. Per-app rules pass
    // through; group rules are capped by their group and
    // normalized to empty (global) scope; disabled-group and
    // orphaned-group rules are dropped. mod43 empty-scope rules
    // are migrated in memory first, so they keep working even
    // before the panel persists the migration.
    inline QList<SplitDomainRule> EffectiveSplitDomainRules(const QString &rulesStored,
                                                            const QString &groupsStored) {
        auto rules = ParseSplitDomainRules(rulesStored);
        auto groups = ParseSplitDomainGroups(groupsStored);
        MigrateSplitDomainRules(rules, groups);
        QList<SplitDomainRule> effective;
        for (auto r : rules) {
            if (!IsSplitDomainGroupScope(r.scope)) {
                effective << r; // per-app rule, unchanged
                continue;
            }
            const QString name = SplitDomainGroupNameFromScope(r.scope);
            const SplitDomainGroup *group = nullptr;
            for (const auto &g : groups)
                if (g.name.compare(name, Qt::CaseInsensitive) == 0) group = &g;
            if (group == nullptr || !group->enabled) continue; // dropped
            r.scope.clear(); // global, as mod43 builders expect
            r.mode = SplitModeIntersection(group->mode, r.mode);
            effective << r;
        }
        return effective;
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
