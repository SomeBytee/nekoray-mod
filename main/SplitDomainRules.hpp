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
// appmode_domain_groups, one per line: just the name
// ("#disabled: " prefix = disabled group).
// mod49: a group row has NO TCP/UDP/Direct of its own (only
// enable + Domains…); the domains inside carry the modes.
// Legacy mod44-48 lines "name \t mode" are migrated once:
// the old group mode is folded into each of its rules
// (intersection) and the group is re-saved name-only, so a
// Direct group + Direct domain can no longer produce an
// effective no-op that wedged Apply. A disabled group's
// rules are dropped. mod43 global rules (empty scope)
// migrate to "@group:Global" with an enabled Full group named
// "Global" created if absent. Consumers must use
// EffectiveSplitDomainRules(), which normalizes group rules
// back to empty (global) scope, so the mod43 builders and
// capture logic keep their exact priority/DNS behavior.
#include <QList>
#include <QMap>
#include <algorithm>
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
        bool fromGlobalGroup = false; // mod51 expanded global rule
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
    // mod49: no group mode — only enable. legacyMode is read
    // from mod44-48 stored lines solely so migration can fold
    // it into the group's rules; it is never serialized again.
    struct SplitDomainGroup {
        QString name;
        bool enabled = true;
        SplitAppMode legacyMode = SplitAppMode::Full;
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

    // mod51: bottom catch-all row ("Everything else"). Its
// synthetic entry text / domain-rule scope; always lowest
// priority, below every app/group row.
inline QString SplitCatchAllScope() { return QStringLiteral("@catchall"); }
inline bool IsSplitCatchAllScope(const QString &scope) {
    return scope.compare(SplitCatchAllScope(), Qt::CaseInsensitive) == 0;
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

    // Protocol-set intersection, used ONLY by the mod49
    // migration folding a legacy group mode into its rules.
    // Direct on either side (or Tcp x Udp) = Direct.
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

    // mod44/49: appmode_domain_groups lines are just "name"
    // ("#disabled: " prefix = disabled group). Legacy
    // "name \t mode" lines parse the mode into legacyMode for
    // one-time migration. Duplicate names (case-insensitive)
    // collapse to the first.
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
            g.legacyMode = parts.size() >= 2 ? ParseSplitDomainMode(parts[1]) : SplitAppMode::Full;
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
            // mod49: name only — groups carry no mode anymore.
            QString line = g.name;
            if (!g.enabled) line = QStringLiteral("#disabled: ") + line;
            lines << line;
        }
        return lines.join("\n");
    }

    // mod44 migration: mod43 empty-scope (global) rules move to
    // "@group:Global"; an enabled Full "Global" group is created
    // if any such rules exist and the group is absent (an
    // existing Global group keeps its enable, so disabling it
    // later is never undone by re-migration).
    // mod49 migration: a legacy group mode (mod44-48 cap) is
    // folded into each of the group's rules by intersection
    // and cleared, so the domains themselves now say exactly
    // what the cap used to enforce. Idempotent: re-saved
    // groups are name-only, so this runs once. Returns true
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
        for (auto &g : groups) {
            if (g.legacyMode == SplitAppMode::Full) continue;
            const QString scope = SplitDomainGroupScope(g.name);
            for (auto &r : rules)
                if (r.scope.compare(scope, Qt::CaseInsensitive) == 0)
                    r.mode = SplitModeIntersection(g.legacyMode, r.mode);
            g.legacyMode = SplitAppMode::Full;
            changed = true;
        }
        return changed;
    }

    // mod44/49: the rules every consumer (private config,
    // capture modes, main-chain exclusion) must use. Per-app
    // rules pass through; group rules are normalized to empty
    // (global) scope with their OWN mode (mod49: no group cap;
    // a legacy cap was folded into the rules by migration);
    // disabled-group and orphaned-group rules are dropped.
    // mod43 empty-scope rules are migrated in memory first, so
    // they keep working even before the panel persists it.
    inline QList<SplitDomainRule> EffectiveSplitDomainRules(const QString &rulesStored,
                                                            const QString &groupsStored,
                                                            const QString &rowMetaStored = QString()) {
        // mod50: scopes with domainsOn=0 in appmode_row_meta
        // (scope\t0\t...) have all their domain rules ignored.
        QStringList domainsOff;
        for (const auto &line : rowMetaStored.split(QRegularExpression(QStringLiteral("[\\r\\n]")))) {
            auto p = line.split('\t');
            if (p.size() >= 2 && p[1].trimmed() == QStringLiteral("0"))
                domainsOff << p[0].trimmed().toLower();
        }
        auto scopeOff = [&domainsOff](const QString &scope) {
            for (const auto &s : domainsOff) {
                if (IsSplitDomainGroupScope(s) || IsSplitDomainGroupScope(scope)) {
                    if (s == scope.toLower()) return true;
                } else if (AppRoutingEntryKey(s) == AppRoutingEntryKey(scope)) return true;
            }
            return false;
        };
        auto rules = ParseSplitDomainRules(rulesStored);
        auto groups = ParseSplitDomainGroups(groupsStored);
        MigrateSplitDomainRules(rules, groups);
        QList<SplitDomainRule> effective;
        for (auto r : rules) {
            if (scopeOff(r.scope)) continue; // mod50 domains off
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
            effective << r; // r.mode is the domain's own (mod49)
        }
        return effective;
    }

    // mod51: priority by list order. A global domain group
    // only affects app rows BELOW it; an app above the group
    // keeps full control of itself (its own per-app rules /
    // Dom off / row mode). Exception: a Direct app row can
    // still be controlled by a group below it (matched
    // domains route through the Split config). Per-app rules
    // always beat global for that app (builders emit them
    // first). The catch-all entry (apps last, if present) is
    // below every group. Group rules are expanded to the
    // scope of each app they may affect, so builders/capture
    // need no global-scope special case. Dom off on an app
    // also blocks global rules for that app.
    inline QList<SplitDomainRule> EffectiveSplitDomainRulesForApps(
            const QString &rulesStored, const QString &groupsStored,
            const QString &rowMetaStored,
            const QList<AppRoutingEntry> &apps) {
        struct Meta { bool domainsOn = true; int order = -1; };
        QMap<QString, Meta> meta;
        for (const auto &line : rowMetaStored.split(QRegularExpression(QStringLiteral("[\\r\\n]")))) {
            auto parts = line.split('\t');
            if (parts.size() < 2 || parts[0].trimmed().isEmpty()) continue;
            Meta m;
            m.domainsOn = parts[1].trimmed() != QStringLiteral("0");
            m.order = parts.size() >= 3 ? parts[2].trimmed().toInt() : -1;
            const QString scope = parts[0].trimmed();
            meta[IsSplitDomainGroupScope(scope) || IsSplitCatchAllScope(scope)
                     ? scope.toLower() : AppRoutingEntryKey(scope)] = m;
        }
        auto metaFor = [&](const QString &scope) {
            const QString key = IsSplitDomainGroupScope(scope) || IsSplitCatchAllScope(scope)
                                    ? scope.toLower() : AppRoutingEntryKey(scope);
            return meta.value(key, Meta());
        };
        auto rules = ParseSplitDomainRules(rulesStored);
        auto groups = ParseSplitDomainGroups(groupsStored);
        MigrateSplitDomainRules(rules, groups);
        // Rank rows exactly as the panel shows them: saved
        // order first, then unordered apps, then groups.
        struct RowRank { QString key; int order; int seq; };
        QList<RowRank> rows; int seq = 0;
        for (const auto &e : apps) {
            if (IsSplitCatchAllScope(e.text)) continue;
            rows << RowRank{AppRoutingEntryKey(e.text), metaFor(e.text).order, seq++};
        }
        for (const auto &g : groups)
            rows << RowRank{SplitDomainGroupScope(g.name).toLower(),
                            metaFor(SplitDomainGroupScope(g.name)).order, seq++};
        std::stable_sort(rows.begin(), rows.end(), [](const RowRank &a, const RowRank &b) {
            if ((a.order >= 0) != (b.order >= 0)) return a.order >= 0;
            if (a.order != b.order) return a.order < b.order;
            return a.seq < b.seq;
        });
        QMap<QString, int> rank;
        for (int i = 0; i < rows.size(); i++) rank[rows[i].key] = i;
        QList<SplitDomainRule> effective;
        for (auto r : rules) {
            if (!IsSplitDomainGroupScope(r.scope)) {
                if (metaFor(r.scope).domainsOn) effective << r; // per-app / catch-all
                continue;
            }
            const QString name = SplitDomainGroupNameFromScope(r.scope);
            const SplitDomainGroup *group = nullptr;
            for (const auto &g : groups)
                if (g.name.compare(name, Qt::CaseInsensitive) == 0) group = &g;
            if (group == nullptr || !group->enabled) continue;
            if (!metaFor(r.scope).domainsOn) continue;
            const int groupRank = rank.value(r.scope.toLower(), 0);
            for (const auto &e : apps) {
                if (!metaFor(e.text).domainsOn) continue;
                const bool catchAll = IsSplitCatchAllScope(e.text);
                const int appRank = catchAll ? 1000000
                                             : rank.value(AppRoutingEntryKey(e.text), 1000000);
                if (groupRank < appRank || e.mode == SplitAppMode::Direct) {
                    auto expanded = r;
                    expanded.scope = e.text;
                    expanded.fromGlobalGroup = true;
                    effective << expanded;
                }
            }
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
