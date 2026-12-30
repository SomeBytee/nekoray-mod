#pragma once
// mod50: per-row Split metadata + guidance text.
// Stored in appmode_row_meta, one row per line, tab separated:
//   scope \t domainsOn(0|1) \t order \t customName
// scope = app/folder entry text, or "@group:<Name>".
// Absent row = domains on, no custom name, natural order
// (old configs unchanged). Order is visual only, not priority.
#include <QList>
#include <QString>
#include <QStringList>
#include "main/SplitDomainRules.hpp"

namespace NekoRay {
    struct SplitRowMeta {
        QString scope;
        bool domainsOn = true;
        int order = -1;
        QString customName;
        QString iconPath; // mod50: exe/image to take icon from, empty=default
        bool hostnameRescue = true; // mod59 default on
    };
    inline QString SplitRowMetaKey(const QString &scope) {
        return IsSplitDomainGroupScope(scope)
                   ? QStringLiteral("@group:") + SplitDomainGroupNameFromScope(scope).toLower()
                   : AppRoutingEntryKey(scope);
    }
    inline QList<SplitRowMeta> ParseSplitRowMeta(const QString &stored) {
        QList<SplitRowMeta> out;
        for (auto line : stored.split(QRegularExpression(QStringLiteral("[\\r\\n]")))) {
            if (line.trimmed().isEmpty() || line.trimmed().startsWith('#')) continue;
            auto p = line.split('\t');
            if (p.size() < 2 || p[0].trimmed().isEmpty()) continue;
            SplitRowMeta m;
            m.scope = p[0].trimmed();
            m.domainsOn = p[1].trimmed() != QStringLiteral("0");
            m.order = p.size() >= 3 ? p[2].trimmed().toInt() : -1;
            if (p.size() >= 4) m.customName = p[3].trimmed();
            if (p.size() >= 5) {
                auto rest = p.mid(4);
                if (!rest.isEmpty() && rest.last().startsWith(QStringLiteral("rescue:"))) {
                    m.hostnameRescue = rest.last() != QStringLiteral("rescue:0");
                    rest.removeLast();
                }
                m.iconPath = rest.join(QStringLiteral("\t")).trimmed();
            }
            bool dup = false;
            for (const auto &e : out) if (SplitRowMetaKey(e.scope) == SplitRowMetaKey(m.scope)) dup = true;
            if (!dup) out << m;
        }
        return out;
    }
    inline QString SerializeSplitRowMeta(const QList<SplitRowMeta> &list) {
        QStringList lines;
        for (const auto &m : list) {
            if (m.domainsOn && m.order < 0 && m.customName.isEmpty() && m.iconPath.isEmpty() && m.hostnameRescue) continue;
            auto name = m.customName;
            name.replace('\t', ' ').replace('\n', ' ');
            lines << m.scope + "\t" + (m.domainsOn ? "1" : "0") + "\t" +
                         QString::number(m.order) + "\t" + name.trimmed() + "\t" + m.iconPath +
                         "\t" + (m.hostnameRescue ? "rescue:1" : "rescue:0");
        }
        return lines.join("\n");
    }
    inline SplitRowMeta SplitMetaFor(const QList<SplitRowMeta> &list, const QString &scope) {
        for (const auto &m : list)
            if (SplitRowMetaKey(m.scope) == SplitRowMetaKey(scope)) return m;
        SplitRowMeta m; m.scope = scope; return m;
    }
    inline void UpsertSplitRowMeta(QList<SplitRowMeta> &list, const SplitRowMeta &meta) {
        for (auto &m : list)
            if (SplitRowMetaKey(m.scope) == SplitRowMetaKey(meta.scope)) { m = meta; return; }
        list << meta;
    }
    inline QString SplitModeExplain(SplitAppMode mode) {
        return mode == SplitAppMode::Full ? QStringLiteral("TCP+UDP through the Split config (Full tunnel)")
               : mode == SplitAppMode::TcpOnly ? QStringLiteral("TCP through the Split config, UDP direct on your own internet")
               : mode == SplitAppMode::UdpOnly ? QStringLiteral("UDP through the Split config, TCP direct on your own internet")
                                               : QStringLiteral("Direct — not through the Split config (system/adapter DNS)");
    }
    // Guidance for one row from staged settings. rules = all stored rules.
    inline QString ExplainSplitRow(const QString &scope, bool isGroup, bool enabled,
                                   SplitAppMode mode, const SplitRowMeta &meta,
                                   const QList<SplitDomainRule> &rules,
                                   const QString &configName, bool running, bool pending,
                                   bool catchAllEnabled = false) {
        QStringList lines;
        const QString display = !meta.customName.isEmpty() ? meta.customName
                                : isGroup ? scope : scope;
        lines << QStringLiteral("%1%2").arg(isGroup ? QStringLiteral("🌐 ") : QString(), display);
        if (!meta.customName.isEmpty())
            lines << QStringLiteral("Full details: %1").arg(isGroup ? SplitDomainGroupNameFromScope(scope) + QStringLiteral(" (global domain group)") : scope);
        lines << QStringLiteral("Split config: %1. Split is %2.%3")
                     .arg(configName.isEmpty() ? QStringLiteral("(none selected)") : configName,
                          running ? QStringLiteral("running") : QStringLiteral("stopped"),
                          pending ? QStringLiteral(" Changes are staged — not applied yet (click Apply).") : QString());
        if (!enabled) {
            if (IsSplitCatchAllScope(scope))
                lines << QStringLiteral("Everything else is OFF: completely not there, exactly as before it existed (mod50 behavior). Unlisted programs and disabled listed programs are untouched by Split.");
            else if (catchAllEnabled && !isGroup)
                lines << QStringLiteral("This row is disabled, so it is treated as not there: 🌍 Everything else (ON) controls/routes this program instead. Enable it + Apply to give it its own rule back (Everything then ignores it).");
            else
                lines << QStringLiteral("This row is disabled: it does nothing until you enable it and Apply.");
            return lines.join("\n");
        }
        if (IsSplitCatchAllScope(scope))
            lines << QStringLiteral("Everything else (catch-all, always bottom / lowest priority): controls every program not listed above, plus any listed program whose own rule is OFF/disabled (treated as not there). It ignores programs with an active/enabled own rule. Off = completely not there, exactly mod50. Row setting: %1. Global groups above it can still control matched domains; its own domain rules beat global.").arg(SplitModeExplain(mode));
        else if (isGroup)
            lines << QStringLiteral("Global domain group: its domain/IP rules can only affect app rows BELOW it in the list (list order = priority), and only when that app is not using its own domains — its Dom toggle is OFF, or its row is Direct. A group below an app never touches it, even if the app is Direct. An app below with Dom ON and routed (TCP/UDP) is controlled by its own domains; this group is ignored for it. Per-app rules beat these where both apply.");
        else {
            lines << QStringLiteral("App/folder rule: %1.").arg(SplitModeExplain(mode));
            lines << QStringLiteral("Global groups below this row never touch it (even if Direct). A group above it can control matched domains only if Dom is OFF or this row is Direct; Dom ON + routed = your own domains control, groups above are ignored for this app.");
        }
        int total = 0, on = 0; QStringList examples;
        for (const auto &r : rules) {
            const bool match = isGroup
                ? r.scope.compare(scope, Qt::CaseInsensitive) == 0
                : (!IsSplitDomainGroupScope(r.scope) && !r.scope.isEmpty() &&
                   AppRoutingEntryKey(r.scope) == AppRoutingEntryKey(scope));
            if (!match) continue;
            total++;
            if (r.enabled) { on++; if (examples.size() < 5) examples << QStringLiteral("%1 (%2)").arg(r.pattern, SplitDomainModeName(r.mode)); }
        }
        if (!meta.domainsOn)
            lines << (isGroup
                ? QStringLiteral("Domain rules for this group are OFF (%1 saved, ignored). Switch Dom on + Apply to use them again.").arg(total)
                : IsSplitCatchAllScope(scope)
                ? QStringLiteral("Domain rules for this row are OFF (%1 saved, ignored). Only the row setting above applies. Switch Dom on + Apply to use them again.").arg(total)
                : QStringLiteral("Domain rules for this row are OFF (%1 saved, ignored). A global group ABOVE this row can still control matched domains; a group below never can. Switch Dom on + Apply to use your own rules again (routed + Dom on = groups above ignored).").arg(total));
        else if (total == 0)
            lines << QStringLiteral("No domain/IP rules on this row yet (Domains… button adds them).");
        else
            lines << QStringLiteral("Domain/IP rules ON: %1 of %2 enabled%3. They beat %4. Routed domains re-resolve through the Split config; Direct domains stay on your system/adapter DNS.")
                         .arg(on).arg(total)
                         .arg(examples.isEmpty() ? QString() : QStringLiteral(": ") + examples.join(QStringLiteral(", ")))
                         .arg(isGroup ? QStringLiteral("app rows below this group whose Dom is OFF or row is Direct") : QStringLiteral("global group rules (where they apply) and the app row"));
        if (!isGroup && mode == SplitAppMode::Direct && meta.domainsOn && on > 0)
            lines << QStringLiteral("Because the app is Direct but routed domain rules exist, only those domains go through the Split config; everything else stays direct with system DNS.");
        return lines.join("\n");
    }
} // namespace NekoRay
