#pragma once

// mod7: app-routing entry management model.
//
// The three app lists (Proxy/Direct/Block) are still stored in the
// same settings strings as mod5/mod6 (app_proxy_process etc.), one
// entry per line. A DISABLED entry is stored as a comment line:
//
//     #disabled: D:/Games/
//
// Config generation already skips every line starting with '#'
// (SplitLinesSkipSharp in ParseAppEntries), so disabled entries
// produce no rules in either core with no config-builder change.
// Downgrade safety: mod5/mod6 read the same keys, treat disabled
// lines as plain comments (inert, visible in their text editors),
// and keep applying the enabled entries exactly as before.
// Migration: mod5/mod6 lists (no #disabled lines) load as
// all-enabled entries. Plain comments and blank lines are dropped
// on the first mod7 save (they were never rules).
//
// mod19: per-entry Split protocol choice, shown as two
// checkboxes on each Split row: [TCP] [UDP], both checked by
// default. Each checked protocol goes through the Split
// config; each unchecked protocol is completely direct on the
// user's own internet:
//   TCP+UDP checked  Full tunnel (default, historical)
//   TCP only         Proxy-style, like System Proxy/Proxifier
//                    (Discord handled via config, voice direct)
//   UDP only         game/voice UDP via config, TCP direct
//   neither          entry direct/excluded (no capture; main
//                    chain also forces direct at highest
//                    precedence while Split runs)
// Stored in the same appmode_apps string as a line prefix,
// combinable with "#disabled:" in either order:
//     discord.exe                  (Full)
//     #tcp-only: discord.exe       (TCP via config, UDP direct)
//     #udp-only: game.exe          (UDP via config, TCP direct)
//     #direct: tool.exe            (neither; direct/excluded)
//     #disabled: #udp-only: x.exe  (disabled, mode kept)
// "#proxy:" from the first mod19 draft is accepted as an alias
// of "#tcp-only:". Old entries load Full; downgrade: older
// builds treat prefixed lines as comments, so non-Full entries
// are inert there (never silently full-tunneled); Full entries
// keep working. Routing Settings lists never set the mode.
#include <QList>
#include <QRegularExpression>
#include <QString>
#include <QStringList>

namespace NekoRay {

    // mod19 Split per-entry protocol mode (see header comment).
    // Full (TCP+UDP via config) is the default everywhere.
    enum class SplitAppMode { Full, TcpOnly, UdpOnly, Direct };

    inline bool SplitModeTcpViaConfig(SplitAppMode m) {
        return m == SplitAppMode::Full || m == SplitAppMode::TcpOnly;
    }
    inline bool SplitModeUdpViaConfig(SplitAppMode m) {
        return m == SplitAppMode::Full || m == SplitAppMode::UdpOnly;
    }
    inline SplitAppMode SplitModeFromProtocols(bool tcp, bool udp) {
        if (tcp && udp) return SplitAppMode::Full;
        if (tcp) return SplitAppMode::TcpOnly;
        if (udp) return SplitAppMode::UdpOnly;
        return SplitAppMode::Direct;
    }

    struct AppRoutingEntry {
        QString text; // as entered (trimmed): exe name, exe path, or folder
        bool enabled = true;
        SplitAppMode mode = SplitAppMode::Full; // mod19, Split list only
        // mod52: main-chain target slot override, only in the
        // runtime exclusion snapshot ("#chain:<n>: " prefix).
        // -1 = own list position. Needed because core slots
        // are stable (slotMap) while list order changes
        // (drag priority / added rules): chaining by list
        // position sent Everything/disabled traffic to the
        // wrong slot whenever other rules existed.
        int chainSlot = -1;
        bool hostnameRescue = true; // mod59 per-rule SNI+QUIC
    };

    inline QString AppRoutingDisabledPrefix() { return QStringLiteral("#disabled:"); }
    inline QString AppRoutingTcpOnlyPrefix() { return QStringLiteral("#tcp-only:"); }
    inline QString AppRoutingUdpOnlyPrefix() { return QStringLiteral("#udp-only:"); }
    inline QString AppRoutingDirectPrefix() { return QStringLiteral("#direct:"); }

    // Normalized identity of an entry for duplicate detection:
    // case-insensitive, '/' == '\', quotes and the folder: prefix
    // ignored, trailing slashes ignored. So "D:\Games\", "d:/games"
    // and "folder:D:\Games" are the same entry; "Chrome.EXE" ==
    // "chrome.exe".
    inline QString AppRoutingEntryKey(QString text) {
        text = text.trimmed();
        if (text.length() > 2 && text.startsWith('"') && text.endsWith('"')) {
            text = text.mid(1, text.length() - 2).trimmed();
        }
        if (text.startsWith(QStringLiteral("folder:"), Qt::CaseInsensitive)) {
            text = text.mid(7).trimmed();
        }
        text = text.toLower().replace('/', '\\');
        while (text.length() > 3 && text.endsWith('\\')) text.chop(1);
        return text;
    }

    enum class AppRoutingEntryKind { Name, Path, Folder };

    // Mirrors the classification in db/ConfigBuilder.cpp
    // ParseAppEntries, for display purposes only.
    inline AppRoutingEntryKind ClassifyAppRoutingEntry(QString text) {
        text = text.trimmed();
        if (text.length() > 2 && text.startsWith('"') && text.endsWith('"')) {
            text = text.mid(1, text.length() - 2).trimmed();
        }
        bool explicitFolder = false;
        if (text.startsWith(QStringLiteral("folder:"), Qt::CaseInsensitive)) {
            explicitFolder = true;
            text = text.mid(7).trimmed();
        }
        if (!text.contains('\\') && !text.contains('/')) return AppRoutingEntryKind::Name;
        auto native = text.replace('/', '\\');
        auto lastComponent = native.section('\\', -1);
        if (explicitFolder || native.endsWith('\\') || !lastComponent.contains('.')) {
            return AppRoutingEntryKind::Folder;
        }
        return AppRoutingEntryKind::Path;
    }

    // Parse a stored list. Duplicates (by AppRoutingEntryKey) collapse to
    // one entry; if any copy is enabled the entry is enabled.
    inline QList<AppRoutingEntry> ParseAppRoutingEntries(const QString &stored) {
        QList<AppRoutingEntry> entries;
        for (auto line: stored.split(QRegularExpression(QStringLiteral("[\\r\\n]")))) {
            line = line.trimmed();
            if (line.isEmpty()) continue;
            bool enabled = true;
            auto mode = SplitAppMode::Full;
            int chainSlot = -1; // mod52 snapshot only
            // mod19: strip "#disabled:" / mode prefixes in
            // either order ("#disabled: #udp-only: x" etc.).
            bool stripped = true;
            while (stripped) {
                stripped = false;
                if (line.startsWith(AppRoutingDisabledPrefix(), Qt::CaseInsensitive)) {
                    enabled = false;
                    line = line.mid(AppRoutingDisabledPrefix().length()).trimmed();
                    stripped = true;
                } else if (line.startsWith(AppRoutingTcpOnlyPrefix(), Qt::CaseInsensitive) ||
                           line.startsWith(QStringLiteral("#proxy:"), Qt::CaseInsensitive)) {
                    mode = SplitAppMode::TcpOnly;
                    line = line.mid(line.indexOf(':') + 1).trimmed();
                    stripped = true;
                } else if (line.startsWith(AppRoutingUdpOnlyPrefix(), Qt::CaseInsensitive)) {
                    mode = SplitAppMode::UdpOnly;
                    line = line.mid(AppRoutingUdpOnlyPrefix().length()).trimmed();
                    stripped = true;
                } else if (line.startsWith(AppRoutingDirectPrefix(), Qt::CaseInsensitive)) {
                    mode = SplitAppMode::Direct;
                    line = line.mid(AppRoutingDirectPrefix().length()).trimmed();
                    stripped = true;
                } else if (line.startsWith(QStringLiteral("#chain:"), Qt::CaseInsensitive)) {
                    const int colon = line.indexOf(':', 7);
                    if (colon > 7) {
                        chainSlot = line.mid(7, colon - 7).trimmed().toInt();
                        line = line.mid(colon + 1).trimmed();
                        stripped = true;
                    }
                }
            }
            if (line.isEmpty()) continue;
            if (line.startsWith('#')) {
                continue; // plain comment, never a rule
            }
            auto key = AppRoutingEntryKey(line);
            bool merged = false;
            for (auto &e: entries) {
                if (AppRoutingEntryKey(e.text) == key) {
                    if (enabled) e.enabled = true;
                    // Duplicate copies: protocols union (a copy
                    // asking for a protocol via config wins over
                    // one leaving it direct).
                    e.mode = SplitModeFromProtocols(
                        SplitModeTcpViaConfig(e.mode) || SplitModeTcpViaConfig(mode),
                        SplitModeUdpViaConfig(e.mode) || SplitModeUdpViaConfig(mode));
                    if (e.chainSlot < 0) e.chainSlot = chainSlot;
                    merged = true;
                    break;
                }
            }
            if (!merged) entries << AppRoutingEntry{line, enabled, mode, chainSlot};
        }
        return entries;
    }

    inline QString SerializeAppRoutingEntries(const QList<AppRoutingEntry> &entries) {
        QStringList lines;
        for (const auto &e: entries) {
            QString line = e.text;
            if (e.mode == SplitAppMode::TcpOnly)
                line = AppRoutingTcpOnlyPrefix() + " " + line;
            else if (e.mode == SplitAppMode::UdpOnly)
                line = AppRoutingUdpOnlyPrefix() + " " + line;
            else if (e.mode == SplitAppMode::Direct)
                line = AppRoutingDirectPrefix() + " " + line;
            if (!e.enabled) line = AppRoutingDisabledPrefix() + " " + line;
            if (e.chainSlot >= 0)
                line = QStringLiteral("#chain:%1: ").arg(e.chainSlot) + line;
            lines << line;
        }
        return lines.join("\n");
    }

    // Add entries (already split, one text each) as enabled.
    // Returns how many were actually added; duplicates (against the
    // list or within the batch) are counted in *skippedDuplicates.
    // Adding an entry that exists but is disabled re-enables it and
    // counts as added.
    inline int AddAppRoutingEntries(QList<AppRoutingEntry> &entries, const QStringList &texts,
                             int *skippedDuplicates = nullptr) {
        int added = 0, skipped = 0;
        for (auto text: texts) {
            text = text.trimmed();
            if (text.isEmpty() || text.startsWith('#')) continue;
            auto key = AppRoutingEntryKey(text);
            bool found = false;
            for (auto &e: entries) {
                if (AppRoutingEntryKey(e.text) == key) {
                    found = true;
                    if (!e.enabled) {
                        e.enabled = true;
                        added++;
                    } else {
                        skipped++;
                    }
                    break;
                }
            }
            if (!found) {
                entries << AppRoutingEntry{text, true, SplitAppMode::Full}; // new entries default Full (mod19)
                added++;
            }
        }
        if (skippedDuplicates != nullptr) *skippedDuplicates = skipped;
        return added;
    }

    // Split free-form input (typed or pasted) into entry texts:
    // one per line, comments and blanks dropped.
    inline QStringList SplitAppRoutingInput(const QString &input) {
        QStringList out;
        for (auto line: input.split(QRegularExpression(QStringLiteral("[\\r\\n]")))) {
            line = line.trimmed();
            if (line.isEmpty() || line.startsWith('#')) continue;
            out << line;
        }
        return out;
    }

} // namespace NekoRay
