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

#include <QList>
#include <QRegularExpression>
#include <QString>
#include <QStringList>

namespace NekoRay {

    struct AppRoutingEntry {
        QString text; // as entered (trimmed): exe name, exe path, or folder
        bool enabled = true;
    };

    inline QString AppRoutingDisabledPrefix() { return QStringLiteral("#disabled:"); }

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
            if (line.startsWith(AppRoutingDisabledPrefix(), Qt::CaseInsensitive)) {
                enabled = false;
                line = line.mid(AppRoutingDisabledPrefix().length()).trimmed();
                if (line.isEmpty()) continue;
            } else if (line.startsWith('#')) {
                continue; // plain comment, never a rule
            }
            auto key = AppRoutingEntryKey(line);
            bool merged = false;
            for (auto &e: entries) {
                if (AppRoutingEntryKey(e.text) == key) {
                    if (enabled) e.enabled = true;
                    merged = true;
                    break;
                }
            }
            if (!merged) entries << AppRoutingEntry{line, enabled};
        }
        return entries;
    }

    inline QString SerializeAppRoutingEntries(const QList<AppRoutingEntry> &entries) {
        QStringList lines;
        for (const auto &e: entries) {
            lines << (e.enabled ? e.text : AppRoutingDisabledPrefix() + " " + e.text);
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
                entries << AppRoutingEntry{text, true};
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
