#pragma once

// mod13: shared "Running processes..." picker, used by the Split
// connection app list and by each Routing Settings app list
// (Proxy/Direct/Block). Tick running programs instead of hunting
// for their exe on disk; the chosen entries are handed back as
// plain app-routing entry texts (full exe path when Windows lets
// us read it, bare exe name when it does not) and the caller feeds
// them through its existing add-entries path, so dedupe/feedback
// behave exactly like Browse exe.

#include <QDialog>
#include <QHash>
#include <QIcon>
#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>

#include <algorithm>

#include "main/AppRoutingEntries.hpp"

class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;

namespace NekoRay {

    // One row of the picker: every running instance of the same exe
    // collapsed together. path is empty when Windows would not let
    // us read it (elevated/SYSTEM process, Nekoray not admin); such
    // a row is still selectable and adds the bare exe name, which
    // matches that exe wherever it is launched from.
    struct RunningProcessEntry {
        QString name; // exe file name, e.g. "chrome.exe"
        QString path; // full native-separator exe path, or empty
        QList<quint32> pids;
        bool includesSelf = false; // one of the pids is Nekoray itself

        QString entryText() const { return path.isEmpty() ? name : path; }
    };

    // Identity for dedupe/tick-keeping: same normalization as app
    // entries, so "C:\A\app.exe" == "c:/a/APP.EXE". A name-only row
    // and a path row for the same exe stay separate entries (the
    // name rule is broader), matching what Browse + typing allow.
    inline QString RunningProcessKey(const RunningProcessEntry &e) {
        return AppRoutingEntryKey(e.entryText());
    }

    // Pure logic (no Win32, no widgets): collapse raw per-process
    // rows by exe identity, merge+sort PIDs, sort rows by exe name
    // then path. Rows without an exe name are dropped.
    inline QList<RunningProcessEntry> DedupeAndSortRunningProcesses(
        const QList<RunningProcessEntry> &raw) {
        QList<RunningProcessEntry> out;
        QHash<QString, int> indexByKey;
        for (const auto &r: raw) {
            if (r.name.trimmed().isEmpty()) continue;
            auto key = RunningProcessKey(r);
            auto it = indexByKey.find(key);
            if (it == indexByKey.end()) {
                indexByKey.insert(key, out.count());
                out << r;
            } else {
                auto &e = out[it.value()];
                for (auto pid: r.pids) {
                    if (!e.pids.contains(pid)) e.pids << pid;
                }
                e.includesSelf = e.includesSelf || r.includesSelf;
            }
        }
        for (auto &e: out) std::sort(e.pids.begin(), e.pids.end());
        std::sort(out.begin(), out.end(),
                  [](const RunningProcessEntry &a, const RunningProcessEntry &b) {
                      auto cmp = a.name.compare(b.name, Qt::CaseInsensitive);
                      if (cmp != 0) return cmp < 0;
                      return a.path.compare(b.path, Qt::CaseInsensitive) < 0;
                  });
        return out;
    }

    // Pure logic: search-box match over name, path and PIDs.
    // Every whitespace-separated word must match somewhere, so
    // "chrome 1234" and "discord appdata" both narrow usefully.
    inline bool RunningProcessMatches(const RunningProcessEntry &e, const QString &filter) {
        auto words = filter.simplified().split(' ', Qt::SkipEmptyParts);
        if (words.isEmpty()) return true;
        QString haystack = e.name + '\n' + e.path;
        for (auto pid: e.pids) haystack += '\n' + QString::number(pid);
        for (const auto &word: words) {
            if (!haystack.contains(word, Qt::CaseInsensitive)) return false;
        }
        return true;
    }

    // Enumerate currently running .exe processes (deduped+sorted).
    // Windows: Toolhelp32 snapshot + QueryFullProcessImageNameW;
    // processes whose path cannot be read come back name-only.
    // Works without admin for the user's own processes. On other
    // platforms returns empty and sets *error.
    QList<RunningProcessEntry> EnumerateRunningProcesses(QString *error = nullptr);

} // namespace NekoRay

class DialogRunningProcesses : public QDialog {
    Q_OBJECT
public:
    // targetLabel names the list the entries will be added to
    // (e.g. "Proxy apps"), shown in the title/hint; may be empty.
    explicit DialogRunningProcesses(QWidget *parent = nullptr,
                                    const QString &targetLabel = QString());

    // Entry texts ticked when the dialog was accepted, in tick
    // order: full exe paths, plus bare exe names for name-only rows.
    QStringList selectedEntries() const { return checkedOrder; }

private:
    QLineEdit *search = nullptr;
    QListWidget *list = nullptr;
    QLabel *countLabel = nullptr;
    QPushButton *addBtn = nullptr;

    QList<NekoRay::RunningProcessEntry> entries;
    QStringList checkedOrder;             // entry texts, tick order
    QSet<QString> checkedKeys;            // RunningProcessKey set
    QHash<QString, QIcon> iconCache;      // by lower-cased path
    bool rebuilding = false;              // suppress itemChanged

    void refresh();
    void rebuildList();
    void applyFilter();
    void updateCounts();
    QIcon iconFor(const NekoRay::RunningProcessEntry &e);
};
