#include "dialog_running_processes.h"

#include "main/GuiUtils.hpp"

#include <QDialogButtonBox>
#include <QDir>
#include <QFileIconProvider>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QStyle>
#include <QVBoxLayout>

#include <vector>

#ifdef Q_OS_WIN
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <tlhelp32.h>
#endif

namespace NekoRay {

    QList<RunningProcessEntry> EnumerateRunningProcesses(QString *error) {
#ifdef Q_OS_WIN
        // The snapshot can fail with ERROR_BAD_LENGTH while the
        // process list is changing; retry a few times (MS docs).
        HANDLE snapshot = INVALID_HANDLE_VALUE;
        for (int attempt = 0; attempt < 5; attempt++) {
            snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (snapshot != INVALID_HANDLE_VALUE) break;
            if (GetLastError() != ERROR_BAD_LENGTH) break;
        }
        if (snapshot == INVALID_HANDLE_VALUE) {
            if (error != nullptr) {
                *error = QObject::tr("Could not list running processes (Windows error %1).")
                             .arg(GetLastError());
            }
            return {};
        }

        const DWORD selfPid = GetCurrentProcessId();
        QList<RunningProcessEntry> raw;
        PROCESSENTRY32W pe;
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snapshot, &pe)) {
            do {
                QString name = QString::fromWCharArray(pe.szExeFile);
                // Skip [System Process]/System/Registry/etc.: no
                // exe, nothing an app rule could match.
                if (pe.th32ProcessID == 0 ||
                    !name.endsWith(QStringLiteral(".exe"), Qt::CaseInsensitive)) {
                    continue;
                }
                RunningProcessEntry entry;
                entry.name = name;
                entry.pids << pe.th32ProcessID;
                entry.includesSelf = pe.th32ProcessID == selfPid;

                // PROCESS_QUERY_LIMITED_INFORMATION is enough for
                // the image path and works without admin for the
                // user's own processes. Elevated/SYSTEM processes
                // usually refuse: keep the row name-only.
                HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                                             pe.th32ProcessID);
                if (process != nullptr) {
                    DWORD size = 1024;
                    QString path;
                    for (;;) {
                        std::vector<wchar_t> buffer(size);
                        DWORD used = size;
                        if (QueryFullProcessImageNameW(process, 0, buffer.data(), &used)) {
                            path = QString::fromWCharArray(buffer.data(), int(used));
                            break;
                        }
                        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size >= 32768) break;
                        size *= 4;
                    }
                    CloseHandle(process);
                    if (!path.isEmpty()) {
                        entry.path = QDir::toNativeSeparators(path);
                        auto fileName = QFileInfo(entry.path).fileName();
                        if (!fileName.isEmpty()) entry.name = fileName;
                    }
                }
                raw << entry;
            } while (Process32NextW(snapshot, &pe));
        }
        CloseHandle(snapshot);
        return DedupeAndSortRunningProcesses(raw);
#else
        if (error != nullptr) {
            *error = QObject::tr("Listing running processes is only available on Windows.");
        }
        return {};
#endif
    }

} // namespace NekoRay

DialogRunningProcesses::DialogRunningProcesses(QWidget *parent, const QString &targetLabel)
    : QDialog(parent) {
    setWindowTitle(targetLabel.isEmpty()
                       ? tr("Running processes")
                       : tr("Running processes — add to %1").arg(targetLabel));
    auto *vbox = new QVBoxLayout(this);

    auto *hint = new QLabel(
        tr("Tick the programs to add%1. The full exe path is added when Windows "
           "lets Nekoray read it (your own apps need no admin). Rows marked "
           "\"name only\" are elevated or system processes whose path could not "
           "be read; ticking one adds just the exe name, which matches that exe "
           "wherever it is launched from. Run Nekoray as administrator to see "
           "their paths.")
            .arg(targetLabel.isEmpty() ? QString() : tr(" to %1").arg(targetLabel)),
        this);
    hint->setWordWrap(true);
    vbox->addWidget(hint);

    auto *searchRow = new QHBoxLayout;
    search = new QLineEdit(this);
    search->setPlaceholderText(tr("Search name, path or PID..."));
    search->setClearButtonEnabled(true);
    searchRow->addWidget(search, 1);
    auto *refreshBtn = new QPushButton(tr("Refresh"), this);
    searchRow->addWidget(refreshBtn);
    vbox->addLayout(searchRow);

    list = new QListWidget(this);
    list->setMinimumHeight(260);
    list->setMinimumWidth(480);
    list->setWordWrap(true);
    vbox->addWidget(list, 1);

    auto *selectRow = new QHBoxLayout;
    auto *selectShownBtn = new QPushButton(tr("Tick all shown"), this);
    auto *clearBtn = new QPushButton(tr("Clear ticks"), this);
    countLabel = new QLabel(this);
    selectRow->addWidget(selectShownBtn);
    selectRow->addWidget(clearBtn);
    selectRow->addStretch(1);
    selectRow->addWidget(countLabel);
    vbox->addLayout(selectRow);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
    addBtn = buttons->button(QDialogButtonBox::Ok);
    addBtn->setText(tr("Add selected"));
    vbox->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);

    connect(search, &QLineEdit::textChanged, this, [this] { applyFilter(); });
    connect(refreshBtn, &QPushButton::clicked, this, [this] { refresh(); });
    connect(list, &QListWidget::itemChanged, this, [this](QListWidgetItem *item) {
        if (rebuilding) return;
        auto text = item->data(Qt::UserRole).toString();
        auto key = NekoRay::AppRoutingEntryKey(text);
        if (item->checkState() == Qt::Checked) {
            if (!checkedKeys.contains(key)) {
                checkedKeys.insert(key);
                checkedOrder << text;
            }
        } else {
            checkedKeys.remove(key);
            checkedOrder.removeAll(text);
        }
        updateCounts();
    });
    // Double-click anywhere on a row toggles its tick, so the
    // checkbox itself is not the only target.
    connect(list, &QListWidget::itemDoubleClicked, this, [](QListWidgetItem *item) {
        item->setCheckState(item->checkState() == Qt::Checked ? Qt::Unchecked : Qt::Checked);
    });
    connect(selectShownBtn, &QPushButton::clicked, this, [this] {
        for (int i = 0; i < list->count(); i++) {
            auto *item = list->item(i);
            if (!item->isHidden()) item->setCheckState(Qt::Checked);
        }
    });
    connect(clearBtn, &QPushButton::clicked, this, [this] {
        for (int i = 0; i < list->count(); i++) list->item(i)->setCheckState(Qt::Unchecked);
        // Also drop ticks whose process exited since (not in list).
        checkedKeys.clear();
        checkedOrder.clear();
        updateCounts();
    });

    refresh();
    MakeDialogResizableScrollable(this, "running-processes");
    search->setFocus();
}

void DialogRunningProcesses::refresh() {
    QString error;
    entries = NekoRay::EnumerateRunningProcesses(&error);
    rebuildList();
    if (!error.isEmpty()) countLabel->setText(error);
}

void DialogRunningProcesses::rebuildList() {
    rebuilding = true;
    list->clear();
    for (const auto &e: entries) {
        QStringList pidTexts;
        for (auto pid: e.pids) pidTexts << QString::number(pid);
        QString pids = pidTexts.mid(0, 4).join(QStringLiteral(", "));
        if (pidTexts.count() > 4) pids += QStringLiteral(", ...");

        QString title = e.name;
        if (e.pids.count() > 1) title += tr("  (%1 processes)").arg(e.pids.count());
        title += tr("  PID %1").arg(pids);
        if (e.includesSelf) title += tr("  (Nekoray itself)");
        QString secondLine = e.path.isEmpty()
                                 ? tr("(name only — path not readable, adds \"%1\")").arg(e.name)
                                 : e.path;

        auto *item = new QListWidgetItem(title + '\n' + secondLine, list);
        item->setData(Qt::UserRole, e.entryText());
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setCheckState(checkedKeys.contains(NekoRay::RunningProcessKey(e)) ? Qt::Checked
                                                                                 : Qt::Unchecked);
        item->setIcon(iconFor(e));
        item->setToolTip(e.includesSelf
                             ? tr("This is Nekoray itself; adding it is usually not wanted.\n%1")
                                   .arg(secondLine)
                             : secondLine);
        if (e.path.isEmpty()) item->setForeground(QBrush(Qt::gray));
    }
    rebuilding = false;
    applyFilter();
}

void DialogRunningProcesses::applyFilter() {
    auto filter = search->text();
    for (int i = 0; i < list->count() && i < entries.count(); i++) {
        list->item(i)->setHidden(!NekoRay::RunningProcessMatches(entries[i], filter));
    }
    updateCounts();
}

void DialogRunningProcesses::updateCounts() {
    int shown = 0;
    for (int i = 0; i < list->count(); i++) {
        if (!list->item(i)->isHidden()) shown++;
    }
    QString text = tr("%1 shown, %2 ticked").arg(shown).arg(checkedOrder.count());
    if (!search->text().simplified().isEmpty() && shown < entries.count()) {
        text += tr(" (ticks hidden by search are kept)");
    }
    countLabel->setText(text);
    addBtn->setEnabled(!checkedOrder.isEmpty());
}

QIcon DialogRunningProcesses::iconFor(const NekoRay::RunningProcessEntry &e) {
    if (e.path.isEmpty()) return style()->standardIcon(QStyle::SP_FileIcon);
    // One shell lookup per unique exe path per dialog, cached
    // across Refresh; the deduped list keeps this to at most a
    // few hundred lookups on first open.
    auto key = e.path.toLower();
    auto it = iconCache.find(key);
    if (it != iconCache.end()) return it.value();
    QFileIconProvider provider;
    auto icon = provider.icon(QFileInfo(e.path));
    if (icon.isNull()) icon = style()->standardIcon(QStyle::SP_FileIcon);
    iconCache.insert(key, icon);
    return icon;
}
