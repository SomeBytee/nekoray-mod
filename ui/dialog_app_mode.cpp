#include "dialog_app_mode.h"
#include "mainwindow.h"

#include "db/Database.hpp"
#include "main/AppMode.hpp"
#include "main/AppRoutingEntries.hpp"
#include "main/GuiUtils.hpp"
#include "main/ProfileTools.hpp"

#include <QComboBox>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QShortcut>
#include <QStyle>
#include <QTimer>
#include <QVBoxLayout>

DialogAppMode::DialogAppMode(MainWindow *mw_, QWidget *parent) : QDialog(parent), mw(mw_) {
    setWindowTitle(tr("App selection (App Mode)"));
    auto *vbox = new QVBoxLayout(this);

    auto *hint = new QLabel(tr("Only the apps listed below are fully tunneled (TCP, UDP and DNS) "
                               "through the selected config, like Netch Process Mode. Everything "
                               "else keeps following the main connection / System Proxy / VPN mode. "
                               "No virtual adapter is created and no routes are changed. "
                               "Administrator approval is needed to load the capture driver. "
                               "Connections an app already opened are not moved; new connections "
                               "are routed. Loopback and LAN destinations stay direct."),
                            this);
    hint->setWordWrap(true);
    vbox->addWidget(hint);

    vbox->addWidget(new QLabel(tr("Config (from your existing groups):"), this));
    profileCombo = new QComboBox(this);
    profileCombo->setMinimumWidth(320);
    vbox->addWidget(profileCombo);

    vbox->addWidget(new QLabel(tr("Apps to tunnel:"), this));
    appList = new QListWidget(this);
    appList->setSelectionMode(QAbstractItemView::ExtendedSelection);
    appList->setMinimumHeight(150);
    vbox->addWidget(appList, 1);

    auto *inputRow = new QHBoxLayout;
    input = new QPlainTextEdit(this);
    input->setPlaceholderText(tr("chrome.exe or D:\\Games\\ (paste many lines ok)"));
    input->setMaximumHeight(32);
    input->setTabChangesFocus(true);
    auto *addBtn = new QPushButton(tr("Add"), this);
    inputRow->addWidget(input, 1);
    inputRow->addWidget(addBtn);
    vbox->addLayout(inputRow);

    auto *btnRow = new QHBoxLayout;
    auto *browse = new QPushButton(tr("Browse exe..."), this);
    auto *browseFolder = new QPushButton(tr("Browse folder..."), this);
    removeBtn = new QPushButton(tr("Remove selected"), this);
    removeBtn->setEnabled(false);
    btnRow->addWidget(browse);
    btnRow->addWidget(browseFolder);
    btnRow->addWidget(removeBtn);
    btnRow->addStretch(1);
    vbox->addLayout(btnRow);

    hintLabel = new QLabel(this);
    vbox->addWidget(hintLabel);

    statusLabel = new QLabel(this);
    statusLabel->setWordWrap(true);
    vbox->addWidget(statusLabel);

    auto *startRow = new QHBoxLayout;
    startStopBtn = new QPushButton(this);
    startRow->addWidget(startStopBtn);
    auto *closeBtn = new QPushButton(tr("Close"), this);
    startRow->addWidget(closeBtn);
    startRow->addStretch(1);
    vbox->addLayout(startRow);

    fillProfiles();
    fillApps();
    refreshStatus();

    auto addFromInput = [this] {
        addEntries(NekoRay::SplitAppRoutingInput(input->toPlainText()));
        input->clear();
    };
    connect(addBtn, &QPushButton::clicked, this, addFromInput);
    for (auto key: {Qt::Key_Return, Qt::Key_Enter}) {
        auto *sc = new QShortcut(QKeySequence(key), input, nullptr, nullptr, Qt::WidgetShortcut);
        connect(sc, &QShortcut::activated, this, addFromInput);
    }
    connect(browse, &QPushButton::clicked, this, [this] {
        auto fns = QFileDialog::getOpenFileNames(this, tr("Select exe"), "",
                                                 tr("Programs (*.exe);;All files (*)"));
        QStringList entries;
        for (const auto &fn: fns) entries << QDir::toNativeSeparators(fn);
        addEntries(entries);
    });
    connect(browseFolder, &QPushButton::clicked, this, [this] {
        auto dir = QFileDialog::getExistingDirectory(this, tr("Select folder"), "",
                                                     QFileDialog::ShowDirsOnly | QFileDialog::DontResolveSymlinks);
        if (dir.isEmpty()) return;
        auto entry = QDir::toNativeSeparators(dir);
        if (!entry.endsWith('\\')) entry += '\\';
        addEntries({entry});
    });
    auto removeSelected = [this] {
        auto selected = appList->selectedItems();
        if (selected.isEmpty()) return;
        for (auto *item: selected) delete appList->takeItem(appList->row(item));
        hintLabel->setText(tr("Removed %1 entr%2.").arg(selected.count())
                               .arg(selected.count() == 1 ? "y" : "ies"));
        saveSettings();
        refreshStatus();
    };
    connect(removeBtn, &QPushButton::clicked, this, removeSelected);
    auto *delSc = new QShortcut(QKeySequence::Delete, appList, nullptr, nullptr, Qt::WidgetShortcut);
    connect(delSc, &QShortcut::activated, this, removeSelected);
    connect(appList, &QListWidget::itemSelectionChanged, this, [this] {
        removeBtn->setEnabled(!appList->selectedItems().isEmpty());
    });
    connect(appList, &QListWidget::itemChanged, this, [this](QListWidgetItem *item) {
        if (item->checkState() == Qt::Checked) {
            item->setData(Qt::ForegroundRole, QVariant());
        } else {
            item->setForeground(QBrush(Qt::gray));
        }
        saveSettings();
        refreshStatus();
    });
    connect(profileCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this](int) {
        saveSettings();
        refreshStatus();
    });
    connect(startStopBtn, &QPushButton::clicked, this, [this] {
        saveSettings();
        if (mw->appModeRunning || mw->appModeStarting) {
            mw->stopAppMode();
        } else {
            QString err;
            mw->startAppMode(&err);
        }
        refreshStatus();
    });
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);

    auto *timer = new QTimer(this);
    connect(timer, &QTimer::timeout, this, [this] { refreshStatus(); });
    timer->start(1000);

    MakeDialogResizableScrollable(this, "app-mode");
}

void DialogAppMode::fillProfiles() {
    profileCombo->clear();
    int selectIndex = -1;
    for (auto gid: NekoRay::profileManager->_groups) {
        auto group = NekoRay::profileManager->GetGroup(gid);
        if (group == nullptr || group->archive) continue;
        for (const auto &ent: group->ProfilesWithOrder()) {
            auto label = QStringLiteral("[%1] %2").arg(group->name, ent->bean->DisplayTypeAndName());
            profileCombo->addItem(label, ent->id);
            if (ent->id == NekoRay::dataStore->appmode_profile_id) {
                selectIndex = profileCombo->count() - 1;
            }
            // Flag icon like group tabs, when the name carries one.
            if (NekoRay::tools::ContainsFlagEmoji(ent->bean->name)) {
                const auto &n = ent->bean->name;
                for (int i = 0; i + 3 < n.length(); i++) {
                    if (n[i].unicode() == 0xD83C && n[i + 2].unicode() == 0xD83C) {
                        auto code = QString(QChar('a' + n[i + 1].unicode() - 0xDDE6)) +
                                    QString(QChar('a' + n[i + 3].unicode() - 0xDDE6));
                        if (QFile::exists(":/flags/" + code + ".png")) {
                            profileCombo->setItemIcon(profileCombo->count() - 1,
                                                      QIcon(":/flags/" + code + ".png"));
                        }
                        break;
                    }
                }
            }
        }
    }
    if (selectIndex >= 0) profileCombo->setCurrentIndex(selectIndex);
}

void DialogAppMode::fillApps() {
    appList->clear();
    for (const auto &e: NekoRay::ParseAppRoutingEntries(NekoRay::dataStore->appmode_apps)) {
        auto *item = new QListWidgetItem(e.text, appList);
        item->setData(Qt::UserRole, e.text);
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setCheckState(e.enabled ? Qt::Checked : Qt::Unchecked);
        auto kind = NekoRay::ClassifyAppRoutingEntry(e.text);
        item->setIcon(style()->standardIcon(kind == NekoRay::AppRoutingEntryKind::Folder
                                                ? QStyle::SP_DirIcon
                                                : QStyle::SP_FileIcon));
        item->setToolTip(kind == NekoRay::AppRoutingEntryKind::Folder
                             ? tr("Folder: everything launched from here, including subfolders")
                         : kind == NekoRay::AppRoutingEntryKind::Path
                             ? tr("Exe path")
                             : tr("Exe name"));
        if (!e.enabled) item->setForeground(QBrush(Qt::gray));
    }
}

void DialogAppMode::addEntries(const QStringList &texts) {
    if (texts.isEmpty()) return;
    QList<NekoRay::AppRoutingEntry> entries;
    for (int i = 0; i < appList->count(); i++) {
        auto *item = appList->item(i);
        entries << NekoRay::AppRoutingEntry{item->data(Qt::UserRole).toString(),
                                            item->checkState() == Qt::Checked};
    }
    int skipped = 0;
    int added = NekoRay::AddAppRoutingEntries(entries, texts, &skipped);
    NekoRay::dataStore->appmode_apps = NekoRay::SerializeAppRoutingEntries(entries);
    NekoRay::dataStore->Save();
    fillApps();
    appList->scrollToBottom();
    QString msg = tr("Added %1 entr%2").arg(added).arg(added == 1 ? "y" : "ies");
    if (skipped > 0) msg += tr(", skipped %1 duplicate(s)").arg(skipped);
    hintLabel->setText(msg + ".");
    refreshStatus();
}

void DialogAppMode::saveSettings() {
    QList<NekoRay::AppRoutingEntry> entries;
    for (int i = 0; i < appList->count(); i++) {
        auto *item = appList->item(i);
        entries << NekoRay::AppRoutingEntry{item->data(Qt::UserRole).toString(),
                                            item->checkState() == Qt::Checked};
    }
    NekoRay::dataStore->appmode_apps = NekoRay::SerializeAppRoutingEntries(entries);
    auto pid = profileCombo->currentData().toInt();
    if (profileCombo->count() > 0 && pid > 0) {
        NekoRay::dataStore->appmode_profile_id = pid;
        auto ent = NekoRay::profileManager->GetProfile(pid);
        if (ent != nullptr) NekoRay::dataStore->appmode_profile_name = ent->bean->name;
    }
    NekoRay::dataStore->Save();
}

void DialogAppMode::refreshStatus() {
    startStopBtn->setText(mw->appModeRunning || mw->appModeStarting ? tr("Stop App Mode")
                                                                     : tr("Start App Mode"));
    auto entries = NekoRay::ParseAppRoutingEntries(NekoRay::dataStore->appmode_apps);
    int enabled = NekoRay::appmode::EnabledAppCount(entries);
    QString status = mw->appModeStatusText;
    if (status.isEmpty()) status = tr("Stopped.");
    status += " " + tr("%1 app entr%2 enabled.").arg(enabled).arg(enabled == 1 ? "y" : "ies");
    if (mw->appModeRunning) {
        status += " " + tr("Changes to apps/config apply on next Start (Stop, then Start).");
    }
    statusLabel->setText(status);
}
