#include "dialog_app_mode.h"
#include "dialog_running_processes.h"
#include "mainwindow.h"

#include "db/Database.hpp"
#include "main/AppMode.hpp"
#include "main/AppRoutingEntries.hpp"
#include "main/GuiUtils.hpp"
#include "main/ProfileTools.hpp"

#include <QComboBox>
#include <QDialogButtonBox>
#include <QPointer>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QShortcut>
#include <QTextBrowser>
#include <QStyle>
#include <QTimer>
#include <QVBoxLayout>


// mod13: explanation behind the "?" next to Split connection (top
// bar and panel header). Plain inherited colours only, so it stays
// readable on blacksoft and on the System theme; resizable and
// scrollable via the shared dialog helper.
void ShowSplitConnectionHelp(QWidget *parent) {
    QDialog dialog(parent);
    dialog.setWindowTitle(QObject::tr("Split connection — how it works"));
    auto *vbox = new QVBoxLayout(&dialog);
    auto *text = new QTextBrowser(&dialog);
    text->setOpenExternalLinks(false);
    text->setHtml(QObject::tr(
            "<p><b>This section is different from everywhere else in Nekoray.</b> "
            "The main connection, System Proxy and VPN mode decide where "
            "<i>everything</i> goes. Split connection is separate from all of "
            "them: here you pick <b>specific apps</b> and send only those apps "
            "over a <b>specific config</b> of your choice.</p>"
            "<p><b>How to use it</b></p>"
            "<ul>"
            "<li>Pick a config from your existing groups. Use <b>HTTP ping</b> "
            "to check that it works before starting.</li>"
            "<li>Add the apps to tunnel: an exe name (<i>chrome.exe</i>), a full "
            "exe path, or a folder (everything launched from that folder, "
            "including subfolders). Tick/untick entries to enable or disable "
            "them.</li>"
            "<li>Press <b>Start Split connection</b>. The dot next to the "
            "top-bar button turns green while it runs, red while stopped.</li>"
            "</ul>"
            "<p><b>What happens</b></p>"
            "<ul>"
            "<li>Only the selected apps are fully tunneled through the chosen "
            "config — TCP, UDP and DNS. Their DNS also goes through the "
            "tunnel, so name lookups do not leak outside it.</li>"
            "<li>Everything else is unchanged: other apps keep following the "
            "main connection / System Proxy / VPN mode, exactly as before. "
            "No virtual adapter is created and no routes are changed.</li>"
            "<li>Loopback and LAN destinations stay direct, even for the "
            "selected apps.</li>"
            "<li>Connections an app already opened are not moved; only new "
            "connections are routed. Restart the app if it keeps using old "
            "connections.</li>"
            "<li>Administrator approval (UAC) is needed when starting, to "
            "load the capture driver.</li>"
            "<li>Changing the apps or config while it runs applies on the "
            "next Start (Stop, then Start).</li>"
            "</ul>"
            "<p>Example: keep your main connection on config A for everything, "
            "and put only Discord's folder here on config B — Discord uses B, "
            "the rest of the PC never notices.</p>"));
    vbox->addWidget(text);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, &dialog);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    vbox->addWidget(buttons);
    MakeDialogResizableScrollable(&dialog, "split-connection-help");
    dialog.exec();
}

DialogAppMode::DialogAppMode(MainWindow *mw_, QWidget *parent) : QDialog(parent), mw(mw_) {
    setWindowTitle(tr("Split connection"));
    auto *vbox = new QVBoxLayout(this);

    // mod13: header with "?" help (same dialog as the top bar).
    auto *headerRow = new QHBoxLayout;
    auto *header = new QLabel(tr("<b>Split connection</b> — selected apps only, "
                                 "through a config you pick"),
                              this);
    header->setWordWrap(true);
    headerRow->addWidget(header, 1);
    auto *helpBtn = new QPushButton(QStringLiteral("?"), this);
    helpBtn->setToolTip(tr("What is Split connection?"));
    helpBtn->setAccessibleName(tr("What is Split connection?"));
    helpBtn->setMaximumWidth(helpBtn->fontMetrics().horizontalAdvance(QStringLiteral("?")) + 36);
    helpBtn->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Preferred);
    headerRow->addWidget(helpBtn);
    vbox->addLayout(headerRow);
    connect(helpBtn, &QPushButton::clicked, this, [this] { ShowSplitConnectionHelp(this); });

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
    auto *configRow = new QHBoxLayout;
    profileCombo = new QComboBox(this);
    profileCombo->setMinimumWidth(320);
    configRow->addWidget(profileCombo, 1);
    // mod13: check the selected config works before starting.
    pingBtn = new QPushButton(tr("HTTP ping"), this);
    pingBtn->setToolTip(tr("Test the selected config (same URL test as the "
                           "profile list). Does not disturb the main connection "
                           "or a running Split connection."));
    configRow->addWidget(pingBtn);
    vbox->addLayout(configRow);
    pingLabel = new QLabel(this);
    pingLabel->setWordWrap(true);
    vbox->addWidget(pingLabel);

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
    auto *running = new QPushButton(tr("Running processes..."), this);
    running->setToolTip(tr("Pick from programs that are running right now"));
    removeBtn = new QPushButton(tr("Remove selected"), this);
    removeBtn->setEnabled(false);
    btnRow->addWidget(browse);
    btnRow->addWidget(browseFolder);
    btnRow->addWidget(running);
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
    refreshPingLabel();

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
    connect(running, &QPushButton::clicked, this, [this] {
        DialogRunningProcesses dialog(this, tr("Split connection apps"));
        if (dialog.exec() == QDialog::Accepted) addEntries(dialog.selectedEntries());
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
        if (pingCancel == nullptr) refreshPingLabel();
    });
    connect(pingBtn, &QPushButton::clicked, this, [this] { onPingClicked(); });
    connect(startStopBtn, &QPushButton::clicked, this, [this] {
        if (pingCancel != nullptr) onPingClicked(); // cancel first
        saveSettings();
        // mod15: both are async now — the button flips to
        // Stop/Stopping immediately and refreshStatus (1 s timer)
        // tracks the worker's completion. Closing the panel while
        // starting/stopping is safe; state lives in MainWindow.
        if (mw->appModeState == MainWindow::AppModeState::Running ||
            mw->appModeState == MainWindow::AppModeState::Starting) {
            mw->stopAppMode();
        } else if (mw->appModeState == MainWindow::AppModeState::Stopped) {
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
    // mod15: reflect the authoritative MainWindow state machine.
    const auto state = mw->appModeState;
    startStopBtn->setText(state == MainWindow::AppModeState::Running ||
                                  state == MainWindow::AppModeState::Starting
                              ? tr("Stop Split connection")
                          : state == MainWindow::AppModeState::Stopping
                              ? tr("Stopping…")
                              : tr("Start Split connection"));
    startStopBtn->setEnabled(state != MainWindow::AppModeState::Stopping);
    // HTTP ping is gated while starting/stopping (see
    // MainWindow::httpPingProfile); mirror that on the button.
    pingBtn->setEnabled(pingCancel != nullptr || // cancel stays clickable
                        (profileCombo->count() > 0 &&
                         state != MainWindow::AppModeState::Starting &&
                         state != MainWindow::AppModeState::Stopping));
    auto entries = NekoRay::ParseAppRoutingEntries(NekoRay::dataStore->appmode_apps);
    int enabled = NekoRay::appmode::EnabledAppCount(entries);
    QString status = mw->appModeStatusText;
    if (status.isEmpty()) status = tr("Stopped.");
    status += " " + tr("%1 app entr%2 enabled.").arg(enabled).arg(enabled == 1 ? "y" : "ies");
    if (state == MainWindow::AppModeState::Running) {
        status += " " + tr("Changes to apps/config apply on next Start (Stop, then Start).");
    } else if (state == MainWindow::AppModeState::Starting) {
        status += " " + tr("You can close this panel; Split connection keeps starting.");
    }
    statusLabel->setText(status);
}

void DialogAppMode::refreshPingLabel() {
    auto ent = profileCombo->count() > 0
                   ? NekoRay::profileManager->GetProfile(profileCombo->currentData().toInt())
                   : nullptr;
    pingBtn->setEnabled(ent != nullptr);
    if (ent == nullptr) {
        pingLabel->setText(tr("No config selected."));
    } else if (ent->latency > 0) {
        pingLabel->setText(tr("Last HTTP ping: %1 ms").arg(ent->latency));
    } else if (ent->latency < 0) {
        pingLabel->setText(tr("Last HTTP ping: unavailable (test failed)"));
    } else {
        pingLabel->setText(tr("Not tested yet — press HTTP ping to check this config."));
    }
}

void DialogAppMode::onPingClicked() {
    if (pingCancel != nullptr) {
        // Cancel: result is dropped by MainWindow (not persisted).
        pingCancel->store(true);
        pingCancel = nullptr;
        pingBtn->setText(tr("HTTP ping"));
        pingLabel->setText(tr("HTTP ping cancelled."));
        return;
    }
    auto ent = profileCombo->count() > 0
                   ? NekoRay::profileManager->GetProfile(profileCombo->currentData().toInt())
                   : nullptr;
    if (ent == nullptr) {
        refreshPingLabel();
        return;
    }
    saveSettings();
    pingCancel = QSharedPointer<std::atomic<bool>>(new std::atomic<bool>(false));
    auto cancel = pingCancel;
    pingBtn->setText(tr("Cancel ping"));
    pingLabel->setText(tr("HTTP pinging %1 …").arg(ent->bean->DisplayTypeAndName()));
    QPointer<DialogAppMode> self(this);
    auto name = ent->bean->DisplayTypeAndName();
    mw->httpPingProfile(ent->id, cancel, [self, cancel, name](bool ok, int ms, const QString &error) {
        if (self == nullptr || self->pingCancel != cancel) return; // closed/cancelled
        self->pingCancel = nullptr;
        self->pingBtn->setText(tr("HTTP ping"));
        self->pingLabel->setText(ok ? tr("HTTP ping %1: %2 ms").arg(name).arg(ms)
                                    : tr("HTTP ping %1 failed: %2").arg(name, error));
    });
}
