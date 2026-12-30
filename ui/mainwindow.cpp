#include "./ui_mainwindow.h"
#include "mainwindow.h"

#include "fmt/Preset.hpp"
#include "db/ProfileFilter.hpp"
#include "db/ConfigBuilder.hpp"
#include "sub/GroupUpdater.hpp"
#include "sys/ExternalProcess.hpp"
#include "sys/AutoRun.hpp"
#include "main/ProfileTools.hpp"
#include "main/MsServices.hpp"
#include "main/GamesCompat.hpp"
#include "main/TabMenu.hpp"
#include "main/VpnToggle.hpp"
#include "main/VpnTunDns.hpp"
#include "main/AppLog.hpp"
#include "main/SplitAdapterDns.hpp"

#include "ui/ThemeManager.hpp"
#include "ui/Icon.hpp"
#include "ui/edit/dialog_edit_profile.h"
#include "ui/dialog_basic_settings.h"
#include "ui/dialog_manage_groups.h"
#include "ui/edit/dialog_edit_group.h"
#include "ui/dialog_manage_routes.h"
#include "ui/dialog_vpn_settings.h"
#include "ui/dialog_hotkey.h"
#include "ui/dialog_app_mode.h"

#include "3rdparty/qrcodegen.hpp"
#include "3rdparty/VT100Parser.hpp"
#include "3rdparty/qv2ray/v2/components/proxy/QvProxyConfigurator.hpp"
#include "3rdparty/qv2ray/v2/ui/LogHighlighter.hpp"

#ifndef NKR_NO_ZXING
#include "3rdparty/ZxingQtReader.hpp"
#endif

#ifdef Q_OS_WIN
#include "3rdparty/WinCommander.hpp"
#else
#include <unistd.h>
#endif

#include <QClipboard>
#include <QHBoxLayout>
#include <QLabel>
#include <QVBoxLayout>
#include <QTextBlock>
#include <QScrollBar>
#include <QMutex>
#include <QScreen>
#include <QDesktopServices>
#include <QInputDialog>
#include <QThread>
#include <QTimer>
#include <QMessageBox>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QDateTime>

void UI_InitMainWindow() {
    mainwindow = new MainWindow;
}

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent), ui(new Ui::MainWindow) {
    mainwindow = this;
    // mod22: capture the persisted no-refresh Split option once,
    // at startup, before anything can build a main/sidecar
    // config. Changing the option later requires a restart.
    captureSplitNoRefreshAtStartup();
    MW_dialog_message = [=](const QString &a, const QString &b) {
        runOnUiThread([=] { dialog_message_impl(a, b); });
    };
    MW_dialog_message_sync = [=](const QString &a, const QString &b) {
        dialog_message_impl(a, b);
    };

    // Load Manager
    auto isLoaded = NekoRay::profileManager->Load();
    if (!isLoaded) {
        auto defaultGroup = NekoRay::ProfileManager::NewGroup();
        defaultGroup->name = tr("Default");
        NekoRay::profileManager->AddGroup(defaultGroup);
    }

    // Setup misc UI
    themeManager->ApplyTheme(NekoRay::dataStore->theme);
    ui->setupUi(this);
    // mod22/mod24: the Split line in label_speed is ALWAYS
    // visible next to Proxy/Direct (0.00 B/s while Split is
    // off/failed), refreshed every second even when the main
    // connection is stopped (TrafficLooper then never calls
    // refresh_status).
    auto *splitSpeedTimer = new QTimer(this);
    connect(splitSpeedTimer, &QTimer::timeout, this, [this] {
        refresh_status();
    });
    splitSpeedTimer->start(1000);
    connect(ui->menu_start, &QAction::triggered, this, [=]() { neko_start(); });
    connect(ui->menu_stop, &QAction::triggered, this, [=]() { neko_stop(); });
    connect(ui->tabWidget->tabBar(), &QTabBar::tabMoved, this, [=](int from, int to) {
        // use tabData to track tab & gid
        NekoRay::profileManager->_groups.clear();
        for (int i = 0; i < ui->tabWidget->tabBar()->count(); i++) {
            NekoRay::profileManager->_groups += ui->tabWidget->tabBar()->tabData(i).toInt();
        }
        NekoRay::profileManager->Save();
    });
    // mod7: "+" button immediately after the last group tab (overlay
    // on the tab widget, repositioned on resize/tab changes; clamped
    // to the right edge when tabs overflow so it never scrolls away),
    // and double-click a tab to edit that group.
    addGroupButton = new QToolButton(ui->tabWidget);
    addGroupButton->setObjectName("addGroupTabButton");
    addGroupButton->setText("+");
    addGroupButton->setToolTip(tr("Add group"));
    addGroupButton->setAutoRaise(true);
    addGroupButton->setFocusPolicy(Qt::NoFocus);
    connect(addGroupButton, &QToolButton::clicked, this, [=] { addGroupFromTabBar(); });
    connect(ui->tabWidget->tabBar(), &QTabBar::tabBarDoubleClicked, this,
            [=](int index) { editGroupFromTab(index); });
    // mod9: right-click a group tab for its subscription actions.
    // QTabBar does not change the current tab on right-click, and
    // the menu resolves the group from the clicked tab, so the
    // selected tab is never switched or acted on by mistake.
    ui->tabWidget->tabBar()->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(ui->tabWidget->tabBar(), &QWidget::customContextMenuRequested, this,
            [=](const QPoint &pos) { showTabContextMenu(pos); });
    ui->tabWidget->installEventFilter(this);
    ui->tabWidget->tabBar()->installEventFilter(this);
    QTimer::singleShot(0, this, [this] { positionAddGroupButton(); });
    ui->label_running->installEventFilter(this);
    ui->label_inbound->installEventFilter(this);
    RegisterHotkey(false);
    auto last_size = NekoRay::dataStore->mw_size.split("x");
    if (last_size.length() == 2) {
        auto w = last_size[0].toInt();
        auto h = last_size[1].toInt();
        if (w > 0 && h > 0) {
            resize(w, h);
        }
    }

    // software_name
    if (IS_NEKO_BOX) {
        software_name = "NekoBox";
        software_core_name = "sing-box";
        // replace default values
        if (NekoRay::dataStore->log_level == "warning") NekoRay::dataStore->log_level = "info";
        if (!Preset::SingBox::DomainStrategy.contains(NekoRay::dataStore->domain_strategy)) NekoRay::dataStore->domain_strategy = "";
        if (!Preset::SingBox::DomainStrategy.contains(NekoRay::dataStore->outbound_domain_strategy)) NekoRay::dataStore->outbound_domain_strategy = "";
        //
        if (QDir("dashboard").isEmpty()) {
            QDir().mkdir("dashboard");
            QFile::copy(":/neko/dashboard-notice.html", "dashboard/index.html");
        }
    }

    // top bar (mod6: see fixTopBarButtonSizes + res/neko.css)
    fixTopBarButtonSizes();
    ui->toolButton_program->setMenu(ui->menu_program);
    ui->toolButton_preferences->setMenu(ui->menu_preferences);
    ui->toolButton_server->setMenu(ui->menu_server);
    ui->menubar->setVisible(false);
    connect(ui->toolButton_document, &QToolButton::clicked, this, [=] { QDesktopServices::openUrl(QUrl("https://matsuridayo.github.io/")); });
    connect(ui->toolButton_ads, &QToolButton::clicked, this, [=] { QDesktopServices::openUrl(QUrl("https://matsuricom.github.io/")); });
    // mod8: top "Update app" button checks the user's own GitHub
    // repo (SomeBytee/nekoray-mod) and self-updates; see
    // ui/app_update.cpp. (Previously this called the upstream
    // core updater.)
    ui->toolButton_update->setText(tr("Update app"));
    ui->toolButton_update->setToolTip(
        tr("Check for a new Nekoray version on GitHub and update"));
    connect(ui->toolButton_update, &QToolButton::clicked, this, [=] { CheckUpdate(); });
    // mod20: small "Downgrade version" hyperlink exactly below
    // Update app; opens the all-releases picker.
    ui->label_downgrade->setText(
        QStringLiteral("<a href=\"downgrade\">%1</a>").arg(tr("Downgrade version")));
    ui->label_downgrade->setToolTip(
        tr("Download and install any released version from GitHub"));
    ui->label_downgrade->setOpenExternalLinks(false);
    connect(ui->label_downgrade, &QLabel::linkActivated, this,
            [=](const QString &) { DowngradeVersion(); });
    // mod27: "Update available!" label above Update app (space
    // always reserved, text only when a newer release exists)
    // + silent background check/glow.
    ui->label_update_available->setText(QString());
    startBackgroundUpdateCheck();

    // Setup log UI
    ui->splitter->restoreState(DecodeB64IfValid(NekoRay::dataStore->splitter_state));
    new SyntaxHighlighter(false, qvLogDocument);
    qvLogDocument->setUndoRedoEnabled(false);
    ui->masterLogBrowser->setUndoRedoEnabled(false);
    ui->masterLogBrowser->setDocument(qvLogDocument);
    ui->masterLogBrowser->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    {
        auto font = ui->masterLogBrowser->font();
        font.setPointSize(9);
        ui->masterLogBrowser->setFont(font);
        qvLogDocument->setDefaultFont(font);
    }
    connect(ui->masterLogBrowser->verticalScrollBar(), &QSlider::valueChanged, this, [=](int value) {
        if (ui->masterLogBrowser->verticalScrollBar()->maximum() == value)
            qvLogAutoScoll = true;
        else
            qvLogAutoScoll = false;
    });
    connect(ui->masterLogBrowser, &QTextBrowser::textChanged, this, [=]() {
        if (!qvLogAutoScoll)
            return;
        auto bar = ui->masterLogBrowser->verticalScrollBar();
        bar->setValue(bar->maximum());
    });
    MW_show_log = [=](const QString &log) {
        runOnUiThread([=] { show_log_impl(log); });
    };
    MW_show_log_ext = [=](const QString &tag, const QString &log) {
        runOnUiThread([=] { show_log_impl("[" + tag + "] " + log); });
    };
    MW_show_log_ext_vt100 = [=](const QString &log) {
        runOnUiThread([=] { show_log_impl(cleanVT100String(log)); });
    };

    // table UI
    ui->proxyListTable->callback_save_order = [=] {
        auto group = NekoRay::profileManager->CurrentGroup();
        group->order = ui->proxyListTable->order;
        group->Save();
    };
    ui->proxyListTable->refresh_data = [=](int id) { refresh_proxy_list_impl_refresh_data(id); };
    if (auto button = ui->proxyListTable->findChild<QAbstractButton *>(QString(), Qt::FindDirectChildrenOnly)) {
        // Corner Button
        connect(button, &QAbstractButton::clicked, this, [=] { refresh_proxy_list_impl(-1, {NekoRay::GroupSortMethod::ById}); });
    }
    connect(ui->proxyListTable->horizontalHeader(), &QHeaderView::sectionClicked, this, [=](int logicalIndex) {
        NekoRay::GroupSortAction action;
        // 不正确的descending实现
        if (proxy_last_order == logicalIndex) {
            action.descending = true;
            proxy_last_order = -1;
        } else {
            proxy_last_order = logicalIndex;
        }
        action.save_sort = true;
        // 表头
        if (logicalIndex == 0) {
            action.method = NekoRay::GroupSortMethod::ByType;
        } else if (logicalIndex == 1) {
            action.method = NekoRay::GroupSortMethod::ByAddress;
        } else if (logicalIndex == 2) {
            action.method = NekoRay::GroupSortMethod::ByName;
        } else if (logicalIndex == 3) {
            action.method = NekoRay::GroupSortMethod::ByLatency;
        } else {
            return;
        }
        refresh_proxy_list_impl(-1, action);
    });
    connect(ui->proxyListTable->horizontalHeader(), &QHeaderView::sectionResized, this, [=](int logicalIndex, int oldSize, int newSize) {
        auto group = NekoRay::profileManager->CurrentGroup();
        if (NekoRay::dataStore->refreshing_group || group == nullptr || !group->manually_column_width) return;
        // save manually column width
        group->column_width.clear();
        for (int i = 0; i < ui->proxyListTable->horizontalHeader()->count(); i++) {
            group->column_width.push_back(ui->proxyListTable->horizontalHeader()->sectionSize(i));
        }
        group->column_width[logicalIndex] = newSize;
        group->Save();
    });
    ui->tableWidget_conn->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    ui->tableWidget_conn->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    ui->tableWidget_conn->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);

    // search box
    ui->search->setVisible(false);
    connect(shortcut_ctrl_f, &QShortcut::activated, this, [=] {
        ui->search->setVisible(true);
        ui->search->setFocus();
    });
    connect(shortcut_esc, &QShortcut::activated, this, [=] {
        if (ui->search->isVisible()) {
            ui->search->setText("");
            ui->search->textChanged("");
            ui->search->setVisible(false);
        }
        if (select_mode) {
            emit profile_selected(-1);
            select_mode = false;
            refresh_status();
        }
    });
    connect(ui->search, &QLineEdit::textChanged, this, [=](const QString &text) {
        if (text.isEmpty()) {
            for (int i = 0; i < ui->proxyListTable->rowCount(); i++) {
                ui->proxyListTable->setRowHidden(i, false);
            }
        } else {
            QList<QTableWidgetItem *> findItem = ui->proxyListTable->findItems(text, Qt::MatchContains);
            for (int i = 0; i < ui->proxyListTable->rowCount(); i++) {
                ui->proxyListTable->setRowHidden(i, true);
            }
            for (auto item: findItem) {
                if (item != nullptr) ui->proxyListTable->setRowHidden(item->row(), false);
            }
            // mod5: flag names keep real name in UserRole+1 (item text empty)
            for (int i = 0; i < ui->proxyListTable->rowCount(); i++) {
                auto *item = ui->proxyListTable->item(i, 2);
                if (item != nullptr &&
                    item->data(Qt::UserRole + 1).toString().contains(text, Qt::CaseInsensitive)) {
                    ui->proxyListTable->setRowHidden(i, false);
                }
            }
        }
    });

    // refresh
    this->refresh_groups();

    // Setup Tray
    tray = new QSystemTrayIcon(this); // 初始化托盘对象tray
    tray->setIcon(Icon::GetTrayIcon(Icon::NONE));
    tray->setContextMenu(ui->menu_program); // 创建托盘菜单
    tray->show();                           // 让托盘图标显示在系统托盘上
    connect(tray, &QSystemTrayIcon::activated, this, [=](QSystemTrayIcon::ActivationReason reason) {
        switch (reason) {
            case QSystemTrayIcon::Trigger:
                if (this->isVisible()) {
                    hide();
                } else {
                    ACTIVE_THIS_WINDOW
                }
                break;
            default:
                break;
        }
    });

    // Misc menu
    connect(ui->menu_open_config_folder, &QAction::triggered, this, [=] { QDesktopServices::openUrl(QUrl::fromLocalFile(QDir::currentPath())); });
    ui->menu_program_preference->addActions(ui->menu_preferences->actions());
    connect(ui->menu_add_from_clipboard2, &QAction::triggered, ui->menu_add_from_clipboard, &QAction::trigger);
    connect(ui->actionRestart_Program, &QAction::triggered, this, [=] { MW_dialog_message("", "RestartProgram"); });
    // mod15: Program menu "Install update from ZIP..." (also in tray menu)
    connect(ui->menu_install_update_zip, &QAction::triggered, this, [=] { installUpdateFromZip(); });
    // mod44: Program menu "Open program folder" (exe folder in
    // Explorer), right after Install update from ZIP.
    {
        auto *openProgramFolder = new QAction(tr("Open program folder"), this);
        connect(openProgramFolder, &QAction::triggered, this, [=] {
            QDesktopServices::openUrl(
                QUrl::fromLocalFile(QCoreApplication::applicationDirPath()));
        });
        const auto programActions = ui->menu_program->actions();
        const int zipIndex = programActions.indexOf(ui->menu_install_update_zip);
        if (zipIndex >= 0 && zipIndex + 1 < programActions.size())
            ui->menu_program->insertAction(programActions[zipIndex + 1],
                                           openProgramFolder);
        else
            ui->menu_program->addAction(openProgramFolder);
        // mod55: logs folder + diagnostics ZIP (redacted).
        auto *openLogs = new QAction(tr("Open logs folder"), this);
        openLogs->setToolTip(tr("Continuous redacted logs in the logs folder beside Nekoray"));
        connect(openLogs, &QAction::triggered, this, [=] { openLogsFolder(); });
        auto *exportDiag = new QAction(tr("Export diagnostics ZIP"), this);
        exportDiag->setToolTip(tr("ZIP with recent redacted logs + settings/Split snapshots, written in the program folder"));
        connect(exportDiag, &QAction::triggered, this, [=] { exportDiagnosticsZip(); });
        ui->menu_program->insertAction(openProgramFolder, openLogs);
        ui->menu_program->insertAction(openProgramFolder, exportDiag);
    }
    connect(ui->actionShow_window, &QAction::triggered, this, [=] { tray->activated(QSystemTrayIcon::ActivationReason::Trigger); });
    //
    connect(ui->menu_program, &QMenu::aboutToShow, this, [=]() {
        ui->actionRemember_last_proxy->setChecked(NekoRay::dataStore->remember_enable);
        ui->actionStart_with_system->setChecked(AutoRun_IsEnabled());
        ui->actionAllow_LAN->setChecked(QStringList{"::", "0.0.0.0"}.contains(NekoRay::dataStore->inbound_address));
        // active server
        for (const auto &old: ui->menuActive_Server->actions()) {
            ui->menuActive_Server->removeAction(old);
            old->deleteLater();
        }
        int active_server_item_count = 0;
        for (const auto &pf: NekoRay::profileManager->CurrentGroup()->ProfilesWithOrder()) {
            auto a = new QAction(pf->bean->DisplayTypeAndName());
            a->setProperty("id", pf->id);
            a->setCheckable(true);
            if (NekoRay::dataStore->started_id == pf->id) a->setChecked(true);
            ui->menuActive_Server->addAction(a);
            if (++active_server_item_count == 50) break;
        }
        // active routing
        for (const auto &old: ui->menuActive_Routing->actions()) {
            ui->menuActive_Routing->removeAction(old);
            old->deleteLater();
        }
        for (const auto &name: NekoRay::Routing::List()) {
            auto a = new QAction(name);
            a->setCheckable(true);
            a->setChecked(name == NekoRay::dataStore->active_routing);
            ui->menuActive_Routing->addAction(a);
        }
    });
    connect(ui->menuActive_Server, &QMenu::triggered, this, [=](QAction *a) {
        bool ok;
        auto id = a->property("id").toInt(&ok);
        if (!ok) return;
        if (NekoRay::dataStore->started_id == id) {
            neko_stop();
        } else {
            neko_start(id);
        }
    });
    connect(ui->menuActive_Routing, &QMenu::triggered, this, [=](QAction *a) {
        auto fn = a->text();
        if (!fn.isEmpty()) {
            NekoRay::Routing r;
            r.load_control_must = true;
            r.fn = ROUTES_PREFIX + fn;
            if (r.Load()) {
                if (QMessageBox::question(GetMessageBoxParent(), software_name, tr("Load routing and apply: %1").arg(fn) + "\n" + r.DisplayRouting()) == QMessageBox::Yes) {
                    NekoRay::Routing::SetToActive(fn);
                    if (NekoRay::dataStore->started_id >= 0) {
                        neko_start(NekoRay::dataStore->started_id);
                    } else {
                        refresh_status();
                    }
                }
            }
        }
    });
    connect(ui->actionRemember_last_proxy, &QAction::triggered, this, [=](bool checked) {
        NekoRay::dataStore->remember_enable = checked;
        NekoRay::dataStore->Save();
    });
    connect(ui->actionStart_with_system, &QAction::triggered, this, [=](bool checked) {
        AutoRun_SetEnabled(checked);
    });
    connect(ui->actionAllow_LAN, &QAction::triggered, this, [=](bool checked) {
        NekoRay::dataStore->inbound_address = checked ? "::" : "127.0.0.1";
        MW_dialog_message("", "UpdateDataStore");
    });
    //
    connect(ui->checkBox_VPN, &QCheckBox::clicked, this, [=](bool checked) { neko_set_spmode_vpn(checked); });
    connect(ui->checkBox_SystemProxy, &QCheckBox::clicked, this, [=](bool checked) { neko_set_spmode_system_proxy(checked); });
    // mod4: update current subscription group button, next to VPN/System Proxy
    updateSubButton = new QPushButton(tr("Update subscription"), this);
    updateSubButton->setToolTip(tr("Update the current group's subscription"));
    ui->horizontalLayout_2->insertWidget(ui->horizontalLayout_2->count() - 2, updateSubButton);
    connect(updateSubButton, &QPushButton::clicked, this, [=] { on_menu_update_subscription_triggered(); });
    // mod10: Split connection (App Mode, renamed mod13) next to
    // Update subscription /
    // VPN mode / System Proxy.
    // mod14: button + "?" in a row, status text centered below them,
    // wrapped in one container occupying the button's old top-bar slot.
    appModeContainer = new QWidget(this);
    auto *appModeLayout = new QVBoxLayout(appModeContainer);
    appModeLayout->setContentsMargins(0, 0, 0, 0);
    appModeLayout->setSpacing(2);
    auto *appModeRow = new QHBoxLayout;
    appModeRow->setContentsMargins(0, 0, 0, 0);
    appModeRow->setSpacing(2);
    appModeButton = new QPushButton(tr("Split connection"), appModeContainer);
    connect(appModeButton, &QPushButton::clicked, this, [=] { openAppModeDialog(); });
    // mod13: "?" help right beside Split connection.
    appModeHelpButton = new QPushButton(QStringLiteral("?"), appModeContainer);
    appModeHelpButton->setToolTip(tr("What is Split connection?"));
    appModeHelpButton->setAccessibleName(tr("What is Split connection?"));
    appModeHelpButton->setMaximumWidth(
        appModeHelpButton->fontMetrics().horizontalAdvance(QStringLiteral("?")) + 36);
    appModeHelpButton->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Preferred);
    connect(appModeHelpButton, &QPushButton::clicked, this,
            [=] { ShowSplitConnectionHelp(this); });
    // Stretches keep the row centered when the status text below is
    // wider than the buttons.
    appModeRow->addStretch(1);
    appModeRow->addWidget(appModeButton);
    appModeRow->addWidget(appModeHelpButton);
    appModeRow->addStretch(1);
    appModeLayout->addLayout(appModeRow);
    appModeStatusLabel = new QLabel(appModeContainer);
    appModeStatusLabel->setAlignment(Qt::AlignCenter);
    appModeStatusLabel->setWordWrap(false);
    appModeStatusLabel->setSizePolicy(QSizePolicy::Minimum, QSizePolicy::Fixed);
    appModeLayout->addWidget(appModeStatusLabel);
    ui->horizontalLayout_2->insertWidget(ui->horizontalLayout_2->count() - 2, appModeContainer);
    refreshAppModeButton();
    // mod5: Microsoft Store & services sub-option, directly below
    // System Proxy; visible only while System Proxy is checked,
    // checked by default, uncheckable. Applying needs admin (UAC):
    // WinHTTP proxy + UWP loopback exemption (see MsServices).
    checkBox_MsServices = new QCheckBox(tr("Microsoft Store && services"), this);
    checkBox_MsServices->setToolTip(tr("Route Microsoft Store, Windows Update and other Microsoft "
                                       "services through Nekoray too. They ignore the normal system "
                                       "proxy, so this sets the machine WinHTTP proxy and a Store "
                                       "loopback exemption (administrator approval needed when "
                                       "toggling). Restored when unchecked, when System Proxy is "
                                       "turned off, and on exit."));
    checkBox_MsServices->setChecked(NekoRay::dataStore->ms_services_proxy);
    checkBox_MsServices->setVisible(NekoRay::dataStore->spmode_system_proxy);
    ui->verticalLayout_4->addWidget(checkBox_MsServices);
    connect(checkBox_MsServices, &QCheckBox::clicked, this, [=](bool checked) {
        NekoRay::dataStore->ms_services_proxy = checked;
        NekoRay::dataStore->Save();
        if (NekoRay::dataStore->spmode_system_proxy) {
            auto http_port = IS_NEKO_BOX ? NekoRay::dataStore->inbound_socks_port
                                         : NekoRay::dataStore->inbound_http_port;
            QString err;
            // mod31: Microsoft and Games compatibility both own the
            // WinHTTP bypass list, so toggling Microsoft while Games
            // is applied restores Games first and re-applies it
            // after; snapshots stay exact and neither clobbers the
            // other. Turning Microsoft on carries the Riot entries
            // in its own elevated script (one UAC prompt total).
            if (checked) {
                if (NekoRay::dataStore->games_applied) {
                    NekoRay::games::Restore(&err);
                }
                NekoRay::ms::Apply(http_port, &err,
                                   NekoRay::dataStore->games_compat_proxy
                                       ? NekoRay::games::RiotBypassEntries()
                                       : QStringList{});
                if (NekoRay::dataStore->games_compat_proxy) {
                    NekoRay::games::Apply(http_port, &err);
                }
            } else {
                if (NekoRay::dataStore->games_applied) {
                    // Microsoft restore below rewrites WinHTTP whole.
                    NekoRay::games::Restore(&err, NekoRay::dataStore->ms_applied);
                }
                NekoRay::ms::Restore(&err);
                if (NekoRay::dataStore->games_compat_proxy) {
                    NekoRay::games::Apply(http_port, &err);
                }
            }
        }
        // Microsoft domain rules are in the generated config; restart
        // the running profile so toggling takes effect immediately.
        if (NekoRay::dataStore->started_id >= 0) neko_start(NekoRay::dataStore->started_id);
        refresh_status();
    });
    // mod31: Games compatibility (Riot/Valorant) sub-option, directly
    // below Microsoft Store & services; visible only while System
    // Proxy is checked, checked by default, uncheckable. Merges Riot
    // bypass entries into WinINET ProxyOverride + WinHTTP bypass so
    // VALORANT does not fail with VAL 59 at startup (see
    // GamesCompat). Restored when unchecked, when System Proxy is
    // turned off, and on exit.
    checkBox_GamesCompat = new QCheckBox(tr("Games compatibility (Riot/Valorant)"), this);
    checkBox_GamesCompat->setToolTip(tr("Keep Riot Client / VALORANT platform hosts direct "
                                        "while System Proxy is on, so the game does not fail "
                                        "at startup (VAL 59). Adds Riot bypass entries to the "
                                        "Windows proxy exceptions and the WinHTTP bypass list, "
                                        "and routes Riot domains/processes direct in the core "
                                        "for every config type (Hysteria2/WireGuard included), "
                                        "keeping your existing entries; restored exactly when "
                                        "unchecked, when System Proxy is turned off, and on "
                                        "exit. If Riot Client / VALORANT is already running, "
                                        "restart it so it picks up the bypass."));
    checkBox_GamesCompat->setChecked(NekoRay::dataStore->games_compat_proxy);
    checkBox_GamesCompat->setVisible(NekoRay::dataStore->spmode_system_proxy);
    ui->verticalLayout_4->addWidget(checkBox_GamesCompat);
    connect(checkBox_GamesCompat, &QCheckBox::clicked, this, [=](bool checked) {
        NekoRay::dataStore->games_compat_proxy = checked;
        NekoRay::dataStore->Save();
        if (NekoRay::dataStore->spmode_system_proxy) {
            auto http_port = IS_NEKO_BOX ? NekoRay::dataStore->inbound_socks_port
                                         : NekoRay::dataStore->inbound_http_port;
            QString err;
            if (checked) {
                NekoRay::games::Apply(http_port, &err);
            } else {
                NekoRay::games::Restore(&err);
            }
        }
        // mod35: Riot direct rules are in the generated config;
        // restart the running profile so toggling takes effect.
        if (NekoRay::dataStore->started_id >= 0) neko_start(NekoRay::dataStore->started_id);
        refresh_status();
    });
    fixTopBarButtonSizes(); // mod6: now updateSubButton/MS checkbox exist
    // mod4: per-profile actions in Current Select (right-click) menu
    {
        auto *actDown = new QAction(tr("Speed test: download"), this);
        auto *actUp = new QAction(tr("Speed test: upload"), this);
        auto *actBoth = new QAction(tr("Speed test: download + upload"), this);
        auto *actDupIp = new QAction(tr("Duplicate with IP address"), this);
        ui->menuCurrent_Select->addSeparator();
        ui->menuCurrent_Select->addAction(actDown);
        ui->menuCurrent_Select->addAction(actUp);
        ui->menuCurrent_Select->addAction(actBoth);
        ui->menuCurrent_Select->addAction(actDupIp);
        connect(actDown, &QAction::triggered, this, [=] { speedtest_profile_bandwidth(true, false); });
        connect(actUp, &QAction::triggered, this, [=] { speedtest_profile_bandwidth(false, true); });
        connect(actBoth, &QAction::triggered, this, [=] { speedtest_profile_bandwidth(true, true); });
        connect(actDupIp, &QAction::triggered, this, [=] { on_menu_duplicate_with_ip_triggered(); });
    }
    connect(ui->menu_spmode, &QMenu::aboutToShow, this, [=]() {
        ui->menu_spmode_disabled->setChecked(!(NekoRay::dataStore->spmode_system_proxy || NekoRay::dataStore->spmode_vpn));
        ui->menu_spmode_system_proxy->setChecked(NekoRay::dataStore->spmode_system_proxy);
        ui->menu_spmode_vpn->setChecked(NekoRay::dataStore->spmode_vpn);
    });
    connect(ui->menu_spmode_system_proxy, &QAction::triggered, this, [=](bool checked) { neko_set_spmode_system_proxy(checked); });
    connect(ui->menu_spmode_vpn, &QAction::triggered, this, [=](bool checked) { neko_set_spmode_vpn(checked); });
    connect(ui->menu_spmode_disabled, &QAction::triggered, this, [=]() {
        neko_set_spmode_system_proxy(false);
        neko_set_spmode_vpn(false);
    });
    connect(ui->menu_qr, &QAction::triggered, this, [=]() { display_qr_link(false); });
    connect(ui->menu_tcp_ping, &QAction::triggered, this, [=]() { speedtest_current_group(0); });
    connect(ui->menu_url_test, &QAction::triggered, this, [=]() { speedtest_current_group(1); });
    connect(ui->menu_full_test, &QAction::triggered, this, [=]() { speedtest_current_group(2); });
    //
    auto set_selected_or_group = [=](int mode) {
        // 0=group 1=select 2=unknown(menu is hide)
        ui->menu_server->setProperty("selected_or_group", mode);
    };
    auto move_tests_to_menu = [=](bool menuCurrent_Select) {
        return [=] {
            if (menuCurrent_Select) {
                ui->menuCurrent_Select->insertAction(ui->actionfake_4, ui->menu_tcp_ping);
                ui->menuCurrent_Select->insertAction(ui->actionfake_4, ui->menu_url_test);
                ui->menuCurrent_Select->insertAction(ui->actionfake_4, ui->menu_full_test);
                ui->menuCurrent_Select->insertAction(ui->actionfake_4, ui->menu_clear_test_result);
                ui->menuCurrent_Select->insertAction(ui->actionfake_4, ui->menu_resolve_domain);
            } else {
                ui->menuCurrent_Group->insertAction(ui->actionfake_5, ui->menu_tcp_ping);
                ui->menuCurrent_Group->insertAction(ui->actionfake_5, ui->menu_url_test);
                ui->menuCurrent_Group->insertAction(ui->actionfake_5, ui->menu_full_test);
                ui->menuCurrent_Group->insertAction(ui->actionfake_5, ui->menu_clear_test_result);
                ui->menuCurrent_Group->insertAction(ui->actionfake_5, ui->menu_resolve_domain);
            }
            ui->menu_full_test->setVisible(!IS_NEKO_BOX);
            set_selected_or_group(menuCurrent_Select ? 1 : 0);
        };
    };
    connect(ui->menuCurrent_Select, &QMenu::aboutToShow, this, move_tests_to_menu(true));
    connect(ui->menuCurrent_Group, &QMenu::aboutToShow, this, move_tests_to_menu(false));
    connect(ui->menu_server, &QMenu::aboutToHide, this, [=] {
        setTimeout([=] { set_selected_or_group(2); }, this, 200);
    });
    set_selected_or_group(2);
    //
    connect(ui->menu_share_item, &QMenu::aboutToShow, this, [=] {
        QString name;
        auto selected = get_now_selected();
        if (!selected.isEmpty()) {
            auto ent = selected.first();
            name = ent->bean->DisplayCoreType();
        }
        ui->menu_export_config->setVisible(name == software_core_name);
        ui->menu_export_config->setText(tr("Export %1 config").arg(name));
    });
    refresh_status();

    // Prepare core
    NekoRay::dataStore->core_token = GetRandomString(32);
    NekoRay::dataStore->core_port = MkPort();
    if (NekoRay::dataStore->core_port <= 0) NekoRay::dataStore->core_port = 19810;

    auto core_path = QApplication::applicationDirPath() + "/";
    core_path += IS_NEKO_BOX ? "nekobox_core" : "nekoray_core";

    QStringList args;
    args.push_back(IS_NEKO_BOX ? "nekobox" : "nekoray");
    args.push_back("-port");
    args.push_back(Int2String(NekoRay::dataStore->core_port));
    if (NekoRay::dataStore->flag_debug) args.push_back("-debug");

    // Start core
    core_process = new NekoRay::sys::CoreProcess(core_path, args);
    core_process->Start();

    setup_grpc();

    // mod22 no-refresh: allocate the fixed private port, arm
    // the permanent chain and start the always-on private
    // instance (direct config) BEFORE the remembered profile/
    // VPN restore below, so the first main/sidecar build
    // already chains to a live port. No-op in default mode.
    startPermanentSplitPrivate();

    // mod55: crash recovery for adapter DNS (previous run
    // left adapters pointing at the local Split DNS
    // listener), then start snapshots. Split never
    // auto-starts, so an applied snapshot at startup is
    // always leftover state to restore exactly.
    NekoRay::splitdns::RecoverOnStartup();
    logSettingsSnapshot("program start");
    logSplitSnapshot("program start");
    if (NekoRay::applog::PreviousUnclean())
        show_log_impl(tr("[logs] Previous session did not exit cleanly; "
                         "see logs/app-*.log in the program folder."));

    // mod5 crash recovery: a previous run left WinHTTP/loopback
    // applied but system proxy will not be restored this run.
    // mod31: same for the Games compatibility bypass merge, restored
    // first (its WinHTTP snapshot sits on top of the Microsoft one;
    // when the Microsoft restore below rewrites WinHTTP whole, the
    // Games WinHTTP part is subsumed by it).
    {
        bool willRestoreProxy = NekoRay::dataStore->remember_enable &&
                                NekoRay::dataStore->remember_spmode.contains("system_proxy");
        bool msWillRestore = NekoRay::dataStore->ms_applied &&
                             !(willRestoreProxy && NekoRay::dataStore->ms_services_proxy);
        if (NekoRay::dataStore->games_applied &&
            !(willRestoreProxy && NekoRay::dataStore->games_compat_proxy)) {
            QString err;
            NekoRay::games::Restore(&err, msWillRestore);
        }
        if (msWillRestore) {
            QString err;
            NekoRay::ms::Restore(&err);
        }
        // mod36: previous run left TUN adapter DNS applied and
        // VPN will not be restored this run.
        if (!(NekoRay::dataStore->remember_enable &&
              NekoRay::dataStore->remember_spmode.contains("vpn"))) {
            NekoRay::vpntundns::RecoverOnStartup();
        }
    }

    // Start last
    if (NekoRay::dataStore->remember_enable) {
        if (NekoRay::dataStore->remember_spmode.contains("system_proxy")) {
            neko_set_spmode_system_proxy(true, false);
        }
        if (NekoRay::dataStore->remember_spmode.contains("vpn")) {
            neko_set_spmode_vpn(true, false);
        }
        if (NekoRay::dataStore->remember_id >= 0) {
            runOnUiThread([=] { neko_start(NekoRay::dataStore->remember_id); });
        }
    }

    connect(qApp, &QGuiApplication::commitDataRequest, this, &MainWindow::on_commitDataRequest);

    if (!NekoRay::dataStore->flag_tray) show();
}

void MainWindow::closeEvent(QCloseEvent *event) {
    if (tray->isVisible()) {
        hide();          // 隐藏窗口
        event->ignore(); // 忽略事件
    }
}

MainWindow::~MainWindow() {
    delete ui;
}

// Group tab manage

inline int tabIndex2GroupId(int index) {
    if (NekoRay::profileManager->_groups.length() <= index) return -1;
    return NekoRay::profileManager->_groups[index];
}

inline int groupId2TabIndex(int gid) {
    for (int key = 0; key < NekoRay::profileManager->_groups.count(); key++) {
        if (NekoRay::profileManager->_groups[key] == gid) return key;
    }
    return 0;
}

void MainWindow::on_tabWidget_currentChanged(int index) {
    if (NekoRay::dataStore->refreshing_group_list) {
        refreshUpdateSubButton();
        return;
    }
    if (tabIndex2GroupId(index) == NekoRay::dataStore->current_group) {
        refreshUpdateSubButton();
        return;
    }
    show_group(tabIndex2GroupId(index));
    refreshUpdateSubButton();
}

void MainWindow::show_group(int gid) {
    if (NekoRay::dataStore->refreshing_group) return;
    NekoRay::dataStore->refreshing_group = true;

    auto group = NekoRay::profileManager->GetGroup(gid);
    if (group == nullptr) {
        MessageBoxWarning(tr("Error"), QString("No such group: %1").arg(gid));
        NekoRay::dataStore->refreshing_group = false;
        return;
    }

    if (NekoRay::dataStore->current_group != gid) {
        NekoRay::dataStore->current_group = gid;
        NekoRay::dataStore->Save();
    }
    ui->tabWidget->widget(groupId2TabIndex(gid))->layout()->addWidget(ui->proxyListTable);

    // 列宽是否可调
    if (group->manually_column_width) {
        for (int i = 0; i <= 4; i++) {
            ui->proxyListTable->horizontalHeader()->setSectionResizeMode(i, QHeaderView::Interactive);
            auto size = group->column_width.value(i);
            if (size <= 0) size = ui->proxyListTable->horizontalHeader()->defaultSectionSize();
            ui->proxyListTable->horizontalHeader()->resizeSection(i, size);
        }
    } else {
        ui->proxyListTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
        ui->proxyListTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
        ui->proxyListTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
        ui->proxyListTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
        ui->proxyListTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    }

    // show proxies
    NekoRay::GroupSortAction gsa;
    gsa.scroll_to_started = true;
    refresh_proxy_list_impl(-1, gsa);

    NekoRay::dataStore->refreshing_group = false;
    refreshUpdateSubButton();
}

// callback

void MainWindow::dialog_message_impl(const QString &sender, const QString &info) {
    // info
    if (info.contains("UpdateIcon")) {
        icon_status = -1;
        refresh_status();
    }
    if (info.contains("UpdateDataStore")) {
        auto changed = NekoRay::dataStore->Save();
        if (info.contains("RouteChanged")) changed = true;
        refresh_proxy_list();
        if (info.contains("VPNChanged") && NekoRay::dataStore->spmode_vpn) {
            MessageBoxWarning(tr("VPN settings changed"), tr("Restart VPN to take effect."));
        } else if (changed && NekoRay::dataStore->started_id >= 0 &&
                   QMessageBox::question(GetMessageBoxParent(), tr("Confirmation"), tr("Settings changed, restart proxy?")) == QMessageBox::StandardButton::Yes) {
            neko_start(NekoRay::dataStore->started_id);
        }
        refresh_status();
    }
    if (info.contains("NeedRestart")) {
        auto n = QMessageBox::warning(GetMessageBoxParent(), tr("Settings changed"), tr("Restart nekoray to take effect."), QMessageBox::Yes | QMessageBox::No);
        if (n == QMessageBox::Yes) {
            this->exit_reason = 2;
            on_menu_exit_triggered();
        }
    }
    //
    if (info == "RestartProgram") {
        this->exit_reason = 2;
        on_menu_exit_triggered();
    } else if (info == "Raise") {
        ACTIVE_THIS_WINDOW
    } else if (info == "ClearConnectionList") {
        refresh_connection_list({});
    }
    // sender
    if (sender == Dialog_DialogEditProfile) {
        auto msg = info.split(",");
        if (msg.contains("accept")) {
            refresh_proxy_list();
            if (msg.contains("restart")) {
                if (QMessageBox::question(GetMessageBoxParent(), tr("Confirmation"), tr("Settings changed, restart proxy?")) == QMessageBox::StandardButton::Yes) {
                    neko_start(NekoRay::dataStore->started_id);
                }
            }
        }
    } else if (sender == Dialog_DialogManageGroups) {
        if (info.startsWith("refresh")) {
            this->refresh_groups();
        }
    } else if (sender == "SubUpdater") {
        // mod5: full-replace subscription update stops/restarts the
        // running profile around the delete+re-add.
        if (info == "stop-running") {
            neko_stop();
            return;
        }
        if (info.startsWith("start-profile,")) {
            neko_start(info.split(",")[1].toInt());
            refresh_proxy_list();
            return;
        }
        // 订阅完毕
        refresh_proxy_list();
        if (!info.contains("dingyue")) {
            show_log_impl(tr("Imported %1 profile(s)").arg(NekoRay::dataStore->imported_count));
        }
    } else if (sender == "ExternalProcess") {
        if (info == "Crashed") {
            neko_stop();
        } else if (info.startsWith("CoreRestarted")) {
            neko_start(info.split(",")[1].toInt());
        }
    }
}

// top bar & tray menu

inline bool dialog_is_using = false;

#define USE_DIALOG(a)            \
    if (dialog_is_using) return; \
    dialog_is_using = true;      \
    auto dialog = new a(this);   \
    dialog->exec();              \
    dialog->deleteLater();       \
    dialog_is_using = false;

void MainWindow::on_menu_basic_settings_triggered() {
    USE_DIALOG(DialogBasicSettings)
}

void MainWindow::on_menu_manage_groups_triggered() {
    USE_DIALOG(DialogManageGroups)
}

void MainWindow::on_menu_routing_settings_triggered() {
    USE_DIALOG(DialogManageRoutes)
}

void MainWindow::on_menu_vpn_settings_triggered() {
    USE_DIALOG(DialogVPNSettings)
}

void MainWindow::on_menu_hotkey_settings_triggered() {
    USE_DIALOG(DialogHotkey)
}

void MainWindow::on_commitDataRequest() {
    qDebug() << "Start of data save";
    // mod15: logoff/shutdown — signal Split connection to stop
    // (bounded; no-op when already stopped via on_menu_exit).
    stopAppModeSync(true, 8000);
    // mod5: logoff/shutdown must not leave WinHTTP pointing at us.
    // (Normal exit also lands here after on_menu_exit; Restore is a
    // no-op when nothing is applied.)
    // mod31: Games bypass first; its WinHTTP part is subsumed when
    // the Microsoft restore below rewrites WinHTTP whole.
    if (NekoRay::dataStore->games_applied) {
        QString err;
        NekoRay::games::Restore(&err, NekoRay::dataStore->ms_applied);
    }
    if (NekoRay::dataStore->ms_applied) {
        QString err;
        NekoRay::ms::Restore(&err);
    }
    //
    if (!isMaximized()) {
        auto olds = NekoRay::dataStore->mw_size;
        auto news = QString("%1x%2").arg(size().width()).arg(size().height());
        if (olds != news) {
            NekoRay::dataStore->mw_size = news;
        }
    }
    //
    NekoRay::dataStore->splitter_state = ui->splitter->saveState().toBase64();
    //
    auto last_id = NekoRay::dataStore->started_id;
    neko_stop();
    if (NekoRay::dataStore->remember_enable && last_id >= 0) {
        NekoRay::dataStore->remember_id = last_id;
    }
    //
    NekoRay::dataStore->Save();
    qDebug() << "End of data save";
}

void MainWindow::on_menu_exit_triggered() {
    // mod10/mod15: clean App Mode shutdown on any exit path.
    // Bounded synchronous stop (worker teardown, no event pumping)
    // so the engine/private cores are down before we quit; the
    // self-update paths also exit through here.
    stopAppModeSync();
    // mod5: neko_set_spmode_system_proxy(false) also restores the
    // Microsoft WinHTTP/loopback state; call Restore directly too in
    // case system proxy was already off but state was left applied.
    // mod31: Games bypass first, same reasoning; WinHTTP part
    // subsumed when Microsoft state is applied (its restore follows).
    {
        QString err;
        NekoRay::games::Restore(&err, NekoRay::dataStore->ms_applied);
        NekoRay::ms::Restore(&err);
    }
    neko_set_spmode_system_proxy(false, false);
    neko_set_spmode_vpn(false, false, false); // exiting: do not restart profile
    if (NekoRay::dataStore->spmode_vpn) return;
    RegisterHotkey(true);
    //
    on_commitDataRequest();
    //
    NekoRay::dataStore->core_prepare_exit = true;
    hide();
    stop_core_daemon();
    // mod55: clean-exit marker BEFORE releasing RunGuard /
    // spawning a restarted instance, so the new session
    // cannot race the marker.
    NekoRay::applog::Event("[event] program exit (clean)");
    NekoRay::applog::Shutdown();
    //
    MF_release_runguard();
    if (exit_reason == 1) {
        QDir::setCurrent(QApplication::applicationDirPath());
        QProcess::startDetached("./updater", QStringList{});
    } else if (exit_reason == 2 || exit_reason == 3) {
        QDir::setCurrent(QApplication::applicationDirPath());

        auto arguments = NekoRay::dataStore->argv;
        if (arguments.length() > 0) arguments.removeFirst();
        auto isLauncher = qEnvironmentVariable("NKR_FROM_LAUNCHER") == "1";
        if (isLauncher) arguments.prepend("--");
        auto program = isLauncher ? "./launcher" : QApplication::applicationFilePath();

        if (exit_reason == 3) { // restart as admin
#ifdef Q_OS_WIN
            WinCommander::runProcessElevated(program, arguments, "", WinCommander::SW_NORMAL, false);
#else
            arguments << "-flag_linux_run_core_as_admin";
            QProcess::startDetached(program, arguments);
#endif
        } else {
            QProcess::startDetached(program, arguments);
        }
    }
    tray->hide();
    QCoreApplication::quit();
}

#define neko_set_spmode_FAILED \
    refresh_status();          \
    return;

void MainWindow::neko_set_spmode_system_proxy(bool enable, bool save) {
    NekoRay::applog::Event(QString("[event] System Proxy %1 requested (was %2)")
                               .arg(enable ? "START" : "STOP",
                                    NekoRay::dataStore->spmode_system_proxy ? "on" : "off"));
    if (enable != NekoRay::dataStore->spmode_system_proxy) {
        if (enable) {
#if defined(Q_OS_WIN) || defined(Q_OS_MACOS)
            if (!IS_NEKO_BOX && !IsValidPort(NekoRay::dataStore->inbound_http_port)) {
                auto btn = QMessageBox::warning(this, software_name,
                                                tr("Http inbound is not enabled, can't set system proxy."),
                                                "OK", tr("Settings"), "", 0, 0);
                if (btn == 1) {
                    on_menu_basic_settings_triggered();
                }
                return;
            }
#endif
            auto socks_port = NekoRay::dataStore->inbound_socks_port;
            auto http_port = NekoRay::dataStore->inbound_http_port;
            if (IS_NEKO_BOX) http_port = socks_port;
            SetSystemProxy(http_port, socks_port);
            // mod5: Microsoft Store/services sub-option (checked by
            // default). mod31: when Games compatibility is also on,
            // its Riot bypass entries ride in the Microsoft elevated
            // script so WinHTTP needs only one UAC prompt.
            if (NekoRay::dataStore->ms_services_proxy) {
                QString err;
                NekoRay::ms::Apply(http_port, &err,
                                   NekoRay::dataStore->games_compat_proxy
                                       ? NekoRay::games::RiotBypassEntries()
                                       : QStringList{});
            }
            // mod31: Games compatibility (Riot/Valorant) sub-option
            // (checked by default): WinINET ProxyOverride merge, plus
            // WinHTTP bypass merge when Microsoft did not already
            // carry the entries.
            if (NekoRay::dataStore->games_compat_proxy) {
                QString err;
                NekoRay::games::Apply(http_port, &err);
            }
        } else {
            // mod31: restore Games bypass first (its WinHTTP snapshot
            // sits on top of the Microsoft one; subsumed when the
            // Microsoft restore rewrites WinHTTP whole), then
            // mod5: restore WinHTTP/loopback before clearing WinINET
            QString err;
            NekoRay::games::Restore(&err, NekoRay::dataStore->ms_applied);
            NekoRay::ms::Restore(&err);
            ClearSystemProxy();
        }
    }

    if (save) {
        NekoRay::dataStore->remember_spmode.removeAll("system_proxy");
        if (enable && NekoRay::dataStore->remember_enable) {
            NekoRay::dataStore->remember_spmode.append("system_proxy");
        }
        NekoRay::dataStore->Save();
    }

    NekoRay::dataStore->spmode_system_proxy = enable;
    NekoRay::applog::Event(QString("[event] System Proxy now %1")
                               .arg(enable ? "ON" : "OFF"));
    refresh_status();
}

void MainWindow::neko_set_spmode_vpn(bool enable, bool save, bool restartProfileAllowed) {
    // mod21: toggling VPN Mode while a profile is running
    // restarts that profile automatically in the new mode.
    // External-core profiles (Hysteria2/WG/AWG/DNSTT/
    // Slipstream/OpenVPN/SSH/Xray/...) used to be refused
    // here ("Current server is incompatible with VPN...")
    // because they were started direct (NeedExternal stat 2).
    // Rebuilding their config with spmode_vpn set switches
    // them to the loopback mapping inbound (stat 1), and the
    // TUN sidecar config bypasses external-core processes
    // for the cases that stay direct (Hysteria2 port hopping,
    // DNSTT DoH/DoT) -- see main/VpnToggle.hpp for the plan
    // and rollback order. System Proxy and Split connection
    // state are untouched: ports do not change, and the
    // rebuilt main config / sidecar config carry the Split
    // chain rules again.
    const bool wasEnabled = NekoRay::dataStore->spmode_vpn;
    NekoRay::applog::Event(QString("[event] VPN %1 requested (was %2)")
                               .arg(enable ? "START" : "STOP",
                                    wasEnabled ? "on" : "off"));
    const int runningId = NekoRay::dataStore->started_id;
    const bool profileRunning = restartProfileAllowed && runningId >= 0 && !running.isNull();
    const auto plan = NekoRay::vpntoggle::MakePlan(enable, wasEnabled, profileRunning,
                                                   IS_NEKO_BOX_INTERNAL_TUN);
    if (plan.noop) {
        refresh_status();
        return;
    }

    if (enable && IS_NEKO_BOX_INTERNAL_TUN) {
        bool requestPermission = false;
#ifdef Q_OS_WIN
        if (!Windows_IsInAdmin()) {
            requestPermission = true;
        }
#else
        requestPermission = !NekoRay::isAdmin();
#endif
        if (requestPermission) {
            auto n = QMessageBox::warning(GetMessageBoxParent(), software_name, tr("Please run NekoBox as admin"), QMessageBox::Yes | QMessageBox::No);
            if (n == QMessageBox::Yes) {
                this->exit_reason = 3;
                on_menu_exit_triggered();
            }
            neko_set_spmode_FAILED
        }
    }

    bool profileRestarted = false;
    auto restartProfile = [&]() -> bool {
        if (!profileRunning) return true;
        show_log_impl(tr("[VPN] Restarting current profile for VPN mode %1...")
                          .arg(enable ? tr("on") : tr("off")));
        // neko_start builds the new config before stopping the
        // old profile, so a build failure keeps it running.
        profileRestarted = neko_start(runningId) &&
                           NekoRay::dataStore->started_id == runningId;
        return profileRestarted;
    };
    auto rollback = [&](const QList<NekoRay::vpntoggle::Step> &steps, const QString &why) {
        show_log_impl(tr("[VPN] %1 Rolling back to VPN mode %2.")
                          .arg(why, wasEnabled ? tr("on") : tr("off")));
        for (auto step: steps) {
            using Step = NekoRay::vpntoggle::Step;
            if (step == Step::RollbackFlag) {
                NekoRay::dataStore->spmode_vpn = wasEnabled;
            } else if (step == Step::RollbackSidecar) {
                if (wasEnabled) StartVPNProcess();
            } else if (step == Step::RollbackRestart) {
                // Restart in the old mode only if the toggle
                // actually replaced/stopped the profile. A
                // build failure leaves the old profile running
                // with the old config: nothing to undo.
                if (profileRunning &&
                    (profileRestarted ||
                     NekoRay::dataStore->started_id != runningId)) {
                    neko_start(runningId);
                }
            }
        }
        if (wasEnabled) NekoRay::vpntundns::ApplyAsync();
        refresh_status();
    };

    // mod36: restore TUN adapter DNS while the adapter still
    // exists (before the sidecar/internal TUN goes away).
    if (!enable && wasEnabled) NekoRay::vpntundns::Restore();

    using Step = NekoRay::vpntoggle::Step;
    for (auto step: plan.steps) {
        if (step == Step::SetVpnFlag) {
            NekoRay::dataStore->spmode_vpn = enable;
        } else if (step == Step::RestartProfile) {
            if (!restartProfile()) {
                rollback(plan.onRestartFail,
                         tr("Profile restart for VPN mode failed."));
                return;
            }
        } else if (step == Step::StartSidecar) {
            if (!StartVPNProcess()) {
                rollback(plan.onSidecarFail,
                         tr("VPN (TUN) process failed to start."));
                return;
            }
        } else if (step == Step::StopSidecar) {
            if (!StopVPNProcess()) {
                // Nothing changed yet; keep VPN on.
                show_log_impl(tr("[VPN] VPN (TUN) process could not be stopped; VPN mode stays on."));
                NekoRay::vpntundns::ApplyAsync(); // mod36: DNS was restored above
                refresh_status();
                return;
            }
        } else if (step == Step::SaveRemember) {
            if (save) {
                NekoRay::dataStore->remember_spmode.removeAll("vpn");
                if (enable && NekoRay::dataStore->remember_enable) {
                    NekoRay::dataStore->remember_spmode.append("vpn");
                }
                NekoRay::dataStore->Save();
            }
        }
    }

    NekoRay::applog::Event(QString("[event] VPN now %1")
                               .arg(enable ? "ON" : "OFF"));
    show_log_impl(enable ? tr("[VPN] VPN mode on.") : tr("[VPN] VPN mode off."));
    // mod36: TUN adapter gets 8.8.8.8/8.8.4.4 DNS (async poll
    // for the adapter; decline only warns, VPN keeps running).
    if (enable) NekoRay::vpntundns::ApplyAsync();
    refresh_status();
}

// mod6: the Update subscription button must always reflect the
// group of the CURRENTLY SELECTED TAB. Previously its state was
// only recomputed inside refresh_status(), which tab switching
// never calls (and the traffic-loop path returns early), so after
// switching to a subscription group it stayed greyed out.
void MainWindow::refreshUpdateSubButton() {
    if (updateSubButton == nullptr) return;
    int gid = NekoRay::dataStore->current_group;
    if (ui->tabWidget != nullptr && ui->tabWidget->currentIndex() >= 0) {
        auto tabGid = ui->tabWidget->tabBar()->tabData(ui->tabWidget->currentIndex());
        if (tabGid.isValid()) gid = tabGid.toInt();
    }
    auto group = NekoRay::profileManager->GetGroup(gid);
    bool hasSub = group != nullptr && !group->url.trimmed().isEmpty();
    updateSubButton->setEnabled(hasSub);
    updateSubButton->setToolTip(hasSub ? tr("Update subscription of group \"%1\"").arg(group->name)
                                       : tr("Current group has no subscription URL"));
}

void MainWindow::refresh_status(const QString &traffic_update) {
    // mod22/mod24: label_speed always shows Proxy / Direct /
    // Split lines. Split rates come fresh from the stats
    // snapshot (zero while Split is off/failed — the line never
    // disappears); the cache stays raw Proxy/Direct only, so
    // the Split line never accumulates or goes stale.
    auto compose_speed_label = [this] {
        QString text = traffic_update_cache;
        if (text.isEmpty()) {
            text = tr("Proxy: %1\nDirect: %2")
                       .arg(ReadableSize(0) + "↑ " + ReadableSize(0) + "↓",
                            ReadableSize(0) + "↑ " + ReadableSize(0) + "↓");
        }
        const auto snap = splitStatsSnapshot();
        const QString splitLine =
            tr("Split: %1↑ %2↓")
                .arg(ReadableSize(static_cast<qint64>(snap.running ? snap.upRate : 0)) + "/s",
                     ReadableSize(static_cast<qint64>(snap.running ? snap.downRate : 0)) + "/s");
        ui->label_speed->setText(text + "\n" + splitLine);
    };
    // From TrafficLooper
    if (!traffic_update.isEmpty()) {
        traffic_update_cache = traffic_update;
        if (traffic_update == "STOP") {
            traffic_update_cache = "";
        } else {
            compose_speed_label();
            return;
        }
    }
    compose_speed_label();

    // From UI
    if (last_test_time.addSecs(2) < QTime::currentTime()) {
        auto txt = running == nullptr ? tr("Not Running")
                                      : tr("Running: %1").arg(running->bean->DisplayName().left(50));
        ui->label_running->setText(txt);
    }
    //
    auto display_http = tr("None");
    if (IsValidPort(NekoRay::dataStore->inbound_http_port)) {
        display_http = DisplayAddress(NekoRay::dataStore->inbound_address, NekoRay::dataStore->inbound_http_port);
    }
    auto display_socks = DisplayAddress(NekoRay::dataStore->inbound_address, NekoRay::dataStore->inbound_socks_port);
    auto inbound_txt = QString("Socks: %1\nHTTP: %2").arg(display_socks, display_http);
    if (IS_NEKO_BOX) inbound_txt = QString("Mixed: %1\nHTTP: %2").arg(display_socks, display_http);
    ui->label_inbound->setText(inbound_txt);
    refreshUpdateSubButton();
    //
    ui->checkBox_VPN->setChecked(NekoRay::dataStore->spmode_vpn);
    ui->checkBox_SystemProxy->setChecked(NekoRay::dataStore->spmode_system_proxy);
    if (checkBox_MsServices != nullptr) {
        checkBox_MsServices->setChecked(NekoRay::dataStore->ms_services_proxy);
        checkBox_MsServices->setVisible(NekoRay::dataStore->spmode_system_proxy);
    }
    if (checkBox_GamesCompat != nullptr) {
        checkBox_GamesCompat->setChecked(NekoRay::dataStore->games_compat_proxy);
        checkBox_GamesCompat->setVisible(NekoRay::dataStore->spmode_system_proxy);
    }
    if (select_mode) ui->label_running->setText("[" + tr("Select") + "]");

    auto make_title = [=](bool isTray) {
        QStringList tt;
        if (!isTray && NekoRay::isAdmin()) tt << "[Admin]";
        if (select_mode) tt << "[" + tr("Select") + "]";
        if (!title_error.isEmpty()) tt << "[" + title_error + "]";
        if (NekoRay::dataStore->spmode_vpn) tt << "[VPN]";
        if (NekoRay::dataStore->spmode_system_proxy) tt << "[" + tr("System Proxy") + "]";
        tt << software_name;
        if (!isTray) tt << "(" + QString(NKR_VERSION) + ")";
        if (!NekoRay::dataStore->active_routing.isEmpty() && NekoRay::dataStore->active_routing != "Default") {
            tt << "[" + NekoRay::dataStore->active_routing + "]";
        }
        if (!running.isNull()) tt << running->bean->DisplayTypeAndName();
        return tt.join(isTray ? "\n" : " ");
    };

    auto icon_status_new = Icon::NONE;

    if (!running.isNull()) {
        if (NekoRay::dataStore->spmode_vpn) {
            icon_status_new = Icon::VPN;
        } else if (NekoRay::dataStore->spmode_system_proxy) {
            icon_status_new = Icon::SYSTEM_PROXY;
        } else {
            icon_status_new = Icon::RUNNING;
        }
    }

    // refresh title & window icon
    setWindowTitle(make_title(false));
    if (icon_status_new != icon_status) QApplication::setWindowIcon(Icon::GetTrayIcon(Icon::NONE));

    // refresh tray
    if (tray != nullptr) {
        tray->setToolTip(make_title(true));
        if (icon_status_new != icon_status) tray->setIcon(Icon::GetTrayIcon(icon_status_new));
    }

    icon_status = icon_status_new;
}

// table显示

// refresh_groups -> show_group -> refresh_proxy_list
void MainWindow::refresh_groups() {
    NekoRay::dataStore->refreshing_group_list = true;

    // refresh group?
    for (int i = ui->tabWidget->count() - 1; i > 0; i--) {
        ui->tabWidget->removeTab(i);
    }

    int index = 0;
    for (const auto &gid: NekoRay::profileManager->_groups) {
        auto group = NekoRay::profileManager->GetGroup(gid);
        // mod4: flag emoji in group name -> tab icon (stored name unchanged)
        QString tabText = group->name;
        QIcon tabIcon;
        if (NekoRay::tools::ContainsFlagEmoji(tabText)) {
            for (int i = 0; i + 3 < tabText.length(); i++) {
                if (tabText[i].unicode() == 0xD83C && tabText[i + 2].unicode() == 0xD83C) {
                    auto code = QString(QChar('a' + tabText[i + 1].unicode() - 0xDDE6)) +
                                QString(QChar('a' + tabText[i + 3].unicode() - 0xDDE6));
                    if (QFile::exists(":/flags/" + code + ".png")) {
                        tabIcon = QIcon(":/flags/" + code + ".png");
                        tabText.remove(i, 4);
                        tabText = tabText.trimmed();
                    }
                    break;
                }
            }
        }
        if (index == 0) {
            ui->tabWidget->setTabText(0, tabText);
            ui->tabWidget->setTabIcon(0, tabIcon);
        } else {
            auto widget2 = new QWidget();
            auto layout2 = new QVBoxLayout();
            layout2->setContentsMargins(QMargins());
            layout2->setSpacing(0);
            widget2->setLayout(layout2);
            ui->tabWidget->addTab(widget2, tabIcon, tabText);
        }
        ui->tabWidget->tabBar()->setTabData(index, gid);
        index++;
    }

    // show after group changed
    if (NekoRay::profileManager->CurrentGroup() == nullptr) {
        NekoRay::dataStore->current_group = -1;
        ui->tabWidget->setCurrentIndex(groupId2TabIndex(0));
        show_group(NekoRay::profileManager->_groups.count() > 0 ? NekoRay::profileManager->_groups.first() : 0);
    } else {
        ui->tabWidget->setCurrentIndex(groupId2TabIndex(NekoRay::dataStore->current_group));
        show_group(NekoRay::dataStore->current_group);
    }

    NekoRay::dataStore->refreshing_group_list = false;
    refreshUpdateSubButton();
    positionAddGroupButton();
}

void MainWindow::refresh_proxy_list(const int &id) {
    refresh_proxy_list_impl(id, {});
}

void MainWindow::refresh_proxy_list_impl(const int &id, NekoRay::GroupSortAction groupSortAction) {
    // id < 0 重绘
    if (id < 0) {
        // 清空数据
        ui->proxyListTable->row2Id.clear();
        ui->proxyListTable->setRowCount(0);
        // 添加行
        int row = -1;
        for (const auto &profile: NekoRay::profileManager->profiles) {
            if (NekoRay::dataStore->current_group != profile->gid) continue;
            row++;
            ui->proxyListTable->insertRow(row);
            ui->proxyListTable->row2Id += profile->id;
        }
    }

    // 显示排序
    if (id < 0) {
        switch (groupSortAction.method) {
            case NekoRay::GroupSortMethod::Raw: {
                auto group = NekoRay::profileManager->CurrentGroup();
                if (group == nullptr) return;
                ui->proxyListTable->order = group->order;
                break;
            }
            case NekoRay::GroupSortMethod::ById: {
                // Clear Order
                ui->proxyListTable->order.clear();
                ui->proxyListTable->callback_save_order();
                break;
            }
            case NekoRay::GroupSortMethod::ByAddress:
            case NekoRay::GroupSortMethod::ByName:
            case NekoRay::GroupSortMethod::ByLatency:
            case NekoRay::GroupSortMethod::ByType: {
                std::sort(ui->proxyListTable->order.begin(), ui->proxyListTable->order.end(),
                          [=](int a, int b) {
                              QString ms_a;
                              QString ms_b;
                              if (groupSortAction.method == NekoRay::GroupSortMethod::ByType) {
                                  ms_a = NekoRay::profileManager->GetProfile(a)->bean->DisplayType();
                                  ms_b = NekoRay::profileManager->GetProfile(b)->bean->DisplayType();
                              } else if (groupSortAction.method == NekoRay::GroupSortMethod::ByName) {
                                  ms_a = NekoRay::profileManager->GetProfile(a)->bean->name;
                                  ms_b = NekoRay::profileManager->GetProfile(b)->bean->name;
                              } else if (groupSortAction.method == NekoRay::GroupSortMethod::ByAddress) {
                                  ms_a = NekoRay::profileManager->GetProfile(a)->bean->DisplayAddress();
                                  ms_b = NekoRay::profileManager->GetProfile(b)->bean->DisplayAddress();
                              } else if (groupSortAction.method == NekoRay::GroupSortMethod::ByLatency) {
                                  ms_a = NekoRay::profileManager->GetProfile(a)->full_test_report;
                                  ms_b = NekoRay::profileManager->GetProfile(b)->full_test_report;
                              }
                              auto get_latency_for_sort = [](int id) {
                                  auto i = NekoRay::profileManager->GetProfile(id)->latency;
                                  if (i == 0) i = 100000;
                                  if (i < 0) i = 99999;
                                  return i;
                              };
                              if (groupSortAction.descending) {
                                  if (groupSortAction.method == NekoRay::GroupSortMethod::ByLatency) {
                                      if (ms_a.isEmpty() && ms_b.isEmpty()) {
                                          // compare latency if full_test_report is empty
                                          return get_latency_for_sort(a) > get_latency_for_sort(b);
                                      }
                                  }
                                  return ms_a > ms_b;
                              } else {
                                  if (groupSortAction.method == NekoRay::GroupSortMethod::ByLatency) {
                                      auto int_a = NekoRay::profileManager->GetProfile(a)->latency;
                                      auto int_b = NekoRay::profileManager->GetProfile(b)->latency;
                                      if (ms_a.isEmpty() && ms_b.isEmpty()) {
                                          // compare latency if full_test_report is empty
                                          return get_latency_for_sort(a) < get_latency_for_sort(b);
                                      }
                                  }
                                  return ms_a < ms_b;
                              }
                          });
                break;
            }
        }
        ui->proxyListTable->update_order(groupSortAction.save_sort);
    }

    // refresh data
    refresh_proxy_list_impl_refresh_data(id);
}

void MainWindow::refresh_proxy_list_impl_refresh_data(const int &id) {
    // 绘制或更新item(s)
    for (int row = 0; row < ui->proxyListTable->rowCount(); row++) {
        auto profileId = ui->proxyListTable->row2Id[row];
        if (id >= 0 && profileId != id) continue; // refresh ONE item
        auto profile = NekoRay::profileManager->GetProfile(profileId);
        if (profile == nullptr) continue;

        auto f0 = std::make_unique<QTableWidgetItem>();
        f0->setData(114514, profileId);

        // Check state
        auto check = f0->clone();
        check->setText(profileId == NekoRay::dataStore->started_id ? "✓" : Int2String(row + 1));
        ui->proxyListTable->setVerticalHeaderItem(row, check);

        // C0: Type
        auto f = f0->clone();
        f->setText(profile->bean->DisplayType());
        ui->proxyListTable->setItem(row, 0, f);

        // C1: Address+Port
        f = f0->clone();
        f->setText(profile->bean->DisplayAddress());
        ui->proxyListTable->setItem(row, 1, f);

        // C2: Name (mod4: flag emoji rendered as images; mod5 fix: the
        // item's own text must NOT also be painted under the transparent
        // rich-text label or the name double-renders. Keep the real name
        // in UserRole+1 for search + tooltip; sort/share use bean->name.)
        f = f0->clone();
        if (NekoRay::tools::ContainsFlagEmoji(profile->bean->name)) {
            f->setText(QString());
            f->setData(Qt::UserRole + 1, profile->bean->name);
            f->setToolTip(profile->bean->name);
            ui->proxyListTable->setItem(row, 2, f);
            auto *label = new QLabel(NekoRay::tools::FlagRichText(profile->bean->name));
            label->setTextFormat(Qt::RichText);
            label->setAlignment(Qt::AlignVCenter | Qt::AlignLeft);
            label->setAttribute(Qt::WA_TransparentForMouseEvents);
            label->setStyleSheet("background: transparent; padding-left: 2px;");
            ui->proxyListTable->setCellWidget(row, 2, label);
        } else {
            f->setText(profile->bean->name);
            ui->proxyListTable->setItem(row, 2, f);
            ui->proxyListTable->setCellWidget(row, 2, nullptr);
        }

        // C3: Test Result (HTTP latency + speed; mod5: real ping reverted)
        f = f0->clone();
        {
            auto color = profile->DisplayLatencyColor();
            if (color.isValid()) f->setForeground(color);
            auto txt = profile->DisplayTestResult();
            if (!profile->full_test_report.isEmpty()) {
                txt = txt.isEmpty() ? profile->full_test_report
                                    : profile->full_test_report + " · " + txt;
            }
            f->setText(txt);
            if (profile->speed_test_time > 0) {
                f->setToolTip(tr("Speed test: %1").arg(
                    QDateTime::fromSecsSinceEpoch(profile->speed_test_time).toString("yyyy-MM-dd HH:mm")));
            }
        }
        ui->proxyListTable->setItem(row, 3, f);

        // C4: Traffic
        f = f0->clone();
        f->setText(profile->traffic_data->DisplayTraffic());
        ui->proxyListTable->setItem(row, 4, f);
    }
}

// table菜单相关

void MainWindow::on_proxyListTable_itemDoubleClicked(QTableWidgetItem *item) {
    auto id = item->data(114514).toInt();
    if (select_mode) {
        emit profile_selected(id);
        select_mode = false;
        refresh_status();
        return;
    }
    auto dialog = new DialogEditProfile("", id, this);
    connect(dialog, &QDialog::finished, dialog, &QDialog::deleteLater);
}

void MainWindow::on_menu_add_from_input_triggered() {
    auto dialog = new DialogEditProfile("socks", NekoRay::dataStore->current_group, this);
    connect(dialog, &QDialog::finished, dialog, &QDialog::deleteLater);
}

void MainWindow::on_menu_add_from_clipboard_triggered() {
    auto clipboard = QApplication::clipboard()->text();
    NekoRay::sub::groupUpdater->AsyncUpdate(clipboard);
}

void MainWindow::on_menu_add_from_file_triggered() {
    auto files = QFileDialog::getOpenFileNames(
        this, tr("Add profile(s) from file"), "",
        tr("Profile files (*.conf *.ovpn *.json *.yaml *.yml *.txt);;All files (*)"));
    if (files.isEmpty()) return;
    int total = 0;
    for (const auto &fn: files) {
        QFile f(fn);
        if (!f.open(QIODevice::ReadOnly)) {
            show_log_impl(tr("Cannot read file: %1").arg(fn));
            continue;
        }
        auto text = QString::fromUtf8(f.readAll());
        NekoRay::sub::RawUpdater updater;
        updater.gid_add_to = -1; // current group
        updater.import_name_hint = QFileInfo(fn).completeBaseName();
        updater.import_base_dir = QFileInfo(fn).absolutePath();
        updater.update(text);
        total += updater.update_counter;
        if (updater.update_counter == 0) {
            show_log_impl(tr("No profile found in file: %1").arg(fn));
        }
    }
    NekoRay::dataStore->imported_count = total;
    refresh_proxy_list();
    show_log_impl(tr("Imported %1 profile(s)").arg(total));
}

void MainWindow::on_menu_clone_triggered() {
    auto ents = get_now_selected();
    if (ents.isEmpty()) return;

    auto btn = QMessageBox::question(this, tr("Clone"), tr("Clone %1 item(s)").arg(ents.count()));
    if (btn != QMessageBox::Yes) return;

    QStringList sls;
    for (const auto &ent: ents) {
        sls << ent->bean->ToNekorayShareLink(ent->type);
    }

    NekoRay::sub::groupUpdater->AsyncUpdate(sls.join("\n"));
}

void MainWindow::on_menu_move_triggered() {
    auto ents = get_now_selected();
    if (ents.isEmpty()) return;

    auto items = QStringList{};
    for (auto &&group: NekoRay::profileManager->groups) {
        items += Int2String(group->id) + " " + group->name;
    }

    bool ok;
    auto a = QInputDialog::getItem(nullptr,
                                   tr("Move"),
                                   tr("Move %1 item(s)").arg(ents.count()),
                                   items, 0, false, &ok);
    if (!ok) return;
    auto gid = SubStrBefore(a, " ").toInt();
    for (const auto &ent: ents) {
        NekoRay::profileManager->MoveProfile(ent, gid);
    }
    refresh_proxy_list();
}

void MainWindow::on_menu_delete_triggered() {
    auto ents = get_now_selected();
    if (ents.count() == 0) return;
    if (QMessageBox::question(this, tr("Confirmation"), QString(tr("Remove %1 item(s) ?")).arg(ents.count())) ==
        QMessageBox::StandardButton::Yes) {
        for (const auto &ent: ents) {
            NekoRay::profileManager->DeleteProfile(ent->id);
        }
        refresh_proxy_list();
    }
}

void MainWindow::on_menu_reset_traffic_triggered() {
    auto ents = get_now_selected();
    if (ents.count() == 0) return;
    if (QMessageBox::question(this, tr("Confirmation"), QString(tr("Reset traffic of %1 item(s) ?")).arg(ents.count())) == QMessageBox::StandardButton::Yes) {
        for (const auto &ent: ents) {
            ent->traffic_data->Reset();
            ent->Save();
            refresh_proxy_list(ent->id);
        }
    }
}

void MainWindow::on_menu_profile_debug_info_triggered() {
    auto ents = get_now_selected();
    if (ents.count() != 1) return;
    auto btn = QMessageBox::information(this, software_name, ents.first()->ToJsonBytes(), "OK", "Edit", "Reload", 0, 0);
    if (btn == 1) {
        QDesktopServices::openUrl(QUrl::fromLocalFile(QFileInfo(QString("profiles/%1.json").arg(ents.first()->id)).absoluteFilePath()));
    } else if (btn == 2) {
        NekoRay::dataStore->Load();
        NekoRay::profileManager->Load();
        refresh_proxy_list();
    }
}

void MainWindow::on_menu_copy_links_triggered() {
    if (ui->masterLogBrowser->hasFocus()) {
        ui->masterLogBrowser->copy();
        return;
    }
    auto ents = get_now_selected();
    QStringList links;
    for (const auto &ent: ents) {
        links += ent->bean->ToShareLink();
    }
    if (links.length() == 0) return;
    QApplication::clipboard()->setText(links.join("\n"));
    show_log_impl(tr("Copied %1 item(s)").arg(links.length()));
}

void MainWindow::on_menu_copy_links_nkr_triggered() {
    auto ents = get_now_selected();
    QStringList links;
    for (const auto &ent: ents) {
        links += ent->bean->ToNekorayShareLink(ent->type);
    }
    if (links.length() == 0) return;
    QApplication::clipboard()->setText(links.join("\n"));
    show_log_impl(tr("Copied %1 item(s)").arg(links.length()));
}

void MainWindow::on_menu_export_config_triggered() {
    auto ents = get_now_selected();
    if (ents.count() != 1) return;
    auto ent = ents.first();
    QString config_core;

    auto result = NekoRay::BuildConfig(ent, false, true);
    config_core = QJsonObject2QString(result->coreConfig, true);
    QApplication::clipboard()->setText(config_core);

    QMessageBox msg(QMessageBox::Information, tr("Config copied"), config_core);
    msg.addButton("Copy core config", QMessageBox::YesRole);
    msg.addButton("Copy test config", QMessageBox::YesRole);
    msg.addButton(QMessageBox::Ok);
    msg.setEscapeButton(QMessageBox::Ok);
    msg.setDefaultButton(QMessageBox::Ok);
    auto ret = msg.exec();
    if (ret == 0) {
        // Exported copy: no runtime Split exclusion baked in.
        result = NekoRay::BuildConfig(ent, false, false, false);
        config_core = QJsonObject2QString(result->coreConfig, true);
        QApplication::clipboard()->setText(config_core);
    } else if (ret == 1) {
        result = NekoRay::BuildConfig(ent, true, false);
        config_core = QJsonObject2QString(result->coreConfig, true);
        QApplication::clipboard()->setText(config_core);
    }
}

void MainWindow::display_qr_link(bool nkrFormat) {
    auto ents = get_now_selected();
    if (ents.count() != 1) return;

    class W : public QDialog {
    public:
        QLabel *l = nullptr;
        QCheckBox *cb = nullptr;
        //
        QPlainTextEdit *l2 = nullptr;
        QImage im;
        //
        QString link;
        QString link_nk;

        void show_qr(const QSize &size) const {
            auto side = size.height() - 20 - l2->size().height() - cb->size().height();
            l->setPixmap(QPixmap::fromImage(im.scaled(side, side, Qt::KeepAspectRatio, Qt::FastTransformation),
                                            Qt::MonoOnly));
            l->resize(side, side);
        }

        void refresh(bool is_nk) {
            auto link_display = is_nk ? link_nk : link;
            l2->setPlainText(link_display);
            constexpr qint32 qr_padding = 2;
            //
            try {
                qrcodegen::QrCode qr = qrcodegen::QrCode::encodeText(link_display.toUtf8().data(), qrcodegen::QrCode::Ecc::MEDIUM);
                qint32 sz = qr.getSize();
                im = QImage(sz + qr_padding * 2, sz + qr_padding * 2, QImage::Format_RGB32);
                QRgb black = qRgb(0, 0, 0);
                QRgb white = qRgb(255, 255, 255);
                im.fill(white);
                for (int y = 0; y < sz; y++)
                    for (int x = 0; x < sz; x++)
                        if (qr.getModule(x, y))
                            im.setPixel(x + qr_padding, y + qr_padding, black);
                show_qr(size());
            } catch (const std::exception &ex) {
                QMessageBox::warning(nullptr, "error", ex.what());
            }
        }

        W(const QString &link_, const QString &link_nk_) {
            link = link_;
            link_nk = link_nk_;
            //
            setLayout(new QVBoxLayout);
            setMinimumSize(256, 256);
            QSizePolicy sizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
            sizePolicy.setHeightForWidth(true);
            setSizePolicy(sizePolicy);
            //
            l = new QLabel();
            l->setMinimumSize(256, 256);
            l->setMargin(6);
            l->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
            l->setScaledContents(true);
            layout()->addWidget(l);
            cb = new QCheckBox;
            cb->setText("Neko Links");
            layout()->addWidget(cb);
            l2 = new QPlainTextEdit();
            l2->setReadOnly(true);
            layout()->addWidget(l2);
            //
            connect(cb, &QCheckBox::toggled, this, &W::refresh);
            refresh(false);
        }

        void resizeEvent(QResizeEvent *resizeEvent) override {
            show_qr(resizeEvent->size());
        }
    };

    auto link = ents.first()->bean->ToShareLink();
    auto link_nk = ents.first()->bean->ToNekorayShareLink(ents.first()->type);
    auto w = new W(link, link_nk);
    w->setWindowTitle(ents.first()->bean->DisplayTypeAndName());
    w->exec();
    w->deleteLater();
}

void MainWindow::on_menu_scan_qr_triggered() {
#ifndef NKR_NO_ZXING
    using namespace ZXingQt;

    hide();
    QThread::sleep(1);

    auto screen = QGuiApplication::primaryScreen();
    auto geom = screen->geometry();
    auto qpx = screen->grabWindow(0, geom.x(), geom.y(), geom.width(), geom.height());

    show();

    auto hints = DecodeHints()
                     .setFormats(BarcodeFormat::QRCode)
                     .setTryRotate(false)
                     .setBinarizer(Binarizer::FixedThreshold);

    auto result = ReadBarcode(qpx.toImage(), hints);
    const auto &text = result.text();
    if (text.isEmpty()) {
        MessageBoxInfo(software_name, tr("QR Code not found"));
    } else {
        show_log_impl("QR Code Result:\n" + text);
        NekoRay::sub::groupUpdater->AsyncUpdate(text);
    }
#endif
}

void MainWindow::on_menu_clear_test_result_triggered() {
    for (const auto &profile: get_selected_or_group()) {
        profile->latency = 0;
        profile->speed_report = "";
        profile->speed_test_time = 0;
        profile->full_test_report = "";
        profile->Save();
    }
    refresh_proxy_list();
}

void MainWindow::on_menu_select_all_triggered() {
    if (ui->masterLogBrowser->hasFocus()) {
        ui->masterLogBrowser->selectAll();
        return;
    }
    ui->proxyListTable->selectAll();
}

void MainWindow::on_menu_delete_repeat_triggered() {
    QList<QSharedPointer<NekoRay::ProxyEntity>> out;
    QList<QSharedPointer<NekoRay::ProxyEntity>> out_del;

    NekoRay::ProfileFilter::Uniq(NekoRay::profileManager->CurrentGroup()->Profiles(), out, true, false);
    NekoRay::ProfileFilter::OnlyInSrc_ByPointer(NekoRay::profileManager->CurrentGroup()->Profiles(), out, out_del);

    int remove_display_count = 0;
    QString remove_display;
    for (const auto &ent: out_del) {
        remove_display += ent->bean->DisplayTypeAndName() + "\n";
        if (++remove_display_count == 20) {
            remove_display += "...";
            break;
        }
    }

    if (out_del.length() > 0 &&
        QMessageBox::question(this, tr("Confirmation"), tr("Remove %1 item(s) ?").arg(out_del.length()) + "\n" + remove_display) == QMessageBox::StandardButton::Yes) {
        for (const auto &ent: out_del) {
            NekoRay::profileManager->DeleteProfile(ent->id);
        }
        refresh_proxy_list();
    }
}

bool mw_sub_updating = false;

void MainWindow::on_menu_update_subscription_triggered() {
    // mod6: update the group of the selected tab, same as the button state.
    int gid0 = NekoRay::dataStore->current_group;
    if (ui->tabWidget->currentIndex() >= 0) {
        auto tabGid = ui->tabWidget->tabBar()->tabData(ui->tabWidget->currentIndex());
        if (tabGid.isValid()) gid0 = tabGid.toInt();
    }
    updateSubscriptionForGroup(gid0);
}

// mod9: shared by the top-bar button (selected tab's group) and the
// tab right-click menu (right-clicked tab's group).
void MainWindow::updateSubscriptionForGroup(int gid0) {
    auto group = NekoRay::profileManager->GetGroup(gid0);
    if (group == nullptr || group->url.trimmed().isEmpty()) {
        show_log_impl(tr("[Subscription] Current group has no subscription URL, nothing to update."));
        return;
    }
    if (mw_sub_updating) {
        show_log_impl(tr("[Subscription] Update already in progress..."));
        return;
    }
    mw_sub_updating = true;
    show_log_impl(tr("[Subscription] Updating group \"%1\" ...").arg(group->name));
    auto gid = group->id;
    NekoRay::sub::groupUpdater->AsyncUpdate(group->url, gid, [=] {
        mw_sub_updating = false;
        MW_show_log(tr("[Subscription] Update finished."));
        runOnUiThread([=] { refresh_status(); });
    });
}

void MainWindow::on_menu_remove_unavailable_triggered() {
    QList<QSharedPointer<NekoRay::ProxyEntity>> out_del;

    for (const auto &profile: NekoRay::profileManager->profiles) {
        if (NekoRay::dataStore->current_group != profile->gid) continue;
        if (profile->latency < 0) out_del += profile;
    }

    int remove_display_count = 0;
    QString remove_display;
    for (const auto &ent: out_del) {
        remove_display += ent->bean->DisplayTypeAndName() + "\n";
        if (++remove_display_count == 20) {
            remove_display += "...";
            break;
        }
    }

    if (out_del.length() > 0 &&
        QMessageBox::question(this, tr("Confirmation"), tr("Remove %1 item(s) ?").arg(out_del.length()) + "\n" + remove_display) == QMessageBox::StandardButton::Yes) {
        for (const auto &ent: out_del) {
            NekoRay::profileManager->DeleteProfile(ent->id);
        }
        refresh_proxy_list();
    }
}

void MainWindow::on_menu_resolve_domain_triggered() {
    auto profiles = get_selected_or_group();
    if (profiles.isEmpty()) return;

    if (QMessageBox::question(this,
                              tr("Confirmation"),
                              tr("Resolving domain to IP, if support.")) != QMessageBox::StandardButton::Yes) {
        return;
    }
    if (mw_sub_updating) return;
    mw_sub_updating = true;
    NekoRay::dataStore->resolve_count = profiles.count();

    // mod4: DoH-first resolution, domain + IPs remembered for swap-back,
    // SNI/host preserved. Works for Hysteria2/SSH/Naive too.
    for (const auto &profile: profiles) {
        auto done = [=] {
            profile->Save();
            if (--NekoRay::dataStore->resolve_count != 0) return;
            refresh_proxy_list();
            mw_sub_updating = false;
        };
        QString reason;
        auto domain = NekoRay::tools::BeanDomain(profile->bean.data());
        if (!NekoRay::tools::BeanAddressSwappable(profile->bean.data(), &reason) || domain.isEmpty()) {
            if (!reason.isEmpty())
                show_log_impl(tr("[Resolve] %1: skipped (%2)").arg(profile->bean->DisplayTypeAndName(), reason));
            done();
            continue;
        }
        NekoRay::tools::ResolveDomainAsync(domain, [=](const QStringList &ips, const QString &source, const QString &error) {
            if (ips.isEmpty()) {
                MW_show_log(tr("[Resolve] %1: %2 failed (%3)").arg(profile->bean->DisplayTypeAndName(), domain, error));
            } else {
                profile->bean->addr_domain = domain;
                profile->bean->addr_ips = ips;
                NekoRay::tools::PreserveDomainForIp(profile->bean.data(), domain);
                NekoRay::tools::ApplyBeanAddress(profile->bean.data(), ips.first(), domain);
                MW_show_log(tr("[Resolve] %1: %2 -> %3 (via %4), domain kept for swap-back in editor")
                                .arg(profile->bean->DisplayTypeAndName(), domain, ips.join(", "), source));
            }
            runOnUiThread(done);
        });
    }
}

// mod4: duplicate profile(s) with server domain replaced by resolved IP.
// Original domain + IP list are stored in the copy, so the editor swap
// button can switch back and forth. SNI/host headers keep the domain.
void MainWindow::on_menu_duplicate_with_ip_triggered() {
    auto ents = get_now_selected_list();
    if (ents.isEmpty()) {
        show_log_impl(tr("[Duplicate IP] Select a profile first."));
        return;
    }
    for (const auto &ent: ents) {
        QString reason;
        auto domain = NekoRay::tools::BeanDomain(ent->bean.data());
        if (!NekoRay::tools::BeanAddressSwappable(ent->bean.data(), &reason)) {
            show_log_impl(tr("[Duplicate IP] %1: skipped (%2)").arg(ent->bean->DisplayTypeAndName(), reason));
            continue;
        }
        if (domain.isEmpty()) {
            show_log_impl(tr("[Duplicate IP] %1: address is already an IP and no domain is stored, nothing to resolve.")
                              .arg(ent->bean->DisplayTypeAndName()));
            continue;
        }
        auto copy = NekoRay::ProfileManager::NewProxyEntity(ent->type);
        copy->bean->FromJson(ent->bean->ToJson());
        copy->bean->name = ent->bean->name + " (IP)";
        auto gid = ent->gid;
        show_log_impl(tr("[Duplicate IP] Resolving %1 ...").arg(domain));
        NekoRay::tools::ResolveDomainAsync(domain, [=](const QStringList &ips, const QString &source, const QString &error) {
            runOnUiThread([=] {
                if (ips.isEmpty()) {
                    show_log_impl(tr("[Duplicate IP] %1: resolution failed (%2), no copy made.").arg(domain, error));
                    return;
                }
                copy->bean->addr_domain = domain;
                copy->bean->addr_ips = ips;
                NekoRay::tools::PreserveDomainForIp(copy->bean.data(), domain);
                NekoRay::tools::ApplyBeanAddress(copy->bean.data(), ips.first(), domain);
                if (NekoRay::profileManager->AddProfile(copy, gid)) {
                    copy->Save();
                    show_log_impl(tr("[Duplicate IP] %1 -> %2 (via %3). Copy created; swap back to domain in its editor.")
                                      .arg(domain, ips.join(", "), source));
                    refresh_proxy_list();
                } else {
                    show_log_impl(tr("[Duplicate IP] Failed to add copy of %1.").arg(domain));
                }
            });
        });
    }
}

void MainWindow::on_proxyListTable_customContextMenuRequested(const QPoint &pos) {
    ui->menu_server->popup(ui->proxyListTable->viewport()->mapToGlobal(pos)); // 弹出菜单
}

QMap<int, QSharedPointer<NekoRay::ProxyEntity>> MainWindow::get_now_selected() {
    auto items = ui->proxyListTable->selectedItems();
    QMap<int, QSharedPointer<NekoRay::ProxyEntity>> map;
    for (auto item: items) {
        auto id = item->data(114514).toInt();
        auto ent = NekoRay::profileManager->GetProfile(id);
        if (ent != nullptr) map[id] = ent;
    }
    return map;
}

QList<QSharedPointer<NekoRay::ProxyEntity>> MainWindow::get_now_selected_list() {
    auto items = ui->proxyListTable->selectedItems();
    QList<QSharedPointer<NekoRay::ProxyEntity>> list;
    for (auto item: items) {
        auto id = item->data(114514).toInt();
        auto ent = NekoRay::profileManager->GetProfile(id);
        if (ent != nullptr && !list.contains(ent)) list += ent;
    }
    return list;
}

QList<QSharedPointer<NekoRay::ProxyEntity>> MainWindow::get_selected_or_group() {
    auto selected_or_group = ui->menu_server->property("selected_or_group").toInt();
    QList<QSharedPointer<NekoRay::ProxyEntity>> profiles;
    if (selected_or_group > 0) {
        profiles = get_now_selected_list();
        if (profiles.isEmpty() && selected_or_group == 2) profiles = NekoRay::profileManager->CurrentGroup()->ProfilesWithOrder();
    } else {
        profiles = NekoRay::profileManager->CurrentGroup()->ProfilesWithOrder();
    }
    return profiles;
}

void MainWindow::keyPressEvent(QKeyEvent *event) {
    switch (event->key()) {
        case Qt::Key_Escape:
            // take over by shortcut_esc
            break;
        case Qt::Key_Enter:
            neko_start();
            break;
        default:
            QMainWindow::keyPressEvent(event);
    }
}

// mod55 continuous logs: allowlist snapshots + diagnostics.
// Profile credentials and subscription URLs are NEVER put
// in a snapshot; only name + protocol. applog redacts again.
namespace {
    QString ProfileNameProtocol(const QSharedPointer<NekoRay::ProxyEntity> &ent,
                                QString *protocolOut = nullptr) {
        if (ent == nullptr || ent->bean == nullptr) {
            if (protocolOut) *protocolOut = QString();
            return QString();
        }
        if (protocolOut) {
            *protocolOut = ent->bean->DisplayType();
            if (protocolOut->isEmpty()) *protocolOut = ent->type;
        }
        return ent->bean->name;
    }
} // namespace

QString MainWindow::splitSnapshotText() const {
    auto *ds = NekoRay::dataStore;
    QString protocol;
    auto ent = NekoRay::profileManager->GetProfile(ds->appmode_profile_id);
    QString name = ProfileNameProtocol(ent, &protocol);
    if (name.isEmpty()) name = ds->appmode_profile_name;
    return NekoRay::applog::SplitSnapshotText(
        ds->appmode_apps, ds->appmode_domain_rules, ds->appmode_domain_groups,
        ds->appmode_row_meta, ds->appmode_catchall_enabled,
        ds->appmode_catchall_mode, name, protocol,
        appModeState == AppModeState::Running, ds->spmode_system_proxy,
        ds->spmode_vpn, ds->appmode_dns_through_split); // mod62
}

QString MainWindow::settingsSnapshotJson() const {
    auto *ds = NekoRay::dataStore;
    QJsonObject o;
    o["version"] = QStringLiteral(NKR_VERSION);
    o["core_type"] = IS_NEKO_BOX ? "sing-box" : "v2ray";
    o["log_level"] = ds->log_level;
    o["language"] = ds->language;
    o["theme"] = ds->theme;
    o["connection_statistics_ui"] = ds->connection_statistics;
    o["traffic_loop_interval_ms"] = ds->traffic_loop_interval;
    o["max_log_line_ui"] = ds->max_log_line;
    QJsonObject inbound;
    inbound["address"] = ds->inbound_address;
    inbound["socks_port"] = ds->inbound_socks_port;
    inbound["http_port"] = ds->inbound_http_port;
    inbound["auth_enabled"] = ds->inbound_auth->NeedAuth(); // never user/pass
    inbound["custom"] = NekoRay::applog::RedactedCustomJson(ds->custom_inbound);
    o["inbound"] = inbound;
    QJsonObject dns;
    dns["remote_dns"] = ds->remote_dns;
    dns["remote_dns_strategy"] = ds->remote_dns_strategy;
    dns["direct_dns"] = ds->direct_dns;
    dns["direct_dns_strategy"] = ds->direct_dns_strategy;
    dns["dns_routing"] = ds->dns_routing;
    dns["fake_dns"] = ds->fake_dns;
    dns["domain_strategy"] = ds->domain_strategy;
    dns["outbound_domain_strategy"] = ds->outbound_domain_strategy;
    dns["sniffing_mode"] = ds->sniffing_mode;
    dns["proxifier_compat"] = ds->proxifier_compat;
    o["dns"] = dns;
    QJsonObject routing;
    routing["active"] = ds->active_routing;
    if (ds->routing != nullptr) {
        routing["def_outbound"] = ds->routing->def_outbound;
        routing["direct_ip"] = ds->routing->direct_ip;
        routing["direct_domain"] = ds->routing->direct_domain;
        routing["proxy_ip"] = ds->routing->proxy_ip;
        routing["proxy_domain"] = ds->routing->proxy_domain;
        routing["block_ip"] = ds->routing->block_ip;
        routing["block_domain"] = ds->routing->block_domain;
        routing["custom"] = NekoRay::applog::RedactedCustomJson(ds->routing->custom);
    }
    routing["custom_route_global"] =
        NekoRay::applog::RedactedCustomJson(ds->custom_route_global);
    routing["app_proxy_process"] = ds->app_proxy_process;
    routing["app_direct_process"] = ds->app_direct_process;
    routing["app_block_process"] = ds->app_block_process;
    o["routing"] = routing;
    QJsonObject modes;
    modes["system_proxy"] = ds->spmode_system_proxy;
    modes["vpn"] = ds->spmode_vpn;
    modes["split_state"] = appModeState == AppModeState::Running   ? "running"
                           : appModeState == AppModeState::Starting ? "starting"
                           : appModeState == AppModeState::Stopping ? "stopping"
                                                                    : "stopped";
    modes["microsoft_services_proxy"] = ds->ms_services_proxy;
    modes["games_compat_proxy"] = ds->games_compat_proxy;
    modes["remember_enable"] = ds->remember_enable;
    modes["remember_spmode"] = QJsonArray::fromStringList(ds->remember_spmode);
    o["modes"] = modes;
    QString startedProtocol;
    auto started = NekoRay::profileManager->GetProfile(ds->started_id);
    QJsonObject startedObj;
    startedObj["name"] = ProfileNameProtocol(started, &startedProtocol);
    startedObj["protocol"] = startedProtocol;
    o["started_profile"] = startedObj;
    QString splitProtocol;
    auto splitEnt = NekoRay::profileManager->GetProfile(ds->appmode_profile_id);
    QJsonObject split;
    split["config_name"] = ProfileNameProtocol(splitEnt, &splitProtocol);
    split["config_protocol"] = splitProtocol;
    split["apps"] = ds->appmode_apps;
    split["domain_rules"] = ds->appmode_domain_rules;
    split["domain_groups"] = ds->appmode_domain_groups;
    split["row_meta"] = ds->appmode_row_meta;
    split["catchall_enabled"] = ds->appmode_catchall_enabled;
    split["catchall_mode"] = ds->appmode_catchall_mode;
    split["include_children"] = ds->appmode_include_children;
    split["dns_through_split"] = ds->appmode_dns_through_split; // mod62
    split["bypass_lan"] = ds->appmode_bypass_lan;
    split["no_main_refresh_saved"] = ds->appmode_no_main_refresh;
    split["no_main_refresh_effective"] = ds->split_no_refresh_effective;
    split["adapter_dns_applied"] = ds->split_adapter_dns_applied;
    split["adapter_dns_snapshot"] =
        NekoRay::applog::RedactedCustomJson(ds->split_adapter_dns_snapshot);
    o["split"] = split;
    QJsonObject vpn;
    vpn["internal_tun"] = ds->vpn_internal_tun;
    vpn["implementation"] = ds->vpn_implementation;
    vpn["mtu"] = ds->vpn_mtu;
    vpn["ipv6"] = ds->vpn_ipv6;
    vpn["strict_route"] = ds->vpn_strict_route;
    vpn["rule_white"] = ds->vpn_rule_white;
    vpn["rule_process"] = ds->vpn_rule_process;
    vpn["rule_cidr"] = ds->vpn_rule_cidr;
    o["vpn"] = vpn;
    QJsonObject misc;
    misc["sub_use_proxy"] = ds->sub_use_proxy; // subscription URL never logged
    misc["sub_clear"] = ds->sub_clear;
    misc["sub_insecure"] = ds->sub_insecure;
    misc["skip_cert"] = ds->skip_cert;
    misc["utls_fingerprint"] = ds->utlsFingerprint;
    misc["check_include_pre"] = ds->check_include_pre;
    misc["start_minimal"] = ds->start_minimal;
    misc["core_box_clash_api_port"] = ds->core_box_clash_api;
    misc["core_box_clash_api_secret"] = QStringLiteral("<redacted>");
    misc["extra_core_map"] =
        NekoRay::applog::RedactedCustomJson(ds->extraCore->core_map);
    o["misc"] = misc;
    return NekoRay::applog::SnapshotJsonString(o);
}

void MainWindow::logSettingsSnapshot(const QString &reason) {
    const QString json = settingsSnapshotJson();
    NekoRay::applog::WriteSnapshotFile("settings-snapshot.json", json);
    NekoRay::applog::Event("[snapshot] settings (" + reason +
                           ", redacted, allowlist only):\n" + json);
}

void MainWindow::logSplitSnapshot(const QString &reason) {
    const QString text = splitSnapshotText();
    NekoRay::applog::WriteSnapshotFile("split-snapshot.txt", text);
    NekoRay::applog::Event("[snapshot] Split rules (" + reason + "):\n" + text);
}

void MainWindow::logDiagnosticsEvent(const QString &message) {
    NekoRay::applog::Event(message);
    show_log_impl(message);
}

void MainWindow::openLogsFolder() {
    const QString dir = NekoRay::applog::LogsDir();
    if (dir.isEmpty()) {
        QMessageBox::warning(this, software_name,
                             tr("Logs folder could not be created in the program folder."));
        return;
    }
    QDesktopServices::openUrl(QUrl::fromLocalFile(dir));
}

void MainWindow::exportDiagnosticsZip() {
    logSettingsSnapshot("diagnostics export");
    logSplitSnapshot("diagnostics export");
    QString error;
    const QString zip = NekoRay::applog::ExportDiagnostics(
        settingsSnapshotJson(), splitSnapshotText(),
        QApplication::applicationDirPath() + "/proxifyre/logs", &error);
    if (zip.isEmpty()) {
        QMessageBox::warning(this, software_name,
                             tr("Diagnostics export failed: %1").arg(error));
        show_log_impl(tr("[logs] Diagnostics export failed: %1").arg(error));
        return;
    }
    show_log_impl(tr("[logs] Diagnostics ZIP written: %1").arg(zip));
    QMessageBox::information(
        this, software_name,
        tr("Diagnostics ZIP written:\n%1\n\nIt contains recent redacted logs "
           "and settings/Split snapshots (no passwords/tokens).")
            .arg(QDir::toNativeSeparators(zip)));
}

// mod55 connection log for the main core. The core list has
// no process field; app/rule is matched from Split domain
// rules only, honestly labelled unknown otherwise.
void MainWindow::logConnectionList(const QJsonArray &arr,
                                   const QString &source) {
    if (arr.isEmpty()) return;
    auto *ds = NekoRay::dataStore;
    auto apps = NekoRay::ParseAppRoutingEntries(ds->appmode_apps);
    apps << NekoRay::AppRoutingEntry{
        NekoRay::SplitCatchAllScope(), ds->appmode_catchall_enabled,
        NekoRay::ParseSplitDomainMode(ds->appmode_catchall_mode)};
    const auto effective = NekoRay::EffectiveSplitDomainRulesForApps(
        ds->appmode_domain_rules, ds->appmode_domain_groups,
        ds->appmode_row_meta, apps);
    if (loggedConnectionKeys.size() > 20000) loggedConnectionKeys.clear();
    for (const auto &value : arr) {
        const auto item = value.toObject();
        const QString tag = item.value("Tag").toString();
        if (ds->ignoreConnTag.contains(tag)) continue;
        const QString key = source + "|" +
                            QString::number(item.value("ID").toVariant().toLongLong()) +
                            "|" +
                            QString::number(item.value("Start").toVariant().toLongLong()) +
                            "|" + tag + "|" + item.value("Dest").toString();
        if (loggedConnectionKeys.contains(key)) continue;
        loggedConnectionKeys.insert(key);
        QString appRule;
        if (tag.startsWith("split-entry-")) {
            bool ok = false;
            const int slot = tag.mid(12).toInt(&ok);
            const auto stats = splitStatsSnapshot();
            if (ok && stats.entries.contains(slot))
                appRule = stats.entries.value(slot).entryText;
        }
        const QString matched = NekoRay::applog::MatchDomainRule(
            effective, item.value("Dest").toString());
        NekoRay::applog::Connection(NekoRay::applog::FormatConnectionLine(
            source, item, appRule, matched));
    }
}

// Log

inline void FastAppendTextDocument(const QString &message, QTextDocument *doc) {
    QTextCursor cursor(doc);
    cursor.movePosition(QTextCursor::End);
    cursor.beginEditBlock();
    cursor.insertBlock();
    cursor.insertText(message);
    cursor.endEditBlock();
}

void MainWindow::show_log_impl(const QString &log) {
    auto lines = SplitLines(log.trimmed());
    if (lines.isEmpty()) return;
    // mod55: every UI log line also goes to logs/app-*.log
    // (continuous flush, secrets redacted in applog). Split
    // core/engine/ext blocks additionally go to core-*.log.
    // log_ignore below only filters the UI, never the file:
    // diagnostics must not lose lines to a display filter.
    NekoRay::applog::Event(lines.join("\n"));
    for (const auto &line : lines) {
        if (line.startsWith("[AppMode core]") ||
            line.startsWith("[ProxiFyre]") ||
            line.startsWith("[AppMode ext]") ||
            line.startsWith("[main core]"))
            NekoRay::applog::Core(line);
    }

    QStringList newLines;
    auto log_ignore = NekoRay::dataStore->log_ignore;
    for (const auto &line: lines) {
        bool showThisLine = true;
        for (const auto &str: log_ignore) {
            if (line.contains(str)) {
                showThisLine = false;
                break;
            }
        }
        if (showThisLine) newLines << line;
    }
    if (newLines.isEmpty()) return;

    FastAppendTextDocument(newLines.join("\n"), qvLogDocument);
    // qvLogDocument->setPlainText(qvLogDocument->toPlainText() + log);
    // From https://gist.github.com/jemyzhang/7130092
    auto block = qvLogDocument->begin();

    while (block.isValid()) {
        if (qvLogDocument->blockCount() > NekoRay::dataStore->max_log_line) {
            QTextCursor cursor(block);
            block = block.next();
            cursor.select(QTextCursor::BlockUnderCursor);
            cursor.movePosition(QTextCursor::NextCharacter, QTextCursor::KeepAnchor);
            cursor.removeSelectedText();
            continue;
        }
        break;
    }
}

#define ADD_TO_CURRENT_ROUTE(a, b)                                                                   \
    NekoRay::dataStore->routing->a = (SplitLines(NekoRay::dataStore->routing->a) << (b)).join("\n"); \
    NekoRay::dataStore->routing->Save();

void MainWindow::on_masterLogBrowser_customContextMenuRequested(const QPoint &pos) {
    QMenu *menu = ui->masterLogBrowser->createStandardContextMenu();

    auto sep = new QAction;
    sep->setSeparator(true);
    menu->addAction(sep);

    auto action_add_ignore = new QAction;
    action_add_ignore->setText(tr("Set ignore keyword"));
    connect(action_add_ignore, &QAction::triggered, this, [=] {
        auto list = NekoRay::dataStore->log_ignore;
        auto newStr = ui->masterLogBrowser->textCursor().selectedText().trimmed();
        if (!newStr.isEmpty()) list << newStr;
        bool ok;
        newStr = QInputDialog::getMultiLineText(GetMessageBoxParent(), tr("Set ignore keyword"), tr("Set the following keywords to ignore?\nSplit by line."), list.join("\n"), &ok);
        if (ok) {
            NekoRay::dataStore->log_ignore = SplitLines(newStr);
            NekoRay::dataStore->Save();
        }
    });
    menu->addAction(action_add_ignore);

    auto action_add_route = new QAction;
    action_add_route->setText(tr("Save as route"));
    connect(action_add_route, &QAction::triggered, this, [=] {
        auto newStr = ui->masterLogBrowser->textCursor().selectedText().trimmed();
        if (newStr.isEmpty()) return;
        //
        bool ok;
        newStr = QInputDialog::getText(GetMessageBoxParent(), tr("Save as route"), tr("Edit"), {}, newStr, &ok).trimmed();
        if (!ok) return;
        if (newStr.isEmpty()) return;
        //
        auto select = IsIpAddress(newStr) ? 0 : 3;
        QStringList items = {"proxyIP", "bypassIP", "blockIP", "proxyDomain", "bypassDomain", "blockDomain"};
        auto item = QInputDialog::getItem(GetMessageBoxParent(), tr("Save as route"),
                                          tr("Save \"%1\" as a routing rule?").arg(newStr),
                                          items, select, false, &ok);
        if (ok) {
            auto index = items.indexOf(item);
            switch (index) {
                case 0:
                    ADD_TO_CURRENT_ROUTE(proxy_ip, newStr);
                    break;
                case 1:
                    ADD_TO_CURRENT_ROUTE(direct_ip, newStr);
                    break;
                case 2:
                    ADD_TO_CURRENT_ROUTE(block_ip, newStr);
                    break;
                case 3:
                    ADD_TO_CURRENT_ROUTE(proxy_domain, newStr);
                    break;
                case 4:
                    ADD_TO_CURRENT_ROUTE(direct_domain, newStr);
                    break;
                case 5:
                    ADD_TO_CURRENT_ROUTE(block_domain, newStr);
                    break;
                default:
                    break;
            }
            MW_dialog_message("", "UpdateDataStore,RouteChanged");
        }
    });
    menu->addAction(action_add_route);

    auto action_clear = new QAction;
    action_clear->setText(tr("Clear"));
    connect(action_clear, &QAction::triggered, this, [=] {
        qvLogDocument->clear();
        ui->masterLogBrowser->clear();
    });
    menu->addAction(action_clear);

    menu->exec(ui->masterLogBrowser->viewport()->mapToGlobal(pos)); // 弹出菜单
}

// mod6: top-bar sizing that survives theme switches.
// Root cause of the clipped labels under flatgray/lightblue/blacksoft:
// those QSS themes set ".QToolButton{padding:5px;min-height:15px}" and
// mod7: "+" button after the last group tab.
void MainWindow::positionAddGroupButton() {
    if (addGroupButton == nullptr || ui->tabWidget == nullptr) return;
    auto *bar = ui->tabWidget->tabBar();
    if (bar->count() == 0) {
        addGroupButton->hide();
        return;
    }
    int h = qMax(bar->height(), bar->sizeHint().height());
    int w = qMax(26, addGroupButton->fontMetrics().horizontalAdvance("+") + 18);
    addGroupButton->setFixedSize(w, h);
    int x = bar->pos().x() + bar->tabRect(bar->count() - 1).right() + 2;
    // Tabs overflow: keep "+" reachable at the right edge, left of
    // the tab bar scroll buttons.
    int maxX = ui->tabWidget->width() - w - 40;
    if (x > maxX) x = qMax(bar->pos().x(), maxX);
    addGroupButton->move(x, bar->pos().y());
    addGroupButton->show();
    addGroupButton->raise();
}

void MainWindow::addGroupFromTabBar() {
    // Same flow as Manage Groups -> Add.
    auto ent = NekoRay::ProfileManager::NewGroup();
    auto dialog = new DialogEditGroup(ent, this);
    int ret = dialog->exec();
    dialog->deleteLater();
    if (ret != QDialog::Accepted) return;
    if (!NekoRay::profileManager->AddGroup(ent)) return;
    NekoRay::dataStore->current_group = ent->id;
    refresh_groups(); // selects the new group's tab
}

void MainWindow::editGroupFromTab(int index) {
    if (index < 0 || index >= ui->tabWidget->tabBar()->count()) return;
    editGroupById(ui->tabWidget->tabBar()->tabData(index).toInt());
}

void MainWindow::editGroupById(int gid) {
    auto ent = NekoRay::profileManager->GetGroup(gid);
    if (ent == nullptr) return;
    auto dialog = new DialogEditGroup(ent, this);
    int ret = dialog->exec();
    dialog->deleteLater();
    if (ret != QDialog::Accepted) return;
    ent->Save();
    refresh_groups(); // tab label/icon + Update-subscription state
}

// mod31: Delete group from the tab right-click menu. Local and
// subscription groups alike. Nothing is touched before the
// confirmation, and Cancel is the default button, so cancelling
// (or Esc / closing the dialog) changes nothing at all. The
// decision logic is NekoRay::tabmenu::PlanDeleteGroup; this
// executes it: stop the running profile, stop Split, clear the
// remembered / Split selections, select the neighbour tab, then
// delete the profiles + group in the database (persisted).
void MainWindow::deleteGroupById(int gid) {
    auto makePlan = [this, gid](const QSharedPointer<NekoRay::Group> &group) {
        QVector<int> orderedGids;
        for (auto id: NekoRay::profileManager->_groups) orderedGids += id;
        QVector<int> profileIds;
        if (group != nullptr) {
            for (const auto &ent: group->Profiles()) profileIds += ent->id;
        }
        return NekoRay::tabmenu::PlanDeleteGroup(
            orderedGids, gid, profileIds, NekoRay::dataStore->current_group,
            NekoRay::dataStore->started_id, NekoRay::dataStore->remember_id,
            NekoRay::dataStore->appmode_profile_id, appModeProfileId,
            appModeState != AppModeState::Stopped);
    };

    auto group = NekoRay::profileManager->GetGroup(gid);
    if (group == nullptr) return;
    auto plan = makePlan(group);
    if (!plan.canDelete) {
        QMessageBox::information(
            this, tr("Delete group"),
            tr("Group \"%1\" is the only group and cannot be deleted.").arg(group->name));
        return;
    }

    const int profileCount = group->Profiles().count();
    QMessageBox confirm(this);
    confirm.setIcon(QMessageBox::Question);
    confirm.setWindowTitle(tr("Delete group"));
    confirm.setText(tr("Delete group \"%1\" and its %2 profile(s)?")
                        .arg(group->name)
                        .arg(profileCount));
    QStringList notes;
    notes << tr("This cannot be undone.");
    if (plan.stopRunning) {
        notes << tr("The running profile in this group will be stopped.");
    }
    if (plan.stopSplit) {
        notes << tr("Split connection using a profile in this group will be stopped.");
    }
    confirm.setInformativeText(notes.join("\n"));
    confirm.setStandardButtons(QMessageBox::Yes | QMessageBox::Cancel);
    confirm.setDefaultButton(QMessageBox::Cancel); // cancel-safe
    confirm.setEscapeButton(QMessageBox::Cancel);
    if (confirm.exec() != QMessageBox::Yes) return;

    // Re-resolve after the modal dialog: timers / a subscription
    // update may have changed the group meanwhile. The plan the
    // user confirmed is recomputed from the live state, and the
    // last-group gate is checked again before anything is stopped.
    group = NekoRay::profileManager->GetGroup(gid);
    if (group == nullptr) return;
    plan = makePlan(group);
    if (!plan.canDelete) return;
    const QString groupName = group->name;
    const int deletedCount = group->Profiles().count();

    // Running profile first: if the stop fails (started_id still
    // set), abort the whole deletion instead of orphaning it --
    // DeleteProfile would refuse it and the group would be gone.
    // Stopping it also clears the remembered profile
    // (UpdateStartedId), and Split's stop below then has no
    // deleted main profile left to reload.
    if (plan.stopRunning) {
        neko_stop();
        if (NekoRay::dataStore->started_id >= 0 &&
            group->Profiles().count() > 0) {
            bool stillRunningInGroup = false;
            for (const auto &ent: group->Profiles()) {
                if (ent->id == NekoRay::dataStore->started_id) {
                    stillRunningInGroup = true;
                }
            }
            if (stillRunningInGroup) {
                QMessageBox::warning(
                    this, tr("Delete group"),
                    tr("The running profile could not be stopped, so group \"%1\" "
                       "was not deleted.")
                        .arg(groupName));
                return;
            }
        }
    }

    // Split connection on a profile of this group: stop it the
    // normal safe way (async teardown; in no-refresh mode the
    // permanent private instance falls back to direct and stays
    // up -- stopAppModeSync is exit-only and must not be used
    // here). The worker holds its own reference to the profile,
    // so deleting the stored profile below cannot pull it from
    // under the teardown.
    if (plan.stopSplit) stopAppMode();

    // Clear selections pointing into the deleted group, persisted.
    bool selectionCleared = false;
    if (plan.clearRemembered &&
        NekoRay::dataStore->remember_id >= 0) {
        NekoRay::dataStore->remember_id = -1919;
        selectionCleared = true;
    }
    if (plan.clearSplitSelection &&
        NekoRay::dataStore->appmode_profile_id >= 0) {
        NekoRay::dataStore->appmode_profile_id = -1919;
        NekoRay::dataStore->appmode_profile_name = "";
        selectionCleared = true;
    }
    if (selectionCleared) NekoRay::dataStore->Save();

    // Neighbour tab: preset the shown group before the rebuild so
    // refresh_groups selects it (right neighbour, else left; the
    // current tab when another group was deleted).
    if (plan.selectGroupId >= 0 &&
        plan.selectGroupId != NekoRay::dataStore->current_group) {
        NekoRay::dataStore->current_group = plan.selectGroupId;
        NekoRay::dataStore->Save();
    }

    if (!NekoRay::profileManager->DeleteGroup(gid)) {
        QMessageBox::warning(this, tr("Delete group"),
                             tr("Group \"%1\" could not be deleted.").arg(groupName));
        refresh_groups();
        return;
    }
    show_log_impl(tr("[Group] Deleted group \"%1\" with %2 profile(s).")
                      .arg(groupName)
                      .arg(deletedCount));
    refresh_groups(); // tabs + proxy list + Update-subscription state
    refresh_status();
}

// mod9: right-click menu on a group tab. Always targets the
// right-clicked tab's group; the selected tab does not change.
void MainWindow::showTabContextMenu(const QPoint &pos) {
    auto *bar = ui->tabWidget->tabBar();
    int index = bar->tabAt(pos);
    if (index < 0) return; // empty area of the tab bar
    QVector<int> tabGids;
    for (int i = 0; i < bar->count(); i++) tabGids += bar->tabData(i).toInt();
    int gid = NekoRay::tabmenu::GidForTabIndex(tabGids, index);
    auto group = NekoRay::profileManager->GetGroup(gid);
    if (group == nullptr) return;
    auto state = NekoRay::tabmenu::MenuStateForUrl(group->url);

    QMenu menu(this);
    menu.setToolTipsVisible(true);
    auto *openAction = menu.addAction(tr("Open subscription link in browser"));
    openAction->setEnabled(state.openEnabled);
    if (!state.openEnabled) {
        openAction->setToolTip(tr("This group has no subscription URL"));
    }
    connect(openAction, &QAction::triggered, this, [=] { openSubscriptionLink(gid); });

    auto *updateAction = menu.addAction(tr("Update subscription"));
    updateAction->setEnabled(state.updateEnabled);
    if (!state.updateEnabled) {
        updateAction->setToolTip(tr("This group has no subscription URL"));
    }
    connect(updateAction, &QAction::triggered, this,
            [=] { updateSubscriptionForGroup(gid); });

    menu.addSeparator();
    auto *editAction = menu.addAction(tr("Edit group..."));
    editAction->setEnabled(state.editEnabled);
    connect(editAction, &QAction::triggered, this, [=] { editGroupById(gid); });

    // mod31: Delete group, directly below Edit group. Works for
    // subscription groups too; greyed out only for the last
    // remaining group, which can never be deleted.
    auto *deleteAction = menu.addAction(tr("Delete group"));
    const bool canDelete = state.deleteEnabled &&
                           NekoRay::tabmenu::CanDeleteGroup(
                               NekoRay::profileManager->groups.count());
    deleteAction->setEnabled(canDelete);
    if (!canDelete) {
        deleteAction->setToolTip(tr("The only group cannot be deleted"));
    }
    connect(deleteAction, &QAction::triggered, this, [=] { deleteGroupById(gid); });

    menu.exec(bar->mapToGlobal(pos));
}

// mod9: open the group's subscription URL in the default browser.
// Only http/https URLs with a host are opened; the full URL (it may
// contain a token) is never written to the log, only the host.
void MainWindow::openSubscriptionLink(int gid) {
    auto group = NekoRay::profileManager->GetGroup(gid);
    if (group == nullptr) return;
    auto check = NekoRay::tabmenu::CheckSubscriptionUrl(group->url);
    if (!check.hasUrl) {
        show_log_impl(tr("[Subscription] Group \"%1\" has no subscription URL.").arg(group->name));
        return;
    }
    if (!check.openable) {
        show_log_impl(tr("[Subscription] Not opening subscription link of group \"%1\": "
                         "only http/https URLs can be opened in the browser.")
                          .arg(group->name));
        QMessageBox::warning(
            this, tr("Open subscription link"),
            tr("The subscription URL of group \"%1\" cannot be opened in the browser: "
               "only http:// and https:// links are supported. "
               "Check the URL in Edit group.")
                .arg(group->name));
        return;
    }
    show_log_impl(tr("[Subscription] Opening subscription link of group \"%1\" (%2) in browser.")
                      .arg(group->name, check.host));
    if (!QDesktopServices::openUrl(check.url)) {
        QMessageBox::warning(this, tr("Open subscription link"),
                             tr("Could not open the subscription link in the browser."));
    }
}

// Qt's stylesheet polish writes the QSS min-height into the widget,
// wiping the minimum height set in code on a live theme switch
// (measured 67px -> 27px, and -> 0 switching back to System). The
// corrective QSS in res/neko.css (appended after every theme) gives
// the buttons a content box that always fits; this function re-applies
// font-scaled minimums after each polish and forces relayout, with
// generous slack for Windows font metrics (Wine metrics are smaller).
void MainWindow::fixTopBarButtonSizes() {
    for (auto *b: {ui->toolButton_program, ui->toolButton_preferences, ui->toolButton_server,
                   ui->toolButton_ads, ui->toolButton_document, ui->toolButton_update}) {
        if (b == nullptr) continue;
        auto fm = b->fontMetrics();
        b->setMinimumHeight(b->iconSize().height() + fm.height() + 34);
        b->setMinimumWidth(qMax(b->iconSize().width(), fm.horizontalAdvance(b->text())) + 28);
        b->setSizePolicy(QSizePolicy::Minimum, QSizePolicy::Minimum);
        b->updateGeometry();
    }
    if (ui->label_update_available != nullptr) {
        // mod27: reserve the label row even when empty so the
        // top bar never shifts/clips when an update appears.
        auto fm = ui->label_update_available->fontMetrics();
        ui->label_update_available->setMinimumHeight(fm.height() + 2);
        ui->label_update_available->setMinimumWidth(
            fm.horizontalAdvance(tr("Update available!")) + 8);
        ui->label_update_available->updateGeometry();
    }
    if (ui->label_downgrade != nullptr) {
        // mod20: small hyperlink under Update app; reserve its
        // full text height/width so themes never clip it.
        auto fm = ui->label_downgrade->fontMetrics();
        ui->label_downgrade->setMinimumHeight(fm.height() + 4);
        ui->label_downgrade->setMinimumWidth(
            fm.horizontalAdvance(tr("Downgrade version")) + 8);
        ui->label_downgrade->updateGeometry();
    }
    if (updateSubButton != nullptr) {
        updateSubButton->setMinimumHeight(updateSubButton->fontMetrics().height() + 20);
        updateSubButton->updateGeometry();
    }
    if (appModeButton != nullptr) {
        auto fm = appModeButton->fontMetrics();
        appModeButton->setMinimumHeight(fm.height() + 20);
        // Widest button text (starting, with dot icon) + padding.
        appModeButton->setMinimumWidth(fm.horizontalAdvance(tr("Split connection …")) +
                                       appModeButton->iconSize().width() + 36);
        appModeButton->updateGeometry();
    }
    if (appModeHelpButton != nullptr) {
        auto fm = appModeHelpButton->fontMetrics();
        appModeHelpButton->setMinimumHeight(fm.height() + 20);
        appModeHelpButton->setMinimumWidth(fm.horizontalAdvance(QStringLiteral("?")) + 24);
        appModeHelpButton->setMaximumWidth(fm.horizontalAdvance(QStringLiteral("?")) + 36);
        appModeHelpButton->updateGeometry();
    }
    if (appModeStatusLabel != nullptr && appModeButton != nullptr) {
        // mod14: small label under the button; re-derive from the
        // button font so theme/font changes keep it proportional.
        auto labelFont = appModeButton->font();
        if (labelFont.pointSize() > 0) {
            labelFont.setPointSize(qBound(8, labelFont.pointSize() - 1, 9));
        } else if (labelFont.pixelSize() > 0) {
            labelFont.setPixelSize(qMax(10, labelFont.pixelSize() * 9 / 10));
        }
        appModeStatusLabel->setFont(labelFont);
        auto fm = appModeStatusLabel->fontMetrics();
        // Widest of the three status texts, so none of them clip
        // ("Split connection starting…" is wider than "...active").
        int textWidth = 0;
        for (const auto &text: {tr("Split connection active"), tr("Splitting not active"),
                                tr("Split connection starting…")}) {
            textWidth = qMax(textWidth, fm.horizontalAdvance(text));
        }
        appModeStatusLabel->setMinimumWidth(textWidth + 4);
        appModeStatusLabel->setMinimumHeight(fm.height() + 2);
        appModeStatusLabel->updateGeometry();
        if (appModeContainer != nullptr) {
            int rowWidth = appModeButton->minimumWidth() + 2 +
                           (appModeHelpButton != nullptr ? appModeHelpButton->minimumWidth() : 0);
            appModeContainer->setMinimumWidth(qMax(textWidth + 4, rowWidth));
            appModeContainer->updateGeometry();
        }
        // Theme switch may change the background: refresh the
        // label text/color for the new palette.
        refreshAppModeButton();
    }
    for (auto *c: {ui->checkBox_VPN, ui->checkBox_SystemProxy, checkBox_MsServices, checkBox_GamesCompat}) {
        if (c == nullptr) continue;
        c->setMinimumHeight(c->fontMetrics().height() + 10);
        c->updateGeometry();
    }
    if (ui->horizontalLayout_2 != nullptr) ui->horizontalLayout_2->activate();
    if (centralWidget() != nullptr && centralWidget()->layout() != nullptr) {
        centralWidget()->layout()->activate();
    }
}

bool MainWindow::event(QEvent *event) {
    if (event->type() == QEvent::StyleChange || event->type() == QEvent::FontChange) {
        // Stylesheet polish runs as part of the style change; re-apply
        // minimums afterwards so they are not wiped again.
        QTimer::singleShot(0, this, [this] { fixTopBarButtonSizes(); positionAddGroupButton(); });
    }
    return QMainWindow::event(event);
}

// eventFilter

bool MainWindow::eventFilter(QObject *obj, QEvent *event) {
    if (event->type() == QEvent::Resize &&
        (obj == ui->tabWidget || obj == ui->tabWidget->tabBar())) {
        positionAddGroupButton();
    }
    if (event->type() == QEvent::MouseButtonPress) {
        auto mouseEvent = dynamic_cast<QMouseEvent *>(event);
        if (obj == ui->label_running && mouseEvent->button() == Qt::LeftButton && running != nullptr) {
            speedtest_current();
            return true;
        } else if (obj == ui->label_inbound && mouseEvent->button() == Qt::LeftButton) {
            on_menu_basic_settings_triggered();
            return true;
        }
    }
    return QMainWindow::eventFilter(obj, event);
}

// profile selector

void MainWindow::start_select_mode(QObject *context, const std::function<void(int)> &callback) {
    select_mode = true;
    connectOnce(this, &MainWindow::profile_selected, context, callback);
    refresh_status();
}

// 连接列表

inline QJsonArray last_arr; // format is nekoray_connections_json

void MainWindow::refresh_connection_list(const QJsonArray &arr) {
    if (last_arr == arr) {
        return;
    }
    last_arr = arr;

    if (NekoRay::dataStore->flag_debug) qDebug() << arr;

    ui->tableWidget_conn->setRowCount(0);

    int row = -1;
    for (const auto &_item: arr) {
        auto item = _item.toObject();
        if (NekoRay::dataStore->ignoreConnTag.contains(item["Tag"].toString())) continue;

        row++;
        ui->tableWidget_conn->insertRow(row);

        auto f0 = std::make_unique<QTableWidgetItem>();
        f0->setData(114514, item["ID"].toInt());

        // C0: Status
        auto c0 = new QLabel;
        auto start_t = item["Start"].toInt();
        auto end_t = item["End"].toInt();
        // icon
        auto outboundTag = item["Tag"].toString();
        if (outboundTag == "block") {
            c0->setPixmap(Icon::GetMaterialIcon("cancel"));
        } else {
            if (end_t > 0) {
                c0->setPixmap(Icon::GetMaterialIcon("history"));
            } else {
                c0->setPixmap(Icon::GetMaterialIcon("swap-vertical"));
            }
        }
        c0->setAlignment(Qt::AlignCenter);
        c0->setToolTip(tr("Start: %1\nEnd: %2").arg(DisplayTime(start_t), end_t > 0 ? DisplayTime(end_t) : ""));
        ui->tableWidget_conn->setCellWidget(row, 0, c0);

        // C1: Outbound
        auto f = f0->clone();
        f->setToolTip("");
        f->setText(outboundTag);
        ui->tableWidget_conn->setItem(row, 1, f);

        // C2: Destination
        f = f0->clone();
        QString target1 = item["Dest"].toString();
        QString target2 = item["RDest"].toString();
        if (target2.isEmpty() || target1 == target2) {
            target2 = "";
        }
        f->setText("[" + target1 + "] " + target2);
        ui->tableWidget_conn->setItem(row, 2, f);
    }
}

// Hotkey

#ifndef NKR_NO_QHOTKEY

#include <QHotkey>

inline QList<QSharedPointer<QHotkey>> RegisteredHotkey;

void MainWindow::RegisterHotkey(bool unregister) {
    while (!RegisteredHotkey.isEmpty()) {
        auto hk = RegisteredHotkey.takeFirst();
        hk->deleteLater();
    }
    if (unregister) return;

    QStringList regstr{
        NekoRay::dataStore->hotkey_mainwindow,
        NekoRay::dataStore->hotkey_group,
        NekoRay::dataStore->hotkey_route,
        NekoRay::dataStore->hotkey_system_proxy_menu,
    };

    for (const auto &key: regstr) {
        if (key.isEmpty()) continue;
        if (regstr.count(key) > 1) return; // Conflict hotkey
    }
    for (const auto &key: regstr) {
        QKeySequence k(key);
        if (k.isEmpty()) continue;
        auto hk = QSharedPointer<QHotkey>(new QHotkey(k, true));
        if (hk->isRegistered()) {
            RegisteredHotkey += hk;
            connect(hk.get(), &QHotkey::activated, this, [=] { HotkeyEvent(key); });
        } else {
            hk->deleteLater();
        }
    }
}

void MainWindow::HotkeyEvent(const QString &key) {
    if (key.isEmpty()) return;
    runOnUiThread([=] {
        if (key == NekoRay::dataStore->hotkey_mainwindow) {
            tray->activated(QSystemTrayIcon::ActivationReason::Trigger);
        } else if (key == NekoRay::dataStore->hotkey_group) {
            on_menu_manage_groups_triggered();
        } else if (key == NekoRay::dataStore->hotkey_route) {
            on_menu_routing_settings_triggered();
        } else if (key == NekoRay::dataStore->hotkey_system_proxy_menu) {
            ui->menu_spmode->popup(QCursor::pos());
        }
    });
}

#else

void MainWindow::RegisterHotkey(bool unregister) {}

void MainWindow::HotkeyEvent(const QString &key) {}

#endif

// VPN Launcher

bool MainWindow::StartVPNProcess() {
    //
    if (vpn_pid != 0) {
        return true;
    }
    //
    auto protectPath = QDir::currentPath() + "/protect";
    auto configPath = NekoRay::WriteVPNSingBoxConfig();
    auto scriptPath = NekoRay::WriteVPNLinuxScript(protectPath, configPath);
    // Generation guard: a sidecar stopped for a restart (Split
    // exclusion reload) must not switch VPN off when its exit
    // completion lands after the new sidecar started.
    const quint64 gen = ++vpnProcessGeneration;
    //
#ifdef Q_OS_WIN
    vpn_pid = 1; // TODO get pid? (set now, not in the thread, so
                 // an immediate Stop cannot miss the process)
    runOnNewThread([=] {
        WinCommander::runProcessElevated(QApplication::applicationDirPath() + "/nekobox_core.exe",
                                         {"--disable-color", "run", "-c", configPath}, "",
                                         NekoRay::dataStore->vpn_hide_console ? WinCommander::SW_HIDE : WinCommander::SW_SHOWMINIMIZED); // blocking
        runOnUiThread([=] {
            if (gen != vpnProcessGeneration) return; // superseded
            vpn_pid = 0;
            neko_set_spmode_vpn(false);
        });
    });
#else
    QFile::remove(protectPath);
    if (QFile::exists(protectPath)) {
        MessageBoxWarning("Error", "protect cannot be removed");
        return false;
    }
    //
    auto vpn_process = new QProcess;
    QProcess::connect(vpn_process, &QProcess::stateChanged, this, [=](QProcess::ProcessState state) {
        if (state == QProcess::NotRunning) {
            vpn_process->deleteLater();
            if (gen != vpnProcessGeneration) return; // superseded
            vpn_pid = 0;
            GetMainWindow()->neko_set_spmode_vpn(false);
        }
    });
    //
    vpn_process->setProcessChannelMode(QProcess::ForwardedChannels);
#ifdef Q_OS_MACOS
    vpn_process->start("osascript", {"-e", QString("do shell script \"%1\" with administrator privileges")
                                               .arg("bash " + scriptPath)});
#else
    vpn_process->start("pkexec", {"bash", scriptPath});
#endif
    vpn_process->waitForStarted();
    vpn_pid = vpn_process->processId(); // actually it's pkexec or bash PID
#endif
    return true;
}

bool MainWindow::StopVPNProcess(bool unconditional) {
    // Invalidate the running sidecar's exit completion (see
    // StartVPNProcess generation guard).
    ++vpnProcessGeneration;
    if (unconditional || vpn_pid != 0) {
        bool ok;
        core_process->processId();
#ifdef Q_OS_WIN
        QStringList taskkillArgs{"/IM", "nekobox_core.exe",
                                 "/FI", "PID ne " + Int2String(core_process->processId())};
        // Never kill the private Split instance daemon: in
        // sing-box mode it is also nekobox_core.exe. (mod22
        // no-refresh: the permanent instance counts too; its pid
        // is published atomically by the worker.)
        const qint64 splitDaemonPid = appModeDaemonPid.load();
        if (splitDaemonPid > 0 && splitDaemonPid != core_process->processId()) {
            taskkillArgs << "/FI" << "PID ne " + Int2String(splitDaemonPid);
        }
        auto ret = WinCommander::runProcessElevated("taskkill", taskkillArgs);
        ok = ret == 0;
#else
        QProcess p;
#ifdef Q_OS_MACOS
        p.start("osascript", {"-e", QString("do shell script \"%1\" with administrator privileges")
                                        .arg("pkill -2 -U 0 nekobox_core")});
#else
        if (unconditional) {
            p.start("pkexec", {"killall", "-2", "nekobox_core"});
        } else {
            p.start("pkexec", {"pkill", "-2", "-P", Int2String(vpn_pid)});
        }
#endif
        p.waitForFinished();
        ok = p.exitCode() == 0;
#endif
        if (!unconditional) {
            ok ? vpn_pid = 0 : MessageBoxWarning(tr("Error"), tr("Failed to stop VPN process"));
        }
        return ok;
    }
    return true;
}
