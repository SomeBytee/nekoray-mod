#include "dialog_manage_routes.h"
#include "dialog_running_processes.h"
#include "ui_dialog_manage_routes.h"

#include "3rdparty/qv2ray/v2/ui/widgets/editors/w_JsonEditor.hpp"
#include "3rdparty/qv2ray/v3/components/GeositeReader/GeositeReader.hpp"
#include "main/GuiUtils.hpp"
#include "main/AppRoutingEntries.hpp"
#include "fmt/Preset.hpp"

#include <QFile>
#include <QMessageBox>
#include <QListWidget>
#include <QFileDialog>
#include <QFileInfo>
#include <QGroupBox>
#include <QLabel>
#include <QShortcut>
#include <QStyle>
#include <QInputDialog>

#define REFRESH_ACTIVE_ROUTING(name, obj)           \
    this->active_routing = name;                    \
    ui->active_routing->setText(name);              \
    setWindowTitle(title_base + " [" + name + "]"); \
    SetRouteConfig(*obj);

#define SAVE_TO_ROUTING(r)                             \
    r->direct_ip = SerializeRouteList(directIPList);         \
    r->direct_domain = SerializeRouteList(directDomainList); \
    r->proxy_ip = SerializeRouteList(proxyIPList);           \
    r->proxy_domain = SerializeRouteList(proxyDomainList);   \
    r->block_ip = SerializeRouteList(blockIPList);           \
    r->block_domain = SerializeRouteList(blockDomainList);   \
    r->def_outbound = ui->def_outbound->currentText(); \
    r->custom = CACHE.custom_route;


// mod42: IP/Domain entries stored one per line in existing keys;
// disabled = "#disabled: entry" (SplitLinesSkipSharp skips it in
// config generation, older builds see an inert comment).
static QString SerializeRouteList(QListWidget *list) {
    QStringList lines;
    if (!list) return {};
    for (int i = 0; i < list->count(); i++) {
        auto *item = list->item(i);
        auto text = item->data(Qt::UserRole).toString();
        lines << (item->checkState() == Qt::Checked ? text : "#disabled: " + text);
    }
    return lines.join("\n");
}
static void FillRouteList(QListWidget *list, const QString &stored) {
    list->clear();
    for (auto line : stored.split(QRegularExpression("[\\r\\n]"))) {
        line = line.trimmed();
        if (line.isEmpty()) continue;
        bool enabled = true;
        if (line.startsWith("#disabled:", Qt::CaseInsensitive)) {
            enabled = false;
            line = line.mid(10).trimmed();
        }
        if (line.isEmpty() || line.startsWith('#')) continue;
        auto *item = new QListWidgetItem(line, list);
        item->setData(Qt::UserRole, line);
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setCheckState(enabled ? Qt::Checked : Qt::Unchecked);
        if (!enabled) item->setForeground(QBrush(Qt::gray));
    }
}
static QStringList SplitRouteInput(const QString &input) {
    QStringList out;
    for (auto part : input.split(QRegularExpression("[\\r\\n,;\\s]+"))) {
        part = part.trimmed();
        if (!part.isEmpty() && !part.startsWith('#')) out << part;
    }
    return out;
}

DialogManageRoutes::DialogManageRoutes(QWidget *parent) : QDialog(parent), ui(new Ui::DialogManageRoutes) {
    ui->setupUi(this);
    title_base = windowTitle();

    if (IS_NEKO_BOX) {
        ui->outbound_domain_strategy->addItems(Preset::SingBox::DomainStrategy);
        ui->domainStrategyCombo->addItems(Preset::SingBox::DomainStrategy);
    } else {
        ui->outbound_domain_strategy->addItems({"AsIs", "UseIPv4", "UseIPv6", "PreferIPv4", "PreferIPv6"});
        ui->domainStrategyCombo->addItems({"AsIs", "IPIfNonMatch", "IPOnDemand"});
    }
    //
    ui->sniffing_mode->setCurrentIndex(NekoRay::dataStore->sniffing_mode);
    ui->proxifier_compat->setChecked(NekoRay::dataStore->proxifier_compat);
    ui->outbound_domain_strategy->setCurrentText(NekoRay::dataStore->outbound_domain_strategy);
    ui->domainStrategyCombo->setCurrentText(NekoRay::dataStore->domain_strategy);
    ui->dns_routing->setChecked(NekoRay::dataStore->dns_routing);
    ui->dns_remote->setText(NekoRay::dataStore->remote_dns);
    ui->dns_direct->setText(NekoRay::dataStore->direct_dns);
    D_C_LOAD_STRING(custom_route_global)
    //
    connect(ui->custom_route_edit, &QPushButton::clicked, this, [=] {
        C_EDIT_JSON_ALLOW_EMPTY(custom_route)
    });
    connect(ui->custom_route_global_edit, &QPushButton::clicked, this, [=] {
        C_EDIT_JSON_ALLOW_EMPTY(custom_route_global)
    });
    //
    builtInSchemesMenu = new QMenu(this);
    builtInSchemesMenu->addActions(this->getBuiltInSchemes());
    ui->preset->setMenu(builtInSchemesMenu);

    // mod42: six checkable IP/Domain lists with add input.
    {
        struct RouteCol { QListWidget **list; QGridLayout *layout; const char *placeholder; };
        const RouteCol routeCols[] = {
            {&directDomainList, ui->directTxtLayout, "example.com or geosite:cn (paste many ok)"},
            {&proxyDomainList, ui->proxyTxtLayout, "example.com or geosite:cn (paste many ok)"},
            {&blockDomainList, ui->blockTxtLayout, "example.com or geosite:cn (paste many ok)"},
            {&directIPList, ui->directIPLayout, "1.2.3.4 or 10.0.0.0/8 or geoip:cn"},
            {&proxyIPList, ui->proxyIPLayout, "1.2.3.4 or 10.0.0.0/8 or geoip:cn"},
            {&blockIPList, ui->blockIPLayout, "1.2.3.4 or 10.0.0.0/8 or geoip:cn"},
        };
        for (const auto &c : routeCols) {
            auto *list = new QListWidget(this);
            list->setSelectionMode(QAbstractItemView::ExtendedSelection);
            list->setMinimumHeight(90);
            list->setMinimumWidth(140);
            *c.list = list;
            c.layout->addWidget(list, 0, 0);
            auto *input = new QPlainTextEdit(this);
            input->setPlaceholderText(tr(c.placeholder));
            input->setMaximumHeight(30);
            input->setTabChangesFocus(true);
            auto *addBtn = new QPushButton(tr("Add"), this);
            auto *row = new QHBoxLayout;
            row->addWidget(input, 1);
            row->addWidget(addBtn);
            c.layout->addLayout(row, 1, 0);
            auto *removeBtn = new QPushButton(tr("Remove selected"), this);
            removeBtn->setEnabled(false);
            c.layout->addWidget(removeBtn, 2, 0);
            auto addFromInput = [=] {
                for (const auto &text : SplitRouteInput(input->toPlainText())) {
                    bool exists = false;
                    for (int i = 0; i < list->count(); i++) {
                        if (list->item(i)->data(Qt::UserRole).toString().compare(text, Qt::CaseInsensitive) == 0) {
                            list->item(i)->setCheckState(Qt::Checked);
                            exists = true;
                            break;
                        }
                    }
                    if (!exists) {
                        auto *item = new QListWidgetItem(text, list);
                        item->setData(Qt::UserRole, text);
                        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
                        item->setCheckState(Qt::Checked);
                    }
                }
                input->clear();
                list->scrollToBottom();
            };
            connect(addBtn, &QPushButton::clicked, this, addFromInput);
            for (auto key : {Qt::Key_Return, Qt::Key_Enter}) {
                auto *sc = new QShortcut(QKeySequence(key), input, nullptr, nullptr, Qt::WidgetShortcut);
                connect(sc, &QShortcut::activated, this, addFromInput);
            }
            auto removeSelected = [=] {
                for (auto *item : list->selectedItems()) delete list->takeItem(list->row(item));
            };
            connect(removeBtn, &QPushButton::clicked, this, removeSelected);
            auto *delSc = new QShortcut(QKeySequence::Delete, list, nullptr, nullptr, Qt::WidgetShortcut);
            connect(delSc, &QShortcut::activated, this, removeSelected);
            connect(list, &QListWidget::itemSelectionChanged, this, [=] {
                removeBtn->setEnabled(!list->selectedItems().isEmpty());
            });
            connect(list, &QListWidget::itemChanged, this, [=](QListWidgetItem *item) {
                if (item->checkState() == Qt::Checked) item->setData(Qt::ForegroundRole, QVariant());
                else item->setForeground(QBrush(Qt::gray));
            });
            connect(list, &QListWidget::itemDoubleClicked, this, [=](QListWidgetItem *item) {
                bool ok = false;
                auto text = QInputDialog::getText(this, tr("Edit entry"), tr("Entry:"),
                                                  QLineEdit::Normal, item->data(Qt::UserRole).toString(), &ok).trimmed();
                if (ok && !text.isEmpty()) {
                    item->setText(text);
                    item->setData(Qt::UserRole, text);
                }
            });
        }
    }
    REFRESH_ACTIVE_ROUTING(NekoRay::dataStore->active_routing, NekoRay::dataStore->routing)

    // mod7: App / process routing section. Each entry is a row in a
    // selection list with a checkbox: checked = rule active,
    // unchecked = kept but disabled (stored as a "#disabled:" comment
    // line, so config generation and mod5/mod6 both skip it).
    // Entries can be multi-selected and removed. Rules run before
    // domain/IP rules in both cores.
    {
        auto *gb = new QGroupBox(tr("App routing (direct apps by exe or folder)"), this);
        auto *vbox = new QVBoxLayout(gb);
        auto *hint = new QLabel(tr("Add an exe name (chrome.exe), an exe path (C:\\Games\\game.exe), "
                                   "or a folder (D:\\Games\\ - matches everything launched from there, "
                                   "including subfolders, like Netch). Uncheck an entry to disable it "
                                   "without deleting it; select entries and press Remove (or Delete) to "
                                   "delete them. Most specific wins: exact exe path > longer folder > "
                                   "shorter folder > exe name; block > direct > proxy within the same "
                                   "kind. App rules win over domain/IP rules. The app must connect "
                                   "through Nekoray (System Proxy, Proxifier or VPN mode); an app that "
                                   "ignores system proxy and connects directly cannot be captured "
                                   "without VPN mode. Elevated/SYSTEM apps may not be identifiable "
                                   "unless Nekoray runs as admin. No wildcards."), gb);
        hint->setWordWrap(true);
        hint->setMinimumWidth(0);
        vbox->addWidget(hint);
        auto *status = new QLabel(gb);
        auto *grid = new QGridLayout;
        vbox->addLayout(grid);
        vbox->addWidget(status);

        auto entriesOf = [](QListWidget *list) {
            QList<NekoRay::AppRoutingEntry> entries;
            for (int i = 0; i < list->count(); i++) {
                auto *item = list->item(i);
                entries << NekoRay::AppRoutingEntry{item->data(Qt::UserRole).toString(),
                                             item->checkState() == Qt::Checked};
            }
            return entries;
        };
        std::function<void(QListWidget *, const QList<NekoRay::AppRoutingEntry> &)> fillList =
            [this](QListWidget *list, const QList<NekoRay::AppRoutingEntry> &entries) {
                list->clear();
                for (const auto &e: entries) {
                    auto *item = new QListWidgetItem(e.text, list);
                    item->setData(Qt::UserRole, e.text);
                    item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
                    item->setCheckState(e.enabled ? Qt::Checked : Qt::Unchecked);
                    auto kind = NekoRay::ClassifyAppRoutingEntry(e.text);
                    item->setIcon(style()->standardIcon(kind == NekoRay::AppRoutingEntryKind::Folder
                                                            ? QStyle::SP_DirIcon
                                                            : QStyle::SP_FileIcon));
                    item->setToolTip(kind == NekoRay::AppRoutingEntryKind::Folder
                                         ? tr("Folder rule: everything launched from here, including subfolders")
                                     : kind == NekoRay::AppRoutingEntryKind::Path
                                         ? tr("Exe path rule")
                                         : tr("Exe name rule"));
                    if (!e.enabled) item->setForeground(QBrush(Qt::gray));
                }
            };

        struct Col { const char *label; QListWidget **list; const QString *value; };
        const Col cols[] = {
            {"Proxy apps", &appProxyList, &NekoRay::dataStore->app_proxy_process},
            {"Direct apps", &appDirectList, &NekoRay::dataStore->app_direct_process},
            {"Block apps", &appBlockList, &NekoRay::dataStore->app_block_process},
        };
        int col = 0;
        for (const auto &c: cols) {
            grid->setColumnStretch(col, 1);
            grid->addWidget(new QLabel(tr(c.label), gb), 0, col);
            auto *list = new QListWidget(gb);
            list->setSelectionMode(QAbstractItemView::ExtendedSelection);
            list->setMinimumHeight(110);
            list->setMinimumWidth(160);
            *c.list = list;
            fillList(list, NekoRay::ParseAppRoutingEntries(*c.value));
            grid->addWidget(list, 1, col);

            auto *input = new QPlainTextEdit(gb);
            input->setPlaceholderText(tr("chrome.exe or D:\\Games\\ (paste many lines ok)"));
            input->setMaximumHeight(30);
            input->setMinimumWidth(0);
            input->setTabChangesFocus(true);
            auto *addBtn = new QPushButton(tr("Add"), gb);
            auto *inputRow = new QHBoxLayout;
            inputRow->addWidget(input, 1);
            inputRow->addWidget(addBtn);
            grid->addLayout(inputRow, 2, col);

            auto *browseRow = new QHBoxLayout;
            auto *browse = new QPushButton(tr("Browse exe..."), gb);
            auto *browseFolder = new QPushButton(tr("Browse folder..."), gb);
            browseRow->addWidget(browse);
            browseRow->addWidget(browseFolder);
            grid->addLayout(browseRow, 3, col);

            auto *running = new QPushButton(tr("Running processes..."), gb);
            running->setToolTip(tr("Pick from programs that are running right now"));
            grid->addWidget(running, 4, col);

            auto *removeBtn = new QPushButton(tr("Remove selected"), gb);
            removeBtn->setEnabled(false);
            grid->addWidget(removeBtn, 5, col);

            auto addEntries = [=](const QStringList &texts) {
                if (texts.isEmpty()) return;
                auto entries = entriesOf(list);
                int skipped = 0;
                int added = NekoRay::AddAppRoutingEntries(entries, texts, &skipped);
                fillList(list, entries);
                list->scrollToBottom();
                QString msg = tr("Added %1 entr%2").arg(added).arg(added == 1 ? "y" : "ies");
                if (skipped > 0) msg += tr(", skipped %1 duplicate(s)").arg(skipped);
                status->setText(msg + ".");
            };
            auto addFromInput = [=] {
                addEntries(NekoRay::SplitAppRoutingInput(input->toPlainText()));
                input->clear();
            };
            connect(addBtn, &QPushButton::clicked, this, addFromInput);
            for (auto key: {Qt::Key_Return, Qt::Key_Enter}) {
                auto *sc = new QShortcut(QKeySequence(key), input, nullptr, nullptr, Qt::WidgetShortcut);
                connect(sc, &QShortcut::activated, this, addFromInput);
            }
            connect(browse, &QPushButton::clicked, this, [=] {
                auto fns = QFileDialog::getOpenFileNames(this, tr("Select exe"), "",
                                                         tr("Programs (*.exe);;All files (*)"));
                QStringList entries;
                for (const auto &fn: fns) entries << QDir::toNativeSeparators(fn);
                addEntries(entries);
            });
            connect(browseFolder, &QPushButton::clicked, this, [=] {
                auto dir = QFileDialog::getExistingDirectory(this, tr("Select folder"), "",
                                                             QFileDialog::ShowDirsOnly | QFileDialog::DontResolveSymlinks);
                if (dir.isEmpty()) return;
                // Trailing slash marks a folder rule: everything
                // launched from there, including subfolders.
                auto entry = QDir::toNativeSeparators(dir);
                if (!entry.endsWith('\\')) entry += '\\';
                addEntries({entry});
            });
            connect(running, &QPushButton::clicked, this, [=] {
                DialogRunningProcesses dialog(this, tr(c.label));
                if (dialog.exec() == QDialog::Accepted) addEntries(dialog.selectedEntries());
            });
            auto removeSelected = [=] {
                auto selected = list->selectedItems();
                if (selected.isEmpty()) return;
                for (auto *item: selected) delete list->takeItem(list->row(item));
                status->setText(tr("Removed %1 entr%2.").arg(selected.count())
                                    .arg(selected.count() == 1 ? "y" : "ies"));
            };
            connect(removeBtn, &QPushButton::clicked, this, removeSelected);
            auto *delSc = new QShortcut(QKeySequence::Delete, list, nullptr, nullptr, Qt::WidgetShortcut);
            connect(delSc, &QShortcut::activated, this, removeSelected);
            connect(list, &QListWidget::itemSelectionChanged, this, [=] {
                removeBtn->setEnabled(!list->selectedItems().isEmpty());
            });
            connect(list, &QListWidget::itemChanged, this, [=](QListWidgetItem *item) {
                // Dim disabled entries; re-enable restores theme color.
                if (item->checkState() == Qt::Checked) {
                    item->setData(Qt::ForegroundRole, QVariant());
                } else {
                    item->setForeground(QBrush(Qt::gray));
                }
            });
            col++;
        }
        ui->verticalLayout->insertWidget(1, gb);
    }

    ADD_ASTERISK(this)
    MakeDialogResizableScrollable(this, "routing-settings");
}

DialogManageRoutes::~DialogManageRoutes() {
    delete ui;
}

void DialogManageRoutes::accept() {
    NekoRay::dataStore->sniffing_mode = ui->sniffing_mode->currentIndex();
    NekoRay::dataStore->proxifier_compat = ui->proxifier_compat->isChecked();
    NekoRay::dataStore->domain_strategy = ui->domainStrategyCombo->currentText();
    NekoRay::dataStore->outbound_domain_strategy = ui->outbound_domain_strategy->currentText();
    NekoRay::dataStore->dns_routing = ui->dns_routing->isChecked();
    NekoRay::dataStore->remote_dns = ui->dns_remote->text();
    NekoRay::dataStore->direct_dns = ui->dns_direct->text();
    // mod7: app routing (global, shared by both cores). Disabled
    // entries serialize as "#disabled:" comment lines in the same
    // settings strings, so they stay listed but produce no rules.
    bool appChanged = false;
    auto saveApp = [&](QListWidget *list, QString &field) {
        if (list == nullptr) return;
        QList<NekoRay::AppRoutingEntry> entries;
        for (int i = 0; i < list->count(); i++) {
            auto *item = list->item(i);
            entries << NekoRay::AppRoutingEntry{item->data(Qt::UserRole).toString(),
                                         item->checkState() == Qt::Checked};
        }
        auto serialized = NekoRay::SerializeAppRoutingEntries(entries);
        if (serialized != field) {
            field = serialized;
            appChanged = true;
        }
    };
    saveApp(appProxyList, NekoRay::dataStore->app_proxy_process);
    saveApp(appDirectList, NekoRay::dataStore->app_direct_process);
    saveApp(appBlockList, NekoRay::dataStore->app_block_process);
    D_C_SAVE_STRING(custom_route_global)
    bool routeChanged = appChanged;
    if (NekoRay::dataStore->active_routing != active_routing) routeChanged = true;
    SAVE_TO_ROUTING(NekoRay::dataStore->routing)
    NekoRay::dataStore->active_routing = active_routing;
    NekoRay::dataStore->routing->fn = ROUTES_PREFIX + NekoRay::dataStore->active_routing;
    if (NekoRay::dataStore->routing->Save()) routeChanged = true;
    //
    QString info = "UpdateDataStore";
    if (routeChanged) info += "RouteChanged";
    MW_dialog_message(Dialog_DialogManageRoutes, info);
    QDialog::accept();
}

// built in settings

QList<QAction *> DialogManageRoutes::getBuiltInSchemes() {
    QList<QAction *> list;
    list.append(this->schemeToAction(tr("Bypass LAN and China"), routing_cn_lan));
    list.append(this->schemeToAction(tr("Global"), routing_global));
    return list;
}

QAction *DialogManageRoutes::schemeToAction(const QString &name, const NekoRay::Routing &scheme) {
    auto *action = new QAction(this);
    action->setText(name);
    connect(action, &QAction::triggered, [this, &scheme] { this->SetRouteConfig(scheme); });
    return action;
}

void DialogManageRoutes::SetRouteConfig(const NekoRay::Routing &conf) {
    //
    FillRouteList(directDomainList, conf.direct_domain);
    FillRouteList(proxyDomainList, conf.proxy_domain);
    FillRouteList(blockDomainList, conf.block_domain);
    FillRouteList(blockIPList, conf.block_ip);
    FillRouteList(directIPList, conf.direct_ip);
    FillRouteList(proxyIPList, conf.proxy_ip);
    //
    CACHE.custom_route = conf.custom;
    ui->def_outbound->setCurrentText(conf.def_outbound);
}

void DialogManageRoutes::on_load_save_clicked() {
    auto w = new QDialog;
    auto layout = new QVBoxLayout;
    w->setLayout(layout);
    auto lineEdit = new QLineEdit;
    layout->addWidget(lineEdit);
    auto list = new QListWidget;
    layout->addWidget(list);
    for (const auto &name: NekoRay::Routing::List()) {
        list->addItem(name);
    }
    connect(list, &QListWidget::currentTextChanged, lineEdit, &QLineEdit::setText);
    auto bottom = new QHBoxLayout;
    layout->addLayout(bottom);
    auto load = new QPushButton;
    load->setText(tr("Load"));
    bottom->addWidget(load);
    auto save = new QPushButton;
    save->setText(tr("Save"));
    bottom->addWidget(save);
    auto remove = new QPushButton;
    remove->setText(tr("Remove"));
    bottom->addWidget(remove);
    auto cancel = new QPushButton;
    cancel->setText(tr("Cancel"));
    bottom->addWidget(cancel);
    connect(load, &QPushButton::clicked, w, [=] {
        auto fn = lineEdit->text();
        if (!fn.isEmpty()) {
            auto r = std::make_unique<NekoRay::Routing>();
            r->load_control_must = true;
            r->fn = ROUTES_PREFIX + fn;
            if (r->Load()) {
                if (QMessageBox::question(nullptr, software_name, tr("Load routing: %1").arg(fn) + "\n" + r->DisplayRouting()) == QMessageBox::Yes) {
                    REFRESH_ACTIVE_ROUTING(fn, r)
                    w->accept();
                }
            }
        }
    });
    connect(save, &QPushButton::clicked, w, [=] {
        auto fn = lineEdit->text();
        if (!fn.isEmpty()) {
            auto r = std::make_unique<NekoRay::Routing>();
            SAVE_TO_ROUTING(r)
            r->fn = ROUTES_PREFIX + fn;
            if (QMessageBox::question(nullptr, software_name, tr("Save routing: %1").arg(fn) + "\n" + r->DisplayRouting()) == QMessageBox::Yes) {
                r->Save();
                REFRESH_ACTIVE_ROUTING(fn, r)
                w->accept();
            }
        }
    });
    connect(remove, &QPushButton::clicked, w, [=] {
        auto fn = lineEdit->text();
        if (!fn.isEmpty() && NekoRay::Routing::List().length() > 1) {
            if (QMessageBox::question(nullptr, software_name, tr("Remove routing: %1").arg(fn)) == QMessageBox::Yes) {
                QFile f(ROUTES_PREFIX + fn);
                f.remove();
                if (NekoRay::dataStore->active_routing == fn) {
                    NekoRay::Routing::SetToActive(NekoRay::Routing::List().first());
                    REFRESH_ACTIVE_ROUTING(NekoRay::dataStore->active_routing, NekoRay::dataStore->routing)
                }
                w->accept();
            }
        }
    });
    connect(cancel, &QPushButton::clicked, w, &QDialog::accept);
    connect(list, &QListWidget::itemDoubleClicked, this, [=](QListWidgetItem *item) {
        lineEdit->setText(item->text());
        emit load->clicked();
    });
    w->exec();
    w->deleteLater();
}
void DialogManageRoutes::on_queryStrategy_clicked() {
    auto w = new QDialog(this);
    w->setWindowTitle("DNS Query Strategy");
    auto layout = new QGridLayout;
    w->setLayout(layout);
    //
    QStringList qsValue{""};
    if (IS_NEKO_BOX) {
        qsValue += QString("prefer_ipv4 prefer_ipv6 ipv4_only ipv6_only").split(" ");
    } else {
        qsValue += QString("use_ip use_ip4 use_ip6").split(" ");
    }
    //
    auto remote_l = new QLabel(tr("Remote"));
    auto direct_l = new QLabel(tr("Direct"));
    auto remote = new QComboBox;
    auto direct = new QComboBox;
    remote->setEditable(true);
    remote->addItems(qsValue);
    remote->setCurrentText(NekoRay::dataStore->remote_dns_strategy);
    direct->setEditable(true);
    direct->addItems(qsValue);
    direct->setCurrentText(NekoRay::dataStore->direct_dns_strategy);
    //
    layout->addWidget(remote_l, 0, 0);
    layout->addWidget(remote, 0, 1);
    layout->addWidget(direct_l, 1, 0);
    layout->addWidget(direct, 1, 1);
    auto box = new QDialogButtonBox;
    box->setOrientation(Qt::Horizontal);
    box->setStandardButtons(QDialogButtonBox::Cancel | QDialogButtonBox::Ok);
    connect(box, &QDialogButtonBox::accepted, w, [=] {
        NekoRay::dataStore->remote_dns_strategy = remote->currentText();
        NekoRay::dataStore->direct_dns_strategy = direct->currentText();
        NekoRay::dataStore->Save();
        w->accept();
    });
    connect(box, &QDialogButtonBox::rejected, w, &QDialog::reject);
    layout->addWidget(box, 2, 1);
    //
    w->exec();
    w->deleteLater();
}
