#include "dialog_edit_profile.h"
#include "ui_dialog_edit_profile.h"

#include "ui/edit/edit_socks_http.h"
#include "ui/edit/edit_shadowsocks.h"
#include "ui/edit/edit_chain.h"
#include "ui/edit/edit_vmess.h"
#include "ui/edit/edit_trojan_vless.h"
#include "ui/edit/edit_naive.h"
#include "ui/edit/edit_hysteria.h"
#include "ui/edit/edit_hysteria2.h"
#include "ui/edit/edit_ssh.h"
#include "ui/edit/edit_wireguard.h"
#include "ui/edit/edit_dnstt.h"
#include "ui/edit/edit_slipstream.h"
#include "ui/edit/edit_openvpn.h"
#include "ui/edit/edit_custom.h"

#include "fmt/includes.h"
#include "fmt/Preset.hpp"

#include "3rdparty/qv2ray/v2/ui/widgets/editors/w_JsonEditor.hpp"
#include "main/GuiUtils.hpp"
#include "main/ProfileTools.hpp"

#include <QInputDialog>
#include <QMessageBox>

// mod7: dialog is scrollable/resizable; do not auto-grow on field changes.
#define ADJUST_SIZE runOnUiThread([=] { adjustPosition(mainwindow); }, this);
#define LOAD_TYPE(a) ui->type->addItem(NekoRay::ProfileManager::NewProxyEntity(a)->bean->DisplayType(), a);

DialogEditProfile::DialogEditProfile(const QString &_type, int profileOrGroupId, QWidget *parent)
    : QDialog(parent), ui(new Ui::DialogEditProfile) {
    // setup UI
    ui->setupUi(this);
    ui->dialog_layout->setAlignment(ui->left, Qt::AlignTop);

    // network changed
    network_title_base = ui->network_box->title();
    connect(ui->network, &QComboBox::currentTextChanged, this, [=](const QString &txt) {
        ui->network_box->setTitle(network_title_base.arg(txt));
        // 传输设置
        if (txt == "tcp" || (!IS_NEKO_BOX && txt == "quic")) {
            ui->header_type->setVisible(true);
            ui->header_type_l->setVisible(true);
            ui->path->setVisible(true);
            ui->path_l->setVisible(true);
            ui->host->setVisible(true);
            ui->host_l->setVisible(true);
        } else if (txt == "grpc") {
            ui->header_type->setVisible(false);
            ui->header_type_l->setVisible(false);
            ui->path->setVisible(true);
            ui->path_l->setVisible(true);
            ui->host->setVisible(false);
            ui->host_l->setVisible(false);
        } else if (txt == "ws" || txt == "http" || txt == "xhttp" || txt == "httpupgrade") {
            ui->header_type->setVisible(false);
            ui->header_type_l->setVisible(false);
            ui->path->setVisible(true);
            ui->path_l->setVisible(true);
            ui->host->setVisible(true);
            ui->host_l->setVisible(true);
        } else {
            ui->header_type->setVisible(false);
            ui->header_type_l->setVisible(false);
            ui->path->setVisible(false);
            ui->path_l->setVisible(false);
            ui->host->setVisible(false);
            ui->host_l->setVisible(false);
        }
        ui->xhttp_mode->setVisible(txt == "xhttp");
        ui->xhttp_mode_l->setVisible(txt == "xhttp");
        ui->xhttp_extra->setVisible(txt == "xhttp");
        ui->xhttp_extra_l->setVisible(txt == "xhttp");
        // 传输设置 ED
        if (txt == "ws") {
            ui->ws_early_data_length->setVisible(true);
            ui->ws_early_data_length_l->setVisible(true);
            ui->ws_early_data_name->setVisible(true);
            ui->ws_early_data_name_l->setVisible(true);
        } else {
            ui->ws_early_data_length->setVisible(false);
            ui->ws_early_data_length_l->setVisible(false);
            ui->ws_early_data_name->setVisible(false);
            ui->ws_early_data_name_l->setVisible(false);
        }
        // 传输设置 for NekoBox
        if (IS_NEKO_BOX) {
            if (!ui->utlsFingerprint->count()) ui->utlsFingerprint->addItems(Preset::SingBox::UtlsFingerPrint);
        } else {
            if (!ui->utlsFingerprint->count()) ui->utlsFingerprint->addItems(Preset::V2Ray::UtlsFingerPrint);
        }
        // 传输设置 是否可见
        int networkBoxVisible = 0;
        for (auto label: ui->network_box->findChildren<QLabel *>()) {
            if (!label->isHidden()) networkBoxVisible++;
        }
        ui->network_box->setVisible(networkBoxVisible);
        ADJUST_SIZE
    });
    ui->network->removeItem(0);

    // security changed
    connect(ui->security, &QComboBox::currentTextChanged, this, [=](const QString &txt) {
        if (txt == "tls") {
            ui->security_box->setVisible(true);
            ui->reality_box->setVisible(true);
        } else {
            ui->security_box->setVisible(false);
            ui->reality_box->setVisible(false);
        }
        ADJUST_SIZE
    });
    emit ui->security->currentTextChanged(ui->security->currentText());

    // 确定模式和 ent
    newEnt = _type != "";
    if (newEnt) {
        this->groupId = profileOrGroupId;
        this->type = _type;

        // load type to combo box
        LOAD_TYPE("socks")
        LOAD_TYPE("http")
        LOAD_TYPE("shadowsocks");
        LOAD_TYPE("trojan");
        LOAD_TYPE("vmess");
        LOAD_TYPE("vless");
        LOAD_TYPE("naive");
        LOAD_TYPE("hysteria");
        LOAD_TYPE("hysteria2");
        LOAD_TYPE("ssh");
        LOAD_TYPE("wireguard");
        LOAD_TYPE("amneziawg");
        LOAD_TYPE("dnstt");
        LOAD_TYPE("slipstream");
        LOAD_TYPE("openvpn");
        ui->type->addItem(tr("Custom (%1 outbound)").arg(software_core_name), "internal");
        ui->type->addItem(tr("Custom (%1 config)").arg(software_core_name), "internal-full");
        ui->type->addItem(tr("Custom (Extra Core)"), "custom");
        LOAD_TYPE("chain");

        // type changed
        connect(ui->type, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [=](int index) {
            typeSelected(ui->type->itemData(index).toString());
        });
    } else {
        this->ent = NekoRay::profileManager->GetProfile(profileOrGroupId);
        if (this->ent == nullptr) return;
        this->type = ent->type;
        ui->type->setVisible(false);
        ui->type_l->setVisible(false);
    }

    // mod4: domain/IP swap button next to address field
    swapButton = new QPushButton(this);
    swapButton->setToolTip(tr("Swap address between domain and resolved IP(s). "
                              "First click resolves the domain (DoH first) and caches the IPs in this profile. "
                              "SNI/host keep the domain so IP mode still connects."));
    ui->gridLayout_2->addWidget(swapButton, 2, 2);
    connect(swapButton, &QPushButton::clicked, this, [=] {
        if (ent == nullptr) return;
        auto bean = ent->bean.data();
        bean->serverAddress = ui->address->text().trimmed();
        // sync stream SNI/host from UI so preservation sees current values
        auto stream = GetStreamSettings(bean);
        if (stream != nullptr) {
            stream->sni = ui->sni->text();
            stream->host = ui->host->text();
        }
        auto applySwap = [=] {
            auto next = NekoRay::tools::SwapBeanAddress(bean);
            if (next.isEmpty()) {
                QMessageBox::warning(this, tr("Swap address"), tr("Cannot swap: no domain/IPs known for this profile."));
                return;
            }
            ui->address->setText(next);
            if (stream != nullptr) {
                ui->sni->setText(stream->sni);
                ui->host->setText(stream->host);
            }
            if (auto *sniEdit = innerWidget->findChild<QLineEdit *>("sni")) {
                QString beanSni;
                if (auto *b = dynamic_cast<NekoRay::fmt::HysteriaBean *>(bean)) beanSni = b->sni;
                if (auto *b = dynamic_cast<NekoRay::fmt::Hysteria2Bean *>(bean)) beanSni = b->sni;
                if (auto *b = dynamic_cast<NekoRay::fmt::NaiveBean *>(bean)) beanSni = b->sni;
                if (!beanSni.isEmpty() && sniEdit->text().isEmpty()) sniEdit->setText(beanSni);
            }
            if (auto *ovpnEditor = dynamic_cast<EditOpenVpn *>(innerWidget)) ovpnEditor->syncConfigTextFromBean();
            updateSwapButton();
            MW_show_log(tr("[Swap] %1 address is now %2 (%3). Click OK to save.")
                            .arg(bean->DisplayTypeAndName(), next, NekoRay::tools::SwapStateLabel(bean)));
        };
        auto domain = NekoRay::tools::BeanDomain(bean);
        if (domain.isEmpty()) {
            QMessageBox::warning(this, tr("Swap address"),
                                 tr("This profile has an IP address and no stored domain, so there is nothing to swap with."));
            return;
        }
        if (!bean->addr_ips.isEmpty()) {
            applySwap();
            return;
        }
        swapButton->setEnabled(false);
        swapButton->setText(tr("Resolving..."));
        NekoRay::tools::ResolveDomainAsync(domain, [=](const QStringList &ips, const QString &source, const QString &error) {
            runOnUiThread([=] {
                swapButton->setEnabled(true);
                if (ips.isEmpty()) {
                    QMessageBox::warning(this, tr("Swap address"),
                                         tr("Resolving %1 failed: %2").arg(domain, error));
                    updateSwapButton();
                    return;
                }
                bean->addr_domain = domain;
                bean->addr_ips = ips;
                MW_show_log(tr("[Swap] %1 -> %2 (via %3)").arg(domain, ips.join(", "), source));
                applySwap();
            }, this);
        });
    });
    connect(ui->address, &QLineEdit::textChanged, this, [=] { updateSwapButton(); });

    typeSelected(this->type);
    MakeDialogResizableScrollable(this, "edit-profile");
}

void DialogEditProfile::updateSwapButton() {
    if (swapButton == nullptr || ent == nullptr) return;
    auto bean = ent->bean.data();
    QString reason;
    bool swappable = NekoRay::tools::BeanAddressSwappable(bean, &reason);
    swapButton->setVisible(swappable && ui->address->isVisible());
    if (!swappable) return;
    // label reflects the address currently in the field
    auto saved = bean->serverAddress;
    bean->serverAddress = ui->address->text().trimmed();
    auto state = NekoRay::tools::SwapStateLabel(bean);
    bean->serverAddress = saved;
    swapButton->setText(tr("Swap: %1").arg(state));
}

DialogEditProfile::~DialogEditProfile() {
    delete ui;
}

void DialogEditProfile::typeSelected(const QString &newType) {
    QString customType;
    type = newType;
    bool validType = true;

    if (type == "socks" || type == "http") {
        auto _innerWidget = new EditSocksHttp(this);
        innerWidget = _innerWidget;
        innerEditor = _innerWidget;
    } else if (type == "shadowsocks") {
        auto _innerWidget = new EditShadowSocks(this);
        innerWidget = _innerWidget;
        innerEditor = _innerWidget;
    } else if (type == "chain") {
        auto _innerWidget = new EditChain(this);
        innerWidget = _innerWidget;
        innerEditor = _innerWidget;
    } else if (type == "vmess") {
        auto _innerWidget = new EditVMess(this);
        innerWidget = _innerWidget;
        innerEditor = _innerWidget;
    } else if (type == "trojan" || type == "vless") {
        auto _innerWidget = new EditTrojanVLESS(this);
        innerWidget = _innerWidget;
        innerEditor = _innerWidget;
    } else if (type == "naive") {
        auto _innerWidget = new EditNaive(this);
        innerWidget = _innerWidget;
        innerEditor = _innerWidget;
    } else if (type == "hysteria") {
        auto _innerWidget = new EditHysteria(this);
        innerWidget = _innerWidget;
        innerEditor = _innerWidget;
    } else if (type == "hysteria2") {
        auto _innerWidget = new EditHysteria2(this);
        innerWidget = _innerWidget;
        innerEditor = _innerWidget;
    } else if (type == "ssh") {
        auto _innerWidget = new EditSSH(this);
        innerWidget = _innerWidget;
        innerEditor = _innerWidget;
    } else if (type == "wireguard" || type == "amneziawg") {
        auto _innerWidget = new EditWireGuard(this);
        innerWidget = _innerWidget;
        innerEditor = _innerWidget;
    } else if (type == "dnstt") {
        auto _innerWidget = new EditDnstt(this);
        innerWidget = _innerWidget;
        innerEditor = _innerWidget;
    } else if (type == "slipstream") {
        auto _innerWidget = new EditSlipstream(this);
        innerWidget = _innerWidget;
        innerEditor = _innerWidget;
    } else if (type == "openvpn") {
        auto _innerWidget = new EditOpenVpn(this);
        innerWidget = _innerWidget;
        innerEditor = _innerWidget;
    } else if (type == "custom" || type == "internal" || type == "internal-full") {
        auto _innerWidget = new EditCustom(this);
        innerWidget = _innerWidget;
        innerEditor = _innerWidget;
        customType = newEnt ? type : ent->CustomBean()->core;
        if (customType != "custom") _innerWidget->preset_core = customType;
        type = "custom";
    } else {
        validType = false;
    }

    if (!validType) {
        MessageBoxWarning(newType, "Wrong type");
        return;
    }

    if (newEnt) {
        this->ent = NekoRay::ProfileManager::NewProxyEntity(type);
        this->ent->gid = groupId;
    }

    // hide some widget
    auto showAddressPort = type != "chain" && type != "dnstt" && type != "slipstream" && customType != "internal" && customType != "internal-full";
    ui->address->setVisible(showAddressPort);
    ui->address_l->setVisible(showAddressPort);
    ui->port->setVisible(showAddressPort);
    ui->port_l->setVisible(showAddressPort);

    // 右边 stream
    auto stream = GetStreamSettings(ent->bean.data());
    if (stream != nullptr) {
        ui->right_all_w->setVisible(true);
        ui->network->setCurrentText(stream->network);
        ui->security->setCurrentText(stream->security);
        ui->packet_encoding->setCurrentText(stream->packet_encoding);
        ui->path->setText(stream->path);
        ui->host->setText(stream->host);
        ui->sni->setText(stream->sni);
        ui->alpn->setText(stream->alpn);
        ui->utlsFingerprint->setCurrentText(stream->utlsFingerprint);
        ui->insecure->setChecked(stream->allow_insecure);
        ui->header_type->setCurrentText(stream->header_type);
        ui->ws_early_data_name->setText(stream->ws_early_data_name);
        ui->ws_early_data_length->setText(Int2String(stream->ws_early_data_length));
        ui->reality_pbk->setText(stream->reality_pbk);
        ui->reality_sid->setText(stream->reality_sid);
        ui->reality_spx->setText(stream->reality_spx);
        ui->xhttp_mode->setCurrentText(stream->xhttp_mode);
        ui->xhttp_extra->setText(stream->xhttp_extra);
        CACHE.certificate = stream->certificate;
    } else {
        ui->right_all_w->setVisible(false);
    }

    // left: custom
    CACHE.custom_config = ent->bean->custom_config;
    CACHE.custom_outbound = ent->bean->custom_outbound;
    bool show_custom_config = true;
    bool show_custom_outbound = true;
    if (type == "chain") {
        show_custom_outbound = false;
    } else if (type == "custom") {
        if (customType == "internal") {
            show_custom_outbound = false;
        } else if (customType == "internal-full") {
            show_custom_outbound = false;
            show_custom_config = false;
        }
    }
    ui->custom_box->setVisible(show_custom_outbound);
    ui->custom_global_box->setVisible(show_custom_config);

    // 左边 bean
    auto old = ui->bean->layout()->itemAt(0)->widget();
    ui->bean->layout()->removeWidget(old);
    innerWidget->layout()->setContentsMargins(0, 0, 0, 0);
    ui->bean->layout()->addWidget(innerWidget);
    ui->bean->setTitle(ent->bean->DisplayType());
    delete old;

    // 左边 bean inner editor
    innerEditor->get_edit_dialog = [&]() { return (QWidget *) this; };
    innerEditor->get_edit_text_name = [&]() { return ui->name->text(); };
    innerEditor->get_edit_text_serverAddress = [&]() { return ui->address->text(); };
    innerEditor->get_edit_text_serverPort = [&]() { return ui->port->text(); };
    innerEditor->editor_cache_updated = [=] { editor_cache_updated_impl(); };
    innerEditor->onStart(ent);

    // 左边 common
    ui->name->setText(ent->bean->name);
    ui->address->setText(ent->bean->serverAddress);
    updateSwapButton();
    ui->port->setText(Int2String(ent->bean->serverPort));
    ui->port->setValidator(QRegExpValidator_Number);

    // 星号
    ADD_ASTERISK(this);

    // 设置 for NekoBox
    if (IS_NEKO_BOX) {
        if (type == "vmess" || type == "vless") {
            ui->packet_encoding->setVisible(true);
            ui->packet_encoding_l->setVisible(true);
        } else {
            ui->packet_encoding->setVisible(false);
            ui->packet_encoding_l->setVisible(false);
        }
        if (type == "vmess" || type == "vless" || type == "trojan") {
            ui->network_l->setVisible(true);
            ui->network->setVisible(true);
            ui->network_box->setVisible(true);
        } else {
            ui->network_l->setVisible(false);
            ui->network->setVisible(false);
            ui->network_box->setVisible(false);
        }
        if (type == "vmess" || type == "vless" || type == "trojan" || type == "http") {
            ui->security->setVisible(true);
            ui->security_l->setVisible(true);
        } else {
            ui->security->setVisible(false);
            ui->security_l->setVisible(false);
        }
        // 设置 是否可见
        int streamBoxVisible = 0;
        for (auto label: ui->stream_box->findChildren<QLabel *>()) {
            if (!label->isHidden()) streamBoxVisible++;
        }
        ui->stream_box->setVisible(streamBoxVisible);
    }

    // 载入 type 之后，有些类型没有右边的设置
    auto rightNoBox = (ui->stream_box->isHidden() && ui->network_box->isHidden() && ui->security_box->isHidden());
    if (rightNoBox && !ui->right_all_w->isHidden()) {
        ui->right_all_w->setVisible(false);
    }

    editor_cache_updated_impl();
    ADJUST_SIZE

    // 第一次显示
    if (isHidden()) {
        runOnUiThread([=] { show(); }, this);
    }
}

void DialogEditProfile::accept() {
    // 左边
    ent->bean->name = ui->name->text();
    ent->bean->serverAddress = ui->address->text().trimmed();
    // mod4: typed a new domain that is not the remembered one -> stale IPs
    if (!IsIpAddress(ent->bean->serverAddress) && !ent->bean->addr_domain.isEmpty() &&
        ent->bean->serverAddress != ent->bean->addr_domain) {
        ent->bean->addr_domain = ent->bean->serverAddress;
        ent->bean->addr_ips.clear();
    }
    ent->bean->serverPort = ui->port->text().toInt();

    // bean
    if (!innerEditor->onEnd()) {
        return;
    }

    // 右边 stream
    auto stream = GetStreamSettings(ent->bean.data());
    if (stream != nullptr) {
        stream->network = ui->network->currentText();
        stream->security = ui->security->currentText();
        stream->packet_encoding = ui->packet_encoding->currentText();
        stream->path = ui->path->text();
        stream->host = ui->host->text();
        stream->sni = ui->sni->text();
        stream->alpn = ui->alpn->text();
        stream->utlsFingerprint = ui->utlsFingerprint->currentText();
        stream->allow_insecure = ui->insecure->isChecked();
        stream->header_type = ui->header_type->currentText();
        stream->ws_early_data_name = ui->ws_early_data_name->text();
        stream->ws_early_data_length = ui->ws_early_data_length->text().toInt();
        stream->certificate = CACHE.certificate;
        stream->reality_pbk = ui->reality_pbk->text();
        stream->reality_sid = ui->reality_sid->text();
        stream->reality_spx = ui->reality_spx->text();
        stream->xhttp_mode = ui->xhttp_mode->currentText();
        stream->xhttp_extra = ui->xhttp_extra->text();
    }

    // cached custom
    ent->bean->custom_outbound = CACHE.custom_outbound;
    ent->bean->custom_config = CACHE.custom_config;

    // finish
    QStringList msg = {"accept"};

    if (newEnt) {
        auto ok = NekoRay::profileManager->AddProfile(ent);
        if (!ok) {
            MessageBoxWarning("???", "id exists");
        }
    } else {
        auto changed = ent->Save();
        if (changed && NekoRay::dataStore->started_id == ent->id) msg << "restart";
    }

    MW_dialog_message(Dialog_DialogEditProfile, msg.join(","));
    QDialog::accept();
}

// cached editor (dialog)

void DialogEditProfile::editor_cache_updated_impl() {
    if (CACHE.certificate.isEmpty()) {
        ui->certificate_edit->setText(tr("Not set"));
    } else {
        ui->certificate_edit->setText(tr("Already set"));
    }
    if (CACHE.custom_outbound.isEmpty()) {
        ui->custom_outbound_edit->setText(tr("Not set"));
    } else {
        ui->custom_outbound_edit->setText(tr("Already set"));
    }
    if (CACHE.custom_config.isEmpty()) {
        ui->custom_config_edit->setText(tr("Not set"));
    } else {
        ui->custom_config_edit->setText(tr("Already set"));
    }

    // CACHE macro
    for (auto a: innerEditor->get_editor_cached()) {
        if (a.second.isEmpty()) {
            a.first->setText(tr("Not set"));
        } else {
            a.first->setText(tr("Already set"));
        }
    }
}

void DialogEditProfile::on_custom_outbound_edit_clicked() {
    C_EDIT_JSON_ALLOW_EMPTY(custom_outbound)
    editor_cache_updated_impl();
}

void DialogEditProfile::on_custom_config_edit_clicked() {
    C_EDIT_JSON_ALLOW_EMPTY(custom_config)
    editor_cache_updated_impl();
}

void DialogEditProfile::on_certificate_edit_clicked() {
    bool ok;
    auto txt = QInputDialog::getMultiLineText(this, tr("Certificate"), "", CACHE.certificate, &ok);
    if (ok) {
        CACHE.certificate = txt;
        editor_cache_updated_impl();
    }
}
