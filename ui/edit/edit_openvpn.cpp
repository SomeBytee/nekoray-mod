#include "edit_openvpn.h"

#include "fmt/OpenVpnBean.hpp"

#include <QCheckBox>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QInputDialog>
#include <QLineEdit>
#include <QPushButton>

EditOpenVpn::EditOpenVpn(QWidget *parent) : QWidget(parent) {
    auto layout = new QFormLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);

    username = new QLineEdit(this);
    layout->addRow(tr("Username"), username);
    password = new QLineEdit(this);
    password->setEchoMode(QLineEdit::PasswordEchoOnEdit);
    layout->addRow(tr("Password"), password);
    allowInsecure = new QCheckBox(tr("Allow insecure (relax server certificate name check)"), this);
    layout->addRow("", allowInsecure);

    configEdit = new QPushButton(tr("Edit"), this);
    layout->addRow(tr("OpenVPN config (.ovpn)"), configEdit);
    connect(configEdit, &QPushButton::clicked, this, [=] {
        bool ok;
        auto txt = QInputDialog::getMultiLineText(this, tr("OpenVPN config (.ovpn)"), "", configText, &ok);
        if (ok) {
            configText = txt;
            editor_cache_updated();
        }
    });

    configLoadFile = new QPushButton(tr("Load from file..."), this);
    layout->addRow("", configLoadFile);
    connect(configLoadFile, &QPushButton::clicked, this, [=] {
        auto fn = QFileDialog::getOpenFileName(this, tr("OpenVPN config"), "",
                                               tr("OpenVPN config (*.ovpn *.conf);;All files (*)"));
        if (fn.isEmpty()) return;
        QFile f(fn);
        if (f.open(QIODevice::ReadOnly)) {
            configText = QString::fromUtf8(f.readAll());
            editor_cache_updated();
        }
    });
}

void EditOpenVpn::onStart(QSharedPointer<NekoRay::ProxyEntity> _ent) {
    this->ent = _ent;
    auto bean = this->ent->OpenVpnBean();
    username->setText(bean->username);
    password->setText(bean->password);
    allowInsecure->setChecked(bean->allowInsecure);
    configText = bean->configText;
}

bool EditOpenVpn::onEnd() {
    auto bean = this->ent->OpenVpnBean();
    bean->username = username->text().trimmed();
    bean->password = password->text();
    bean->allowInsecure = allowInsecure->isChecked();
    if (!configText.trimmed().isEmpty() && configText != bean->configText) {
        // re-derive remote/proto from the edited config, keep credentials
        auto user = bean->username, pass = bean->password;
        auto insecure = bean->allowInsecure;
        if (!bean->TryParseConfig(configText)) {
            bean->configText = configText;
        }
        bean->username = user;
        bean->password = pass;
        bean->allowInsecure = insecure;
    }
    return true;
}

QList<QPair<QPushButton *, QString>> EditOpenVpn::get_editor_cached() {
    return {{configEdit, configText}};
}

void EditOpenVpn::syncConfigTextFromBean() {
    if (ent != nullptr) configText = ent->OpenVpnBean()->configText;
}
