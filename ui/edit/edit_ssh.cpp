#include "edit_ssh.h"

#include "fmt/SSHBean.hpp"

#include <QCheckBox>
#include <QFormLayout>
#include <QInputDialog>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>

EditSSH::EditSSH(QWidget *parent) : QWidget(parent) {
    auto layout = new QFormLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);

    username = new QLineEdit(this);
    layout->addRow(tr("Username"), username);

    password = new QLineEdit(this);
    password->setEchoMode(QLineEdit::PasswordEchoOnEdit);
    layout->addRow(tr("Password"), password);

    privateKey = new QLineEdit(this);
    privateKey->setPlaceholderText(tr("key file path, e.g. C:/Users/you/.ssh/id_ed25519"));
    layout->addRow(tr("Private key file"), privateKey);

    privateKeyEdit = new QPushButton(tr("Edit"), this);
    layout->addRow(tr("Private key (PEM text)"), privateKeyEdit);
    connect(privateKeyEdit, &QPushButton::clicked, this, [=] {
        bool ok;
        auto txt = QInputDialog::getMultiLineText(this, tr("Private key (PEM text)"), "", privateKeyText, &ok);
        if (ok) {
            privateKeyText = txt;
            privateKeyEdited = true;
            editor_cache_updated();
        }
    });

    privateKeyPassphrase = new QLineEdit(this);
    privateKeyPassphrase->setEchoMode(QLineEdit::PasswordEchoOnEdit);
    layout->addRow(tr("Key passphrase"), privateKeyPassphrase);

    hostKeyFingerprint = new QLineEdit(this);
    hostKeyFingerprint->setPlaceholderText("SHA256:...");
    layout->addRow(tr("Host key fingerprint"), hostKeyFingerprint);

    insecureIgnoreHostKey = new QCheckBox(tr("Ignore host key (insecure)"), this);
    layout->addRow("", insecureIgnoreHostKey);

    localForwards = new QPlainTextEdit(this);
    localForwards->setPlaceholderText(tr("optional, one per line: 8080:example.com:80"));
    localForwards->setMaximumHeight(60);
    layout->addRow(tr("Local forwards"), localForwards);
}

void EditSSH::onStart(QSharedPointer<NekoRay::ProxyEntity> _ent) {
    this->ent = _ent;
    auto bean = this->ent->SSHBean();

    username->setText(bean->username);
    password->setText(bean->password);
    privateKeyText = bean->privateKey;
    privateKeyEdited = false;
    // show the path in the line edit; PEM text stays behind the Edit button
    privateKey->setText(bean->privateKey.contains("PRIVATE KEY") ? "" : bean->privateKey);
    privateKeyPassphrase->setText(bean->privateKeyPassphrase);
    hostKeyFingerprint->setText(bean->hostKeyFingerprint);
    insecureIgnoreHostKey->setChecked(bean->insecureIgnoreHostKey);
    localForwards->setPlainText(bean->localForwards);
}

bool EditSSH::onEnd() {
    auto bean = this->ent->SSHBean();

    bean->username = username->text().trimmed();
    bean->password = password->text();
    if (privateKeyEdited) {
        bean->privateKey = privateKeyText;
    } else if (!privateKey->text().trimmed().isEmpty()) {
        bean->privateKey = privateKey->text().trimmed();
    } else if (!privateKeyText.contains("PRIVATE KEY")) {
        bean->privateKey = "";
    }
    bean->privateKeyPassphrase = privateKeyPassphrase->text();
    bean->hostKeyFingerprint = hostKeyFingerprint->text().trimmed();
    bean->insecureIgnoreHostKey = insecureIgnoreHostKey->isChecked();
    bean->localForwards = localForwards->toPlainText().trimmed();

    return true;
}

QList<QPair<QPushButton *, QString>> EditSSH::get_editor_cached() {
    return {
        {privateKeyEdit, privateKeyText.contains("PRIVATE KEY") ? privateKeyText : ""},
    };
}
