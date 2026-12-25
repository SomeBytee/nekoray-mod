#include "edit_hysteria2.h"

#include "fmt/Hysteria2Bean.hpp"

#include <QCheckBox>
#include <QComboBox>
#include <QFormLayout>
#include <QInputDialog>
#include <QLineEdit>
#include <QPushButton>

EditHysteria2::EditHysteria2(QWidget *parent) : QWidget(parent) {
    auto layout = new QFormLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);

    auth = new QLineEdit(this);
    layout->addRow(tr("Auth (password)"), auth);

    obfsType = new QComboBox(this);
    obfsType->addItems({"", "salamander", "gecko"});
    layout->addRow(tr("Obfs type"), obfsType);

    obfsPassword = new QLineEdit(this);
    layout->addRow(tr("Obfs password"), obfsPassword);

    sni = new QLineEdit(this);
    sni->setObjectName("sni");
    layout->addRow(tr("SNI"), sni);

    allowInsecure = new QCheckBox(tr("Allow insecure"), this);
    layout->addRow("", allowInsecure);

    pinSHA256 = new QLineEdit(this);
    pinSHA256->setPlaceholderText("BA:88:45:17:...");
    layout->addRow(tr("Pin SHA256"), pinSHA256);

    uploadMbps = new QLineEdit(this);
    uploadMbps->setPlaceholderText(tr("0 = auto (BBR)"));
    layout->addRow(tr("Upload Mbps"), uploadMbps);

    downloadMbps = new QLineEdit(this);
    downloadMbps->setPlaceholderText(tr("0 = auto (BBR)"));
    layout->addRow(tr("Download Mbps"), downloadMbps);

    hopPort = new QLineEdit(this);
    hopPort->setPlaceholderText("20000-50000");
    layout->addRow(tr("Port hopping range"), hopPort);

    hopInterval = new QLineEdit(this);
    layout->addRow(tr("Hop interval (s)"), hopInterval);

    fastOpen = new QCheckBox(tr("Fast open"), this);
    layout->addRow("", fastOpen);

    lazy = new QCheckBox(tr("Lazy (connect on demand)"), this);
    layout->addRow("", lazy);

    certificate = new QPushButton(tr("Edit"), this);
    layout->addRow(tr("CA certificate"), certificate);
    connect(certificate, &QPushButton::clicked, this, [=] {
        bool ok;
        auto txt = QInputDialog::getMultiLineText(this, tr("CA certificate"), "", caText, &ok);
        if (ok) {
            caText = txt;
            editor_cache_updated();
        }
    });
}

void EditHysteria2::onStart(QSharedPointer<NekoRay::ProxyEntity> _ent) {
    this->ent = _ent;
    auto bean = this->ent->Hysteria2Bean();

    auth->setText(bean->auth);
    obfsType->setCurrentText(bean->obfsType);
    obfsPassword->setText(bean->obfsPassword);
    sni->setText(bean->sni);
    allowInsecure->setChecked(bean->allowInsecure);
    pinSHA256->setText(bean->pinSHA256);
    uploadMbps->setText(Int2String(bean->uploadMbps));
    downloadMbps->setText(Int2String(bean->downloadMbps));
    hopPort->setText(bean->hopPort);
    hopInterval->setText(Int2String(bean->hopInterval));
    fastOpen->setChecked(bean->fastOpen);
    lazy->setChecked(bean->lazy);
    caText = bean->caText;
}

bool EditHysteria2::onEnd() {
    auto bean = this->ent->Hysteria2Bean();

    bean->auth = auth->text();
    bean->obfsType = obfsType->currentText();
    bean->obfsPassword = obfsPassword->text();
    bean->sni = sni->text();
    bean->allowInsecure = allowInsecure->isChecked();
    bean->pinSHA256 = pinSHA256->text().trimmed();
    bean->uploadMbps = uploadMbps->text().toInt();
    bean->downloadMbps = downloadMbps->text().toInt();
    bean->hopPort = hopPort->text().trimmed();
    bean->hopInterval = hopInterval->text().toInt();
    bean->fastOpen = fastOpen->isChecked();
    bean->lazy = lazy->isChecked();
    bean->caText = caText;

    return true;
}

QList<QPair<QPushButton *, QString>> EditHysteria2::get_editor_cached() {
    return {
        {certificate, caText},
    };
}
