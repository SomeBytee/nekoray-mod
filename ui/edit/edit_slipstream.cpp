#include "edit_slipstream.h"

#include "fmt/SlipstreamBean.hpp"

#include <QCheckBox>
#include <QComboBox>
#include <QFormLayout>
#include <QLineEdit>

EditSlipstream::EditSlipstream(QWidget *parent) : QWidget(parent) {
    auto layout = new QFormLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);

    domain = new QLineEdit(this);
    domain->setPlaceholderText("t.example.com");
    layout->addRow(tr("Tunnel domain"), domain);
    resolver = new QLineEdit(this);
    resolver->setPlaceholderText("1.1.1.1:53");
    layout->addRow(tr("Resolver"), resolver);
    congestionControl = new QComboBox(this);
    congestionControl->setEditable(true);
    congestionControl->addItems({"", "bbr", "dcubic"});
    layout->addRow(tr("Congestion control"), congestionControl);
    allowInsecure = new QCheckBox(tr("Allow insecure"), this);
    layout->addRow("", allowInsecure);
    extraArgs = new QLineEdit(this);
    extraArgs->setPlaceholderText(tr("optional extra slipstream-client arguments"));
    layout->addRow(tr("Extra arguments"), extraArgs);
}

void EditSlipstream::onStart(QSharedPointer<NekoRay::ProxyEntity> _ent) {
    this->ent = _ent;
    auto bean = this->ent->SlipstreamBean();
    domain->setText(bean->domain);
    resolver->setText(bean->resolver);
    congestionControl->setCurrentText(bean->congestionControl);
    allowInsecure->setChecked(bean->allowInsecure);
    extraArgs->setText(bean->extraArgs);
}

bool EditSlipstream::onEnd() {
    auto bean = this->ent->SlipstreamBean();
    bean->domain = domain->text().trimmed();
    bean->resolver = resolver->text().trimmed();
    bean->congestionControl = congestionControl->currentText().trimmed();
    bean->allowInsecure = allowInsecure->isChecked();
    bean->extraArgs = extraArgs->text().trimmed();
    bean->SyncServerFromResolver();
    return true;
}
