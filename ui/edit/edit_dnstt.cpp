#include "edit_dnstt.h"

#include "fmt/DnsttBean.hpp"

#include <QCheckBox>
#include <QComboBox>
#include <QFormLayout>
#include <QLineEdit>

EditDnstt::EditDnstt(QWidget *parent) : QWidget(parent) {
    auto layout = new QFormLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);

    domain = new QLineEdit(this);
    domain->setPlaceholderText("t.example.com");
    layout->addRow(tr("Tunnel domain"), domain);
    pubkey = new QLineEdit(this);
    pubkey->setPlaceholderText(tr("server public key (hex)"));
    layout->addRow(tr("Public key"), pubkey);
    resolverType = new QComboBox(this);
    resolverType->addItems({"udp", "doh", "dot"});
    layout->addRow(tr("Resolver type"), resolverType);
    resolver = new QLineEdit(this);
    resolver->setPlaceholderText(tr("1.1.1.1:53 or https://dns.google/dns-query"));
    layout->addRow(tr("Resolver"), resolver);
    allowInsecure = new QCheckBox(tr("Allow insecure (DoH/DoT certificate)"), this);
    layout->addRow("", allowInsecure);
    extraArgs = new QLineEdit(this);
    extraArgs->setPlaceholderText(tr("optional extra dnstt-client arguments"));
    layout->addRow(tr("Extra arguments"), extraArgs);
}

void EditDnstt::onStart(QSharedPointer<NekoRay::ProxyEntity> _ent) {
    this->ent = _ent;
    auto bean = this->ent->DnsttBean();
    domain->setText(bean->domain);
    pubkey->setText(bean->pubkey);
    resolverType->setCurrentText(bean->resolverType);
    resolver->setText(bean->resolver);
    allowInsecure->setChecked(bean->allowInsecure);
    extraArgs->setText(bean->extraArgs);
}

bool EditDnstt::onEnd() {
    auto bean = this->ent->DnsttBean();
    bean->domain = domain->text().trimmed();
    bean->pubkey = pubkey->text().trimmed();
    bean->resolverType = resolverType->currentText();
    bean->resolver = resolver->text().trimmed();
    bean->allowInsecure = allowInsecure->isChecked();
    bean->extraArgs = extraArgs->text().trimmed();
    bean->SyncServerFromResolver();
    return true;
}
