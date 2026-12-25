#include "edit_wireguard.h"

#include "fmt/WireGuardBean.hpp"

#include <QCheckBox>
#include <QFormLayout>
#include <QGridLayout>
#include <QGroupBox>
#include <QLabel>
#include <QLineEdit>

EditWireGuard::EditWireGuard(QWidget *parent) : QWidget(parent) {
    auto layout = new QFormLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);

    amnezia = new QCheckBox(tr("AmneziaWG (obfuscation)"), this);
    layout->addRow("", amnezia);

    privateKey = new QLineEdit(this);
    layout->addRow(tr("Private key"), privateKey);
    peerPublicKey = new QLineEdit(this);
    layout->addRow(tr("Peer public key"), peerPublicKey);
    presharedKey = new QLineEdit(this);
    layout->addRow(tr("Preshared key"), presharedKey);
    addresses = new QLineEdit(this);
    addresses->setPlaceholderText("10.0.0.2/32, fd00::2/128");
    layout->addRow(tr("Address"), addresses);
    dns = new QLineEdit(this);
    dns->setPlaceholderText("1.1.1.1, 8.8.8.8");
    layout->addRow(tr("DNS"), dns);
    allowedIPs = new QLineEdit(this);
    layout->addRow(tr("Allowed IPs"), allowedIPs);
    mtu = new QLineEdit(this);
    mtu->setPlaceholderText(tr("0 = default"));
    layout->addRow(tr("MTU"), mtu);
    persistentKeepalive = new QLineEdit(this);
    persistentKeepalive->setPlaceholderText(tr("seconds, 0 = off"));
    layout->addRow(tr("Persistent keepalive"), persistentKeepalive);
    reserved = new QLineEdit(this);
    reserved->setPlaceholderText(tr("optional, e.g. 1,2,3"));
    layout->addRow(tr("Reserved"), reserved);

    // AmneziaWG obfuscation params, compact grid
    awgBox = new QGroupBox(tr("AmneziaWG parameters"), this);
    auto grid = new QGridLayout(awgBox);
    struct Field {
        const char *label;
        QLineEdit **edit;
    };
    Field fields[] = {
        {"Jc", &jc}, {"Jmin", &jmin}, {"Jmax", &jmax}, {"S1", &s1},
        {"S2", &s2}, {"S3", &s3}, {"S4", &s4}, {"H1", &h1},
        {"H2", &h2}, {"H3", &h3}, {"H4", &h4}, {"I1", &i1},
        {"I2", &i2}, {"I3", &i3}, {"I4", &i4}, {"I5", &i5},
        {"HeaderProtectionKey", &headerProtectionKey},
        {"ContentPaddingAddition", &contentPaddingAddition},
    };
    int row = 0, col = 0;
    for (auto &f: fields) {
        *f.edit = new QLineEdit(awgBox);
        grid->addWidget(new QLabel(f.label, awgBox), row, col * 2);
        grid->addWidget(*f.edit, row, col * 2 + 1);
        if (++col == 2) {
            col = 0;
            row++;
        }
    }
    randomTrailers = new QCheckBox(tr("RandomTrailers (AWG 3.1)"), awgBox);
    grid->addWidget(randomTrailers, row + 1, 0, 1, 2);
    disableCookies = new QCheckBox(tr("DisableCookies (AWG 3.1)"), awgBox);
    grid->addWidget(disableCookies, row + 1, 2, 1, 2);
    layout->addRow(awgBox);
    connect(amnezia, &QCheckBox::toggled, awgBox, &QWidget::setVisible);
}

void EditWireGuard::onStart(QSharedPointer<NekoRay::ProxyEntity> _ent) {
    this->ent = _ent;
    auto bean = this->ent->WireGuardBean();
    amnezia->setChecked(bean->amnezia);
    awgBox->setVisible(bean->amnezia);
    privateKey->setText(bean->privateKey);
    peerPublicKey->setText(bean->peerPublicKey);
    presharedKey->setText(bean->presharedKey);
    addresses->setText(bean->addresses);
    dns->setText(bean->dns);
    allowedIPs->setText(bean->allowedIPs);
    mtu->setText(bean->mtu > 0 ? QString::number(bean->mtu) : "");
    persistentKeepalive->setText(bean->persistentKeepalive > 0 ? QString::number(bean->persistentKeepalive) : "");
    reserved->setText(bean->reserved);
    auto setInt = [](QLineEdit *e, int v) { e->setText(v > 0 ? QString::number(v) : ""); };
    setInt(jc, bean->jc); setInt(jmin, bean->jmin); setInt(jmax, bean->jmax);
    setInt(s1, bean->s1); setInt(s2, bean->s2); setInt(s3, bean->s3); setInt(s4, bean->s4);
    h1->setText(bean->h1); h2->setText(bean->h2); h3->setText(bean->h3); h4->setText(bean->h4);
    i1->setText(bean->i1); i2->setText(bean->i2); i3->setText(bean->i3); i4->setText(bean->i4); i5->setText(bean->i5);
    headerProtectionKey->setText(bean->headerProtectionKey);
    contentPaddingAddition->setText(bean->contentPaddingAddition);
    randomTrailers->setChecked(bean->randomTrailers);
    disableCookies->setChecked(bean->disableCookies);
}

bool EditWireGuard::onEnd() {
    auto bean = this->ent->WireGuardBean();
    bean->amnezia = amnezia->isChecked();
    bean->privateKey = privateKey->text().trimmed();
    bean->peerPublicKey = peerPublicKey->text().trimmed();
    bean->presharedKey = presharedKey->text().trimmed();
    bean->addresses = addresses->text().trimmed();
    bean->dns = dns->text().trimmed();
    bean->allowedIPs = allowedIPs->text().trimmed();
    bean->mtu = mtu->text().trimmed().toInt();
    bean->persistentKeepalive = persistentKeepalive->text().trimmed().toInt();
    bean->reserved = reserved->text().trimmed();
    bean->jc = jc->text().trimmed().toInt();
    bean->jmin = jmin->text().trimmed().toInt();
    bean->jmax = jmax->text().trimmed().toInt();
    bean->s1 = s1->text().trimmed().toInt();
    bean->s2 = s2->text().trimmed().toInt();
    bean->s3 = s3->text().trimmed().toInt();
    bean->s4 = s4->text().trimmed().toInt();
    bean->h1 = h1->text().trimmed(); bean->h2 = h2->text().trimmed();
    bean->h3 = h3->text().trimmed(); bean->h4 = h4->text().trimmed();
    bean->i1 = i1->text().trimmed(); bean->i2 = i2->text().trimmed();
    bean->i3 = i3->text().trimmed(); bean->i4 = i4->text().trimmed(); bean->i5 = i5->text().trimmed();
    bean->headerProtectionKey = headerProtectionKey->text().trimmed();
    bean->contentPaddingAddition = contentPaddingAddition->text().trimmed();
    bean->randomTrailers = randomTrailers->isChecked();
    bean->disableCookies = disableCookies->isChecked();
    return true;
}
