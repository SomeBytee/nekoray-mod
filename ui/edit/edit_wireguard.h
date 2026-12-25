#pragma once

#include <QWidget>
#include "profile_editor.h"

class QLineEdit;
class QCheckBox;

class EditWireGuard : public QWidget, public ProfileEditor {
public:
    explicit EditWireGuard(QWidget *parent = nullptr);

    void onStart(QSharedPointer<NekoRay::ProxyEntity> _ent) override;

    bool onEnd() override;

private:
    QSharedPointer<NekoRay::ProxyEntity> ent;

    QCheckBox *amnezia;
    QLineEdit *privateKey;
    QLineEdit *peerPublicKey;
    QLineEdit *presharedKey;
    QLineEdit *addresses;
    QLineEdit *dns;
    QLineEdit *allowedIPs;
    QLineEdit *mtu;
    QLineEdit *persistentKeepalive;
    QLineEdit *reserved;
    // AmneziaWG params
    QLineEdit *jc, *jmin, *jmax, *s1, *s2, *s3, *s4;
    QLineEdit *h1, *h2, *h3, *h4, *i1, *i2, *i3, *i4, *i5;
    QLineEdit *headerProtectionKey, *contentPaddingAddition;
    QCheckBox *randomTrailers, *disableCookies;
    QWidget *awgBox;
};
