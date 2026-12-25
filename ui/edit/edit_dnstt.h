#pragma once

#include <QWidget>
#include "profile_editor.h"

class QLineEdit;
class QCheckBox;
class QComboBox;

class EditDnstt : public QWidget, public ProfileEditor {
public:
    explicit EditDnstt(QWidget *parent = nullptr);

    void onStart(QSharedPointer<NekoRay::ProxyEntity> _ent) override;

    bool onEnd() override;

private:
    QSharedPointer<NekoRay::ProxyEntity> ent;

    QLineEdit *domain;
    QLineEdit *pubkey;
    QComboBox *resolverType;
    QLineEdit *resolver;
    QCheckBox *allowInsecure;
    QLineEdit *extraArgs;
};
