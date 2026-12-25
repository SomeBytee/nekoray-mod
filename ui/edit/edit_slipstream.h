#pragma once

#include <QWidget>
#include "profile_editor.h"

class QLineEdit;
class QCheckBox;
class QComboBox;

class EditSlipstream : public QWidget, public ProfileEditor {
public:
    explicit EditSlipstream(QWidget *parent = nullptr);

    void onStart(QSharedPointer<NekoRay::ProxyEntity> _ent) override;

    bool onEnd() override;

private:
    QSharedPointer<NekoRay::ProxyEntity> ent;

    QLineEdit *domain;
    QLineEdit *resolver;
    QComboBox *congestionControl;
    QCheckBox *allowInsecure;
    QLineEdit *extraArgs;
};
