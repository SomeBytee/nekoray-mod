#pragma once

#include <QWidget>
#include "profile_editor.h"

class QLineEdit;
class QCheckBox;
class QPushButton;

class EditOpenVpn : public QWidget, public ProfileEditor {
public:
    explicit EditOpenVpn(QWidget *parent = nullptr);

    void onStart(QSharedPointer<NekoRay::ProxyEntity> _ent) override;

    bool onEnd() override;

    QList<QPair<QPushButton *, QString>> get_editor_cached() override;

    // mod4: after domain/IP swap rewrote bean configText
    void syncConfigTextFromBean();

private:
    QSharedPointer<NekoRay::ProxyEntity> ent;
    QString configText;

    QLineEdit *username;
    QLineEdit *password;
    QCheckBox *allowInsecure;
    QPushButton *configEdit;
    QPushButton *configLoadFile;
};
