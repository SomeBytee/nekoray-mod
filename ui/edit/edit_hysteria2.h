#pragma once

#include <QWidget>
#include "profile_editor.h"

class QLineEdit;
class QCheckBox;
class QComboBox;
class QPushButton;

class EditHysteria2 : public QWidget, public ProfileEditor {
public:
    explicit EditHysteria2(QWidget *parent = nullptr);

    void onStart(QSharedPointer<NekoRay::ProxyEntity> _ent) override;

    bool onEnd() override;

    QList<QPair<QPushButton *, QString>> get_editor_cached() override;

private:
    QSharedPointer<NekoRay::ProxyEntity> ent;
    QString caText;

    QLineEdit *auth;
    QComboBox *obfsType;
    QLineEdit *obfsPassword;
    QLineEdit *sni;
    QCheckBox *allowInsecure;
    QLineEdit *pinSHA256;
    QLineEdit *uploadMbps;
    QLineEdit *downloadMbps;
    QLineEdit *hopPort;
    QLineEdit *hopInterval;
    QCheckBox *fastOpen;
    QCheckBox *lazy;
    QPushButton *certificate;
};
