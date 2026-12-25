#pragma once

#include <QWidget>
#include "profile_editor.h"

class QLineEdit;
class QCheckBox;
class QPlainTextEdit;
class QPushButton;

class EditSSH : public QWidget, public ProfileEditor {
public:
    explicit EditSSH(QWidget *parent = nullptr);

    void onStart(QSharedPointer<NekoRay::ProxyEntity> _ent) override;

    bool onEnd() override;

    QList<QPair<QPushButton *, QString>> get_editor_cached() override;

private:
    QSharedPointer<NekoRay::ProxyEntity> ent;
    QString privateKeyText; // full value (path or PEM), edited via button
    bool privateKeyEdited = false;

    QLineEdit *username;
    QLineEdit *password;
    QLineEdit *privateKey;
    QPushButton *privateKeyEdit;
    QLineEdit *privateKeyPassphrase;
    QLineEdit *hostKeyFingerprint;
    QCheckBox *insecureIgnoreHostKey;
    QPlainTextEdit *localForwards;
};
