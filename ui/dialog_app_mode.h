#pragma once

#include <QDialog>

class MainWindow;
class QComboBox;
class QLabel;
class QListWidget;
class QPlainTextEdit;
class QPushButton;

// mod10: App Mode panel. Profile selector uses the existing
// group/profile lists (no separate config storage); app list UX is
// identical to Routing Settings app lists.
class DialogAppMode : public QDialog {
    Q_OBJECT
public:
    explicit DialogAppMode(MainWindow *mw, QWidget *parent = nullptr);

private:
    MainWindow *mw;
    QComboBox *profileCombo = nullptr;
    QListWidget *appList = nullptr;
    QPlainTextEdit *input = nullptr;
    QLabel *statusLabel = nullptr;
    QLabel *hintLabel = nullptr;
    QPushButton *startStopBtn = nullptr;
    QPushButton *removeBtn = nullptr;

    void fillProfiles();
    void fillApps();
    void saveSettings();
    void refreshStatus();
    void addEntries(const QStringList &texts);
};
