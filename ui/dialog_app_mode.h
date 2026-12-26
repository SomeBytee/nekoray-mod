#pragma once

#include <QDialog>
#include <QSharedPointer>

#include <atomic>

class MainWindow;
class QComboBox;
class QLabel;
class QListWidget;
class QPlainTextEdit;
class QPushButton;
class QWidget;

// mod13: "?" help for Split connection, shared by the top-bar
// button and the panel header.
void ShowSplitConnectionHelp(QWidget *parent);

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
    QPushButton *pingBtn = nullptr; // mod13
    QLabel *pingLabel = nullptr;    // mod13
    QSharedPointer<std::atomic<bool>> pingCancel; // mod13, non-null while pinging

    void fillProfiles();
    void fillApps();
    void saveSettings();
    void refreshStatus();
    void addEntries(const QStringList &texts);
    void refreshPingLabel(); // mod13: last known HTTP ping of selected config
    void onPingClicked();    // mod13: start, or cancel while running
};
