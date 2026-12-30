#pragma once

#include <QDialog>
#include <QSharedPointer>

#include <atomic>

class MainWindow;
class QCheckBox;
class QComboBox;
class QFile;
class QLabel;
class QListWidget;
class QLineEdit;
class QNetworkAccessManager;
class QNetworkReply;
class QPlainTextEdit;
class QPushButton;
class QTimer;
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
    QLabel *statusDot = nullptr;    // mod22: ● next to top Start/Stop
    QLabel *totalSpeedLabel = nullptr; // mod22: total Split speed/total
    QLabel *hintLabel = nullptr;
    QPushButton *startStopBtn = nullptr; // mod22: at TOP of panel
    QPushButton *removeBtn = nullptr;
    QPushButton *applyBtn = nullptr;   // mod46 staged apply
    QPushButton *discardBtn = nullptr; // mod46
    QLabel *pendingLabel = nullptr;    // mod46 pending summary
    // mod44: no giant domain/IP section in the panel; each
    // app/group row has a Domains… button opening a manager.
    QPushButton *pingBtn = nullptr; // mod13
    QLabel *pingLabel = nullptr;    // mod13
    QSharedPointer<std::atomic<bool>> pingCancel; // mod13, non-null while pinging
    // mod16: engine options + driver row.
    QCheckBox *includeChildrenCheck = nullptr;
    // mod62: DNS through Split config (ProxiFyre DNS
    // Proxy), default ON, persisted, staged Apply.
    QCheckBox *dnsThroughSplitCheck = nullptr;
    QCheckBox *bypassLanCheck = nullptr;
    QCheckBox *noMainRefreshCheck = nullptr; // mod22
    QLabel *noMainRefreshNote = nullptr;     // mod22: restart-needed note
    QString lastAutoApplyKey;
    bool liveLocked = false; // mod45 queue lock
    quint64 lastSeenLiveSeq = 0;
    void setLiveLock(bool locked);
    bool splitSettingsDirty() const;
    QStringList pendingChanges() const; // mod46
    QLabel *driverLabel = nullptr;
    QPushButton *downloadEngineBtn = nullptr; // mod17 payload
    QPushButton *installDriverBtn = nullptr;
    QPushButton *uninstallDriverBtn = nullptr;
    QTimer *installTimer = nullptr; // polls the elevated installer
    void *installHandle = nullptr;  // Win32 HANDLE of installer
    quint32 installPid = 0;
    // 0 idle, 1 VC runtime, 2 driver MSI install, 3 driver MSI
    // uninstall, 4 firewall rules add, 5 firewall rules delete.
    int installStage = 0;
    bool rebootPending = false; // MSI said 3010 during this flow
    bool vcOnlyInstall = false; // driver already ok; VC stage only
    // Installer downloads (neither bundled; each fetched once
    // from its official source, size+hash+signature verified,
    // cached under config/proxifyre-driver/): the Windows Packet
    // Filter driver MSI from GitHub, and the VC++ redistributable
    // from Microsoft when the runtime is missing.
    // pendingDriverAction: 0 none, 2 install, 3 uninstall — run
    // once the MSI is ready. downloadKind: 1 VC redist, 2 driver,
    // 3 ProxiFyre engine ZIP (mod17, payload not embedded).
    QNetworkAccessManager *downloadNam = nullptr;
    QNetworkReply *downloadReply = nullptr; // non-null while downloading
    QFile *downloadPartFile = nullptr;      // .part file being written
    QTimer *downloadTimeout = nullptr;
    int pendingDriverAction = 0;
    int downloadKind = 0;

    void fillProfiles();
    void fillApps(); // mod44: app rows, then global domain group rows
    // mod44: one list row ([enable][TCP][UDP][Direct] label
    // [Domains…] stats). isGroup = global domain group row
    // (text = group name, stats blank, never written to
    // appmode_apps).
    void addSplitRow(const QString &text, int mode, bool enabled, bool isGroup);
    // mod44: modal domain/IP manager for one scope (app entry
    // text, or "@group:<Name>"); changes save immediately.
    void openDomainManager(const QString &scope, const QString &title);
    void migrateDomainStorage(); // mod44: mod43 global -> Global group
    void showRowGuidance(const QString &text, bool isGroup); // mod50 ?
    void showGlobalGuidance(); // mod50 global ? summary
    void renameRow(const QString &text, bool isGroup); // mod50
    void pickRowIcon(const QString &text, bool isGroup); // mod50
    void refreshAppItem(class QListWidgetItem *item); // mod19 mode label/tooltip
    // mod48 crash fix: rows are looked up by text+group, never
    // captured raw — fillApps() (Discard/add/remove) deletes
    // items while modal/lambda captures may still fire.
    class QListWidgetItem *findSplitItem(const QString &text, bool isGroup);
    void saveSettings();
    void refreshStatus();
    void refreshStats(); // mod22: per-entry + total live speed (1 s timer)
    void refreshNoMainRefreshNote(); // mod22
    void addEntries(const QStringList &texts);
    void refreshPingLabel(); // mod13: last known HTTP ping of selected config
    void onPingClicked();    // mod13: start, or cancel while running
    void refreshDriverStatus(); // proxifyre: driver row label/buttons
    void onDownloadEngineClicked(); // mod17: official engine ZIP
    void onInstallDriverClicked();
    void onUninstallDriverClicked();
    void pollInstaller(); // QTimer: installer finished?
    bool launchInstallerStage(int stage, QString *errorOut);
    bool driverBusy() const { return installStage != 0 || downloadReply != nullptr; }
    // Make sure the cached driver MSI exists and verifies, then
    // run action (2 install / 3 uninstall); downloads first if
    // needed. Failures are reported to the user directly
    // (errorOut kept for signature symmetry, currently unused).
    bool ensureDriverMsiThen(int action, QString *errorOut);
    void startInstallerDownload(int kind); // 1 VC, 2 driver, 3 engine
    void onInstallerDownloadFinished();
    void proceedDriverAction(int action); // MSI ready: VC? -> MSI stage
    void ensureVcRedistThenInstall();     // VC cache/download -> stage 1
};
