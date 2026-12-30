#pragma once

#include <QMainWindow>
#include <QMap>

#include "main/NekoRay.hpp"

#ifndef MW_INTERFACE

#include <QTime>
#include <QTableWidgetItem>
#include <QKeyEvent>
#include <QSystemTrayIcon>
#include <QProcess>
#include <QTextDocument>
#include <QShortcut>
#include <QPushButton>
#include <QLabel>
#include <QCheckBox>
#include <QToolButton>
#include <QTimer>
#include <QVector>
#include <QSet>

#include <atomic>
#include <mutex>

#include "GroupSort.hpp"

#include "db/ProxyEntity.hpp"
#include "main/GuiUtils.hpp"

#endif

namespace NekoRay::sys {
    class CoreProcess;
}
namespace NekoRay::appupdate {
    struct ReleaseInfo;
    enum class UpdateRoute;
}

QT_BEGIN_NAMESPACE
namespace Ui {
    class MainWindow;
}
QT_END_NAMESPACE

// mod22 Split connection statistics (real numbers only; see
// main/SplitStats.hpp for the model and attribution limits).
// Totals are bytes since Split start; rates are bytes/sec over
// the last ~1 s poll interval. entries is keyed by index in the
// enabled-entries snapshot order (split-entry-<i> outbound).
// unattributed* is traffic on the plain "proxy" outbound that
// matched no entry process rule (incl. traffic chained from the
// main core, whose owning process is the main core itself).
// total* == sum(entries) + unattributed*. Reset on Split start,
// frozen (running=false, rates 0, totals kept) on stop.
struct SplitEntryStats {
    quint64 up = 0;
    quint64 down = 0;
    double upRate = 0;
    double downRate = 0;
    QString entryText;
};
struct SplitStatsSnapshot {
    bool running = false;
    quint64 totalUp = 0;
    quint64 totalDown = 0;
    quint64 unattributedUp = 0;
    quint64 unattributedDown = 0;
    double upRate = 0;
    double downRate = 0;
    QMap<int, SplitEntryStats> entries;
};

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);

    ~MainWindow() override;

    void refresh_proxy_list(const int &id = -1);

    void show_group(int gid);

    void refresh_groups();

    void refresh_status(const QString &traffic_update = "");

    bool neko_start(int _id = -1); // mod21: false = build/load failed

    void neko_stop(bool crash = false);

    void neko_set_spmode_system_proxy(bool enable, bool save = true);

    void neko_set_spmode_vpn(bool enable, bool save = true, bool restartProfile = true); // mod21: exit path passes restartProfile=false

    void show_log_impl(const QString &log);

    void start_select_mode(QObject *context, const std::function<void(int)> &callback);

    void refresh_connection_list(const QJsonArray &arr);

    // mod55 continuous logs (logs/ beside the exe, redacted).
    // Snapshot builders are allowlist-only: profile name +
    // protocol, never credentials or subscription URLs.
    QString settingsSnapshotJson() const;
    QString splitSnapshotText() const;
    void logSettingsSnapshot(const QString &reason);
    void logSplitSnapshot(const QString &reason);
    void logDiagnosticsEvent(const QString &message);
    void logConnectionList(const QJsonArray &arr, const QString &source);
    void openLogsFolder();
    void exportDiagnosticsZip();

    void RegisterHotkey(bool unregister);

    bool StopVPNProcess(bool unconditional = false);

    // mod22: thread-safe copy of the latest Split statistics
    // snapshot published by the session worker (~1 s polls
    // while Running; frozen final totals after stop). Safe to
    // call from any thread; the panel timer is the intended
    // reader.
    SplitStatsSnapshot splitStatsSnapshot() const;

signals:

    void profile_selected(int id);

public slots:

    void on_commitDataRequest();

    void on_menu_exit_triggered();

#ifndef MW_INTERFACE

private slots:

    void on_masterLogBrowser_customContextMenuRequested(const QPoint &pos);

    void on_menu_basic_settings_triggered();

    void on_menu_routing_settings_triggered();

    void on_menu_vpn_settings_triggered();

    void on_menu_hotkey_settings_triggered();

    void on_menu_add_from_input_triggered();

    void on_menu_add_from_clipboard_triggered();

    void on_menu_add_from_file_triggered();

    void on_menu_clone_triggered();

    void on_menu_move_triggered();

    void on_menu_delete_triggered();

    void on_menu_reset_traffic_triggered();

    void on_menu_profile_debug_info_triggered();

    void on_menu_copy_links_triggered();

    void on_menu_copy_links_nkr_triggered();

    void on_menu_export_config_triggered();

    void display_qr_link(bool nkrFormat = false);

    void on_menu_scan_qr_triggered();

    void on_menu_clear_test_result_triggered();

    void on_menu_manage_groups_triggered();

    void on_menu_select_all_triggered();

    void on_menu_delete_repeat_triggered();

    void on_menu_remove_unavailable_triggered();

    void on_menu_update_subscription_triggered();

    void on_menu_resolve_domain_triggered();

    void on_menu_duplicate_with_ip_triggered();

    void speedtest_profile_bandwidth(bool download, bool upload);

    void on_proxyListTable_itemDoubleClicked(QTableWidgetItem *item);

    void on_proxyListTable_customContextMenuRequested(const QPoint &pos);

    void on_tabWidget_currentChanged(int index);

private:
    Ui::MainWindow *ui;
    QPushButton *updateSubButton = nullptr; // mod4
    QToolButton *addGroupButton = nullptr; // mod7: "+" after group tabs
    void positionAddGroupButton();         // mod7
    void addGroupFromTabBar();             // mod7
    void editGroupFromTab(int index);      // mod7: double-click tab
    void editGroupById(int gid);           // mod9: shared by double-click + tab menu
    void deleteGroupById(int gid);         // mod31: tab menu Delete group
    void showTabContextMenu(const QPoint &pos); // mod9: right-click tab menu
    void openSubscriptionLink(int gid);    // mod9: open sub URL in browser
    void updateSubscriptionForGroup(int gid); // mod9: shared by button + tab menu
    void refreshUpdateSubButton(); // mod6: track selected tab group
    QCheckBox *checkBox_MsServices = nullptr; // mod5
    QCheckBox *checkBox_GamesCompat = nullptr; // mod31
    // mod10: App Mode (per-app full tunnel)
    QPushButton *appModeButton = nullptr;
    QPushButton *appModeHelpButton = nullptr; // mod13: "?" next to it
    QWidget *appModeContainer = nullptr;      // mod14: button row + status label
    QLabel *appModeStatusLabel = nullptr;     // mod14: text below the button
    // mod15: authoritative Split connection state machine. The
    // whole start/stop sequence runs on a session worker thread
    // (ui/app_mode.cpp); the UI thread only flips this state and
    // reacts to worker completions, so the GUI never blocks and
    // Stop during Starting cancels cleanly instead of reentering
    // through processEvents. appModeRunning/appModeStarting are
    // derived mirrors kept for existing readers (starting covers
    // Stopping too, so e.g. the HTTP ping gate stays shut).
    enum class AppModeState { Stopped, Starting, Running, Stopping };
    AppModeState appModeState = AppModeState::Stopped;
    bool appModeRunning = false;
    bool appModeStarting = false;
    int appModeProfileId = -1919;
    int appModeSocksPort = 0; // mod13: private instance SOCKS, while running
                              // (mod22 no-refresh: the fixed port, always)
    // Private core daemon pid, while starting/running (mod22
    // no-refresh: while the permanent instance exists). Atomic:
    // the session worker publishes it, StopVPNProcess reads it
    // on the UI thread, and at startup it is set before the
    // event loop runs.
    std::atomic<qint64> appModeDaemonPid{0};
    QString appModeStatusText;
    // mod22: key of the Split config last started/applied
    // (profile id + serialized apps + options), so Start while
    // Running in no-refresh mode is a no-op when nothing changed
    // and only restarts the private part after a real edit.
    QString appModeAppliedConfigKey;
    // mod45 live edit queue: one change at a time while Running.
    bool appModeLiveApplying = false;
    qint64 appModeLiveApplyStartedMs = 0; // mod48 watchdog
    bool checkLiveApplyTimeout(); // mod48: unlock if worker stuck >30s
    quint64 appModeLiveResultSeq = 0; // bumped on each live result
    bool appModeLiveLastOk = true;
    QString appModeLiveLastError;
    // Applied Split settings snapshot (restore on live failure).
    QString appModeAppliedApps, appModeAppliedRules, appModeAppliedGroups, appModeAppliedRowMeta;
    int appModeAppliedProfileSetting = -1919;
    bool appModeAppliedChildren = true, appModeAppliedBypassLan = true;
    bool appModeAppliedDnsThroughSplit = true; // mod62
    bool appModeAppliedCatchAllEnabled = false; // mod51
    QString appModeAppliedCatchAllMode = "full";
    void snapshotAppliedSplitSettings();
    void restoreAppliedSplitSettings();
    // mod22 stats snapshot store: worker publishes (mutex),
    // splitStatsSnapshot() copies out. No widget access.
    mutable std::mutex splitStatsMutex;
    SplitStatsSnapshot splitStatsStore;
    void publishSplitStats(const SplitStatsSnapshot &snapshot);
    void openAppModeDialog();
    // mod22 no-refresh startup: capture the persisted option
    // into dataStore->split_no_refresh_effective, allocate the
    // fixed private SOCKS port and arm the permanent chain.
    // Called first in the constructor, before anything builds
    // a main/sidecar config. startPermanentSplitPrivate() then
    // starts the always-on private instance (direct config)
    // after the main core/token exist and before the
    // remembered profile/VPN restore, waiting bounded for it
    // so the first main start already chains to a live port.
    void captureSplitNoRefreshAtStartup();
    void startPermanentSplitPrivate();
    // mod22: apply a changed Split config (profile/apps/
    // options, already saved to dataStore) while Split is
    // Running, restarting only the private profile part (and
    // the engine only if apps/options changed); the main core
    // and sidecar are never touched. No-refresh mode only:
    // returns false + *errorOut otherwise (default mode applies
    // edits on next Start, as before). Async like startAppMode;
    // also reached by calling startAppMode() while Running in
    // no-refresh mode. Failure rolls back to the direct private
    // config with Split stopped and the error in the status/log.
    bool restartAppModeForConfigChange(QString *errorOut = nullptr);
    // mod45: live-apply saved Split settings while Running (both modes).
    bool applyLiveSplitEdit(QString *errorOut = nullptr);
    // Async: returns at once. false + *errorOut only for immediate
    // validation failures; later failures land in appModeStatusText
    // and the log when the worker reports them.
    bool startAppMode(QString *errorOut = nullptr);
    // Async stop (panel): state -> Stopping, worker tears down and
    // reports Stopped. Safe to call while Starting (cancels).
    void stopAppMode(bool logIt = true, bool reloadMainFirst = true);
    // Bounded synchronous stop for exit / self-update paths: same
    // cancellation, then waits (no event pumping) up to timeoutMs
    // for the worker to finish teardown.
    void stopAppModeSync(bool logIt = true, int timeoutMs = 12000);
    void refreshAppModeButton();
    // mod15: state transition + worker-completion application
    // (UI thread only; defined in ui/app_mode.cpp).
    void setAppModeState(AppModeState state, const QString &statusText);
    void applyAppModeFinal(quint64 generation);
    // Split conflict-avoidance: after the runtime exclusion state
    // flips (Split reached Running / session ended), reload the
    // main connection (and the external VPN TUN sidecar, whose
    // config also carries the exclusion) so it applies/restores.
    // No-op for parts that are not running; a main profile started
    // later picks the state up in ConfigBuilder. UI thread only,
    // defined in ui/app_mode.cpp.
    void reloadMainForSplitExclusion();
    // mod13: HTTP ping one profile for the Split connection panel.
    // Async; done(ok, ms, error) runs on the UI thread. Setting
    // *cancel suppresses the result (not persisted). Never stops or
    // restarts the main profile or a running Split connection.
    void httpPingProfile(int profileId, const QSharedPointer<std::atomic<bool>> &cancel,
                         const std::function<void(bool, int, const QString &)> &done);
    friend class DialogAppMode;
    QSystemTrayIcon *tray;
    QShortcut *shortcut_ctrl_f = new QShortcut(QKeySequence("Ctrl+F"), this);
    QShortcut *shortcut_esc = new QShortcut(QKeySequence("Esc"), this);
    //
    NekoRay::sys::CoreProcess *core_process;
    qint64 vpn_pid = 0;
    // Bumped on every external VPN (TUN sidecar) start/stop so a
    // stopped sidecar's exit completion cannot switch VPN off
    // after a restart (Split exclusion reload restarts it).
    quint64 vpnProcessGeneration = 0;
    //
    bool qvLogAutoScoll = true;
    QTextDocument *qvLogDocument = new QTextDocument(this);
    QSet<QString> loggedConnectionKeys; // mod55 connection-log dedupe
    //
    QString title_error;
    int icon_status = -1;
    QSharedPointer<NekoRay::ProxyEntity> running;
    QString traffic_update_cache;
    QTime last_test_time;
    //
    int proxy_last_order = -1;
    bool select_mode = false;
    int exit_reason = 0;

    QMap<int, QSharedPointer<NekoRay::ProxyEntity>> get_now_selected();

    QList<QSharedPointer<NekoRay::ProxyEntity>> get_now_selected_list();

    QList<QSharedPointer<NekoRay::ProxyEntity>> get_selected_or_group();

    void dialog_message_impl(const QString &sender, const QString &info);

    void refresh_proxy_list_impl(const int &id = -1, NekoRay::GroupSortAction groupSortAction = {});

    void refresh_proxy_list_impl_refresh_data(const int &id = -1);

    void keyPressEvent(QKeyEvent *event) override;

    bool event(QEvent *event) override; // mod6: relayout top bar on theme change

    void fixTopBarButtonSizes(); // mod6

    void closeEvent(QCloseEvent *event) override;

    //

    void HotkeyEvent(const QString &key);

    bool StartVPNProcess();

    // grpc and ...

    void setup_grpc();

    void speedtest_current_group(int mode);

    void speedtest_current();

    static void stop_core_daemon();

    void CheckUpdate();

    // mod27: silent background update check (startup + 6h) and
    // gentle random-colour glow + "Update available!" label
    // above the Update app button (ui/app_update.cpp).
    void startBackgroundUpdateCheck();
    void backgroundUpdateCheckOnce();
    void setUpdateAvailableGlow(bool available, const QString &latestTag = {});
    QTimer *updateGlowTimer = nullptr;
    QTimer *updateCheckTimer = nullptr;
    QVector<int> updateGlowOrder;
    qint64 updateGlowStartMs = 0;
    bool updateGlowActive = false;

    // mod20: "Downgrade version" hyperlink under Update app —
    // pick any GitHub release and install it (ui/app_update.cpp).
    void DowngradeVersion();
    // Shared verified download+install for a chosen release;
    // caller confirmed and set the busy flag.
    void downloadAndInstallRelease(const NekoRay::appupdate::ReleaseInfo &info,
                                   const QString &dialogTitle,
                                   NekoRay::appupdate::UpdateRoute route);

    // mod15: Program menu "Install update from ZIP..." — same
    // staging/validation/apply machinery as CheckUpdate, from a
    // local ZIP instead of a GitHub download (ui/app_update.cpp).
    void installUpdateFromZip();
    // Shared final step of both update paths: write apply-update.bat
    // for the already-validated staged bundle, launch it, and exit
    // through on_menu_exit_triggered (config/ preserved by the bat).
    // mod31: downloadedZipPath (GitHub download path only) is the
    // app-downloaded staging ZIP the bat deletes after a
    // successful install; empty for Install-from-ZIP so the
    // user-chosen file is never deleted.
    bool applyStagedUpdate(const QString &sourceDir, const QString &versionLabel,
                           QString *errorOut = nullptr,
                           const QString &downloadedZipPath = {});

protected:
    bool eventFilter(QObject *obj, QEvent *event) override;

#endif // MW_INTERFACE
};

inline MainWindow *GetMainWindow() {
    return (MainWindow *) mainwindow;
}

void UI_InitMainWindow();
