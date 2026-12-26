#include "mainwindow.h"
#include "dialog_app_mode.h"

#include "db/ConfigBuilder.hpp"
#include "db/Database.hpp"
#include "main/AppMode.hpp"
#include "main/AppRoutingEntries.hpp"
#include "main/ProxiFyreWin.hpp"
#include "main/SplitExclusion.hpp"
#include "sys/ExternalProcess.hpp"

#ifndef NKR_NO_GRPC
#include "rpc/gRPC.h"
#endif

#include <QApplication>
#include <QColor>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QIcon>
#include <QJsonDocument>
#include <QMap>
#include <QMessageBox>
#include <QPainter>
#include <QPalette>
#include <QPen>
#include <QPixmap>
#include <QProcess>
#include <QTcpSocket>
#include <QThread>

#include <atomic>
#include <memory>
#include <mutex>
#include <thread>

#ifdef Q_OS_WIN
#include "sys/windows/guihelper.h"
#endif

// mod10: App Mode lifecycle. mod16: engine is ProxiFyre.
//
// Start = private profile instance (second core daemon + external
// cores, hidden localhost SOCKS) + the official ProxiFyre engine
// as an elevated console process from proxifyre/ beside
// nekoray.exe (plain proxifyre/ folder in the ZIP, or downloaded
// once from the Split panel — never embedded in nekoray.exe,
// mod17), configured by the app-config.json we
// write there. Stop = clear the chain + reload the main
// connection first, then terminate the engine, remove our config
// and tear the private instance down. Split conflict-avoidance
// (mod18 chain): when the session reaches Running (private
// instance already listening), split apps that still reach the
// main connection via System Proxy/VPN TUN are chained to the
// private instance's SOCKS (runtime state in dataStore,
// highest-precedence process rules -> split-socks outbound; see
// main/SplitExclusion.hpp) and the main connection + external VPN
// TUN sidecar are reloaded if running. Direct/bypass here was
// the mod16/17 bug: system-proxy apps (Chrome/Discord) never
// reach the driver, so direct broke them instead of splitting.
// Session end clears the chain and reloads again, restoring
// routing exactly as before. Any failure leaves traffic
// direct (fail-open): the engine simply never starts, or exits and
// the Windows Packet Filter stops redirecting with it.
//
// The engine is deliberately NOT installed as the ProxiFyreService
// Windows service: that needs a protected Program Files location
// and would clobber the user's own ProxiFyre install/config.
//
// mod15: the whole sequence runs on a detached session worker
// thread. Previously startAppMode ran synchronously on the UI
// thread (daemon/SOCKS waits, gRPC, UAC, a long ready poll with
// msleep+processEvents), which froze/lagged the GUI and let the
// user reenter through processEvents: Stop during Starting tore
// the session down inside the nested call, then the outer start
// loop kept polling a stopped status, leaving the panel stuck on
// "Split connection starting..." (and HTTP ping refused as
// "starting") while traffic already flowed. Now:
//  - UI thread only flips AppModeState and reacts to completions
//    posted via runOnUiThread; no wait >~100 ms on the GUI thread.
//  - A generation + cancel flag make Stop during Starting cancel
//    cleanly; stale worker completions are ignored.
//  - The worker owns every QProcess (created, started, drained,
//    killed and deleted on the worker thread; no GUI parent, no
//    readyRead handlers) and monitors them for the whole session,
//    including the elevated engine via its process handle.
//  - Process output is batched (LogLineBatcher, capped) and
//    flushed to the GUI log at most ~4x/sec instead of one
//    show_log_impl per line.

namespace {
    // mod13: status dot for the "Split connection" top-bar button.
    // QPushButton has no rich text, so the dot is a generated icon:
    // bright fill + dark outline stays visible on the light System
    // theme and on blacksoft. Drawn at 2x the 14px icon size so it
    // stays crisp on HiDPI.
    QIcon StatusDotIcon(const QColor &fill) {
        QPixmap pixmap(28, 28);
        pixmap.fill(Qt::transparent);
        QPainter painter(&pixmap);
        painter.setRenderHint(QPainter::Antialiasing);
        painter.setPen(QPen(QColor(0, 0, 0, 110), 2));
        painter.setBrush(fill);
        painter.drawEllipse(QRectF(4, 4, 20, 20));
        return QIcon(pixmap);
    }

    enum class FinalKind { CleanStop, StartFailed, EngineExited, CoreDied };

    // One Split connection session. The worker thread owns the
    // processes; the UI thread only touches the atomics and, after
    // done==true, the final* fields.
    struct AppModeSession {
        quint64 generation = 0;
        std::atomic<bool> cancel{false};
        std::atomic<bool> done{false};
        std::atomic<bool> finalApplied{false};
        std::atomic<bool> logStop{true};
        std::atomic<bool> reachedRunning{false};
        // Written by the worker before done.store(true).
        FinalKind finalKind = FinalKind::CleanStop;
        QString finalMsg;
        int finalCode = -1;
        bool engineStopped = true;
        // Worker-owned below this line.
        QProcess *daemon = nullptr; // second nekoray_core/nekobox_core
#ifndef NKR_NO_GRPC
        NekoRay::rpc::Client *client = nullptr;
#endif
        std::list<QSharedPointer<NekoRay::sys::ExternalProcess>> exts;
        QProcess *pfProc = nullptr; // engine, only when GUI is admin
        NekoRay::appmode::win::ElevatedProcess pfElevated; // engine, elevated
        bool engineLaunched = false;
        bool configWritten = false;
        QString appDir;
        int socksPort = 0;
        // Batched process output, one batcher per source so partial
        // lines never mix between processes.
        NekoRay::appmode::LogLineBatcher daemonLog;
        NekoRay::appmode::LogLineBatcher engineLog;
        QMap<NekoRay::sys::ExternalProcess *, NekoRay::appmode::LogLineBatcher> extLogs;
        QElapsedTimer flushTimer;
    };
    using SessionPtr = std::shared_ptr<AppModeSession>;

    // The current session (UI thread only; the worker holds its own
    // shared_ptr copy). A new session can only start after the
    // previous final was applied, so sessions never overlap except
    // on the bounded-sync-timeout exit path.
    SessionPtr currentSession;
    quint64 nextGeneration = 0;

    struct UiCallbacks {
        std::function<void(const QString &)> log;
        std::function<void(qint64 daemonPid)> daemonStarted;
        std::function<void(int socksPort, const QString &statusText)> running;
        std::function<void()> final;
    };

    void FlushLogs(const SessionPtr &s, const UiCallbacks &ui, bool force) {
        if (!force && s->flushTimer.isValid() && s->flushTimer.elapsed() < 250) return;
        QStringList blocks;
        for (auto *batcher: {&s->daemonLog, &s->engineLog}) {
            auto block = batcher->TakeBlock();
            if (!block.isEmpty()) blocks << block;
        }
        for (auto &batcher: s->extLogs) {
            auto block = batcher.TakeBlock();
            if (!block.isEmpty()) blocks << block;
        }
        s->flushTimer.restart();
        if (!blocks.isEmpty()) ui.log(blocks.join('\n'));
    }

    // Drain whatever the processes have printed into the batchers.
    // waitMsPerProc > 0 (monitor loop) briefly waits on each pipe
    // in rotation so output is pulled in promptly without an event
    // loop on the worker thread; 0 is a pure poll (start waits).
    void DrainLogs(const SessionPtr &s, const UiCallbacks &ui, int waitMsPerProc) {
        auto drain = [&](QProcess *proc, NekoRay::appmode::LogLineBatcher &batcher,
                         const QString &prefix) {
            if (proc == nullptr) return;
            if (waitMsPerProc > 0) proc->waitForReadyRead(waitMsPerProc);
            while (proc->bytesAvailable() > 0) {
                batcher.AddChunk(prefix, QString::fromLocal8Bit(proc->readAll()));
            }
        };
        drain(s->daemon, s->daemonLog, QStringLiteral("[AppMode core] "));
        drain(s->pfProc, s->engineLog, QStringLiteral("[ProxiFyre] "));
        for (auto &ext: s->exts) {
            auto *proc = ext.data();
            const QString prefix = proc->tag.isEmpty()
                                       ? QStringLiteral("[AppMode ext] ")
                                       : QStringLiteral("[%1] ").arg(proc->tag);
            drain(proc, s->extLogs[proc], prefix);
        }
        FlushLogs(s, ui, false);
    }

    // Poll a localhost port until it accepts, the timeout passes,
    // or the session is cancelled. Worker thread only.
    bool WaitPort(const SessionPtr &s, const UiCallbacks &ui, int port, int timeoutMs) {
        QElapsedTimer t;
        t.start();
        while (t.elapsed() < timeoutMs) {
            if (s->cancel.load()) return false;
            QTcpSocket probe;
            probe.connectToHost("127.0.0.1", (quint16) port);
            if (probe.waitForConnected(200)) {
                probe.disconnectFromHost();
                return true;
            }
            DrainLogs(s, ui, 0);
            QThread::msleep(80);
        }
        return false;
    }

    // waitForStarted with cancellation + log draining.
    bool WaitStarted(const SessionPtr &s, const UiCallbacks &ui, QProcess *proc, int timeoutMs) {
        QElapsedTimer t;
        t.start();
        while (t.elapsed() < timeoutMs) {
            if (proc->state() == QProcess::Running) return true;
            if (proc->state() == QProcess::NotRunning && t.elapsed() > 200) return false;
            if (s->cancel.load()) return false;
            DrainLogs(s, ui, 0);
            QThread::msleep(40);
        }
        return proc->state() == QProcess::Running;
    }

    bool EngineAlive(const SessionPtr &s) {
        if (s->pfProc != nullptr) return s->pfProc->state() != QProcess::NotRunning;
        if (s->pfElevated.isValid())
            return NekoRay::appmode::win::ElevatedProcessAlive(s->pfElevated);
        return false;
    }

    int EngineExitCode(const SessionPtr &s) {
        if (s->pfProc != nullptr && s->pfProc->state() == QProcess::NotRunning)
            return s->pfProc->exitCode();
        return NekoRay::appmode::win::ElevatedProcessExitCode(s->pfElevated);
    }

    // Log files the engine may append to (NLog target under logs/,
    // plus any *.log beside the exe). Snapshot sizes before launch
    // so a stale "running" line from a previous run cannot fake
    // readiness; only bytes written after the snapshot count.
    QMap<QString, qint64> SnapshotEngineLogs(const QString &proxifyreDir) {
        QMap<QString, qint64> snap;
        for (const auto &dirPath: {proxifyreDir + "/logs", proxifyreDir}) {
            QDir dir(dirPath);
            for (const auto &info: dir.entryInfoList({"*.log", "*.txt"}, QDir::Files)) {
                snap[info.absoluteFilePath()] = info.size();
            }
        }
        return snap;
    }

    bool NewEngineLogContains(const QString &proxifyreDir,
                              const QMap<QString, qint64> &snapshot,
                              const QString &needle) {
        for (const auto &dirPath: {proxifyreDir + "/logs", proxifyreDir}) {
            QDir dir(dirPath);
            for (const auto &info: dir.entryInfoList({"*.log", "*.txt"}, QDir::Files)) {
                QFile f(info.absoluteFilePath());
                if (!f.open(QIODevice::ReadOnly)) continue;
                const qint64 offset = snapshot.value(info.absoluteFilePath(), 0);
                if (f.size() > offset) f.seek(offset);
                // Cap the read: readiness lines are at the start
                // of a run, never megabytes in.
                const auto text = QString::fromUtf8(f.read(1024 * 1024));
                if (text.contains(needle)) return true;
            }
        }
        return false;
    }

    // Terminate the engine and remove our app-config.json (so a
    // manual ProxiFyre run later cannot resurrect stale rules
    // pointing at a dead SOCKS port; logs are kept). Worker thread
    // only; every wait is bounded except a UAC prompt the user has
    // not answered yet. Returns false if the engine is still alive
    // afterwards.
    bool StopEngine(const SessionPtr &s, const UiCallbacks &ui) {
        bool stopped = true;
        if (s->pfProc != nullptr) {
            if (s->pfProc->state() != QProcess::NotRunning) {
                s->pfProc->kill();
                QElapsedTimer t;
                t.start();
                while (s->pfProc->state() != QProcess::NotRunning && t.elapsed() < 3000) {
                    DrainLogs(s, ui, 0);
                    s->pfProc->waitForFinished(100);
                }
                if (s->pfProc->state() != QProcess::NotRunning) stopped = false;
            }
            DrainLogs(s, ui, 0);
            s->engineLog.FlushPartial(QStringLiteral("[ProxiFyre] "));
            delete s->pfProc;
            s->pfProc = nullptr;
        }
        if (s->pfElevated.isValid()) {
            using namespace NekoRay::appmode::win;
            if (ElevatedProcessAlive(s->pfElevated)) {
                TryTerminateElevated(s->pfElevated);
                QElapsedTimer t;
                t.start();
                while (t.elapsed() < 3000 && ElevatedProcessAlive(s->pfElevated)) {
                    DrainLogs(s, ui, 0);
                    QThread::msleep(100);
                }
            }
            if (ElevatedProcessAlive(s->pfElevated)) {
                // Unelevated GUI cannot kill the elevated engine
                // directly: one more UAC for an elevated taskkill
                // of exactly our PID.
                ui.log(QObject::tr("[AppMode] Administrator approval (UAC) is needed to stop "
                                   "the ProxiFyre engine…"));
                ElevatedProcess killer;
                QString err;
                if (LaunchElevatedTaskkill(s->pfElevated.pid, &killer, &err)) {
                    QElapsedTimer t;
                    t.start();
                    while (t.elapsed() < 7000 && ElevatedProcessAlive(s->pfElevated)) {
                        DrainLogs(s, ui, 0);
                        QThread::msleep(100);
                    }
                    CloseElevatedProcess(&killer);
                } else {
                    ui.log("[AppMode] " + err);
                }
            }
            stopped = !ElevatedProcessAlive(s->pfElevated);
            CloseElevatedProcess(&s->pfElevated);
        }
        if (s->configWritten) {
            QFile::remove(NekoRay::appmode::win::ProxiFyreConfigPath(s->appDir));
            s->configWritten = false;
        }
        return stopped;
    }

    // Tear the whole session down. Worker thread only; every wait
    // is bounded. The engine is stopped first and the private
    // SOCKS second, so selected apps never point at a dead relay
    // while still being redirected.
    void TeardownSession(const SessionPtr &s, const UiCallbacks &ui) {
        if (s->engineLaunched || s->configWritten) {
            s->engineStopped = StopEngine(s, ui);
        }
        for (auto &ext: s->exts) {
            DrainLogs(s, ui, 0);
            const QString prefix = ext->tag.isEmpty()
                                       ? QStringLiteral("[AppMode ext] ")
                                       : QStringLiteral("[%1] ").arg(ext->tag);
            s->extLogs[ext.data()].FlushPartial(prefix);
            ext->Kill();
        }
        s->exts.clear();
#ifndef NKR_NO_GRPC
        if (s->client != nullptr) {
            if (s->daemon != nullptr && s->daemon->state() != QProcess::NotRunning) {
                bool rpcOK = false;
                s->client->Stop(&rpcOK);
            }
            s->client->Exit();
            delete s->client;
            s->client = nullptr;
        }
#endif
        if (s->daemon != nullptr) {
            DrainLogs(s, ui, 0);
            s->daemon->kill();
            s->daemon->waitForFinished(3000);
            DrainLogs(s, ui, 0);
            s->daemonLog.FlushPartial(QStringLiteral("[AppMode core] "));
            delete s->daemon;
            s->daemon = nullptr;
        }
        for (auto it = s->extLogs.begin(); it != s->extLogs.end(); ++it) {
            it->FlushPartial(QStringLiteral("[AppMode ext] "));
        }
        FlushLogs(s, ui, true);
    }

    struct StartParams {
        QSharedPointer<NekoRay::ProxyEntity> ent;
        QList<NekoRay::AppRoutingEntry> apps;
        NekoRay::appmode::ProxiFyreOptions options;
        QString appDir;
        QString coreToken;
        bool isNekoBox = false;
    };

    // The session worker: start sequence, then monitor until stop
    // is requested or something dies, then teardown and exactly one
    // final report. Never touches widgets or MainWindow state.
    void RunAppModeSession(SessionPtr s, StartParams params, UiCallbacks ui) {
        s->flushTimer.start();
        s->appDir = params.appDir;
        auto finish = [&](FinalKind kind, const QString &msg = QString(), int code = -1) {
            TeardownSession(s, ui);
            s->finalKind = kind;
            s->finalMsg = msg;
            s->finalCode = code;
            s->done.store(true, std::memory_order_release);
            ui.final();
        };
        auto cancelled = [&] { return s->cancel.load(); };
        auto fail = [&](const QString &msg) { finish(FinalKind::StartFailed, msg); };

        // mod17: engine payload is a plain proxifyre/ folder
        // beside nekoray.exe (in the ZIP, or downloaded once via
        // "Download engine" in the panel). Verify pinned hashes;
        // never extract anything from nekoray.exe itself.
        const auto badPayload = NekoRay::appmode::VerifyProxiFyreFiles(params.appDir);
        if (!badPayload.isEmpty()) {
            fail(QObject::tr("ProxiFyre engine file(s) missing or not the official "
                             "v2.12.0 build in the proxifyre folder next to "
                             "nekoray.exe: %1. Open Split connection and press "
                             "\"Download engine\" once (official ZIP from GitHub, "
                             "~1.8 MB, hash-verified), or extract the full Nekoray "
                             "ZIP again. Split connection was not started.")
                     .arg(badPayload.join(QStringLiteral(", "))));
            return;
        }
        if (cancelled()) {
            finish(FinalKind::CleanStop);
            return;
        }

        // Prechecks, before anything is started: driver,
        // prerequisites, and no second engine already running. The
        // driver/runtime are never installed silently from here.
        using namespace NekoRay::appmode::win;
        auto driver = QueryDriverStatus();
        if (driver.kind == DriverStatus::Kind::NotInstalled) {
            fail(QObject::tr("Windows Packet Filter driver is not installed. Open Split "
                             "connection and press \"Install driver\" once, then Start again."));
            return;
        }
        if (driver.kind == DriverStatus::Kind::Incompatible) {
            fail(QObject::tr("Windows Packet Filter driver %1 is incompatible (need "
                             "3.6.1.0 to 3.9.x). Open Split connection and press "
                             "\"Install driver\" to repair/upgrade it, then Start again.")
                     .arg(driver.version.valid ? driver.version.toString()
                                               : QObject::tr("(unknown version)")));
            return;
        }
        if (IsProxiFyreServiceRunning()) {
            fail(QObject::tr("the ProxiFyreService Windows service is already running. "
                             "Stop it first (services.msc), so two engines do not fight "
                             "over the same driver, then Start again."));
            return;
        }
        if (!NekoRay::appmode::IsNetFramework472OrLater(NetFrameworkRelease())) {
            fail(QObject::tr(".NET Framework 4.7.2 or newer is required by ProxiFyre "
                             "and was not found. Install it from Microsoft, then Start "
                             "again. (Windows 10 1803+ and Windows 11 include it.)"));
            return;
        }
        if (!IsVcRuntimeInstalled()) {
            fail(QObject::tr("Microsoft Visual C++ runtime (x64) is missing. Open Split "
                             "connection and press \"Install driver\" once (it installs "
                             "the runtime too), then Start again."));
            return;
        }
        if (cancelled()) {
            finish(FinalKind::CleanStop);
            return;
        }

        // 1) Private profile instance. excludeSplit=false: this
        // instance IS the Split path, its traffic must go through
        // the selected profile, never bypass it.
        auto result = NekoRay::BuildConfig(params.ent, false, false, false);
        if (!result->error.isEmpty()) {
            fail(QObject::tr("config build error: %1").arg(result->error));
            return;
        }
        int socksPort = MkPort();
        int daemonPort = MkPort();
        if (socksPort <= 0 || daemonPort <= 0 || socksPort == daemonPort) {
            fail(QObject::tr("could not allocate local ports."));
            return;
        }
        s->socksPort = socksPort;
        auto coreConfig = NekoRay::appmode::MakeAppModeCoreConfig(result->coreConfig,
                                                                   params.isNekoBox, socksPort);
        if (cancelled()) {
            finish(FinalKind::CleanStop);
            return;
        }

#ifndef NKR_NO_GRPC
        auto corePath = params.appDir + "/" + (params.isNekoBox ? "nekobox_core" : "nekoray_core");
        s->daemon = new QProcess; // no GUI parent; worker-owned
        s->daemon->setProcessChannelMode(QProcess::MergedChannels);
        s->daemon->start(corePath, {params.isNekoBox ? "nekobox" : "nekoray", "-port",
                                    Int2String(daemonPort), "-token", params.coreToken});
        if (!WaitStarted(s, ui, s->daemon, 5000)) {
            if (cancelled()) {
                finish(FinalKind::CleanStop);
            } else {
                fail(QObject::tr("private core instance did not start."));
            }
            return;
        }
        // So StopVPNProcess never taskkills the private daemon
        // (same exe name as the TUN sidecar in sing-box mode).
        ui.daemonStarted(s->daemon->processId());
        if (!WaitPort(s, ui, daemonPort, 8000)) {
            if (cancelled()) {
                finish(FinalKind::CleanStop);
            } else {
                fail(QObject::tr("private core instance did not start."));
            }
            return;
        }
        s->client = new NekoRay::rpc::Client(
            [ui](const QString &err) { ui.log("[AppMode] gRPC: " + err); },
            "127.0.0.1:" + Int2String(daemonPort), params.coreToken);
        libcore::LoadConfigReq req;
        req.set_core_config(QJsonObject2QString(coreConfig, true).toStdString());
        bool rpcOK = false;
        auto loadErr = s->client->Start(&rpcOK, req);
        if (!rpcOK || !loadErr.isEmpty()) {
            if (cancelled()) {
                finish(FinalKind::CleanStop);
            } else {
                fail(QObject::tr("private core rejected the config: %1").arg(loadErr));
            }
            return;
        }
#endif
        for (const auto &ext: result->exts) {
            s->exts.push_back(ext.second);
            ext.second->Start();
        }
        if (!WaitPort(s, ui, socksPort, 8000)) {
            if (cancelled()) {
                finish(FinalKind::CleanStop);
            } else {
                fail(QObject::tr("private SOCKS inbound did not come up."));
            }
            return;
        }
        if (cancelled()) {
            finish(FinalKind::CleanStop);
            return;
        }

        // 2) ProxiFyre engine: write app-config.json beside the exe
        // (atomically, previous file kept as .bak), then launch it
        // elevated and hidden from its own folder.
        auto cfgJson = NekoRay::appmode::BuildProxiFyreConfigJson(socksPort, params.apps,
                                                                   params.options, params.appDir);
        QString writeError;
        if (!WriteFileAtomically(ProxiFyreConfigPath(params.appDir),
                                 QJsonDocument(cfgJson).toJson(QJsonDocument::Indented),
                                 &writeError)) {
            fail(QObject::tr("cannot write proxifyre/app-config.json: %1").arg(writeError));
            return;
        }
        s->configWritten = true;
        if (cancelled()) {
            finish(FinalKind::CleanStop);
            return;
        }

        const auto proxifyreDir = ProxiFyreDir(params.appDir);
        auto logSnapshot = SnapshotEngineLogs(proxifyreDir);
        s->engineLaunched = true; // teardown stops it from here on
#ifdef Q_OS_WIN
        if (Windows_IsInAdmin()) {
            s->pfProc = new QProcess; // no GUI parent; worker-owned
            s->pfProc->setWorkingDirectory(proxifyreDir);
            s->pfProc->setProcessChannelMode(QProcess::MergedChannels);
            s->pfProc->start(ProxiFyreExePath(params.appDir), QStringList());
            if (!WaitStarted(s, ui, s->pfProc, 5000)) {
                if (cancelled()) {
                    finish(FinalKind::CleanStop);
                } else {
                    fail(QObject::tr("ProxiFyre.exe did not start."));
                }
                return;
            }
        } else {
            ui.log(QObject::tr("[AppMode] Administrator approval (UAC) is needed to run "
                               "the ProxiFyre engine…"));
            QString launchError;
            // Blocks until the UAC prompt is answered; a Stop in
            // the meantime is honored right after (cancel check
            // below tears the just-launched engine down again).
            if (!LaunchElevated(ProxiFyreExePath(params.appDir), {}, proxifyreDir, SW_HIDE,
                                &s->pfElevated, &launchError)) {
                if (cancelled()) {
                    finish(FinalKind::CleanStop);
                } else {
                    fail(launchError + QObject::tr(". Split connection was not started."));
                }
                return;
            }
        }
#endif
        if (cancelled()) {
            finish(FinalKind::CleanStop);
            return;
        }

        // Readiness: engine process alive AND its log says it is
        // running (Program.cs logs "ProxiFyre Service is running..."
        // only after the native engine started; a driver failure
        // throws before that and the process exits). Bounded wait,
        // cancellation checked every iteration.
        bool ready = false;
        QElapsedTimer wait;
        wait.start();
        while (wait.elapsed() < 30000) {
            if (cancelled()) {
                finish(FinalKind::CleanStop);
                return;
            }
            if (!EngineAlive(s)) break;
            if (NewEngineLogContains(proxifyreDir, logSnapshot,
                                     QStringLiteral("ProxiFyre Service is running"))) {
                ready = true;
                break;
            }
            if (s->daemon != nullptr && s->daemon->state() == QProcess::NotRunning) {
                fail(QObject::tr("private core instance exited during startup."));
                return;
            }
            DrainLogs(s, ui, 0);
            QThread::msleep(100);
        }
        if (!ready) {
            if (cancelled()) {
                finish(FinalKind::CleanStop);
            } else if (!EngineAlive(s)) {
                fail(QObject::tr("ProxiFyre exited during startup (code %1). See "
                                 "proxifyre/logs for the cause (driver not running?).")
                         .arg(EngineExitCode(s)));
            } else {
                fail(QObject::tr("ProxiFyre did not report running within 30 seconds; "
                                 "stopped it again. See proxifyre/logs."));
            }
            return;
        }

        const int enabled = NekoRay::appmode::EnabledAppCount(params.apps);
        const QString statusText = QObject::tr("Running: %1 app entr%2 through %3.")
                                       .arg(enabled)
                                       .arg(enabled == 1 ? "y" : "ies")
                                       .arg(params.ent->bean->DisplayTypeAndName());
        s->reachedRunning.store(true);
        ui.running(socksPort, statusText);

        // 3) Monitor until stop is requested or a piece dies. The
        // elevated engine has no QProcess, so its handle is polled:
        // a crash there must not leave the GUI claiming Running.
        QElapsedTimer enginePoll;
        enginePoll.start();
        while (!cancelled()) {
            DrainLogs(s, ui, 15);
            if (s->pfProc != nullptr && s->pfProc->state() == QProcess::NotRunning) {
                finish(FinalKind::EngineExited, QString(), s->pfProc->exitCode());
                return;
            }
            if (s->pfElevated.isValid() && enginePoll.elapsed() >= 500) {
                enginePoll.restart();
                if (!EngineAlive(s)) {
                    finish(FinalKind::EngineExited, QString(), EngineExitCode(s));
                    return;
                }
            }
            if (s->daemon != nullptr && s->daemon->state() == QProcess::NotRunning) {
                finish(FinalKind::CoreDied,
                       QObject::tr("private core instance exited; Split connection stopped."));
                return;
            }
            for (auto &ext: s->exts) {
                if (ext->state() == QProcess::NotRunning) {
                    finish(FinalKind::CoreDied,
                           QObject::tr("external core %1 exited; Split connection stopped.")
                               .arg(ext->tag.isEmpty() ? ext->program : ext->tag));
                    return;
                }
            }
        }
        finish(FinalKind::CleanStop);
    }
} // namespace

void MainWindow::setAppModeState(AppModeState state, const QString &statusText) {
    appModeState = state;
    appModeRunning = state == AppModeState::Running;
    appModeStarting = state == AppModeState::Starting || state == AppModeState::Stopping;
    if (!statusText.isEmpty()) appModeStatusText = statusText;
    refreshAppModeButton();
}

void MainWindow::refreshAppModeButton() {
    if (appModeButton == nullptr) return;
    // mod13: renamed from "App selection"; dot is green while
    // running, amber while starting/stopping, red while stopped.
    appModeButton->setText(appModeState == AppModeState::Starting   ? tr("Split connection …")
                           : appModeState == AppModeState::Stopping ? tr("Split connection …")
                                                                    : tr("Split connection"));
    appModeButton->setIconSize(QSize(14, 14));
    appModeButton->setIcon(StatusDotIcon(appModeState == AppModeState::Running
                                             ? QColor(0x22, 0xc5, 0x5e)
                                         : appModeState == AppModeState::Stopped
                                             ? QColor(0xef, 0x44, 0x44)
                                             : QColor(0xf5, 0x9e, 0x0b)));
    appModeButton->setToolTip(appModeStatusText.isEmpty()
                                  ? tr("Split connection: tunnel only selected apps through a chosen config")
                                  : appModeStatusText);
    // mod14: status text below the button, matching the dot.
    // Palette-aware shades: bright on dark themes (blacksoft sets
    // the app palette from its background), darker on light ones
    // (System), so the small text stays readable either way.
    if (appModeStatusLabel != nullptr) {
        const bool darkBg = palette().color(QPalette::Window).lightness() < 128;
        QString color;
        if (appModeState == AppModeState::Running) {
            appModeStatusLabel->setText(tr("Split connection active"));
            color = darkBg ? QStringLiteral("#4ade80") : QStringLiteral("#15803d");
        } else if (appModeState == AppModeState::Starting) {
            appModeStatusLabel->setText(tr("Split connection starting…"));
            color = darkBg ? QStringLiteral("#fbbf24") : QStringLiteral("#b45309");
        } else if (appModeState == AppModeState::Stopping) {
            appModeStatusLabel->setText(tr("Split connection stopping…"));
            color = darkBg ? QStringLiteral("#fbbf24") : QStringLiteral("#b45309");
        } else {
            appModeStatusLabel->setText(tr("Splitting not active"));
            color = darkBg ? QStringLiteral("#f87171") : QStringLiteral("#dc2626");
        }
        appModeStatusLabel->setStyleSheet(QStringLiteral("color: %1;").arg(color));
    }
}

void MainWindow::openAppModeDialog() {
    DialogAppMode dialog(this, this);
    dialog.exec();
    refreshAppModeButton();
}

bool MainWindow::startAppMode(QString *errorOut) {
    auto failNow = [&](const QString &msg) {
        appModeSocksPort = 0;
        appModeStatusText = tr("Split connection failed: %1").arg(msg);
        if (!msg.contains(QStringLiteral("proxifyre/logs")))
            appModeStatusText += tr(" See proxifyre/logs.");
        show_log_impl("[AppMode] " + appModeStatusText);
        if (errorOut != nullptr) *errorOut = msg;
        setAppModeState(AppModeState::Stopped, appModeStatusText);
        return false;
    };
    if (appModeState == AppModeState::Running || appModeState == AppModeState::Starting)
        return true;
    if (appModeState == AppModeState::Stopping) {
        if (errorOut != nullptr)
            *errorOut = tr("Split connection is stopping; try again in a moment.");
        return false;
    }
#ifndef Q_OS_WIN
    return failNow(tr("Split connection is Windows-only (ProxiFyre / Windows Packet Filter)."));
#else
    auto ent = NekoRay::profileManager->GetProfile(NekoRay::dataStore->appmode_profile_id);
    if (ent == nullptr) {
        return failNow(tr("selected config no longer exists; pick another config in Split connection."));
    }
    auto group = NekoRay::profileManager->GetGroup(ent->gid);
    if (group != nullptr && group->archive) {
        return failNow(tr("selected config is in an archived group."));
    }
    auto apps = NekoRay::ParseAppRoutingEntries(NekoRay::dataStore->appmode_apps);
    if (NekoRay::appmode::EnabledAppCount(apps) == 0) {
        return failNow(tr("no enabled apps; add at least one app or folder first."));
    }

    auto session = std::make_shared<AppModeSession>();
    session->generation = ++nextGeneration;
    currentSession = session;
    appModeProfileId = ent->id;
    setAppModeState(AppModeState::Starting, tr("Split connection starting…"));
    show_log_impl(tr("[AppMode] Starting: %1 app entr%2 through %3 (ProxiFyre engine, "
                     "%4 with partial/direct protocol modes)")
                      .arg(NekoRay::appmode::EnabledAppCount(apps))
                      .arg(NekoRay::appmode::EnabledAppCount(apps) == 1 ? "y" : "ies")
                      .arg(ent->bean->DisplayTypeAndName())
                      .arg(NekoRay::appmode::EnabledPartialCount(apps)));

    StartParams params;
    params.ent = ent;
    params.apps = apps;
    params.options.includeChildren = NekoRay::dataStore->appmode_include_children;
    params.options.dnsProxy = NekoRay::dataStore->appmode_dns_proxy;
    params.options.bypassLan = NekoRay::dataStore->appmode_bypass_lan;
    params.appDir = QApplication::applicationDirPath();
    params.coreToken = NekoRay::dataStore->core_token;
    params.isNekoBox = IS_NEKO_BOX;

    // Split conflict-avoidance snapshot: enabled entries only,
    // fixed at start like the engine config. Applied to the main
    // connection's routing when the session reaches Running.
    int exclusionCount = 0;
    const QString exclusionSnapshot = NekoRay::SplitExclusionSnapshot(apps, &exclusionCount);

    const quint64 gen = session->generation;
    UiCallbacks ui;
    ui.log = [this](const QString &block) {
        runOnUiThread([this, block] { show_log_impl(block); });
    };
    ui.daemonStarted = [this, gen](qint64 daemonPid) {
        runOnUiThread([this, gen, daemonPid] {
            if (currentSession == nullptr || currentSession->generation != gen) return;
            appModeDaemonPid = daemonPid;
        });
    };
    ui.running = [this, gen, exclusionSnapshot, exclusionCount](int socksPort,
                                                                 const QString &statusText) {
        runOnUiThread([this, gen, socksPort, statusText, exclusionSnapshot, exclusionCount] {
            // Stale completion (stopped/superseded meanwhile):
            // the worker is already tearing down via cancel.
            if (currentSession == nullptr || currentSession->generation != gen) return;
            if (appModeState != AppModeState::Starting) return;
            appModeSocksPort = socksPort; // mod13: HTTP ping target
            setAppModeState(AppModeState::Running, statusText);
            show_log_impl("[AppMode] " + statusText);
            // Chain split apps in the main connection to the
            // private instance before reloading it, so the rebuilt
            // config carries the chain. The private SOCKS is
            // already listening (engine ready implies it), so the
            // chain target exists before any rule points at it.
            NekoRay::dataStore->split_exclusion_entries = exclusionSnapshot;
            NekoRay::dataStore->split_exclusion_count = exclusionCount;
            NekoRay::dataStore->split_socks_port = socksPort;
            NekoRay::dataStore->split_exclusion_active = true;
            show_log_impl(tr("[Split] Split apps chained to Split connection in main "
                             "connection (%1 entries, 127.0.0.1:%2; unchecked "
                             "protocols go direct)")
                              .arg(exclusionCount)
                              .arg(socksPort));
            if (NekoRay::dataStore->spmode_system_proxy) {
                show_log_impl(tr("[Split] System Proxy stays on for other apps; split apps "
                                 "using it are handed to the Split config, not direct."));
            }
            reloadMainForSplitExclusion();
        });
    };
    ui.final = [this, gen] {
        runOnUiThread([this, gen] { applyAppModeFinal(gen); });
    };

    std::thread([session, params, ui] { RunAppModeSession(session, params, ui); }).detach();
    return true;
#endif
}

void MainWindow::applyAppModeFinal(quint64 generation) {
    auto session = currentSession;
    if (session == nullptr || session->generation != generation) return; // stale
    if (session->finalApplied.exchange(true)) return;                    // already applied
    const auto kind = session->finalKind;
    const QString msg = session->finalMsg;
    const int code = session->finalCode;
    appModeSocksPort = 0;
    appModeProfileId = -1919;
    appModeDaemonPid = 0;
    // Split conflict-avoidance: the engine is already stopped
    // (teardown finished before this final), so restore main
    // routing now. Only sessions that reached Running set the
    // exclusion; a failed/cancelled start never touches it.
    const bool exclusionWasActive = NekoRay::dataStore->split_exclusion_active;
    if (exclusionWasActive) {
        // Crash/engine-exit path (a user Stop already cleared the
        // chain before teardown, see stopAppMode): clear now so
        // the reload below drops rules pointing at the dead port.
        NekoRay::dataStore->split_exclusion_active = false;
        NekoRay::dataStore->split_exclusion_entries = "";
        NekoRay::dataStore->split_exclusion_count = 0;
        NekoRay::dataStore->split_socks_port = 0;
    }
    switch (kind) {
        case FinalKind::CleanStop:
            if (!session->engineStopped) {
                setAppModeState(AppModeState::Stopped,
                                tr("Stopped, but ProxiFyre may still be running; "
                                   "check Task Manager for ProxiFyre.exe."));
                show_log_impl(tr("[AppMode] WARNING: ProxiFyre engine could not be stopped; "
                                 "selected apps may fail to connect until it exits. "
                                 "End ProxiFyre.exe in Task Manager (as administrator)."));
            } else {
                setAppModeState(AppModeState::Stopped, tr("Stopped."));
                if (session->logStop.load()) {
                    show_log_impl(session->reachedRunning.load()
                                      ? tr("[AppMode] Stopped; selected apps follow the main "
                                           "connection again.")
                                      : tr("[AppMode] Start cancelled; selected apps are direct."));
                }
            }
            break;
        case FinalKind::StartFailed: {
            QString status = tr("Split connection failed: %1").arg(msg);
            if (!msg.contains(QStringLiteral("proxifyre/logs")))
                status += tr(" See proxifyre/logs.");
            setAppModeState(AppModeState::Stopped, status);
            show_log_impl("[AppMode] " + status);
            break;
        }
        case FinalKind::EngineExited:
            setAppModeState(AppModeState::Stopped, tr("Stopped (ProxiFyre exited)."));
            if (code >= 0) {
                show_log_impl(tr("[AppMode] ProxiFyre engine exited (code %1); selected apps "
                                 "are direct again (fail-open). See proxifyre/logs.")
                                  .arg(code));
            } else {
                show_log_impl(tr("[AppMode] ProxiFyre engine exited; selected apps are direct "
                                 "again (fail-open). See proxifyre/logs."));
            }
            break;
        case FinalKind::CoreDied:
            setAppModeState(AppModeState::Stopped, msg);
            show_log_impl(tr("[AppMode] %1 Selected apps are direct again (fail-open). "
                             "See proxifyre/logs.")
                              .arg(msg));
            break;
    }
    if (exclusionWasActive) {
        show_log_impl(tr("[Split] Split chain removed; split apps follow main "
                         "connection routing again."));
        reloadMainForSplitExclusion();
    }
}

void MainWindow::reloadMainForSplitExclusion() {
    // Main core reload: neko_start rebuilds the config (picking
    // up the flipped exclusion state) before stopping the old
    // instance, so a build failure leaves the old config running.
    // Existing main connections drop on reload; split apps are
    // unaffected (private instance + engine are not touched, so
    // this cannot loop back into Split). If no profile is running
    // there is nothing to reload: the next start/profile switch
    // picks the state up in ConfigBuilder.
    if (NekoRay::dataStore->started_id >= 0) {
        show_log_impl(tr("[Split] Reloading main connection so the routing change "
                         "applies (existing main connections will drop)."));
        neko_start(NekoRay::dataStore->started_id);
    }
    // External VPN TUN sidecar (v2ray core, or sing-box without
    // internal TUN): its generated config carries the exclusion
    // too, and it only reads it at launch, so restart it. The
    // internal-TUN case is covered by the main reload above.
    if (NekoRay::dataStore->spmode_vpn && !IS_NEKO_BOX_INTERNAL_TUN) {
        show_log_impl(tr("[Split] Restarting VPN (TUN) process so the routing change applies."));
        if (StopVPNProcess()) {
            if (!StartVPNProcess()) {
                show_log_impl(tr("[Split] WARNING: VPN (TUN) process did not restart; "
                                 "toggle VPN mode off/on to restore it."));
            }
        } else {
            show_log_impl(tr("[Split] WARNING: VPN (TUN) process could not be restarted; "
                             "the routing change applies to it after the next VPN restart."));
        }
    }
}

void MainWindow::stopAppMode(bool logIt, bool reloadMainFirst) {
    if (appModeState == AppModeState::Stopped || appModeState == AppModeState::Stopping)
        return;
    auto session = currentSession;
    if (session == nullptr) {
        setAppModeState(AppModeState::Stopped, tr("Stopped."));
        return;
    }
    // mod18 stop order: remove the chain from the main connection
    // and reload it BEFORE the engine/private instance go down,
    // so no main-config rule ever points at a dead split-socks
    // port. ProxiFyre keeps capturing split apps during the
    // reload; system-proxy traffic briefly follows normal main
    // routing. Skipped on exit paths (reloadMainFirst=false):
    // the main connection is being stopped anyway.
    if (reloadMainFirst && NekoRay::dataStore->split_exclusion_active) {
        NekoRay::dataStore->split_exclusion_active = false;
        NekoRay::dataStore->split_exclusion_entries = "";
        NekoRay::dataStore->split_exclusion_count = 0;
        NekoRay::dataStore->split_socks_port = 0;
        show_log_impl(tr("[Split] Split chain removed; split apps follow main "
                         "connection routing again."));
        reloadMainForSplitExclusion();
    }
    session->logStop.store(logIt);
    session->cancel.store(true);
    // The worker notices the cancel (start waits poll it, the
    // monitor loop exits on it) and tears the engine + private
    // instance down; applyAppModeFinal reports Stopped.
    setAppModeState(AppModeState::Stopping, tr("Split connection stopping…"));
}

void MainWindow::stopAppModeSync(bool logIt, int timeoutMs) {
    if (appModeState == AppModeState::Stopped) return;
    auto session = currentSession;
    stopAppMode(logIt, false);
    if (session == nullptr) return;
    // Bounded wait WITHOUT pumping events (no reentrancy on the
    // exit path). Worker waits are all bounded, so this normally
    // finishes in well under the timeout; the only unbounded case
    // is a UAC prompt still on screen.
    QElapsedTimer t;
    t.start();
    while (!session->done.load(std::memory_order_acquire) && t.elapsed() < timeoutMs) {
        QThread::msleep(25);
    }
    if (session->done.load(std::memory_order_acquire)) {
        applyAppModeFinal(session->generation);
    } else {
        show_log_impl(tr("[AppMode] Stop did not finish within %1 s; the ProxiFyre engine "
                         "may still be running — check Task Manager for ProxiFyre.exe.")
                          .arg(timeoutMs / 1000));
        appModeSocksPort = 0;
        setAppModeState(AppModeState::Stopped, tr("Stopped."));
    }
}
