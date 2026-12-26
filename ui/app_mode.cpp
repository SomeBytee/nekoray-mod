#include "mainwindow.h"
#include "dialog_app_mode.h"

#include "db/ConfigBuilder.hpp"
#include "db/Database.hpp"
#include "main/AppMode.hpp"
#include "main/AppRoutingEntries.hpp"
#include "sys/ExternalProcess.hpp"

#ifndef NKR_NO_GRPC
#include "rpc/gRPC.h"
#endif

#include <QApplication>
#include <QColor>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QIcon>
#include <QJsonDocument>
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
#include "3rdparty/WinCommander.hpp"
#include "sys/windows/guihelper.h"
#endif

// mod10: App Mode lifecycle.
//
// Start = private profile instance (second core daemon + external
// cores, hidden localhost SOCKS) + appcore.exe (WinDivert capture,
// elevated when needed). Stop = stop-file for appcore, then tear the
// private instance down. The main connection, System Proxy and VPN
// mode are never touched. Any failure leaves traffic direct
// (fail-open): capture simply never starts, or appcore exits and its
// WinDivert handles close with it.
//
// mod15: the whole sequence runs on a detached session worker
// thread. Previously startAppMode ran synchronously on the UI
// thread (daemon/SOCKS waits, gRPC, UAC, a 120 s ready poll with
// msleep+processEvents), which froze/lagged the GUI and let the
// user reenter through processEvents: Stop during Starting tore
// the session down inside the nested call, then the outer start
// loop kept polling a stopped status for up to 120 s, leaving the
// panel stuck on "Split connection starting..." (and HTTP ping
// refused as "starting") while traffic already flowed. Now:
//  - UI thread only flips AppModeState and reacts to completions
//    posted via runOnUiThread; no wait >~100 ms on the GUI thread.
//  - A generation + cancel flag make Stop during Starting cancel
//    cleanly; stale worker completions are ignored.
//  - The worker owns every QProcess (created, started, drained,
//    killed and deleted on the worker thread; no GUI parent, no
//    readyRead handlers) and monitors them for the whole session,
//    including elevated appcore via its status file.
//  - Process output is batched (LogLineBatcher, capped) and
//    flushed to the GUI log at most ~4x/sec instead of one
//    show_log_impl per line.

namespace {
    QString ConfigDir() {
        auto dir = QDir::currentPath() + "/config";
        QDir().mkpath(dir);
        return dir;
    }
    QString AppModeJsonPath() { return ConfigDir() + "/appmode.json"; }
    QString AppModeLogPath() { return ConfigDir() + "/appmode.log"; }
    QString AppModeStopPath() { return ConfigDir() + "/appmode.stop"; }
    QString AppModeStatusPath() { return ConfigDir() + "/appmode.status"; }

    void WriteStopFile() {
        QFile stop(AppModeStopPath());
        if (stop.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            stop.write("stop\n");
            stop.close();
        }
    }
    QString ReadStatusFile() {
        QFile status(AppModeStatusPath());
        if (!status.open(QIODevice::ReadOnly)) return QString();
        return QString::fromLocal8Bit(status.readAll()).trimmed();
    }

    // Serializes embedded-engine extraction (panel-open self-heal
    // vs session worker) so both never write the same temp file.
    std::mutex &EnsureFilesMutex() {
        static std::mutex m;
        return m;
    }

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

    enum class FinalKind { CleanStop, StartFailed, AppcoreExited, CoreDied };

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
        // Worker-owned below this line.
        QProcess *daemon = nullptr; // second nekoray_core/nekobox_core
#ifndef NKR_NO_GRPC
        NekoRay::rpc::Client *client = nullptr;
#endif
        std::list<QSharedPointer<NekoRay::sys::ExternalProcess>> exts;
        QProcess *coreProc = nullptr; // appcore, only when GUI is admin
        bool appcoreLaunched = false;
        bool elevated = false;
        int socksPort = 0;
        // Batched process output, one batcher per source so partial
        // lines never mix between processes.
        NekoRay::appmode::LogLineBatcher daemonLog;
        NekoRay::appmode::LogLineBatcher coreLog;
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
        std::function<void(int socksPort, const QString &statusText)> running;
        std::function<void()> final;
    };

    void FlushLogs(const SessionPtr &s, const UiCallbacks &ui, bool force) {
        if (!force && s->flushTimer.isValid() && s->flushTimer.elapsed() < 250) return;
        QStringList blocks;
        for (auto *batcher: {&s->daemonLog, &s->coreLog}) {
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
        drain(s->coreProc, s->coreLog, QStringLiteral("[AppMode] "));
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

    // Tear the whole session down. Worker thread only; every wait
    // is bounded. Appcore is signalled first (stop file is the
    // reliable path when it is elevated) and given time to close
    // its WinDivert handles before the private SOCKS goes away, so
    // selected apps never point at a dead relay.
    void TeardownSession(const SessionPtr &s, const UiCallbacks &ui) {
        if (s->appcoreLaunched) {
            WriteStopFile();
            if (s->coreProc != nullptr) {
                QElapsedTimer t;
                t.start();
                while (s->coreProc->state() != QProcess::NotRunning && t.elapsed() < 4000) {
                    DrainLogs(s, ui, 0);
                    s->coreProc->waitForFinished(100);
                }
                if (s->coreProc->state() != QProcess::NotRunning) {
                    s->coreProc->kill();
                    s->coreProc->waitForFinished(2000);
                }
            } else if (s->elevated && ReadStatusFile() != QStringLiteral("stopped")) {
                QElapsedTimer t;
                t.start();
                bool sawStatus = !ReadStatusFile().isEmpty();
                while (t.elapsed() < 5000) {
                    auto text = ReadStatusFile();
                    if (text == QStringLiteral("stopped")) break;
                    if (!text.isEmpty()) sawStatus = true;
                    // No status file at all after 1.5 s: appcore
                    // never started (UAC declined), nothing to wait
                    // for. If it does start late, the stop file
                    // already written makes it exit on its own.
                    if (!sawStatus && t.elapsed() > 1500) break;
                    DrainLogs(s, ui, 0);
                    QThread::msleep(100);
                }
                if (sawStatus && ReadStatusFile() != QStringLiteral("stopped")) {
                    s->coreLog.AddLine(QStringLiteral("[AppMode] "),
                                       QStringLiteral("appcore did not report stopped in time; "
                                                      "it was signalled via the stop file and "
                                                      "exits on its own (fail-open)."));
                }
            }
        }
        if (s->coreProc != nullptr) {
            DrainLogs(s, ui, 0);
            s->coreLog.FlushPartial(QStringLiteral("[AppMode] "));
            delete s->coreProc;
            s->coreProc = nullptr;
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
        QString appDir;
        QString coreToken;
        bool isNekoBox = false;
        qint64 parentPid = 0;
    };

    // The session worker: start sequence, then monitor until stop
    // is requested or something dies, then teardown and exactly one
    // final report. Never touches widgets or MainWindow state.
    void RunAppModeSession(SessionPtr s, StartParams params, UiCallbacks ui) {
        s->flushTimer.start();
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

        // mod11: engine embedded in nekoray.exe — extract whatever
        // is missing (incomplete ZIP self-heals), verify, never
        // partial-start.
        QString extractError;
        QStringList extracted;
        {
            std::lock_guard<std::mutex> lock(EnsureFilesMutex());
            extracted = NekoRay::appmode::EnsureAppModeFiles(params.appDir, &extractError);
        }
        if (!extracted.isEmpty()) {
            ui.log(QObject::tr("[AppMode] Extracted embedded engine file(s): %1")
                       .arg(extracted.join(QStringLiteral(", "))));
        }
        auto missing = NekoRay::appmode::MissingAppModeFiles(params.appDir);
        if (!missing.isEmpty()) {
            fail(QObject::tr("missing file(s) next to nekoray.exe: %1. %2 "
                             "Split connection was not started.")
                     .arg(missing.join(QStringLiteral(", ")), extractError));
            return;
        }
        if (cancelled()) {
            finish(FinalKind::CleanStop);
            return;
        }

        // 1) Private profile instance.
        auto result = NekoRay::BuildConfig(params.ent, false, false);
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

        // 2) appcore capture engine.
        QFile::remove(AppModeStopPath());
        QFile::remove(AppModeStatusPath());
        auto cfgJson = NekoRay::appmode::BuildAppCoreConfigJson(
            socksPort, params.apps, params.appDir, params.parentPid, AppModeLogPath(),
            AppModeStopPath(), AppModeStatusPath());
        QFile cfgFile(AppModeJsonPath());
        if (!cfgFile.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            fail(QObject::tr("cannot write %1").arg(AppModeJsonPath()));
            return;
        }
        cfgFile.write(QJsonDocument(cfgJson).toJson(QJsonDocument::Indented));
        cfgFile.close();
        if (cancelled()) {
            finish(FinalKind::CleanStop);
            return;
        }

        QStringList args{"-config", QDir::toNativeSeparators(AppModeJsonPath())};
        s->appcoreLaunched = true; // teardown signals it from here on
#ifdef Q_OS_WIN
        if (Windows_IsInAdmin()) {
            s->coreProc = new QProcess; // no GUI parent; worker-owned
            s->coreProc->setProcessChannelMode(QProcess::MergedChannels);
            s->coreProc->start(params.appDir + "/appcore.exe", args);
            if (!WaitStarted(s, ui, s->coreProc, 5000)) {
                if (cancelled()) {
                    finish(FinalKind::CleanStop);
                } else {
                    fail(QObject::tr("appcore.exe did not start."));
                }
                return;
            }
        } else {
            s->elevated = true;
            ui.log(QObject::tr("[AppMode] Administrator approval (UAC) is needed to load the "
                               "WinDivert capture driver…"));
            WinCommander::runProcessElevated(params.appDir + "/appcore.exe", args,
                                             params.appDir, WinCommander::SW_HIDE, false);
        }
#endif

        // Wait for ready / error status (UAC may take a while).
        // Cancellation is checked every iteration, so Stop during
        // this wait tears down promptly instead of polling on.
        QElapsedTimer wait;
        wait.start();
        bool ready = false;
        while (wait.elapsed() < 120000) {
            if (cancelled()) {
                finish(FinalKind::CleanStop);
                return;
            }
            auto text = ReadStatusFile();
            if (text == QStringLiteral("ready")) {
                ready = true;
                break;
            }
            if (text.startsWith(QStringLiteral("error:"))) {
                auto msg = text.mid(6).trimmed();
                fail(msg.isEmpty()
                         ? QObject::tr("appcore reported an error; see config/appmode.log.")
                         : msg);
                return;
            }
            if (s->coreProc != nullptr && s->coreProc->state() == QProcess::NotRunning) {
                fail(QObject::tr("appcore exited during startup; see config/appmode.log."));
                return;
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
            } else {
                fail(QObject::tr("appcore did not become ready (UAC declined, driver blocked, "
                                 "or Base Filtering Engine stopped?). See config/appmode.log."));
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

        // 3) Monitor until stop is requested or a piece dies.
        // Elevated appcore has no QProcess handle, so its status
        // file is polled: a crash there used to leave the GUI
        // claiming Running forever.
        QElapsedTimer statusPoll;
        statusPoll.start();
        while (!cancelled()) {
            DrainLogs(s, ui, 15);
            if (s->coreProc != nullptr && s->coreProc->state() == QProcess::NotRunning) {
                finish(FinalKind::AppcoreExited, QString(), s->coreProc->exitCode());
                return;
            }
            if (s->elevated && statusPoll.elapsed() >= 500) {
                statusPoll.restart();
                auto text = ReadStatusFile();
                if (text == QStringLiteral("stopped")) {
                    finish(FinalKind::AppcoreExited, QString(), -1);
                    return;
                }
                if (text.startsWith(QStringLiteral("error:"))) {
                    finish(FinalKind::AppcoreExited, text.mid(6).trimmed(), -1);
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
    // mod11: self-heal incomplete installs as soon as panel opens.
    // mod15: extraction + hashing runs off the UI thread so opening
    // the panel never lags; skipped while a session is active
    // (the engine is in use, and start already ensured it).
    if (appModeState == AppModeState::Stopped) {
        auto appDir = QApplication::applicationDirPath();
        runOnNewThread([this, appDir] {
            QString extractError;
            QStringList extracted;
            {
                std::lock_guard<std::mutex> lock(EnsureFilesMutex());
                extracted = NekoRay::appmode::EnsureAppModeFiles(appDir, &extractError);
            }
            if (!extracted.isEmpty() || !extractError.isEmpty()) {
                runOnUiThread([this, extracted, extractError] {
                    if (!extracted.isEmpty()) {
                        show_log_impl(tr("[AppMode] Extracted embedded engine file(s): %1")
                                          .arg(extracted.join(QStringLiteral(", "))));
                    } else {
                        show_log_impl(tr("[AppMode] %1").arg(extractError));
                    }
                });
            }
        });
    }
    DialogAppMode dialog(this, this);
    dialog.exec();
    refreshAppModeButton();
}

bool MainWindow::startAppMode(QString *errorOut) {
    auto failNow = [&](const QString &msg) {
        appModeSocksPort = 0;
        appModeStatusText = tr("Split connection failed: %1").arg(msg);
        if (!msg.contains(QStringLiteral("appmode.log")))
            appModeStatusText += tr(" See config/appmode.log.");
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
    return failNow(tr("Split connection is Windows-only (WinDivert driver)."));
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
    show_log_impl(tr("[AppMode] Starting: %1 app entr%2 through %3")
                      .arg(NekoRay::appmode::EnabledAppCount(apps))
                      .arg(NekoRay::appmode::EnabledAppCount(apps) == 1 ? "y" : "ies")
                      .arg(ent->bean->DisplayTypeAndName()));

    StartParams params;
    params.ent = ent;
    params.apps = apps;
    params.appDir = QApplication::applicationDirPath();
    params.coreToken = NekoRay::dataStore->core_token;
    params.isNekoBox = IS_NEKO_BOX;
    params.parentPid = QCoreApplication::applicationPid();

    const quint64 gen = session->generation;
    UiCallbacks ui;
    ui.log = [this](const QString &block) {
        runOnUiThread([this, block] { show_log_impl(block); });
    };
    ui.running = [this, gen](int socksPort, const QString &statusText) {
        runOnUiThread([this, gen, socksPort, statusText] {
            // Stale completion (stopped/superseded meanwhile):
            // the worker is already tearing down via cancel.
            if (currentSession == nullptr || currentSession->generation != gen) return;
            if (appModeState != AppModeState::Starting) return;
            appModeSocksPort = socksPort; // mod13: HTTP ping target
            setAppModeState(AppModeState::Running, statusText);
            show_log_impl("[AppMode] " + statusText);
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
    switch (kind) {
        case FinalKind::CleanStop:
            setAppModeState(AppModeState::Stopped, tr("Stopped."));
            if (session->logStop.load()) {
                show_log_impl(session->reachedRunning.load()
                                  ? tr("[AppMode] Stopped; selected apps follow the main "
                                       "connection again.")
                                  : tr("[AppMode] Start cancelled; selected apps are direct."));
            }
            break;
        case FinalKind::StartFailed: {
            QString status = tr("Split connection failed: %1").arg(msg);
            if (!msg.contains(QStringLiteral("appmode.log")))
                status += tr(" See config/appmode.log.");
            setAppModeState(AppModeState::Stopped, status);
            show_log_impl("[AppMode] " + status);
            break;
        }
        case FinalKind::AppcoreExited:
            setAppModeState(AppModeState::Stopped, tr("Stopped (appcore exited)."));
            if (code >= 0) {
                show_log_impl(tr("[AppMode] appcore exited (code %1); selected apps are "
                                 "direct again (fail-open). See config/appmode.log.")
                                  .arg(code));
            } else if (!msg.isEmpty()) {
                show_log_impl(tr("[AppMode] appcore exited: %1; selected apps are direct "
                                 "again (fail-open). See config/appmode.log.")
                                  .arg(msg));
            } else {
                show_log_impl(tr("[AppMode] appcore exited; selected apps are direct "
                                 "again (fail-open). See config/appmode.log."));
            }
            break;
        case FinalKind::CoreDied:
            setAppModeState(AppModeState::Stopped, msg);
            show_log_impl(tr("[AppMode] %1 Selected apps are direct again (fail-open). "
                             "See config/appmode.log.")
                              .arg(msg));
            break;
    }
}

void MainWindow::stopAppMode(bool logIt) {
    if (appModeState == AppModeState::Stopped || appModeState == AppModeState::Stopping)
        return;
    auto session = currentSession;
    if (session == nullptr) {
        setAppModeState(AppModeState::Stopped, tr("Stopped."));
        return;
    }
    session->logStop.store(logIt);
    session->cancel.store(true);
    // Signal appcore right away (it may be elevated; the stop file
    // is the reliable path). The worker also writes it during
    // teardown, covering a start that had not launched appcore yet.
    WriteStopFile();
    setAppModeState(AppModeState::Stopping, tr("Split connection stopping…"));
}

void MainWindow::stopAppModeSync(bool logIt, int timeoutMs) {
    if (appModeState == AppModeState::Stopped) return;
    auto session = currentSession;
    stopAppMode(logIt);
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
        show_log_impl(tr("[AppMode] Stop did not finish within %1 s; appcore was "
                         "signalled via the stop file and exits on its own (fail-open).")
                          .arg(timeoutMs / 1000));
        appModeSocksPort = 0;
        setAppModeState(AppModeState::Stopped, tr("Stopped."));
    }
}
