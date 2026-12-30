#include "mainwindow.h"
#include "dialog_app_mode.h"

#include "db/ConfigBuilder.hpp"
#include "db/Database.hpp"
#include "main/AppMode.hpp"
#include "main/AppRoutingEntries.hpp"
#include "main/ProxiFyreWin.hpp"
#include "main/SplitExclusion.hpp"
#include "main/SplitStats.hpp"
#include "main/SplitRelay.hpp"
#include "main/AppLog.hpp"
#include "main/SplitAdapterDns.hpp"
#include "main/SplitRowMeta.hpp"
#include "sys/ExternalProcess.hpp"

#ifndef NKR_NO_GRPC
#include "rpc/gRPC.h"
#endif

#include <QApplication>
#include <QColor>
#include <QDir>
#include <QElapsedTimer>
#include <QDateTime>
#include <QFile>
#include <QFileInfo>
#include <QHostInfo>
#include <QIcon>
#include <QJsonDocument>
#include <QMap>
#include <QEventLoop>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QTimer>
#include <QPainter>
#include <QPalette>
#include <QPen>
#include <QPixmap>
#include <QProcess>
#include <QTcpServer>
#include <QTcpSocket>
#include <QThread>
#include <QUrl>

#include <atomic>
#include <condition_variable>
#include <deque>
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
// mod17), configured by the app-config.json we write there.
// Split conflict-avoidance (mod18 chain): while Split is Running,
// split apps that still reach the main connection via System
// Proxy/VPN TUN are chained to the private instance's SOCKS
// (highest-precedence process rules -> split-socks outbound; see
// main/SplitExclusion.hpp), so they exit through the Split
// profile exactly as if ProxiFyre had captured them.
//
// Default mode (mod18-21, appmode_no_main_refresh=false): the
// private instance exists only while Split runs, on a fresh port
// per session; reaching Running sets the chain state and reloads
// the main connection + external VPN TUN sidecar, stopping
// clears the chain and reloads again before teardown, restoring
// routing exactly as before. Any failure leaves traffic direct
// (fail-open).
//
// mod22 no-refresh mode (persisted option captured at startup
// into split_no_refresh_effective; changing it requires a
// restart): the chain is permanent and the private instance
// always exists on a fixed port allocated at startup, running a
// minimal direct config (SOCKS -> bypass) while Split is off.
// Split ON reloads that same daemon via gRPC (Stop+Start, same
// port) with the selected profile config, starts external cores
// and the engine; Split OFF stops the engine/external cores and
// reloads the direct config. The main core and the sidecar are
// NEVER reloaded on Split start/stop; their chain rules are
// emitted on every build from the current enabled entries, so a
// profile switch / VPN toggle picks up entry edits. A failed
// Split start rolls back to the direct config with the engine
// off and the main connection untouched. Exit stops the engine
// and the permanent private instance. A config change while
// Running restarts only the private profile part (engine too,
// only if apps/options changed).
//
// mod22 statistics (both modes): the private profile config
// duplicates the proxy outbound per enabled entry
// (split-entry-<i>) with process rules to it; the worker polls
// the private daemon's QueryStats (delta since previous query,
// both cores) for proxy + split-entry-* about once a second
// and publishes a thread-safe snapshot on MainWindow
// (splitStatsSnapshot()). See main/SplitStats.hpp, including
// the attribution limit for main-core-chained traffic.
//
// The engine is deliberately NOT installed as the ProxiFyreService
// Windows service: that needs a protected Program Files location
// and would clobber the user's own ProxiFyre install/config.
//
// mod15: the whole sequence runs on a session worker thread
// (default mode: one thread per session; no-refresh: one
// permanent worker thread owning the always-on instance and
// running Split cycles on command). The UI thread only flips
// AppModeState and reacts to completions; a generation + cancel
// flag make Stop during Starting cancel cleanly; the worker owns
// every QProcess and monitors them for the whole session,
// including the elevated engine via its process handle. Process
// output is batched (LogLineBatcher, capped) and flushed to the
// GUI log at most ~4x/sec.

namespace {
    // mod13: status dot for the "Split connection" top-bar button.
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

    // mod23: allocate a base port whose whole entry range
    // [base, base+span) is free (per-entry inbound ports).
    // mod24: mod23 tried only ephemeral MkPort() bases with a
    // 65-port span and failed on real Windows (fragmented
    // ephemeral range + Windows excluded/reserved ranges).
    // Now: small span (see SplitPortSpan), bind-tested scan of
    // deterministic ranges below the ephemeral range
    // (FindSplitBasePort), ephemeral bases as one phase, whole
    // allocation retried 3 rounds (TIME_WAIT/cleanup races),
    // exact failure detail for the log.
    int AllocSplitBasePort(int span, const QList<int> &avoid,
                           QString *detailOut = nullptr) {
        QString lastError;
        int lastFailedPort = 0;
        int totalTried = 0;
        for (int round = 0; round < 3; round++) {
            if (round > 0) QThread::msleep(300);
            // Per-round bind-test cache: each port probed once.
            QMap<int, bool> cache;
            auto isFree = [&](int port) {
                auto it = cache.find(port);
                if (it != cache.end()) return it.value();
                QTcpServer probe;
                const bool ok =
                    probe.listen(QHostAddress::LocalHost, quint16(port));
                if (ok) {
                    probe.close();
                } else {
                    lastFailedPort = port;
                    lastError = probe.errorString();
                }
                cache[port] = ok;
                return ok;
            };
            // Phase 0: a few ephemeral bases (cheap when they work).
            for (int i = 0; i < 20; i++) {
                const int base = MkPort();
                totalTried++;
                if (base <= 0 ||
                    NekoRay::splitstats::SplitRangeContainsAvoid(base, span, avoid) ||
                    !NekoRay::splitstats::SplitPortRangeValid(base, span))
                    continue;
                bool ok = true;
                for (int port = base; port < base + span && ok; port++)
                    ok = isFree(port);
                if (ok) return base;
            }
            int tried = 0;
            const int base = NekoRay::splitstats::FindSplitBasePort(
                span, avoid, isFree, &tried);
            totalTried += tried;
            if (base > 0) return base;
        }
        if (detailOut != nullptr) {
            *detailOut = QStringLiteral(
                             "span=%1, %2 candidate bases tried in 3 rounds, "
                             "last bind failure port %3: %4")
                             .arg(span)
                             .arg(totalTried)
                             .arg(lastFailedPort)
                             .arg(lastError.isEmpty() ? QStringLiteral("none")
                                                      : lastError);
        }
        return 0;
    }
    // Single free port (private daemon gRPC), never inside the
    // Split entry range or the avoid list.
    int AllocSinglePort(const QList<int> &avoid) {
        for (int i = 0; i < 100; i++) {
            const int port = MkPort();
            if (port > 0 && !avoid.contains(port)) return port;
        }
        QString detail;
        return AllocSplitBasePort(1, avoid, &detail);
    }

    struct StartParams {
        QSharedPointer<NekoRay::ProxyEntity> ent;
        QList<NekoRay::AppRoutingEntry> apps;
        NekoRay::appmode::ProxiFyreOptions options;
        QString appDir;
        QString coreToken;
        bool isNekoBox = false;
        bool noRefresh = false;  // mod22 permanent-chain mode
        int fixedSocksPort = 0;  // noRefresh: allocated at startup
        int fixedDaemonPort = 0; // noRefresh: private daemon gRPC
        QList<int> avoidPorts;   // mod24: main core/SOCKS/HTTP ports
        // mod45 live edit: stable slot per entry key, relay span.
        QMap<QString,int> slotMap;
        int span = 0;
        int relayBase = 0;
        QList<NekoRay::AppRoutingEntry> captureApps; // superset at engine launch
    };

    // The private instance itself: daemon process, gRPC client,
    // external cores, engine. Worker-owned. In default mode it
    // lives inside the session and is torn down with it; in
    // no-refresh mode one instance lives for the whole program
    // (direct config while Split is off).
    struct PrivateInstance {
        QProcess *daemon = nullptr; // second nekoray_core/nekobox_core
#ifndef NKR_NO_GRPC
        NekoRay::rpc::Client *client = nullptr;
#endif
        std::list<QSharedPointer<NekoRay::sys::ExternalProcess>> exts;
        QProcess *pfProc = nullptr; // engine, only when GUI is admin
        NekoRay::appmode::win::ElevatedProcess pfElevated; // engine, elevated
        bool engineLaunched = false;
        bool configWritten = false;
        bool engineStopped = true;
        bool profileLoaded = false; // selected-profile config loaded
        bool bootstrapPinFailed = false; // mod53: server host unresolvable
        QStringList bootstrapHosts;      // mod56: never faked
        bool directLoaded = false;  // mod22 direct config loaded
        QString appDir;
        int socksPort = 0;
        int daemonPort = 0;
        // Batched process output, one batcher per source so partial
        // lines never mix between processes.
        NekoRay::appmode::LogLineBatcher daemonLog;
        NekoRay::appmode::LogLineBatcher engineLog;
        QMap<NekoRay::sys::ExternalProcess *, NekoRay::appmode::LogLineBatcher> extLogs;
        QElapsedTimer flushTimer;
    };
    using InstancePtr = std::shared_ptr<PrivateInstance>;

    // One Split on/off cycle. The worker thread owns the
    // processes (via the instance); the UI thread only touches
    // the atomics, the reload request, and, after done==true,
    // the final* fields.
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
        bool directRestored = true; // mod22 no-refresh rollback result
        // Default mode: the session's own private instance.
        // No-refresh: unused (the permanent instance is shared).
        InstancePtr instance = std::make_shared<PrivateInstance>();
        // mod45 relay; mod46: ALL generations kept alive until
        // no slot points at them AND relay shows zero live
        // connections to them (never drain-killed by next edit).
        std::shared_ptr<NekoRay::splitrelay::SplitRelay> relay;
        QList<InstancePtr> generations;
        InstancePtr finalInstance;
        StartParams appliedParams;
        // mod22 stats, worker-owned.
        NekoRay::splitstats::Aggregator stats;
        QList<NekoRay::AppRoutingEntry> statsApps;
        QElapsedTimer statsTimer;
        // mod22 config-change reload request (no-refresh, while
        // Running). UI thread writes under the mutex, worker
        // takes it in the monitor loop.
        std::mutex reloadMutex;
        bool reloadPending = false;
        StartParams reloadParams;
        // mod55 adapter DNS + local listener + conn log dedupe
        std::shared_ptr<NekoRay::splitdns::LocalDnsListener> dnsListener;
        bool adapterDnsApplied = false;
        bool adapterDnsV6 = false; // mod60 ::1 switched too
        // mod56 fake-IP map: one per Split session, persists
        // across live Apply, cleared on Stop after adapter
        // restore + resolver-cache flush.
        std::shared_ptr<NekoRay::splitfakeip::FakeIpMap> fakeIpMap =
            std::make_shared<NekoRay::splitfakeip::FakeIpMap>();
        QStringList originalDnsServers; // captured pre-switch
        QSet<QString> loggedConnKeys;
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
        // mod22: direct thread-safe publish (mutex store on
        // MainWindow, no widget access), called from the worker.
        std::function<void(const SplitStatsSnapshot &)> stats;
        // mod22 config-change reload applied / kept old config.
        std::function<void(int profileId, const QString &statusText)> reloaded;
        std::function<void(const QString &error)> reloadFailed;
    };

    SplitStatsSnapshot ToUiSnapshot(const NekoRay::splitstats::Snapshot &s) {
        SplitStatsSnapshot out;
        out.running = s.running;
        out.totalUp = s.totalUp;
        out.totalDown = s.totalDown;
        out.unattributedUp = s.unattributedUp;
        out.unattributedDown = s.unattributedDown;
        out.upRate = s.upRate;
        out.downRate = s.downRate;
        for (auto it = s.entries.constBegin(); it != s.entries.constEnd(); ++it) {
            SplitEntryStats row;
            row.up = it->up;
            row.down = it->down;
            row.upRate = it->upRate;
            row.downRate = it->downRate;
            row.entryText = it->entryText;
            out.entries[it.key()] = row;
        }
        return out;
    }

    void FlushLogs(const InstancePtr &s, const UiCallbacks &ui, bool force) {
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
        if (!blocks.isEmpty() && ui.log) ui.log(blocks.join('\n'));
    }

    // Drain whatever the processes have printed into the batchers.
    void DrainLogs(const InstancePtr &s, const UiCallbacks &ui, int waitMsPerProc) {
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

    bool Cancelled(const SessionPtr &cycle) {
        return cycle != nullptr && cycle->cancel.load();
    }
    // mod55 fast Apply: per-stage timing in the log system
    // so a slow Applying... names its stage (pin / daemon /
    // generation / engine restart / adapter DNS).
    void ApplyTiming(const QString &stage, qint64 ms) {
        NekoRay::applog::Event(QStringLiteral("[apply-timing] %1: %2 ms")
                                   .arg(stage, QString::number(ms)));
    }

    // Poll a localhost port until it accepts, the timeout passes,
    // or the cycle is cancelled (cycle==nullptr: rollback/idle
    // waits, which must complete even after a cancel). Worker only.
    bool WaitPort(const InstancePtr &s, const SessionPtr &cycle, const UiCallbacks &ui,
                  int port, int timeoutMs) {
        QElapsedTimer t;
        t.start();
        while (t.elapsed() < timeoutMs) {
            if (Cancelled(cycle)) return false;
            QTcpSocket probe;
            probe.connectToHost("127.0.0.1", (quint16) port);
            if (probe.waitForConnected(200)) {
                probe.disconnectFromHost();
                return true;
            }
            DrainLogs(s, ui, 0);
            QThread::msleep(10); // mod56 fast Apply poll
        }
        return false;
    }

    bool WaitStarted(const InstancePtr &s, const SessionPtr &cycle, const UiCallbacks &ui,
                     QProcess *proc, int timeoutMs) {
        QElapsedTimer t;
        t.start();
        while (t.elapsed() < timeoutMs) {
            if (proc->state() == QProcess::Running) return true;
            if (proc->state() == QProcess::NotRunning && t.elapsed() > 200) return false;
            if (Cancelled(cycle)) return false;
            DrainLogs(s, ui, 0);
            QThread::msleep(10); // mod56 fast Apply poll
        }
        return proc->state() == QProcess::Running;
    }

    bool EngineAlive(const InstancePtr &s) {
        if (s->pfProc != nullptr) return s->pfProc->state() != QProcess::NotRunning;
        if (s->pfElevated.isValid())
            return NekoRay::appmode::win::ElevatedProcessAlive(s->pfElevated);
        return false;
    }

    int EngineExitCode(const InstancePtr &s) {
        if (s->pfProc != nullptr && s->pfProc->state() == QProcess::NotRunning)
            return s->pfProc->exitCode();
        return NekoRay::appmode::win::ElevatedProcessExitCode(s->pfElevated);
    }

    // mod56: incremental engine-log polling lives in
    // appmode::EngineLogTail (main/AppMode.hpp): snapshot
    // sizes before launch, then read only appended bytes.

    // Terminate the engine and remove our app-config.json.
    // Worker thread only; every wait is bounded except a UAC
    // prompt the user has not answered yet. Returns false if the
    // engine is still alive afterwards.
    bool StopEngine(const InstancePtr &s, const UiCallbacks &ui) {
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
                    QThread::msleep(25); // mod56 fast Apply poll
                }
            }
            if (ElevatedProcessAlive(s->pfElevated)) {
                ui.log(QObject::tr("[AppMode] Administrator approval (UAC) is needed to stop "
                                   "the ProxiFyre engine…"));
                ElevatedProcess killer;
                QString err;
                if (LaunchElevatedTaskkill(s->pfElevated.pid, &killer, &err)) {
                    QElapsedTimer t;
                    t.start();
                    while (t.elapsed() < 7000 && ElevatedProcessAlive(s->pfElevated)) {
                        DrainLogs(s, ui, 0);
                        QThread::msleep(25); // mod56 fast Apply poll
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
        s->engineLaunched = false;
        s->engineStopped = stopped;
        return stopped;
    }

    void StopExts(const InstancePtr &s, const UiCallbacks &ui) {
        for (auto &ext: s->exts) {
            DrainLogs(s, ui, 0);
            const QString prefix = ext->tag.isEmpty()
                                       ? QStringLiteral("[AppMode ext] ")
                                       : QStringLiteral("[%1] ").arg(ext->tag);
            s->extLogs[ext.data()].FlushPartial(prefix);
            ext->Kill();
        }
        s->exts.clear();
    }

    // Stop whatever config is loaded in the daemon (profile or
    // direct), keeping the daemon process itself alive for the
    // next Start. Both cores reject Start while an instance is
    // loaded ("instance already started"), so every reload is
    // Stop+Start on the same daemon/port.
    void StopLoadedConfig(const InstancePtr &s) {
#ifndef NKR_NO_GRPC
        if (s->client != nullptr && s->daemon != nullptr &&
            s->daemon->state() != QProcess::NotRunning &&
            (s->profileLoaded || s->directLoaded)) {
            bool rpcOK = false;
            s->client->Stop(&rpcOK);
        }
#endif
        s->profileLoaded = false;
        s->directLoaded = false;
    }

    // Kill and forget the daemon process + client (daemon died,
    // or full teardown). Does not touch engine/exts.
    void DropDaemon(const InstancePtr &s, const UiCallbacks &ui, bool exitRpc) {
#ifndef NKR_NO_GRPC
        if (s->client != nullptr) {
            if (exitRpc && s->daemon != nullptr &&
                s->daemon->state() != QProcess::NotRunning) {
                s->client->Exit();
            }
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
            if (ui.daemonStarted) ui.daemonStarted(0);
        }
        s->profileLoaded = false;
        s->directLoaded = false;
    }

    // Full teardown (default-mode session end, permanent
    // shutdown on exit). Engine first, private SOCKS second, so
    // selected apps never point at a dead relay while still
    // being redirected. Worker thread only, bounded waits.
    void TeardownInstance(const InstancePtr &s, const UiCallbacks &ui) {
        if (s->engineLaunched || s->configWritten) {
            StopEngine(s, ui);
        }
        StopExts(s, ui);
        StopLoadedConfig(s);
        DropDaemon(s, ui, true);
        for (auto it = s->extLogs.begin(); it != s->extLogs.end(); ++it) {
            it->FlushPartial(QStringLiteral("[AppMode ext] "));
        }
        FlushLogs(s, ui, true);
    }

    bool DaemonAlive(const InstancePtr &s) {
        return s->daemon != nullptr && s->daemon->state() != QProcess::NotRunning;
    }

    // Ensure the daemon process + gRPC client exist and answer.
    // No config is loaded by this; callers StopLoadedConfig /
    // load as needed. A dead daemon is dropped and restarted on
    // the same ports (no-refresh fixed ports; default mode the
    // session ports chosen at start).
    bool EnsureDaemon(const InstancePtr &s, const SessionPtr &cycle,
                      const StartParams &params, const UiCallbacks &ui,
                      QString *errorOut) {
        auto fail = [&](const QString &msg) {
            if (errorOut != nullptr) *errorOut = msg;
            return false;
        };
        s->appDir = params.appDir;
        if (DaemonAlive(s)) {
#ifndef NKR_NO_GRPC
            if (s->client == nullptr) {
                s->client = new NekoRay::rpc::Client(
                    [ui](const QString &err) { ui.log("[AppMode] gRPC: " + err); },
                    "127.0.0.1:" + Int2String(s->daemonPort), params.coreToken,
                    /*gateOnMainCore=*/false);
            }
#endif
            return true;
        }
        if (s->daemon != nullptr || s->client != nullptr) {
            DropDaemon(s, ui, false); // died: forget it, restart below
        }
        if (s->socksPort <= 0) s->socksPort = params.fixedSocksPort;
        if (s->daemonPort <= 0) s->daemonPort = params.fixedDaemonPort;
        const int span = NekoRay::splitstats::SplitPortSpan(params.apps);
        QString allocDetail;
        if (s->socksPort <= 0)
            s->socksPort = AllocSplitBasePort(span, params.avoidPorts, &allocDetail);
        if (s->socksPort > 0 &&
            (s->daemonPort <= 0 ||
             (s->daemonPort >= s->socksPort && s->daemonPort < s->socksPort + span))) {
            QList<int> daemonAvoid = params.avoidPorts;
            for (int port = s->socksPort; port < s->socksPort + span; port++)
                daemonAvoid << port;
            s->daemonPort = AllocSinglePort(daemonAvoid);
        }
        if (s->socksPort <= 0 || s->daemonPort <= 0 || s->socksPort == s->daemonPort) {
            ui.log("[AppMode] port allocation failed: " +
                   (allocDetail.isEmpty() ? QStringLiteral("daemon port")
                                          : allocDetail));
            return fail(QObject::tr("could not allocate local ports."));
        }
#ifndef NKR_NO_GRPC
        auto corePath = params.appDir + "/" + (params.isNekoBox ? "nekobox_core" : "nekoray_core");
        s->daemon = new QProcess; // no GUI parent; worker-owned
        s->daemon->setProcessChannelMode(QProcess::MergedChannels);
        s->daemon->start(corePath, {params.isNekoBox ? "nekobox" : "nekoray", "-port",
                                    Int2String(s->daemonPort), "-token", params.coreToken});
        if (!WaitStarted(s, cycle, ui, s->daemon, 5000)) {
            return fail(QObject::tr("private core instance did not start."));
        }
        // So StopVPNProcess never taskkills the private daemon
        // (same exe name as the TUN sidecar in sing-box mode).
        if (ui.daemonStarted) ui.daemonStarted(s->daemon->processId());
        if (!WaitPort(s, cycle, ui, s->daemonPort, 8000)) {
            return fail(QObject::tr("private core instance did not start."));
        }
        s->client = new NekoRay::rpc::Client(
            [ui](const QString &err) { ui.log("[AppMode] gRPC: " + err); },
            "127.0.0.1:" + Int2String(s->daemonPort), params.coreToken,
            /*gateOnMainCore=*/false);
        return true;
#else
        return fail(QObject::tr("private core instance needs the core connection."));
#endif
    }

    // Load a config into the daemon (must have no config loaded).
    // statsTags: sing-box counts only listed outbounds; v2ray
    // counts via policy and ignores the list.
    bool LoadPrivateConfig(const InstancePtr &s, const QJsonObject &coreConfig,
                           const QStringList &statsTags, QString *errorOut) {
#ifndef NKR_NO_GRPC
        libcore::LoadConfigReq req;
        req.set_core_config(QJsonObject2QString(coreConfig, true).toStdString());
        req.set_enable_nekoray_connections(true); // mod55 connection log
        for (const auto &tag: statsTags) req.add_stats_outbounds(tag.toStdString());
        bool rpcOK = false;
        auto loadErr = s->client->Start(&rpcOK, req);
        if (!rpcOK || !loadErr.isEmpty()) {
            if (errorOut != nullptr) {
                *errorOut = loadErr.isEmpty()
                                ? QObject::tr("private core did not answer.")
                                : loadErr;
            }
            return false;
        }
        return true;
#else
        Q_UNUSED(s);
        Q_UNUSED(coreConfig);
        Q_UNUSED(statsTags);
        if (errorOut != nullptr) *errorOut = QObject::tr("no core connection.");
        return false;
#endif
    }

    // mod22 no-refresh: ensure the permanent instance is up with
    // the direct config loaded (Split off / rollback target).
    // Engine/exts must already be stopped by the caller when a
    // profile config was loaded. Ignores cycle cancellation:
    // rollback completes even after Stop was pressed.
    bool EnsureDirectPrivate(const InstancePtr &s, const StartParams &params,
                             const UiCallbacks &ui, QString *errorOut) {
        if (DaemonAlive(s) && s->directLoaded) return true;
        QString err;
        if (!EnsureDaemon(s, nullptr, params, ui, &err)) {
            if (errorOut != nullptr) *errorOut = err;
            return false;
        }
        StopLoadedConfig(s);
        auto direct = NekoRay::appmode::MakeSplitDirectCoreConfig(params.isNekoBox,
                                                                   s->socksPort,
                                                                   params.apps);
        if (!LoadPrivateConfig(s, direct, {QStringLiteral("bypass")}, &err)) {
            if (errorOut != nullptr) *errorOut = err;
            return false;
        }
        s->directLoaded = true;
        if (!WaitPort(s, nullptr, ui, s->socksPort, 8000)) {
            StopLoadedConfig(s);
            if (errorOut != nullptr)
                *errorOut = QObject::tr("private SOCKS inbound did not come up.");
            return false;
        }
        return true;
    }

    // Roll a no-refresh cycle back to Split-off state: engine
    // off, external cores stopped, direct config restored, main
    // connection untouched. Returns direct-restored.
    bool RollbackToDirect(const InstancePtr &s, const StartParams &params,
                          const UiCallbacks &ui) {
        const bool wasActive = s->engineLaunched || s->configWritten ||
                               s->profileLoaded || !s->exts.empty();
        if (s->engineLaunched || s->configWritten) {
            StopEngine(s, ui);
        } else {
            s->engineStopped = true;
        }
        StopExts(s, ui);
        QString err;
        const bool ok = EnsureDirectPrivate(s, params, ui, &err);
        if (!ok) {
            ui.log(QObject::tr("[Split] WARNING: could not restore the direct private "
                               "instance (%1). Split apps chained from the main "
                               "connection may fail to connect until it is back; "
                               "it is retried automatically. The main connection "
                               "itself was not reloaded.")
                       .arg(err));
        } else if (wasActive) {
            ui.log(QObject::tr("[Split] Private instance back to direct on "
                               "127.0.0.1:%1; main connection was not reloaded.")
                       .arg(s->socksPort));
        }
        FlushLogs(s, ui, true);
        return ok;
    }

    // Engine payload + driver/runtime prechecks, before anything
    // is started. The driver/runtime are never installed silently.
    bool PrecheckEngine(const StartParams &params, QString *errorOut) {
        auto fail = [&](const QString &msg) {
            if (errorOut != nullptr) *errorOut = msg;
            return false;
        };
        QElapsedTimer precheckTimer;
        precheckTimer.start();
        const auto badPayload = NekoRay::appmode::VerifyProxiFyreFiles(params.appDir);
        ApplyTiming(QStringLiteral("engine-payload-verify (hash cached)"),
                    precheckTimer.elapsed());
        if (!badPayload.isEmpty()) {
            return fail(QObject::tr("ProxiFyre engine file(s) missing or not the official "
                                    "v2.12.0 build in the proxifyre folder next to "
                                    "nekoray.exe: %1. Open Split connection and press "
                                    "\"Download engine\" once (official ZIP from GitHub, "
                                    "~1.8 MB, hash-verified), or extract the full Nekoray "
                                    "ZIP again. Split connection was not started.")
                            .arg(badPayload.join(QStringLiteral(", "))));
        }
        using namespace NekoRay::appmode::win;
        auto driver = QueryDriverStatus();
        if (driver.kind == DriverStatus::Kind::NotInstalled) {
            return fail(QObject::tr("Windows Packet Filter driver is not installed. Open Split "
                                    "connection and press \"Install driver\" once, then Start again."));
        }
        if (driver.kind == DriverStatus::Kind::Incompatible) {
            return fail(QObject::tr("Windows Packet Filter driver %1 is incompatible (need "
                                    "3.6.1.0 to 3.9.x). Open Split connection and press "
                                    "\"Install driver\" to repair/upgrade it, then Start again.")
                            .arg(driver.version.valid ? driver.version.toString()
                                                      : QObject::tr("(unknown version)")));
        }
        if (IsProxiFyreServiceRunning()) {
            return fail(QObject::tr("the ProxiFyreService Windows service is already running. "
                                    "Stop it first (services.msc), so two engines do not fight "
                                    "over the same driver, then Start again."));
        }
        if (!NekoRay::appmode::IsNetFramework472OrLater(NetFrameworkRelease())) {
            return fail(QObject::tr(".NET Framework 4.7.2 or newer is required by ProxiFyre "
                                    "and was not found. Install it from Microsoft, then Start "
                                    "again. (Windows 10 1803+ and Windows 11 include it.)"));
        }
        if (!IsVcRuntimeInstalled()) {
            return fail(QObject::tr("Microsoft Visual C++ runtime (x64) is missing. Open Split "
                                    "connection and press \"Install driver\" once (it installs "
                                    "the runtime too), then Start again."));
        }
        return true;
    }

    enum class StepResult { Ok, Cancelled, Failed };

    // mod54: flush the Windows DNS resolver cache after the
    // engine (and its DNS Proxy, when on) is running, so a
    // poisoned adapter answer cached before Start (Twitch
    // CDN/avatar domains) is dropped and the next query goes
    // through the tunnel instead of being served stale.
    // ipconfig /flushdns needs no elevation. Bounded; a
    // failure is logged, never fatal. (A browser's own
    // internal DNS/host cache is separate -- restart the
    // browser if icons still look stale.)
    void FlushWindowsDnsCache(const UiCallbacks &ui) {
#ifdef Q_OS_WIN
        // mod56: in-process DnsFlushResolverCache first
        // (no ipconfig.exe spawn); ipconfig is the fallback.
        {
            QElapsedTimer flushTimer;
            flushTimer.start();
            if (NekoRay::splitdns::FlushResolverCache()) {
                ui.log(QObject::tr("[Split] Windows DNS cache flushed "
                                   "(DnsFlushResolverCache); new "
                                   "conventional DNS queries use "
                                   "the Split DNS listener while "
                                   "Split runs. Restart the browser "
                                   "if it still shows stale icons "
                                   "from its own cache."));
                ApplyTiming(QStringLiteral("dns-cache-flush"),
                            flushTimer.elapsed());
                return;
            }
        }
        QProcess proc;
        proc.setProcessChannelMode(QProcess::MergedChannels);
        proc.start(QStringLiteral("ipconfig.exe"),
                   QStringList{QStringLiteral("/flushdns")});
        QElapsedTimer flushTimer; flushTimer.start();
        if (proc.waitForFinished(2000) &&
            proc.exitStatus() == QProcess::NormalExit &&
            proc.exitCode() == 0) {
            ui.log(QObject::tr("[Split] Windows DNS cache flushed "
                               "(ipconfig /flushdns); new conventional "
                               "DNS queries use the DNS Proxy while "
                               "Split runs. Restart the browser if it "
                               "still shows stale icons from its own "
                               "cache."));
            ApplyTiming(QStringLiteral("dns-cache-flush"),
                        flushTimer.elapsed());
        } else {
            proc.kill();
            ApplyTiming(QStringLiteral("dns-cache-flush (failed)"),
                        flushTimer.elapsed());
            ui.log(QObject::tr("[Split] WARNING: Windows DNS cache "
                               "flush failed; cached adapter answers "
                               "may persist until they expire. Run "
                               "ipconfig /flushdns manually if routed "
                               "sites still look filtered."));
        }
#else
        Q_UNUSED(ui);
#endif
    }

    // Write app-config.json and launch the engine elevated,
    // waiting for its readiness log line. Bounded, cancel-aware.
    StepResult LaunchEngine(const InstancePtr &s, const SessionPtr &cycle,
                            const StartParams &params, const UiCallbacks &ui,
                            QString *errorOut, bool flushDnsCache = true) {
        auto fail = [&](const QString &msg) {
            if (errorOut != nullptr) *errorOut = msg;
            return StepResult::Failed;
        };
        auto engineOptions = params.options;
        // mod53/54: no pinned server IP -> no engine DNS
        // Proxy this session (bootstrap loop avoidance,
        // logged at build time); capture/routing otherwise
        // unchanged.
        if (s->bootstrapPinFailed) engineOptions.dnsTunnelBootstrapOk = false;
        // mod60 staging: adapter DNS switch is attempted
        // BEFORE engine launch (RunSplitCycle). If it
        // succeeded, engine DNS Proxy stays OFF -- never
        // both mechanisms at once (mod59 first-time both-on
        // broke Split). If it failed/was not desired, DNS
        // Proxy is the fallback in this same launch, no
        // engine restart, adapter DNS untouched (no dead
        // DNS, Split+SNI keep working either way).
        if (cycle && cycle->adapterDnsApplied)
            engineOptions.engineDnsProxy = false;
        auto cfgJson = NekoRay::appmode::BuildProxiFyreConfigJson(params.relayBase > 0 ? params.relayBase : s->socksPort, params.captureApps.isEmpty() ? params.apps : params.captureApps,
                                                                   engineOptions, params.appDir, params.slotMap);
        // mod54 honest DNS scope log (definitive, after the
        // pin result is known): DNS Proxy is global because
        // Dnscache (svchost) owns conventional DNS queries,
        // not the routed app.
        if (cfgJson.contains(QStringLiteral("dns"))) {
            ui.log(QObject::tr("[Split] DNS Proxy ON (fallback, adapter DNS "
                               "not switched): conventional DNS "
                               "(Windows Dnscache/svchost, not the routed "
                               "app) is tunneled through the Split config "
                               "to 1.1.1.1 via the dedicated DNS rule, so "
                               "it never reaches your adapter resolver/"
                               "AdGuard. Honest scope: this is global -- "
                               "Direct/unlisted programs' conventional "
                               "DNS queries may also be tunneled while "
                               "Split runs; their traffic itself stays "
                               "direct/untouched."));
        } else if (NekoRay::SplitDnsProxyNeeded(
                       params.captureApps.isEmpty() ? params.apps
                                                    : params.captureApps,
                       engineOptions.domainRules)) {
            ui.log(QObject::tr("[Split] DNS Proxy OFF this session: the "
                               "Split server hostname could not be pinned "
                               "(see WARNING above), so conventional DNS "
                               "stays on your adapter resolver to avoid a "
                               "bootstrap loop. Routed traffic + hostname "
                               "rescue still apply."));
        } else {
            ui.log(QObject::tr("[Split] DNS Proxy OFF: no routed entry, "
                               "so conventional DNS stays on your adapter "
                               "resolver exactly as before (mod50)."));
        }
        QString writeError;
        if (!NekoRay::appmode::win::WriteFileAtomically(
                NekoRay::appmode::win::ProxiFyreConfigPath(params.appDir),
                QJsonDocument(cfgJson).toJson(QJsonDocument::Indented), &writeError)) {
            return fail(QObject::tr("cannot write proxifyre/app-config.json: %1").arg(writeError));
        }
        s->configWritten = true;
        if (Cancelled(cycle)) return StepResult::Cancelled;

        const auto proxifyreDir = NekoRay::appmode::win::ProxiFyreDir(params.appDir);
        NekoRay::appmode::EngineLogTail engineLogTail;
        engineLogTail.Snapshot(proxifyreDir); // mod56 incremental
        s->engineLaunched = true; // teardown/rollback stops it from here on
#ifdef Q_OS_WIN
        if (Windows_IsInAdmin()) {
            s->pfProc = new QProcess; // no GUI parent; worker-owned
            s->pfProc->setWorkingDirectory(proxifyreDir);
            s->pfProc->setProcessChannelMode(QProcess::MergedChannels);
            s->pfProc->start(NekoRay::appmode::win::ProxiFyreExePath(params.appDir),
                             QStringList());
            if (!WaitStarted(s, cycle, ui, s->pfProc, 5000)) {
                if (Cancelled(cycle)) return StepResult::Cancelled;
                return fail(QObject::tr("ProxiFyre.exe did not start."));
            }
        } else {
            ui.log(QObject::tr("[AppMode] Administrator approval (UAC) is needed to run "
                               "the ProxiFyre engine…"));
            QString launchError;
            // Blocks until the UAC prompt is answered; a Stop in
            // the meantime is honored right after.
            if (!NekoRay::appmode::win::LaunchElevated(
                    NekoRay::appmode::win::ProxiFyreExePath(params.appDir), {},
                    proxifyreDir, SW_HIDE, &s->pfElevated, &launchError)) {
                if (Cancelled(cycle)) return StepResult::Cancelled;
                return fail(launchError + QObject::tr(". Split connection was not started."));
            }
        }
#endif
        if (Cancelled(cycle)) return StepResult::Cancelled;

        // Readiness: engine alive AND its log says running.
        bool ready = false;
        QElapsedTimer wait;
        wait.start();
        QElapsedTimer listRefresh;
        listRefresh.start();
        while (wait.elapsed() < 20000) {
            if (Cancelled(cycle)) return StepResult::Cancelled;
            if (!EngineAlive(s)) break;
            const bool refreshList = listRefresh.elapsed() >= 500;
            if (refreshList) listRefresh.restart();
            if (engineLogTail.Poll(
                    proxifyreDir,
                    QStringLiteral("ProxiFyre Service is running"),
                    refreshList)) {
                ready = true;
                break;
            }
            if (s->daemon != nullptr && s->daemon->state() == QProcess::NotRunning) {
                return fail(QObject::tr("private core instance exited during startup."));
            }
            DrainLogs(s, ui, 0);
            QThread::msleep(10); // mod56 fast Apply poll (incremental log tail)
        }
        if (!ready) {
            if (Cancelled(cycle)) return StepResult::Cancelled;
            if (!EngineAlive(s)) {
                return fail(QObject::tr("ProxiFyre exited during startup (code %1). See "
                                        "proxifyre/logs for the cause (driver not running?).")
                                .arg(EngineExitCode(s)));
            }
            return fail(QObject::tr("ProxiFyre did not report running within 30 seconds; "
                                    "stopped it again. See proxifyre/logs."));
        }
        // mod54: engine (and DNS Proxy) is live -- now flush
        // the Windows DNS cache so stale poisoned adapter
        // answers are dropped and re-queried through the
        // tunnel, not before capture existed. mod55: skipped
        // on live-Apply engine restarts while adapter DNS
        // already points at the local listener (answers did
        // not change; the switch itself flushed).
        if (flushDnsCache) FlushWindowsDnsCache(ui);
        return StepResult::Ok;
    }

    // mod54 pin fallback: resolve ONLY the Split server
    // hostname via IP-literal DoH (8.8.8.8/1.1.1.1/8.8.4.4
    // dns-json), bypassing the adapter resolver entirely.
    // Used only when system DNS failed or returned a
    // poisoned-looking (loopback/private/...) answer -- the
    // custom adapter DNS (AdGuard) must not be able to
    // disable the DNS Proxy by poisoning/failing the server
    // hostname itself. Direct HTTPS from this process
    // (excluded from capture); bounded 4 s per endpoint,
    // worker thread, before capture of this generation.
    // Returns "" when every endpoint fails.
    QString ResolveBootstrapHostViaDoh(const QString &host) {
        // mod55 fast Apply: race all endpoints in parallel,
        // first valid answer wins, 2.5 s total bound (was
        // serial 3 x 4 s = up to 12 s per host).
        QElapsedTimer dohTimer;
        dohTimer.start();
        QNetworkAccessManager nam;
        QEventLoop loop;
        QString winner;
        int pending = 0;
        for (const auto &url :
             NekoRay::appmode::SplitBootstrapDohUrls(host)) {
            QNetworkRequest req{QUrl(url)};
            req.setRawHeader("Accept", "application/dns-json");
            req.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
                             QNetworkRequest::ManualRedirectPolicy);
            QNetworkReply *reply = nam.get(req);
            pending++;
            QObject::connect(
                reply, &QNetworkReply::finished, &loop,
                [&, reply] {
                    if (winner.isEmpty() &&
                        reply->error() == QNetworkReply::NoError)
                        winner = NekoRay::appmode::SplitParseDohJson(
                            reply->readAll());
                    reply->deleteLater();
                    if (!winner.isEmpty() || --pending <= 0) loop.quit();
                });
        }
        QTimer timer;
        timer.setSingleShot(true);
        QObject::connect(&timer, &QTimer::timeout, &loop,
                         &QEventLoop::quit);
        timer.start(2500);
        if (pending > 0) loop.exec();
        ApplyTiming(QStringLiteral("bootstrap-doh-race"),
                    dohTimer.elapsed());
        return winner;
    }

    // mod55 fast Apply: pin cache (10 min TTL). Switching
    // Split config back/forth reuses the pinned IP instead
    // of re-resolving through possibly-slow adapter DNS.
    struct PinCache {
        std::mutex mutex;
        QMap<QString, QPair<QString, qint64>> entries; // host -> ip,ms
    };
    PinCache &BootstrapPinCache() {
        static PinCache cache;
        return cache;
    }
    QString CachedBootstrapPin(const QString &host) {
        auto &cache = BootstrapPinCache();
        std::lock_guard<std::mutex> lock(cache.mutex);
        const auto it = cache.entries.constFind(host.toLower());
        if (it == cache.entries.constEnd()) return QString();
        if (QDateTime::currentMSecsSinceEpoch() - it->second > 600000)
            return QString();
        return it->first;
    }
    void StoreBootstrapPin(const QString &host, const QString &ip) {
        if (ip.isEmpty() ||
            NekoRay::appmode::SplitPinIpLooksPoisoned(ip))
            return;
        auto &cache = BootstrapPinCache();
        std::lock_guard<std::mutex> lock(cache.mutex);
        cache.entries[host.toLower()] = {
            ip, QDateTime::currentMSecsSinceEpoch()};
    }
    // Bounded system DNS: QHostInfo::fromName has no timeout
    // and a dead adapter resolver can stall Apply for tens
    // of seconds. Run it on a detached thread, wait 3 s.
    QHostInfo ResolveSystemDnsBounded(const QString &host, int timeoutMs) {
        struct Shared {
            std::mutex mutex;
            std::condition_variable cv;
            bool done = false;
            QHostInfo info;
        };
        auto shared = std::make_shared<Shared>();
        std::thread([shared, host] {
            QHostInfo info = QHostInfo::fromName(host);
            {
                std::lock_guard<std::mutex> lock(shared->mutex);
                shared->info = info;
                shared->done = true;
            }
            shared->cv.notify_all();
        }).detach();
        std::unique_lock<std::mutex> lock(shared->mutex);
        if (!shared->cv.wait_for(
                lock, std::chrono::milliseconds(timeoutMs),
                [&] { return shared->done; }))
            return QHostInfo(); // timed out: caller tries DoH
        return shared->info;
    }

    // Build the private profile config (excludeSplit=false: this
    // instance IS the Split path, never chains to itself).
    // mod53: BEFORE capture/engine start (callers build the
    // generation first, launch the engine after), pre-resolve
    // the Split config's server hostname(s) via system/adapter
    // DNS and pin the IP(s) in the private core + external
    // core configs. Without this, engine DNS Proxy capture
    // sends the core's own server lookup into dns-out ->
    // proxy outbound -> same unresolved server: bootstrap
    // loop, nothing routes. mod54: system-DNS failure or a
    // poisoned-looking answer falls back to IP-literal DoH
    // (above) before giving up, so custom adapter DNS cannot
    // silently disable the DNS Proxy. Refreshed on every
    // start / live apply / new generation because every
    // generation rebuilds through here. Still unresolvable:
    // clear log, unpinned fallback (direct-DNS rule for that
    // name only in the private core; engine DNS Proxy
    // disabled for the session via pinFailedOut).
    bool BuildPrivateProfileConfig(const StartParams &params, int socksPort,
                                   QSharedPointer<NekoRay::BuildConfigResult> *resultOut,
                                   QJsonObject *coreConfigOut, QString *errorOut,
                                   const UiCallbacks *ui = nullptr,
                                   bool *pinFailedOut = nullptr,
                                   QStringList *bootstrapHostsOut = nullptr) {
        auto result = NekoRay::BuildConfig(params.ent, false, false, false);
        if (!result->error.isEmpty()) {
            if (errorOut != nullptr)
                *errorOut = QObject::tr("config build error: %1").arg(result->error);
            return false;
        }
        *resultOut = result;
        auto options = params.options;
        // Server hostnames: private core outbounds/mapping
        // inbounds, external core JSON configs, and the
        // profile's own server address (direct external
        // cores dial it themselves, outside the core config).
        QStringList hosts = NekoRay::appmode::SplitBootstrapHostsIn(result->coreConfig);
        for (const auto &ext : result->exts) {
            const auto doc = QJsonDocument::fromJson(ext.first.config_export.toUtf8());
            if (doc.isObject())
                for (const auto &h : NekoRay::appmode::SplitBootstrapHostsIn(doc.object()))
                    if (!hosts.contains(h, Qt::CaseInsensitive)) hosts << h;
        }
        if (params.ent != nullptr && params.ent->bean != nullptr) {
            const QString server = params.ent->bean->serverAddress.trimmed();
            if (NekoRay::appmode::SplitIsBootstrapHostname(server) &&
                !hosts.contains(server, Qt::CaseInsensitive))
                hosts << server;
        }
        QMap<QString, QString> pins;
        bool pinFailed = false;
        for (const auto &host : hosts) {
            QElapsedTimer pinTimer;
            pinTimer.start();
            // mod55 fast Apply: cached pin (10 min) skips
            // resolution entirely on config switch-back.
            const QString cachedPin = CachedBootstrapPin(host);
            if (!cachedPin.isEmpty()) {
                pins[host] = cachedPin;
                ApplyTiming(QStringLiteral("bootstrap-pin (cache)"),
                            pinTimer.elapsed());
                continue;
            }
            // System/adapter resolver, bounded 3 s (mod55:
            // unbounded QHostInfo could stall Apply), before
            // capture of this generation is live.
            const QHostInfo info = ResolveSystemDnsBounded(host, 3000);
            ApplyTiming(QStringLiteral("bootstrap-pin (system dns)"),
                        pinTimer.elapsed());
            QString ip;
            for (const auto &addr : info.addresses()) {
                if (addr.protocol() == QAbstractSocket::IPv4Protocol) {
                    ip = addr.toString();
                    break;
                }
                if (ip.isEmpty()) ip = addr.toString();
            }
            const bool systemPoisoned =
                !ip.isEmpty() &&
                NekoRay::appmode::SplitPinIpLooksPoisoned(ip);
            if (ip.isEmpty() || systemPoisoned) {
                // mod54 hardened fallback: custom adapter DNS
                // failing/poisoning the server hostname must
                // not disable the DNS Proxy. Try IP-literal
                // DoH (bypasses the adapter) before giving up.
                const QString dohIp = ResolveBootstrapHostViaDoh(host);
                if (!dohIp.isEmpty() &&
                    !NekoRay::appmode::SplitPinIpLooksPoisoned(dohIp)) {
                    if (ui != nullptr && ui->log)
                        ui->log(QObject::tr(
                                    "[Split] Bootstrap: system DNS %1 for "
                                    "server host %2; pinned via IP-literal "
                                    "DoH fallback instead: %2 -> %3 "
                                    "(SNI/Host kept), refreshed on "
                                    "restart/apply.")
                                    .arg(ip.isEmpty()
                                             ? QObject::tr("failed (%1)")
                                                   .arg(info.errorString())
                                             : QObject::tr("returned "
                                                           "poisoned-looking "
                                                           "%1")
                                                   .arg(ip),
                                         host, dohIp));
                    ip = dohIp;
                } else if (!dohIp.isEmpty() && ip.isEmpty()) {
                    // DoH answered but private-looking (split
                    // horizon): still better than no pin.
                    ip = dohIp;
                }
                // else: keep a poisoned-looking system answer
                // (genuine LAN server case, warned below), or
                // stay empty and fail the pin honestly.
            }
            if (ip.isEmpty()) {
                pinFailed = true;
                if (ui != nullptr && ui->log)
                    ui->log(QObject::tr("[Split] WARNING: could not pre-resolve Split "
                                        "server hostname %1 via system DNS (%2) "
                                        "or IP-literal DoH fallback. "
                                        "Continuing unpinned: routed traffic + hostname "
                                        "rescue still apply, but the DNS Proxy "
                                        "is OFF this session so DNS cannot "
                                        "loop through the unresolved proxy. Check "
                                        "the server hostname / adapter DNS, then "
                                        "Stop/Start Split to retry.")
                                .arg(host, info.errorString()));
            } else {
                pins[host] = ip;
                StoreBootstrapPin(host, ip);
                if (ui != nullptr && ui->log &&
                    NekoRay::appmode::SplitPinIpLooksPoisoned(ip))
                    ui->log(QObject::tr("[Split] WARNING: server host %1 "
                                        "pinned to private/loopback-looking "
                                        "%2 (system DNS; DoH fallback did "
                                        "not give a public answer). If this "
                                        "is not a LAN server, your adapter "
                                        "DNS may be poisoning it -- check "
                                        "the config hostname.")
                                .arg(host, ip));
                else if (ui != nullptr && ui->log &&
                         !systemPoisoned)
                    ui->log(QObject::tr("[Split] Bootstrap: pre-resolved server host "
                                        "%1 -> %2 via system DNS before capture; "
                                        "pinned in the Split core (SNI/Host kept), "
                                        "refreshed on restart/apply.")
                                .arg(host, ip));
                // systemPoisoned + DoH success already logged.
            }
        }
        if (pinFailedOut != nullptr) *pinFailedOut = pinFailed;
        if (bootstrapHostsOut != nullptr) *bootstrapHostsOut = hosts;
        options.bootstrapHosts = hosts;
        options.bootstrapPins = pins;
        // mod31: options carry the LAN checkbox into the
        // private core (LAN-direct there, engine bypassLan is
        // always false).
        *coreConfigOut = NekoRay::appmode::MakeAppModeCoreConfig(
            result->coreConfig, params.isNekoBox, socksPort, params.apps,
            options);
        // External cores: pin direct server endpoints in
        // their JSON config (temp file the process actually
        // reads) and exact host[:port] arguments. Mapping-
        // inbound cores are already covered by the pinned
        // mapping inbound above; SNI keys stay untouched.
        for (auto &ext : result->exts) {
            const QString pinnedJson =
                NekoRay::appmode::PinSplitBootstrapExternalJson(ext.first.config_export, pins);
            if (!pinnedJson.isEmpty()) ext.first.config_export = pinnedJson;
            auto &args = ext.second->arguments;
            for (int i = 0; i < args.size(); i++) {
                QString value = args[i];
                if (NekoRay::appmode::SplitPinAddressValue(value, pins)) {
                    args[i] = value;
                    continue;
                }
                if (value.endsWith(QStringLiteral(".json"), Qt::CaseInsensitive) &&
                    QFile::exists(value)) {
                    QFile f(value);
                    if (f.open(QIODevice::ReadOnly)) {
                        const QString text = QString::fromUtf8(f.readAll());
                        f.close();
                        const QString pinned =
                            NekoRay::appmode::PinSplitBootstrapExternalJson(text, pins);
                        if (!pinned.isEmpty() && f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                            f.write(pinned.toUtf8());
                            f.close();
                        }
                    }
                }
            }
            // Naive: proxy URL host is the SNI/name; map it to
            // the pinned server IP so Chromium never resolves
            // it through captured/adapter DNS.
            bool hasResolverRules = false;
            QString proxyHost;
            for (const auto &arg : args) {
                if (arg.startsWith(QStringLiteral("--host-resolver-rules=")))
                    hasResolverRules = true;
                if (arg.startsWith(QStringLiteral("--proxy=")))
                    proxyHost = QUrl(arg.mid(8)).host();
            }
            if (!hasResolverRules &&
                NekoRay::appmode::SplitIsBootstrapHostname(proxyHost)) {
                QString ip = pins.value(proxyHost);
                if (ip.isEmpty() && pins.size() == 1) ip = pins.first();
                if (!ip.isEmpty())
                    args << QStringLiteral("--host-resolver-rules=MAP %1 %2")
                                .arg(proxyHost, ip);
            }
        }
        return true;
    }

    // Load profile config + start external cores + wait SOCKS.
    // Caller ensured the daemon and stopped any loaded config.
    StepResult LoadProfileAndExts(const InstancePtr &s, const SessionPtr &cycle,
                                  const StartParams &params, const UiCallbacks &ui,
                                  const QSharedPointer<NekoRay::BuildConfigResult> &result,
                                  const QJsonObject &coreConfig, QString *errorOut) {
        QString err;
        if (!LoadPrivateConfig(s, coreConfig,
                               NekoRay::splitstats::SplitStatsTags(params.apps), &err)) {
            if (errorOut != nullptr)
                *errorOut = QObject::tr("private core rejected the config: %1").arg(err);
            return Cancelled(cycle) ? StepResult::Cancelled : StepResult::Failed;
        }
        s->profileLoaded = true;
        for (const auto &ext: result->exts) {
            s->exts.push_back(ext.second);
            ext.second->Start();
        }
        if (!WaitPort(s, cycle, ui, s->socksPort, 8000)) {
            if (Cancelled(cycle)) return StepResult::Cancelled;
            if (errorOut != nullptr)
                *errorOut = QObject::tr("private SOCKS inbound did not come up.");
            return StepResult::Failed;
        }
        return Cancelled(cycle) ? StepResult::Cancelled : StepResult::Ok;
    }


    // mod45 live-edit helpers.
    QList<NekoRay::AppRoutingEntry> PaddedApps(const StartParams &params) {
        return NekoRay::splitstats::SplitPaddedSnapshotApps(params.apps, params.slotMap, params.span);
    }
    bool AssignSlots(StartParams &params) {
        int next = 0;
        for (const auto &e : params.apps) {
            const auto key = NekoRay::AppRoutingEntryKey(e.text);
            if (params.slotMap.contains(key)) continue;
            while (params.slotMap.values().contains(next)) next++;
            if (next >= params.span - 1) return false;
            params.slotMap[key] = next++;
        }
        return true;
    }
    void MoveEngine(InstancePtr &from, InstancePtr &to) {
        to->pfProc = from->pfProc; from->pfProc = nullptr;
        to->pfElevated = from->pfElevated; from->pfElevated = {};
        to->engineLaunched = from->engineLaunched; from->engineLaunched = false;
        to->configWritten = from->configWritten; from->configWritten = false;
        to->engineStopped = from->engineStopped;
        to->appDir = from->appDir;
    }
    void TeardownCoreOnly(const InstancePtr &s, const UiCallbacks &ui) {
        if (s == nullptr) return;
        StopExts(s, ui);
        StopLoadedConfig(s);
        DropDaemon(s, ui, true);
        FlushLogs(s, ui, true);
    }
    // Start a fresh private-core generation (daemon+exts) on new
    // ports; relay/engine untouched. Caller switches relay after.
    StepResult StartGeneration(InstancePtr &gen, const SessionPtr &cycle,
                               const StartParams &params, const UiCallbacks &ui,
                               bool direct, QString *errorOut) {
        gen = std::make_shared<PrivateInstance>();
        gen->flushTimer.start();
        gen->appDir = params.appDir;
        const int coreSpan = params.span + 8;
        QString detail;
        QList<int> avoid = params.avoidPorts;
        for (int i = 0; i < params.span; i++) avoid << params.relayBase + i;
        gen->socksPort = AllocSplitBasePort(coreSpan, avoid, &detail);
        if (gen->socksPort > 0) {
            QList<int> da = avoid;
            for (int i = 0; i < coreSpan; i++) da << gen->socksPort + i;
            gen->daemonPort = AllocSinglePort(da);
        }
        if (gen->socksPort <= 0 || gen->daemonPort <= 0) {
            if (errorOut) *errorOut = QObject::tr("could not allocate local ports.");
            return StepResult::Failed;
        }
        StartParams gp = params;
        gp.fixedSocksPort = gen->socksPort;
        gp.fixedDaemonPort = gen->daemonPort;
        QString err;
        QElapsedTimer genTimer;
        genTimer.start();
        if (!EnsureDaemon(gen, cycle, gp, ui, &err)) {
            if (errorOut) *errorOut = err;
            return Cancelled(cycle) ? StepResult::Cancelled : StepResult::Failed;
        }
        if (direct) {
            auto cfg = NekoRay::appmode::MakeSplitDirectCoreConfig(params.isNekoBox, gen->socksPort, PaddedApps(params));
            if (!LoadPrivateConfig(gen, cfg, {QStringLiteral("bypass")}, &err)) {
                if (errorOut) *errorOut = err;
                return StepResult::Failed;
            }
            gen->directLoaded = true;
            if (!WaitPort(gen, cycle, ui, gen->socksPort, 8000)) {
                if (errorOut) *errorOut = QObject::tr("private SOCKS inbound did not come up.");
                return StepResult::Failed;
            }
            return StepResult::Ok;
        }
        ApplyTiming(QStringLiteral("generation daemon"), genTimer.elapsed());
        genTimer.restart();
        QSharedPointer<NekoRay::BuildConfigResult> result;
        QJsonObject coreConfig;
        StartParams cp = params;
        cp.apps = PaddedApps(params);
        if (!BuildPrivateProfileConfig(cp, gen->socksPort, &result, &coreConfig, &err,
                                       &ui, &gen->bootstrapPinFailed,
                                       &gen->bootstrapHosts)) {
            if (errorOut) *errorOut = err;
            return StepResult::Failed;
        }
        ApplyTiming(QStringLiteral("generation build+pin"), genTimer.elapsed());
        genTimer.restart();
        const auto loadStep =
            LoadProfileAndExts(gen, cycle, cp, ui, result, coreConfig, errorOut);
        ApplyTiming(QStringLiteral("generation load+exts+wait-port"),
                    genTimer.elapsed());
        return loadStep;
    }

    // mod22: one QueryStats round. Deltas since the previous
    // query per tag/direction (both cores); totals accumulate,
    // rates use the measured interval. Publishes the snapshot.
    void PollStats(const InstancePtr &s, const SessionPtr &cycle,
                   const UiCallbacks &ui) {
#ifndef NKR_NO_GRPC
        if (s->client == nullptr || !s->profileLoaded || !cycle->stats.running()) return;
        // Dead daemon: every QueryStats would burn its 500 ms
        // timeout per tag/direction and delay rollback to direct.
        if (!DaemonAlive(s)) return;
        const double intervalSec =
            cycle->statsTimer.isValid() ? cycle->statsTimer.elapsed() / 1000.0 : 0.0;
        cycle->statsTimer.restart();
        QMap<QString, QPair<qint64, qint64>> deltas;
        // mod46: sum every live generation (untouched entries
        // still run on their old generation).
        QList<InstancePtr> gens = cycle->generations;
        if (!gens.contains(s)) gens << s;
        for (const auto &g : gens) {
            if (g->client == nullptr || !DaemonAlive(g)) continue;
            for (const auto &tag: NekoRay::splitstats::SplitStatsTags(cycle->statsApps)) {
                if (!DaemonAlive(g)) break;
                deltas[tag].first += g->client->QueryStats(tag.toStdString(), "uplink");
                deltas[tag].second += g->client->QueryStats(tag.toStdString(), "downlink");
            }
        }
        // mod55 connection log: new connections from every
        // live generation's private core. Tag split-entry-
        // <slot> maps to the Split row; domain rule matched
        // against effective rules. Core list limits (no
        // process field, dns-out/direct omitted by v2ray,
        // 100-entry cap) are documented in AppLog.hpp.
        if (cycle->loggedConnKeys.size() > 20000)
            cycle->loggedConnKeys.clear();
        for (const auto &g : gens) {
            if (g->client == nullptr || !DaemonAlive(g)) continue;
            const auto doc = QJsonDocument::fromJson(
                QByteArray::fromStdString(g->client->ListConnections()));
            for (const auto &value : doc.array()) {
                const auto item = value.toObject();
                const QString tag = item.value("Tag").toString();
                const QString key =
                    QString::number(g->daemonPort) + "|" +
                    QString::number(item.value("ID").toVariant().toLongLong()) +
                    "|" +
                    QString::number(item.value("Start").toVariant().toLongLong()) +
                    "|" + tag + "|" + item.value("Dest").toString();
                if (cycle->loggedConnKeys.contains(key)) continue;
                cycle->loggedConnKeys.insert(key);
                QString appRule;
                if (tag.startsWith("split-entry-")) {
                    bool ok = false;
                    const int slot = tag.mid(12).toInt(&ok);
                    if (ok && slot >= 0 && slot < cycle->statsApps.size())
                        appRule = cycle->statsApps[slot].text;
                } else if (tag == "proxy") {
                    appRule = "unattributed (main-core chained or base inbound)";
                }
                const QString matched = NekoRay::applog::MatchDomainRule(
                    cycle->appliedParams.options.domainRules,
                    item.value("Dest").toString());
                NekoRay::applog::Connection(
                    NekoRay::applog::FormatConnectionLine(
                        "split-private-core", item, appRule, matched));
            }
        }
        cycle->stats.ApplyPoll(deltas, intervalSec);
        if (ui.stats) ui.stats(ToUiSnapshot(cycle->stats.snapshot()));
#else
        Q_UNUSED(s);
        Q_UNUSED(cycle);
        Q_UNUSED(ui);
#endif
    }

    enum class ReloadResult { Ok, KeptOld, Cancelled, Failed };

    // mod46: reap generations no slot targets and with zero
    // live relay connections. Current instance always kept.
    void ReapGenerations(const SessionPtr &cycle, const InstancePtr &keep,
                         int span, const UiCallbacks &ui) {
        if (!cycle || !cycle->relay) return;
        QList<InstancePtr> kept;
        for (const auto &g : cycle->generations) {
            bool targeted = (g == keep);
            for (int i = 0; i < span && !targeted; i++) {
                const int t = cycle->relay->targetPort(i);
                if (t >= g->socksPort && t < g->socksPort + span) targeted = true;
            }
            if (!targeted &&
                cycle->relay->activeForTargetRange(g->socksPort, span) == 0) {
                TeardownCoreOnly(g, ui);
            } else kept << g;
        }
        cycle->generations = kept;
    }
    void TeardownGenerations(QList<InstancePtr> &gens, const InstancePtr &except,
                             const UiCallbacks &ui) {
        for (const auto &g : gens) if (g != except) TeardownCoreOnly(g, ui);
        gens.clear();
        if (except) gens << except;
    }
    // mod46 changed relay slots (slot+1) between applied/new.
    // Global change (config/bypass/global domain rules) = all.
    QSet<int> ChangedSlots(const StartParams &oldP, const StartParams &newP,
                           bool *globalOut) {
        auto ruleKey = [](const NekoRay::SplitDomainRule &r) {
            return r.scope + "\t" + r.pattern + "\t" +
                   (r.enabled ? "1" : "0") + QString::number(int(r.mode));
        };
        QSet<QString> oldGlobal, newGlobal;
        QMap<QString, QSet<QString>> oldPer, newPer;
        for (const auto &r : oldP.options.domainRules)
            (r.scope.isEmpty() || NekoRay::IsSplitDomainGroupScope(r.scope)
                 ? oldGlobal : oldPer[NekoRay::AppRoutingEntryKey(r.scope)]) << ruleKey(r);
        for (const auto &r : newP.options.domainRules)
            (r.scope.isEmpty() || NekoRay::IsSplitDomainGroupScope(r.scope)
                 ? newGlobal : newPer[NekoRay::AppRoutingEntryKey(r.scope)]) << ruleKey(r);
        const bool global = oldP.ent->id != newP.ent->id ||
                            oldP.options.bypassLan != newP.options.bypassLan ||
                            oldGlobal != newGlobal;
        *globalOut = global;
        QSet<int> changedSlots;
        if (global) {
            for (int i = 0; i < newP.span; i++) changedSlots << i;
            return changedSlots;
        }
        QMap<QString, const NekoRay::AppRoutingEntry*> oldApps, newApps;
        for (const auto &e : oldP.apps) oldApps[NekoRay::AppRoutingEntryKey(e.text)] = &e;
        for (const auto &e : newP.apps) newApps[NekoRay::AppRoutingEntryKey(e.text)] = &e;
        QSet<QString> keys;
        for (auto it = oldApps.begin(); it != oldApps.end(); ++it) keys << it.key();
        for (auto it = newApps.begin(); it != newApps.end(); ++it) keys << it.key();
        for (const auto &k : keys) {
            const auto *o = oldApps.value(k, nullptr);
            const auto *n = newApps.value(k, nullptr);
            const bool changed = !o || !n || o->enabled != n->enabled ||
                                 o->mode != n->mode || oldPer.value(k) != newPer.value(k);
            if (changed && newP.slotMap.contains(k))
                changedSlots << (newP.slotMap.value(k) + 1);
        }
        return changedSlots;
    }

    // mod45 live apply: build+start new generation beside old,
    // switch relay targets atomically; existing connections keep
    // old generation (draining), new use new rule. Engine only
    // restarts when capture set grows (new app/folder) or
    // includeChildren changes — ProxiFyre has no hot reload.
    ReloadResult ReloadPrivateForConfigChange(const InstancePtr &s,
                                              const SessionPtr &cycle,
                                              StartParams &params,
                                              const StartParams &newParamsIn,
                                              const UiCallbacks &ui,
                                              QString *errorOut) {
        auto failKept = [&](const QString &msg) {
            if (errorOut != nullptr) *errorOut = msg;
            return ReloadResult::KeptOld;
        };
        StartParams newParams = newParamsIn;
        newParams.slotMap = params.slotMap;
        newParams.span = params.span;
        newParams.relayBase = params.relayBase;
        newParams.captureApps = params.captureApps;
        bool captureGrows = params.options.includeChildren != newParams.options.includeChildren;
        {   // mod51: catch-all on/off changes engine capture set.
            // mod52: with Everything ON (either side), a listed
            // rule enabling/disabling (or being added/removed)
            // also changes capture -- disabled falls through to
            // Everything, enabled must win its own rule back --
            // so the engine restarts. Everything OFF both
            // sides: exactly as before, no restart for that.
            auto catchAllOn = [](const StartParams &p) {
                for (const auto &e : p.apps)
                    if (NekoRay::IsSplitCatchAllScope(e.text)) return e.enabled;
                return false;
            };
            if (catchAllOn(params) != catchAllOn(newParams)) captureGrows = true;
            {   // mod54: any routed entry toggles engine DNS
                // Proxy mode; a change of that boolean (entry
                // mode/enabled, Everything mode, or a routed
                // domain rule appearing/disappearing) must
                // restart the engine so the dns section +
                // dedicated DNS rule appear/disappear with it.
                if (NekoRay::SplitDnsProxyNeeded(
                        params.apps, params.options.domainRules) !=
                    NekoRay::SplitDnsProxyNeeded(
                        newParams.apps, newParams.options.domainRules))
                    captureGrows = true;
            }
            if (catchAllOn(params) || catchAllOn(newParams)) {
                QMap<QString, bool> oldEnabled, newEnabled;
                for (const auto &e : params.apps)
                    if (!NekoRay::IsSplitCatchAllScope(e.text))
                        oldEnabled[NekoRay::AppRoutingEntryKey(e.text)] = e.enabled;
                for (const auto &e : newParams.apps)
                    if (!NekoRay::IsSplitCatchAllScope(e.text))
                        newEnabled[NekoRay::AppRoutingEntryKey(e.text)] = e.enabled;
                if (oldEnabled != newEnabled) captureGrows = true;
            }
        }
        for (const auto &e : newParams.apps) {
            bool known = false;
            for (const auto &o : params.captureApps)
                if (NekoRay::AppRoutingEntryKey(o.text) == NekoRay::AppRoutingEntryKey(e.text)) known = true;
            if (!known) captureGrows = true;
        }
        if (!AssignSlots(newParams))
            return failKept(QObject::tr("too many Split entries for live edit; Stop/Start Split once."));
        {   // mod46: nothing routing-relevant changed: no new core.
            bool g = false;
            if (!captureGrows && ChangedSlots(params, newParams, &g).isEmpty() && !g) {
                params = newParams; cycle->appliedParams = newParams;
                ApplyTiming(QStringLiteral("apply no-op"), 0);
                return ReloadResult::Ok;
            }
        }
        QString err;
        QElapsedTimer applyTimer;
        applyTimer.start();
        if (captureGrows && !PrecheckEngine(newParams, &err)) return failKept(err);
        // mod55 fast Apply: no separate validate build. It
        // repeated the whole bootstrap pin (system DNS + DoH)
        // and StartGeneration then did it again -- the main
        // Applying... stall on config switch. A generation
        // failure here still keeps the old generation/engine
        // untouched (relay switches only after success).
        InstancePtr gen;
        QElapsedTimer stageTimer;
        stageTimer.start();
        auto step = StartGeneration(gen, cycle, newParams, ui, false, &err);
        ApplyTiming(QStringLiteral("apply start-generation"),
                    stageTimer.elapsed());
        if (step != StepResult::Ok) {
            if (gen) TeardownCoreOnly(gen, ui);
            return step == StepResult::Cancelled ? ReloadResult::Cancelled : failKept(err);
        }
        // mod54: pin success/failure flipped on the new
        // generation -- the running engine's dns section no
        // longer matches (DNS Proxy must turn on/off with
        // it, never loop through an unpinned server), so
        // restart the engine exactly like a capture change.
        if (gen->bootstrapPinFailed != s->bootstrapPinFailed &&
            NekoRay::SplitDnsProxyNeeded(newParams.apps,
                                         newParams.options.domainRules))
            captureGrows = true;
        if (captureGrows) {
            // Restart engine with expanded superset; on failure
            // relaunch old capture and keep old generation.
            StartParams ep = newParams;
            ep.captureApps = newParams.apps;
            InstancePtr holder = std::make_shared<PrivateInstance>();
            holder->appDir = s->appDir;
            MoveEngine(const_cast<InstancePtr&>(s), holder);
            holder->bootstrapPinFailed = gen->bootstrapPinFailed;
            stageTimer.restart();
            StopEngine(holder, ui);
            ApplyTiming(QStringLiteral("apply engine-stop"),
                        stageTimer.elapsed());
            stageTimer.restart();
            step = LaunchEngine(holder, cycle, ep, ui, &err,
                                !cycle->adapterDnsApplied);
            if (step != StepResult::Ok) {
                TeardownCoreOnly(gen, ui);
                QString err2;
                StartParams op = params;
                holder->bootstrapPinFailed = s->bootstrapPinFailed;
                LaunchEngine(holder, cycle, op, ui, &err2);
                MoveEngine(holder, const_cast<InstancePtr&>(s));
                return failKept(err);
            }
            ApplyTiming(QStringLiteral("apply engine-restart"),
                        stageTimer.elapsed());
            MoveEngine(holder, gen);
            newParams.captureApps = newParams.apps;
        } else {
            MoveEngine(const_cast<InstancePtr&>(s), gen);
        }
        // mod46: switch ONLY changed entries' slots; untouched
        // entries keep their exact old generation/targets, so
        // their live+new connections never move (Chatterino fix).
        bool globalChange = false;
        const auto changed = ChangedSlots(params, newParams, &globalChange);
        if (cycle->relay) {
            if (globalChange) cycle->relay->SetAllTargets(gen->socksPort);
            else for (int slot : changed)
                cycle->relay->SetTarget(slot, gen->socksPort + slot);
        }
        if (!cycle->generations.contains(s)) cycle->generations << s;
        if (!cycle->generations.contains(gen)) cycle->generations << gen;
        ui.log(QObject::tr("[Split] Live apply switched %1 slot(s)%2; untouched entries keep their generation.")
                   .arg(globalChange ? newParams.span : int(changed.size()))
                   .arg(globalChange ? QObject::tr(" (global/config change)") : QString()));
        const_cast<InstancePtr&>(s) = gen;
        params = newParams;
        cycle->appliedParams = newParams;
        cycle->statsApps = PaddedApps(newParams);
        cycle->stats.Reconfigure(cycle->statsApps);
        cycle->statsTimer.restart();
        if (ui.stats) ui.stats(ToUiSnapshot(cycle->stats.snapshot()));
        ui.log(QObject::tr("[Split] Rule changed live; existing connections keep the previous rule until they finish."));
        ApplyTiming(QStringLiteral("apply TOTAL (worker)"),
                    applyTimer.elapsed());
        return ReloadResult::Ok;
    }

    // mod55 stronger DNS: adapter DNS -> local listener.
    // Order is the safety: pin already resolved in
    // BuildPrivateProfileConfig (bootstrapPinFailed known),
    // private core + engine running, listener bound,
    // self-test through dns-out answered, only then the
    // adapter snapshot/switch. Any failure leaves adapter
    // DNS untouched (ProxiFyre DNS Proxy fallback) and
    // logs loudly; Split itself keeps running.
    bool DesiredAdapterDns(const StartParams &params, bool pinFailed) {
        return !pinFailed &&
               NekoRay::SplitDnsProxyNeeded(params.apps,
                                            params.options.domainRules);
    }
    // mod56 fake-IP policy for the listener. The map object
    // is the session's (persists across Apply); apps/rules/
    // bootstrap/original servers refresh on every Apply.
    NekoRay::splitdns::FakeIpPolicy MakeFakeIpPolicy(
        const InstancePtr &s, const SessionPtr &cycle,
        const StartParams &params) {
        NekoRay::splitdns::FakeIpPolicy policy;
        policy.apps = params.apps;
        policy.domainRules = params.options.domainRules;
        policy.bootstrapHosts = s->bootstrapHosts;
        policy.originalServers = cycle->originalDnsServers;
        policy.map = cycle->fakeIpMap;
        policy.includeChildren = params.options.includeChildren;
        policy.allowFake = false; // mod58: Chrome blocks 198.18/15
        return policy;
    }
    void ReleaseAdapterDns(const SessionPtr &cycle, const UiCallbacks &ui,
                           const QString &why, bool clearFakeMap);
    void EnsureAdapterDns(const InstancePtr &s, const SessionPtr &cycle,
                          const StartParams &params, const UiCallbacks &ui) {
        if (cycle->adapterDnsApplied) {
            // mod60 drift check: adapter state must still
            // point at the listener; if something changed it
            // (network switch, manual edit), restore+reapply
            // loudly instead of silently leaking to Brave.
            const auto nowSnap = NekoRay::splitdns::CurrentAdapterSnapshot();
            if (!nowSnap.isEmpty() &&
                !NekoRay::splitdns::SnapshotPointsAtLocal(nowSnap, cycle->adapterDnsV6)) {
                ui.log(QObject::tr("[Split] DNS WARNING: adapter DNS drifted "
                                   "away from the local listener (%1); "
                                   "restoring original and re-applying "
                                   "the switch now.")
                           .arg(NekoRay::splitdns::DescribeSnapshot(nowSnap)));
                ReleaseAdapterDns(cycle, ui, QStringLiteral("drift re-apply"), false);
                EnsureAdapterDns(s, cycle, params, ui);
                return;
            }
            // Live Apply while already switched: refresh the
            // fake-IP policy only (map persists, adapter DNS
            // untouched, no flush, no UAC).
            QElapsedTimer policyTimer;
            policyTimer.start();
            if (cycle->dnsListener)
                cycle->dnsListener->setPolicy(
                    MakeFakeIpPolicy(s, cycle, params));
            if (cycle->relay) cycle->relay->SetFakeIpMap(cycle->fakeIpMap);
            ApplyTiming(QStringLiteral("fake-ip policy update (apply)"),
                        policyTimer.elapsed());
            return;
        }
        if (!DesiredAdapterDns(params, s->bootstrapPinFailed)) {
            if (s->bootstrapPinFailed &&
                NekoRay::SplitDnsProxyNeeded(params.apps,
                                             params.options.domainRules))
                ui.log(QObject::tr("[Split] DNS adapter switch OFF this "
                                   "session: server hostname could not be "
                                   "pinned first, so switching adapter DNS "
                                   "could bootstrap-loop. Adapter DNS "
                                   "untouched."));
            return;
        }
        QElapsedTimer adapterTimer;
        adapterTimer.start();
        const int socksPort = params.relayBase > 0 ? params.relayBase
                                                   : s->socksPort;
        // Capture the ORIGINAL adapter resolver BEFORE the
        // switch (Win32 snapshot, no PowerShell): Direct/
        // unlisted/bootstrap answers come from it untouched.
        QElapsedTimer snapshotTimer;
        snapshotTimer.start();
        cycle->originalDnsServers =
            NekoRay::splitdns::CurrentOriginalDnsServers();
        ApplyTiming(QStringLiteral("adapter-dns win32-snapshot"),
                    snapshotTimer.elapsed());
        ui.log(QObject::tr("[Split] DNS original adapter resolver: %1 "
                           "(Direct/unlisted/bootstrap answers stay "
                           "on it untouched; routed apps get "
                           "fake-IP).")
                   .arg(cycle->originalDnsServers.isEmpty()
                            ? QObject::tr("(none found)")
                            : cycle->originalDnsServers.join(
                                  QStringLiteral(", "))));
        auto listener =
            std::make_shared<NekoRay::splitdns::LocalDnsListener>();
        listener->setPolicy(MakeFakeIpPolicy(s, cycle, params));
        if (cycle->relay) cycle->relay->SetFakeIpMap(cycle->fakeIpMap);
        QString error;
        bool v6Ok = false;
        bool listenerOk = false;
        for (int attempt = 0; attempt < 3 && !listenerOk; attempt++) {
            if (attempt > 0) {
                ui.log(QObject::tr("[Split] DNS listener bind retry %1/3 (%2)...")
                           .arg(attempt + 1).arg(error));
                QThread::msleep(400);
            }
            listenerOk = listener->start(socksPort, &error, &v6Ok);
            if (!listenerOk) listener->stop();
        }
        if (!listenerOk) {
            ui.log(QObject::tr("[Split] DNS WARNING: local DNS listener "
                               "failed (%1); adapter DNS NOT switched, "
                               "ProxiFyre DNS Proxy remains fallback.")
                       .arg(error));
            return;
        }
        ApplyTiming(QStringLiteral("adapter-dns listener-bind"),
                    adapterTimer.elapsed());
        QString detail;
        QElapsedTimer selfTestTimer;
        selfTestTimer.start();
        bool selfTestOk =
            NekoRay::splitdns::SelfTest(socksPort, &detail);
        if (!selfTestOk) { // one retry: core may still warm up
            QThread::msleep(600);
            selfTestOk = NekoRay::splitdns::SelfTest(socksPort, &detail);
        }
        ApplyTiming(QStringLiteral("adapter-dns self-test"),
                    selfTestTimer.elapsed());
        if (!selfTestOk) {
            ui.log(QObject::tr("[Split] DNS WARNING: local DNS self-test "
                               "failed (%1); adapter DNS NOT switched "
                               "(no dead DNS), ProxiFyre DNS Proxy "
                               "remains fallback.")
                       .arg(detail));
            listener->stop();
            return;
        }
        ui.log(QObject::tr("[Split] DNS local listener ready on "
                           "127.0.0.1:53%1, self-test OK (%2). "
                           "Switching adapter DNS now (original "
                           "snapshotted first, restored on Stop)...")
                   .arg(v6Ok ? QStringLiteral(" + ::1:53") : QString(), detail));
        cycle->dnsListener = listener;
        if (!NekoRay::splitdns::ApplyAdapterDns(v6Ok, &error)) {
            // ApplyAdapterDns already logged the fallback.
            listener->stop();
            cycle->dnsListener.reset();
            return;
        }
        cycle->adapterDnsApplied = true;
        cycle->adapterDnsV6 = v6Ok;
        if (!NekoRay::splitdns::FlushResolverCache())
            ui.log(QObject::tr("[Split] DNS WARNING: resolver cache flush "
                               "after adapter switch failed; restart "
                               "Brave/Chromium to drop poisoned cache."));
        else
            ui.log(QObject::tr("[Split] DNS resolver cache flushed after "
                               "adapter switch; restart Brave/Chromium "
                               "once so its own cache drops poisoned "
                               "answers."));
        ApplyTiming(QStringLiteral("adapter-dns ensure TOTAL"),
                    adapterTimer.elapsed());
        ui.log(QObject::tr("[Split] DNS adapter switched: routed "
                           "lookups get real answers through the "
                           "Split config (fake-IP off)."));
        // No extra flush: the elevated apply script already
        // flushed after the switch.
    }
    void ReleaseAdapterDns(const SessionPtr &cycle, const UiCallbacks &ui,
                           const QString &why, bool clearFakeMap = true) {
        if (!cycle->adapterDnsApplied && !cycle->dnsListener) return;
        ui.log(QObject::tr("[Split] DNS restoring adapter DNS (%1)...")
                   .arg(why));
        QElapsedTimer restoreTimer;
        restoreTimer.start();
        QString error;
        const bool restored = NekoRay::splitdns::RestoreAdapterDns(&error);
        ApplyTiming(QStringLiteral("adapter-dns restore"),
                    restoreTimer.elapsed());
        if (restored) {
            // mod56 order: adapter restored, THEN resolver
            // cache flushed, THEN the fake map cleared (apps
            // re-resolve real answers; cached fakes expire
            // within the 60 s TTL).
            QElapsedTimer flushTimer;
            flushTimer.start();
            if (!NekoRay::splitdns::FlushResolverCache())
                FlushWindowsDnsCache(ui);
            ApplyTiming(QStringLiteral("dns-cache-flush (stop)"),
                        flushTimer.elapsed());
            if (clearFakeMap && cycle->fakeIpMap) {
                ui.log(QObject::tr("[Split] DNS fake-IP map cleared "
                                   "(%1 hostname(s)) after adapter "
                                   "restore + cache flush.")
                           .arg(qulonglong(cycle->fakeIpMap->Size())));
                cycle->fakeIpMap->Clear();
            }
            // Live Apply to no-routed keeps the map: a later
            // Apply back to routed reuses the same fake
            // addresses (no collision with cached answers).
            // Only Stop clears it (above).
        }
        if (cycle->dnsListener) {
            cycle->dnsListener->stop();
            cycle->dnsListener.reset();
        }
        cycle->adapterDnsApplied = false;
        cycle->adapterDnsV6 = false;
        if (!restored)
            ui.log(QObject::tr("[Split] DNS WARNING: adapter DNS restore "
                               "incomplete (%1); snapshot kept, retried "
                               "on next program start. Fake-IP map "
                               "kept until restore succeeds.")
                       .arg(error));
    }

    QString RunningStatusText(const StartParams &params) {
        const int enabled = NekoRay::appmode::EnabledAppCount(params.apps);
        return QObject::tr("Running: %1 app entr%2 through %3.")
            .arg(enabled)
            .arg(enabled == 1 ? "y" : "ies")
            .arg(params.ent->bean->DisplayTypeAndName());
    }

    // One Split cycle on an instance: start sequence, monitor
    // (stats polls, reload requests, death detection), then
    // exactly one final report. Default mode tears the instance
    // down; no-refresh rolls it back to the direct config and
    // the permanent worker keeps it for the next cycle.
    void RunSplitCycle(InstancePtr s, SessionPtr cycle, StartParams params,
                       UiCallbacks ui) {
        s->flushTimer.start();
        s->appDir = params.appDir;
        if (params.span <= 0) params.span = NekoRay::splitstats::SplitPortSpan(params.apps);
        AssignSlots(params);
        if (params.captureApps.isEmpty()) params.captureApps = params.apps;
        cycle->appliedParams = params;
        if (cycle->relay)
            cycle->relay->SetFakeIpMap(cycle->fakeIpMap); // mod56
        auto finish = [&](FinalKind kind, const QString &msg = QString(), int code = -1) {
            // mod55: adapter DNS back to original BEFORE
            // engine/core teardown, while the listener is
            // still answering during the switch.
            ReleaseAdapterDns(cycle, ui, QStringLiteral("Split stopping"));
            PollStats(s, cycle, ui);
            cycle->stats.Freeze();
            if (ui.stats) ui.stats(ToUiSnapshot(cycle->stats.snapshot()));
            if (params.noRefresh) {
                // Engine off, relay switches to a direct generation;
                // profile generation drains for existing connections.
                if (s->engineLaunched || s->configWritten) StopEngine(s, ui);
                cycle->engineStopped = s->engineStopped;
                InstancePtr directGen; QString derr;
                if (StartGeneration(directGen, cycle, params, ui, true, &derr) == StepResult::Ok) {
                    if (cycle->relay) cycle->relay->SetAllTargets(directGen->socksPort);
                    if (!cycle->generations.contains(s)) cycle->generations << s;
                    if (!cycle->generations.contains(directGen)) cycle->generations << directGen;
                    s = directGen;
                    cycle->directRestored = true;
                } else {
                    cycle->directRestored = false;
                    ui.log(QObject::tr("[Split] WARNING: direct generation failed (%1)").arg(derr));
                }
            } else {
                if (cycle->relay) cycle->relay->Stop();
                TeardownInstance(s, ui);
                cycle->engineStopped = s->engineStopped;
                TeardownGenerations(cycle->generations, nullptr, ui);
            }
            cycle->finalInstance = s;
            cycle->finalKind = kind;
            cycle->finalMsg = msg;
            cycle->finalCode = code;
            cycle->done.store(true, std::memory_order_release);
            ui.final();
        };
        auto fail = [&](const QString &msg) { finish(FinalKind::StartFailed, msg); };
        cycle->statsApps = PaddedApps(params);
        cycle->stats.Reset(cycle->statsApps);
        QString err;
        if (!PrecheckEngine(params, &err)) { fail(err); return; }
        if (Cancelled(cycle)) { finish(FinalKind::CleanStop); return; }
        if (!params.noRefresh) {
            QString detail;
            params.relayBase = AllocSplitBasePort(params.span, params.avoidPorts, &detail);
            if (params.relayBase <= 0) { fail(QObject::tr("could not allocate local ports.")); return; }
            InstancePtr gen;
            auto step0 = StartGeneration(gen, cycle, params, ui, false, &err);
            if (step0 != StepResult::Ok) {
                if (gen) TeardownCoreOnly(gen, ui);
                if (step0 == StepResult::Cancelled) finish(FinalKind::CleanStop); else fail(err);
                return;
            }
            s = gen;
            cycle->relay = std::make_shared<NekoRay::splitrelay::SplitRelay>();
            cycle->relay->SetFakeIpMap(cycle->fakeIpMap); // mod56
            std::string rerr;
            if (!cycle->relay->Start(params.relayBase, params.span, s->socksPort, &rerr)) {
                fail(QObject::tr("live-edit relay failed: %1").arg(QString::fromStdString(rerr)));
                return;
            }
        } else {
            // Permanent relay already fronting direct generation;
            // switch it to a fresh profile generation.
            InstancePtr gen;
            auto step0 = StartGeneration(gen, cycle, params, ui, false, &err);
            if (step0 != StepResult::Ok) {
                if (gen) TeardownCoreOnly(gen, ui);
                if (step0 == StepResult::Cancelled) finish(FinalKind::CleanStop); else fail(err);
                return;
            }
            if (!cycle->generations.contains(s)) cycle->generations << s;
            if (!cycle->generations.contains(gen)) cycle->generations << gen;
            s = gen;
            if (cycle->relay) cycle->relay->SetAllTargets(s->socksPort);
        }
        // mod60 staging: pin done (generation build), core+
        // relay live; attempt listener + self-test (A+AAAA
        // public) + adapter DNS switch FIRST. Engine then
        // launches with DNS Proxy OFF if adapter switched,
        // ON as fallback if not -- never both, no restart,
        // failure leaves Split+SNI working, no dead DNS.
        EnsureAdapterDns(s, cycle, params, ui);
        auto step = LaunchEngine(s, cycle, params, ui, &err);
        if (step == StepResult::Cancelled) { finish(FinalKind::CleanStop); return; }
        if (step == StepResult::Failed) { fail(err); return; }
        cycle->reachedRunning.store(true);
        cycle->statsTimer.restart();
        if (ui.stats) ui.stats(ToUiSnapshot(cycle->stats.snapshot()));
        ui.running(params.relayBase, RunningStatusText(params));
        // Monitor until stop is requested or a piece dies.
        QElapsedTimer enginePoll;
        enginePoll.start();
        while (!Cancelled(cycle)) {
            DrainLogs(s, ui, 5); // mod56 shorter poll
            if (s->pfProc != nullptr && s->pfProc->state() == QProcess::NotRunning) {
                finish(FinalKind::EngineExited, QString(), s->pfProc->exitCode());
                return;
            }
            if (s->pfElevated.isValid() && enginePoll.elapsed() >= 250) {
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
            bool extDied = false;
            QString extName;
            for (auto &ext: s->exts) {
                if (ext->state() == QProcess::NotRunning) {
                    extDied = true;
                    extName = ext->tag.isEmpty() ? ext->program : ext->tag;
                    break;
                }
            }
            if (extDied) {
                finish(FinalKind::CoreDied,
                       QObject::tr("external core %1 exited; Split connection stopped.")
                           .arg(extName));
                return;
            }
            // mod22 stats poll, about once a second.
            if (cycle->statsTimer.isValid() && cycle->statsTimer.elapsed() >= 1000) {
                PollStats(s, cycle, ui);
                ReapGenerations(cycle, s, params.span, ui); // mod46
            }
            // mod45 live edit reload (both modes).
            {
                StartParams reloadParams;
                bool haveReload = false;
                {
                    std::lock_guard<std::mutex> lock(cycle->reloadMutex);
                    if (cycle->reloadPending) {
                        reloadParams = cycle->reloadParams;
                        cycle->reloadPending = false;
                        haveReload = true;
                    }
                }
                if (haveReload) {
                    ui.log(QObject::tr("[Split] Applying changed Split config "
                                       "(private instance only; main connection "
                                       "not reloaded)…"));
                    QString reloadErr;
                    auto reload = ReloadPrivateForConfigChange(
                        s, cycle, params, reloadParams, ui, &reloadErr);
                    if (reload == ReloadResult::Ok) {
                        // mod55: live edit may flip routed-ness
                        // or pin state; adapter DNS follows.
                        if (DesiredAdapterDns(params, s->bootstrapPinFailed))
                            EnsureAdapterDns(s, cycle, params, ui);
                        else
                            ReleaseAdapterDns(cycle, ui,
                                              QStringLiteral("live apply: no routed entry or pin failed"),
                                              false);
                        if (ui.reloaded)
                            ui.reloaded(params.ent->id, RunningStatusText(params));
                    } else if (reload == ReloadResult::KeptOld) {
                        if (ui.reloadFailed) ui.reloadFailed(reloadErr);
                    } else if (reload == ReloadResult::Cancelled) {
                        finish(FinalKind::CleanStop);
                        return;
                    } else {
                        fail(reloadErr);
                        return;
                    }
                }
            }
        }
        finish(FinalKind::CleanStop);
    }

    // ---- mod22 permanent private instance (no-refresh) ----

    struct PermanentPrivate {
        InstancePtr instance = std::make_shared<PrivateInstance>();
        std::shared_ptr<NekoRay::splitrelay::SplitRelay> relay;
        QList<InstancePtr> generations;
        StartParams baseParams; // appDir/token/isNekoBox/fixed ports
        UiCallbacks baseUi;
        std::mutex mutex;
        std::condition_variable cv;
        struct Command {
            enum class Type { Start, Shutdown };
            Type type = Type::Shutdown;
            SessionPtr session;
            StartParams params;
            UiCallbacks ui;
        };
        std::deque<Command> queue;
        std::atomic<bool> initialDone{false};
        std::atomic<bool> initialOk{false};
        std::atomic<bool> shutdownDone{false};
        bool shutdownQueued = false; // UI thread only
    };
    using PermanentPtr = std::shared_ptr<PermanentPrivate>;
    PermanentPtr permanentPrivate; // UI thread only; worker holds a copy

    void RunPermanentPrivate(PermanentPtr p) {
        auto s = p->instance;
        s->flushTimer.start();
        s->appDir = p->baseParams.appDir;
        QString err;
        bool ok = false;
        {
            InstancePtr gen;
            if (StartGeneration(gen, nullptr, p->baseParams, p->baseUi, true, &err) == StepResult::Ok) {
                s = gen; p->instance = s;
                p->relay = std::make_shared<NekoRay::splitrelay::SplitRelay>();
                std::string rerr;
                ok = p->relay->Start(p->baseParams.relayBase, p->baseParams.span, s->socksPort, &rerr);
                if (!ok) err = QString::fromStdString(rerr);
            }
        }
        p->initialOk.store(ok);
        p->initialDone.store(true, std::memory_order_release);
        if (ok) {
            p->baseUi.log(QObject::tr("[Split] No-refresh mode: private direct instance "
                                      "ready on 127.0.0.1:%1. Split apps are chained "
                                      "to it in the main connection permanently; "
                                      "Split on/off will not reload the main "
                                      "connection.")
                              .arg(p->baseParams.relayBase));
        } else {
            p->baseUi.log(QObject::tr("[Split] WARNING: no-refresh private direct "
                                      "instance did not start (%1). It is retried "
                                      "automatically; chained Split apps may fail "
                                      "to connect until it is up.")
                              .arg(err));
        }
        QElapsedTimer retryTimer;
        retryTimer.start();
        qint64 retryIntervalMs = 5000; // doubles on failure, cap 60 s
        while (true) {
            PermanentPrivate::Command cmd;
            bool have = false;
            {
                std::unique_lock<std::mutex> lock(p->mutex);
                p->cv.wait_for(lock, std::chrono::milliseconds(250),
                               [&] { return !p->queue.empty(); });
                if (!p->queue.empty()) {
                    cmd = std::move(p->queue.front());
                    p->queue.pop_front();
                    have = true;
                }
            }
            if (have && cmd.type == PermanentPrivate::Command::Type::Shutdown) {
                if (p->relay) p->relay->Stop();
                TeardownInstance(s, p->baseUi);
                TeardownGenerations(p->generations, nullptr, p->baseUi);
                p->shutdownDone.store(true, std::memory_order_release);
                return;
            }
            if (have && cmd.type == PermanentPrivate::Command::Type::Start) {
                cmd.session->relay = p->relay;
                cmd.session->generations = p->generations;
                cmd.params.relayBase = p->baseParams.relayBase;
                cmd.params.span = p->baseParams.span;
                cmd.params.slotMap = p->baseParams.slotMap;
                RunSplitCycle(s, cmd.session, cmd.params, cmd.ui);
                if (cmd.session->finalInstance) s = cmd.session->finalInstance;
                p->instance = s;
                p->generations = cmd.session->generations;
                retryTimer.restart();
                retryIntervalMs = 5000;
                continue;
            }
            // Idle (Split off): drain logs, keep the direct
            // instance alive. If the daemon died, restart it
            // (bounded retry cadence) so chained Split apps go
            // direct again instead of hitting a dead port.
            DrainLogs(s, p->baseUi, 0);
            if ((!DaemonAlive(s) || !s->directLoaded) &&
                retryTimer.elapsed() >= retryIntervalMs) {
                retryTimer.restart();
                QString retryErr;
                InstancePtr gen;
                const bool retryOk = StartGeneration(gen, nullptr, p->baseParams, p->baseUi, true, &retryErr) == StepResult::Ok;
                if (retryOk) {
                    if (p->relay) p->relay->SetAllTargets(gen->socksPort);
                    if (!p->generations.contains(s)) p->generations << s;
                    if (!p->generations.contains(gen)) p->generations << gen;
                    s = gen; p->instance = s;
                }
                if (retryOk) {
                    retryIntervalMs = 5000;
                    p->baseUi.log(QObject::tr("[Split] Private direct instance is "
                                              "back on 127.0.0.1:%1.")
                                      .arg(p->baseParams.relayBase));
                } else {
                    retryIntervalMs = qMin<qint64>(retryIntervalMs * 2, 60000);
                    p->baseUi.log(QObject::tr("[Split] WARNING: private direct "
                                              "instance still down (%1); retrying.")
                                      .arg(retryErr));
                }
            }
        }
    }
} // namespace

SplitStatsSnapshot MainWindow::splitStatsSnapshot() const {
    std::lock_guard<std::mutex> lock(splitStatsMutex);
    return splitStatsStore;
}

void MainWindow::publishSplitStats(const SplitStatsSnapshot &snapshot) {
    std::lock_guard<std::mutex> lock(splitStatsMutex);
    splitStatsStore = snapshot;
}

void MainWindow::captureSplitNoRefreshAtStartup() {
    // Captured once, here at MainWindow startup, from the
    // persisted option. Toggling the panel checkbox afterwards
    // only changes the persisted value for the next start.
    const bool platformSupported =
#ifdef Q_OS_WIN
        true;
#else
        false;
#endif
    NekoRay::dataStore->split_no_refresh_effective =
        NekoRay::splitstats::CaptureNoRefreshEffective(
            NekoRay::dataStore->appmode_no_main_refresh, platformSupported);
}

void MainWindow::startPermanentSplitPrivate() {
    if (!NekoRay::dataStore->split_no_refresh_effective) return;
    if (permanentPrivate != nullptr) return; // already started

    // Fixed private SOCKS + daemon ports, allocated now (after
    // the main core port exists, before the remembered profile/
    // VPN restore builds any main/sidecar config, so the first
    // build already chains to this port and the instance below
    // is up before that profile starts).
    const QList<int> avoid{NekoRay::dataStore->core_port,
                           NekoRay::dataStore->inbound_socks_port,
                           NekoRay::dataStore->inbound_http_port};
    auto startupApps =
        NekoRay::ParseAppRoutingEntries(NekoRay::dataStore->appmode_apps);
    startupApps << NekoRay::AppRoutingEntry{ // mod51 catch-all slot
        NekoRay::SplitCatchAllScope(),
        NekoRay::dataStore->appmode_catchall_enabled,
        NekoRay::ParseSplitDomainMode(NekoRay::dataStore->appmode_catchall_mode)};
    const int span = NekoRay::splitstats::SplitPortSpan(startupApps);
    QString allocDetail;
    const int socksPort = AllocSplitBasePort(span, avoid, &allocDetail); // relay base
    const int daemonPort = socksPort; // generations alloc own daemon ports
    if (socksPort <= 0) {
        // Fail open to default behavior rather than chaining to
        // a port nothing can listen on.
        NekoRay::dataStore->split_no_refresh_effective = false;
        show_log_impl(tr("[Split] WARNING: could not allocate a fixed private port "
                         "for no-refresh mode (%1); falling back to reloading the "
                         "main connection on Split start/stop this run.")
                          .arg(allocDetail));
        return;
    }

    int exclusionCount = 0;
    const QString exclusionSnapshot = NekoRay::SerializeAppRoutingEntries(
        NekoRay::splitstats::SplitExclusionSnapshotApps(startupApps));
    exclusionCount = startupApps.size();
    NekoRay::dataStore->split_socks_port = socksPort;
    NekoRay::dataStore->split_exclusion_entries = exclusionSnapshot;
    NekoRay::dataStore->split_exclusion_count = exclusionCount;
    NekoRay::dataStore->split_exclusion_active = true; // stays true all run
    appModeSocksPort = socksPort;

    auto p = std::make_shared<PermanentPrivate>();
    p->baseParams.appDir = QApplication::applicationDirPath();
    p->baseParams.coreToken = NekoRay::dataStore->core_token;
    p->baseParams.isNekoBox = IS_NEKO_BOX;
    p->baseParams.noRefresh = true;
    p->baseParams.fixedSocksPort = socksPort;
    p->baseParams.fixedDaemonPort = daemonPort;
    p->baseParams.apps = startupApps;
    p->baseParams.avoidPorts = avoid;
    p->baseParams.span = span;
    p->baseParams.relayBase = socksPort;
    p->baseParams.captureApps = startupApps;
    AssignSlots(p->baseParams);
    p->baseUi.log = [this](const QString &block) {
        runOnUiThread([this, block] { show_log_impl(block); });
    };
    p->baseUi.daemonStarted = [this](qint64 daemonPid) {
        appModeDaemonPid.store(daemonPid);
    };
    p->baseUi.stats = [this](const SplitStatsSnapshot &snapshot) {
        publishSplitStats(snapshot);
    };
    permanentPrivate = p;
    std::thread([p] { RunPermanentPrivate(p); }).detach();

    // Bounded wait (no event pumping; the window is not shown
    // yet) so the remembered profile/VPN restore that follows
    // in the constructor starts after the direct instance is
    // listening. On timeout/failure the worker keeps retrying
    // in the background and startup continues.
    QElapsedTimer t;
    t.start();
    while (!p->initialDone.load(std::memory_order_acquire) && t.elapsed() < 12000) {
        QThread::msleep(25);
    }
    if (!p->initialDone.load(std::memory_order_acquire)) {
        show_log_impl(tr("[Split] No-refresh private instance is still starting; "
                         "chained Split apps may fail until it is ready."));
    }
    appModeStatusText = tr("Stopped. No-refresh mode: Split start/stop will not "
                           "reload the main connection.");
    refreshAppModeButton();
}

void MainWindow::setAppModeState(AppModeState state, const QString &statusText) {
    appModeState = state;
    appModeRunning = state == AppModeState::Running;
    appModeStarting = state == AppModeState::Starting || state == AppModeState::Stopping;
    if (!statusText.isEmpty()) appModeStatusText = statusText;
    refreshAppModeButton();
}

void MainWindow::refreshAppModeButton() {
    if (appModeButton == nullptr) return;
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

namespace {
    // mod51: synthetic bottom catch-all entry, always last.
    QList<NekoRay::AppRoutingEntry> SplitAppsWithCatchAll(
            QList<NekoRay::AppRoutingEntry> apps) {
        for (int i = apps.size() - 1; i >= 0; i--)
            if (NekoRay::IsSplitCatchAllScope(apps[i].text)) apps.removeAt(i);
        apps << NekoRay::AppRoutingEntry{
            NekoRay::SplitCatchAllScope(),
            NekoRay::dataStore->appmode_catchall_enabled,
            NekoRay::ParseSplitDomainMode(
                NekoRay::dataStore->appmode_catchall_mode)};
        return apps;
    }
    // Shared Split start/reload validation + params from the
    // saved panel settings. UI thread only.
    bool BuildSplitStartParams(StartParams *params, QString *errorOut, bool allowNoEnabled = false) {
        auto ent = NekoRay::profileManager->GetProfile(NekoRay::dataStore->appmode_profile_id);
        if (ent == nullptr) {
            if (errorOut != nullptr)
                *errorOut = QObject::tr("selected config no longer exists; pick another config in Split connection.");
            return false;
        }
        auto group = NekoRay::profileManager->GetGroup(ent->gid);
        if (group != nullptr && group->archive) {
            if (errorOut != nullptr)
                *errorOut = QObject::tr("selected config is in an archived group.");
            return false;
        }
        auto apps = SplitAppsWithCatchAll(NekoRay::ParseAppRoutingEntries(NekoRay::dataStore->appmode_apps));
        if (!allowNoEnabled && NekoRay::appmode::EnabledAppCount(apps) == 0) {
            if (errorOut != nullptr)
                *errorOut = QObject::tr("no enabled apps; add at least one app or folder first.");
            return false;
        }
        params->ent = ent;
        params->apps = apps;
        params->options.includeChildren = NekoRay::dataStore->appmode_include_children;
        // mod31: dataStore->appmode_dns_proxy is a legacy stored
        // value and is deliberately not read -- Split never
        // captures DNS (see main/AppMode.hpp). The stored value
        // stays in the config file, harmless.
        params->options.bypassLan = NekoRay::dataStore->appmode_bypass_lan;
        // mod44/49: effective rules (legacy group cap folded
        // into rules by migration, global scope normalized);
        // stored rules keep "@group:" scopes.
        params->options.domainRules = NekoRay::EffectiveSplitDomainRulesForApps(
            NekoRay::dataStore->appmode_domain_rules,
            NekoRay::dataStore->appmode_domain_groups,
            NekoRay::dataStore->appmode_row_meta, apps);
        params->appDir = QApplication::applicationDirPath();
        params->coreToken = NekoRay::dataStore->core_token;
        params->isNekoBox = IS_NEKO_BOX;
        params->noRefresh = NekoRay::dataStore->split_no_refresh_effective;
        params->fixedSocksPort = NekoRay::dataStore->split_socks_port;
        params->avoidPorts = {NekoRay::dataStore->core_port,
                              NekoRay::dataStore->inbound_socks_port,
                              NekoRay::dataStore->inbound_http_port};
        if (permanentPrivate != nullptr) {
            params->fixedDaemonPort = permanentPrivate->baseParams.fixedDaemonPort;
        }
        return true;
    }

    QString SplitConfigKey(const StartParams &params) {
        // mod31: no DNS digit (option removed/ignored); LAN
        // digit stays because it changes the private config.
        return QStringLiteral("%1|%2|%3%4|%5")
            .arg(params.ent != nullptr ? params.ent->id : -1919)
            .arg(NekoRay::SerializeAppRoutingEntries(params.apps))
            .arg(NekoRay::SerializeSplitDomainRules(params.options.domainRules))
            .arg(params.options.includeChildren ? 1 : 0)
            .arg(params.options.bypassLan ? 1 : 0);
    }

    // Zeroed stats rows for the enabled snapshot, not running:
    // published at Split start so stale totals from the previous
    // session are never shown as current.
    SplitStatsSnapshot ResetStatsSnapshot(const QList<NekoRay::AppRoutingEntry> &apps) {
        NekoRay::splitstats::Aggregator aggregator;
        aggregator.Reset(apps);
        aggregator.Freeze();
        return ToUiSnapshot(aggregator.snapshot());
    }
} // namespace

bool MainWindow::startAppMode(QString *errorOut) {
    auto failNow = [&](const QString &msg) {
        if (!NekoRay::dataStore->split_no_refresh_effective) appModeSocksPort = 0;
        appModeStatusText = tr("Split connection failed: %1").arg(msg);
        if (!msg.contains(QStringLiteral("proxifyre/logs")))
            appModeStatusText += tr(" See proxifyre/logs.");
        show_log_impl("[AppMode] " + appModeStatusText);
        if (errorOut != nullptr) *errorOut = msg;
        setAppModeState(AppModeState::Stopped, appModeStatusText);
        return false;
    };
    if (appModeState == AppModeState::Running) {
        return applyLiveSplitEdit(errorOut); // mod45 both modes
    }
    if (appModeState == AppModeState::Starting) return true;
    if (appModeState == AppModeState::Stopping) {
        if (errorOut != nullptr)
            *errorOut = tr("Split connection is stopping; try again in a moment.");
        return false;
    }
#ifndef Q_OS_WIN
    return failNow(tr("Split connection is Windows-only (ProxiFyre / Windows Packet Filter)."));
#else
    StartParams params;
    QString validationError;
    if (!BuildSplitStartParams(&params, &validationError)) {
        return failNow(validationError);
    }
    if (params.noRefresh && permanentPrivate == nullptr) {
        return failNow(tr("no-refresh private instance is not running; restart Nekoray."));
    }

    // mod55: Start event + snapshots (redacted)
    NekoRay::applog::Event("[event] Split START requested");
    logSettingsSnapshot("Split start");
    logSplitSnapshot("Split start");
    auto session = std::make_shared<AppModeSession>();
    session->generation = ++nextGeneration;
    currentSession = session;
    appModeProfileId = params.ent->id;
    appModeAppliedConfigKey = SplitConfigKey(params);
    snapshotAppliedSplitSettings();
    publishSplitStats(ResetStatsSnapshot(params.apps));
    setAppModeState(AppModeState::Starting, tr("Split connection starting…"));
    show_log_impl(tr("[AppMode] Starting: %1 app entr%2 through %3 (ProxiFyre engine, "
                     "%4 with partial/direct protocol modes%5)")
                      .arg(NekoRay::appmode::EnabledAppCount(params.apps))
                      .arg(NekoRay::appmode::EnabledAppCount(params.apps) == 1 ? "y" : "ies")
                      .arg(params.ent->bean->DisplayTypeAndName())
                      .arg(NekoRay::appmode::EnabledPartialCount(params.apps))
                      .arg(params.noRefresh
                               ? tr("; no-refresh: main connection will not be reloaded")
                               : QString()));
    if (NekoRay::SplitDnsProxyNeeded(params.apps,
                                     params.options.domainRules)) {
        show_log_impl(tr("[Split] DNS Proxy will tunnel conventional DNS "
                         "(Windows Dnscache/svchost owns those queries, not "
                         "the routed app) through the Split config, so it "
                         "never reaches your adapter resolver/AdGuard. "
                         "Global scope: Direct/unlisted conventional DNS "
                         "queries may also be tunneled; their traffic "
                         "stays direct/untouched."));
    } else {
        show_log_impl(tr("[Split] DNS Proxy off: no routed entry, so "
                         "conventional DNS stays on your adapter DNS "
                         "untouched (mod50)."));
    }

    int exclusionCount = 0;
    // mod52: chain by stable slot (no-refresh slotMap is
    // frozen at startup; fresh start slot = list position).
    const QString exclusionSnapshot = NekoRay::SerializeAppRoutingEntries(
        NekoRay::splitstats::SplitExclusionSnapshotApps(
            params.apps,
            params.noRefresh && permanentPrivate != nullptr
                ? permanentPrivate->baseParams.slotMap
                : QMap<QString, int>{}));
    exclusionCount = params.apps.size();
    const bool noRefresh = params.noRefresh;
    const quint64 gen = session->generation;
    UiCallbacks ui;
    ui.log = [this](const QString &block) {
        runOnUiThread([this, block] { show_log_impl(block); });
    };
    ui.daemonStarted = [this](qint64 daemonPid) {
        appModeDaemonPid.store(daemonPid);
    };
    ui.stats = [this](const SplitStatsSnapshot &snapshot) {
        publishSplitStats(snapshot);
    };
    ui.running = [this, gen, exclusionSnapshot, exclusionCount, noRefresh](
                     int socksPort, const QString &statusText) {
        runOnUiThread([this, gen, socksPort, statusText, exclusionSnapshot,
                       exclusionCount, noRefresh] {
            if (currentSession == nullptr || currentSession->generation != gen) return;
            if (appModeState != AppModeState::Starting) return;
            appModeSocksPort = socksPort; // mod13: HTTP ping target
            NekoRay::applog::Event("[event] Split RUNNING: " + statusText);
            logSplitSnapshot("Split running");
            setAppModeState(AppModeState::Running, statusText);
            show_log_impl("[AppMode] " + statusText);
            if (noRefresh) {
                // Permanent chain already in every main/sidecar
                // config; only refresh the snapshot bookkeeping.
                // Main core and sidecar are NOT reloaded.
                NekoRay::dataStore->split_exclusion_entries = exclusionSnapshot;
                NekoRay::dataStore->split_exclusion_count = exclusionCount;
                NekoRay::dataStore->split_exclusion_active = true;
                show_log_impl(tr("[Split] No-refresh: private instance now runs the "
                                 "Split config on 127.0.0.1:%1 (%2 entries); main "
                                 "connection was not reloaded.")
                                  .arg(socksPort)
                                  .arg(exclusionCount));
                return;
            }
            // Chain split apps in the main connection to the
            // private instance before reloading it, so the rebuilt
            // config carries the chain.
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
    ui.reloaded = [this, gen](int profileId, const QString &statusText) {
        runOnUiThread([this, gen, profileId, statusText] {
            if (currentSession == nullptr || currentSession->generation != gen) return;
            // mod49: ALWAYS complete the queue, even if Split
            // left Running mid-apply — returning here used to
            // leave appModeLiveApplying set (Apply/Discard
            // locked) until the watchdog fired.
            appModeLiveApplying = false; appModeLiveLastOk = true;
            if (appModeState != AppModeState::Running) {
                appModeLiveLastError.clear(); appModeLiveResultSeq++;
                return;
            }
            appModeProfileId = profileId;
            appModeLiveLastError.clear(); appModeLiveResultSeq++;
            snapshotAppliedSplitSettings();
            NekoRay::applog::Event("[event] Split Apply SUCCEEDED");
            logSettingsSnapshot("Split Apply");
            logSplitSnapshot("Split Apply");
            setAppModeState(AppModeState::Running, statusText);
            show_log_impl(tr("[Split] Changed Split config applied: %1 Main "
                             "connection was not reloaded.")
                              .arg(statusText));
        });
    };
    ui.reloadFailed = [this, gen](const QString &error) {
        runOnUiThread([this, gen, error] {
            if (currentSession == nullptr || currentSession->generation != gen) return;
            appModeLiveApplying = false; appModeLiveLastOk = false;
            appModeLiveLastError = error; appModeLiveResultSeq++;
            appModeAppliedConfigKey.clear(); // mod46 pending kept for retry/discard
            NekoRay::applog::Event("[event] Split Apply FAILED: " + error +
                                   " (pending kept)");
            logSplitSnapshot("Split Apply failed, pending kept");
            show_log_impl(tr("[Split] Changed Split config was not applied (%1); "
                             "the previous Split config keeps running.")
                              .arg(error));
        });
    };
    ui.final = [this, gen] {
        runOnUiThread([this, gen] { applyAppModeFinal(gen); });
    };

    if (noRefresh) {
        auto p = permanentPrivate;
        {
            std::lock_guard<std::mutex> lock(p->mutex);
            PermanentPrivate::Command cmd;
            cmd.type = PermanentPrivate::Command::Type::Start;
            cmd.session = session;
            cmd.params = params;
            cmd.ui = ui;
            p->queue.push_back(std::move(cmd));
        }
        p->cv.notify_all();
    } else {
        auto instance = session->instance;
        std::thread([instance, session, params, ui] {
            RunSplitCycle(instance, session, params, ui);
        }).detach();
    }
    return true;
#endif
}

void MainWindow::snapshotAppliedSplitSettings() {
    auto *ds = NekoRay::dataStore;
    appModeAppliedApps = ds->appmode_apps;
    appModeAppliedRules = ds->appmode_domain_rules;
    appModeAppliedGroups = ds->appmode_domain_groups;
    appModeAppliedRowMeta = ds->appmode_row_meta;
    appModeAppliedProfileSetting = ds->appmode_profile_id;
    appModeAppliedChildren = ds->appmode_include_children;
    appModeAppliedBypassLan = ds->appmode_bypass_lan;
    appModeAppliedCatchAllEnabled = ds->appmode_catchall_enabled;
    appModeAppliedCatchAllMode = ds->appmode_catchall_mode;
}
void MainWindow::restoreAppliedSplitSettings() {
    auto *ds = NekoRay::dataStore;
    ds->appmode_apps = appModeAppliedApps;
    ds->appmode_domain_rules = appModeAppliedRules;
    ds->appmode_domain_groups = appModeAppliedGroups;
    ds->appmode_row_meta = appModeAppliedRowMeta;
    ds->appmode_profile_id = appModeAppliedProfileSetting;
    ds->appmode_include_children = appModeAppliedChildren;
    ds->appmode_bypass_lan = appModeAppliedBypassLan;
    ds->appmode_catchall_enabled = appModeAppliedCatchAllEnabled;
    ds->appmode_catchall_mode = appModeAppliedCatchAllMode;
    ds->Save();
}
bool MainWindow::restartAppModeForConfigChange(QString *errorOut) {
    return applyLiveSplitEdit(errorOut);
}
bool MainWindow::checkLiveApplyTimeout() {
    if (!appModeLiveApplying || appModeLiveApplyStartedMs <= 0) return false;
    if (QDateTime::currentMSecsSinceEpoch() - appModeLiveApplyStartedMs < 20000)
        return false;
    // mod48: never stay Applying... forever. Unlock; the worker
    // may still finish later and report its real result then.
    appModeLiveApplying = false;
    appModeLiveLastOk = false;
    appModeLiveLastError = tr("apply timed out after 20 s (config may be unavailable; rules stay pending); controls unlocked, pending changes kept — Apply again or Discard.");
    appModeLiveResultSeq++;
    appModeAppliedConfigKey.clear(); // allow retry of same change
    NekoRay::applog::Event("[event] Split Apply TIMEOUT after 20 s "
                           "(pending kept, controls unlocked)");
    logSplitSnapshot("Split Apply timeout");
    show_log_impl("[Split] " + appModeLiveLastError);
    return true;
}
bool MainWindow::applyLiveSplitEdit(QString *errorOut) {
    checkLiveApplyTimeout();
    auto failNow = [&](const QString &msg) {
        if (errorOut != nullptr) *errorOut = msg;
        show_log_impl("[Split] " + msg);
        return false;
    };
    if (appModeLiveApplying)
        return failNow(tr("a live Split change is already applying; wait for Rule changed!"));
    if (appModeState != AppModeState::Running || currentSession == nullptr)
        return failNow(tr("Split connection is not running."));
#ifndef Q_OS_WIN
    return failNow(tr("Split connection is Windows-only (ProxiFyre / Windows Packet Filter)."));
#else
    StartParams params;
    QString validationError;
    if (!BuildSplitStartParams(&params, &validationError, true))
        return failNow(validationError);
    NekoRay::applog::Event("[event] Split Apply requested (live edit)");
    logSplitSnapshot("Split Apply requested");
    if (SplitConfigKey(params) == appModeAppliedConfigKey) {
        // mod48/49: no-op apply must still complete the queue
        // (empty/disabled group edits, Direct-over-Direct, and
        // other effective no-ops land here) — otherwise the
        // panel stayed locked on Applying... forever.
        snapshotAppliedSplitSettings();
        appModeLiveApplying = false; appModeLiveLastOk = true;
        appModeLiveLastError.clear(); appModeLiveResultSeq++;
        NekoRay::applog::Event("[event] Split Apply no-op (effective "
                               "config unchanged), completed instantly");
        logSettingsSnapshot("Split Apply no-op");
        return true;
    }
    auto session = currentSession;
    {
        std::lock_guard<std::mutex> lock(session->reloadMutex);
        if (session->reloadPending)
            return failNow(tr("a live Split change is already applying."));
        session->reloadParams = params;
        session->reloadPending = true;
    }
    appModeLiveApplying = true;
    appModeLiveApplyStartedMs = QDateTime::currentMSecsSinceEpoch();
    appModeAppliedConfigKey = SplitConfigKey(params);
    show_log_impl(tr("[Split] Applying live change…"));
    return true;
#endif
}

void MainWindow::applyAppModeFinal(quint64 generation) {
    if (appModeLiveApplying) { // mod48: never leave Apply locked
        appModeLiveApplying = false; appModeLiveResultSeq++;
    }
    auto session = currentSession;
    if (session == nullptr || session->generation != generation) return; // stale
    if (session->finalApplied.exchange(true)) return;                    // already applied
    const auto kind = session->finalKind;
    const QString msg = session->finalMsg;
    const int code = session->finalCode;
    const bool noRefresh = NekoRay::dataStore->split_no_refresh_effective;
    NekoRay::applog::Event(QString("[event] Split final: %1 %2")
                               .arg(kind == FinalKind::CleanStop    ? "stopped"
                                    : kind == FinalKind::StartFailed ? "start failed"
                                    : kind == FinalKind::EngineExited
                                        ? "engine exited"
                                        : "core died",
                                    msg));
    if (!noRefresh) {
        appModeSocksPort = 0;
        appModeDaemonPid.store(0);
    }
    // No-refresh: appModeSocksPort/appModeDaemonPid keep naming
    // the permanent instance; the chain state stays armed.
    appModeProfileId = -1919;
    appModeAppliedConfigKey.clear();
    // Freeze the published stats (worker already published the
    // frozen final; this covers every final path exactly once).
    {
        std::lock_guard<std::mutex> lock(splitStatsMutex);
        splitStatsStore.running = false;
        splitStatsStore.upRate = 0;
        splitStatsStore.downRate = 0;
        for (auto &row: splitStatsStore.entries) {
            row.upRate = 0;
            row.downRate = 0;
        }
    }
    // Split conflict-avoidance, default mode only: the engine is
    // already stopped (teardown finished before this final), so
    // restore main routing now. Only sessions that reached
    // Running set the exclusion. No-refresh never clears the
    // permanent chain and never reloads the main connection.
    bool exclusionWasActive = false;
    if (!noRefresh) {
        exclusionWasActive = NekoRay::dataStore->split_exclusion_active;
        if (exclusionWasActive) {
            NekoRay::dataStore->split_exclusion_active = false;
            NekoRay::dataStore->split_exclusion_entries = "";
            NekoRay::dataStore->split_exclusion_count = 0;
            NekoRay::dataStore->split_socks_port = 0;
        }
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
                    if (noRefresh) {
                        show_log_impl(session->reachedRunning.load()
                                          ? tr("[AppMode] Stopped; selected apps are "
                                               "direct again through the private "
                                               "instance. Main connection was not "
                                               "reloaded.")
                                          : tr("[AppMode] Start cancelled; selected apps "
                                               "are direct. Main connection was not "
                                               "reloaded."));
                    } else {
                        show_log_impl(session->reachedRunning.load()
                                          ? tr("[AppMode] Stopped; selected apps follow the main "
                                               "connection again.")
                                          : tr("[AppMode] Start cancelled; selected apps are direct."));
                    }
                }
            }
            break;
        case FinalKind::StartFailed: {
            QString status = tr("Split connection failed: %1").arg(msg);
            if (!msg.contains(QStringLiteral("proxifyre/logs")))
                status += tr(" See proxifyre/logs.");
            setAppModeState(AppModeState::Stopped, status);
            show_log_impl("[AppMode] " + status);
            if (noRefresh) {
                show_log_impl(session->directRestored
                                  ? tr("[Split] Rolled back to the direct private "
                                       "instance; main connection untouched.")
                                  : tr("[Split] WARNING: direct private instance "
                                       "could not be restored yet; it is retried "
                                       "automatically. Main connection untouched."));
            }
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
    // mod22 no-refresh: the chain is permanent in every build,
    // so there is never anything to reload for Split start/stop.
    if (NekoRay::dataStore->split_no_refresh_effective) return;
    // Main core reload: neko_start rebuilds the config (picking
    // up the flipped exclusion state) before stopping the old
    // instance, so a build failure leaves the old config running.
    if (NekoRay::dataStore->started_id >= 0) {
        show_log_impl(tr("[Split] Reloading main connection so the routing change "
                         "applies (existing main connections will drop)."));
        neko_start(NekoRay::dataStore->started_id);
    }
    // External VPN TUN sidecar restart (internal TUN is covered
    // by the main reload above).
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
    NekoRay::applog::Event("[event] Split STOP requested");
    auto session = currentSession;
    if (session == nullptr) {
        setAppModeState(AppModeState::Stopped, tr("Stopped."));
        return;
    }
    // Default mode stop order: remove the chain and reload the
    // main connection BEFORE the engine/private instance go
    // down, so no rule points at a dead split-socks port.
    // Skipped on exit paths (reloadMainFirst=false) and always
    // in no-refresh mode (permanent chain, private instance
    // reloads to direct; main/sidecar untouched).
    if (reloadMainFirst && !NekoRay::dataStore->split_no_refresh_effective &&
        NekoRay::dataStore->split_exclusion_active) {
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
    setAppModeState(AppModeState::Stopping, tr("Split connection stopping…"));
}

void MainWindow::stopAppModeSync(bool logIt, int timeoutMs) {
    const bool noRefresh = NekoRay::dataStore->split_no_refresh_effective;
    QElapsedTimer t;
    t.start();
    if (appModeState != AppModeState::Stopped) {
        auto session = currentSession;
        stopAppMode(logIt, false);
        if (session != nullptr) {
            // Bounded wait WITHOUT pumping events (no reentrancy
            // on the exit path).
            while (!session->done.load(std::memory_order_acquire) &&
                   t.elapsed() < timeoutMs) {
                QThread::msleep(25);
            }
            if (session->done.load(std::memory_order_acquire)) {
                applyAppModeFinal(session->generation);
            } else {
                show_log_impl(tr("[AppMode] Stop did not finish within %1 s; the ProxiFyre engine "
                                 "may still be running — check Task Manager for ProxiFyre.exe.")
                                  .arg(timeoutMs / 1000));
                if (!noRefresh) appModeSocksPort = 0;
                setAppModeState(AppModeState::Stopped, tr("Stopped."));
            }
        }
    }
    if (!noRefresh || permanentPrivate == nullptr) return;
    // Exit cleanup (this is only called from exit/logoff/
    // self-update paths): stop the permanent private instance
    // too, even when Split was off. Queued behind any cycle
    // still finishing; bounded by the same overall timeout
    // (at least a few seconds for the daemon teardown itself).
    auto p = permanentPrivate;
    if (!p->shutdownDone.load(std::memory_order_acquire) && !p->shutdownQueued) {
        p->shutdownQueued = true;
        {
            std::lock_guard<std::mutex> lock(p->mutex);
            PermanentPrivate::Command cmd;
            cmd.type = PermanentPrivate::Command::Type::Shutdown;
            p->queue.push_back(std::move(cmd));
        }
        p->cv.notify_all();
    }
    const qint64 budget = qMax<qint64>(timeoutMs, t.elapsed() + 5000);
    while (!p->shutdownDone.load(std::memory_order_acquire) && t.elapsed() < budget) {
        QThread::msleep(25);
    }
    if (p->shutdownDone.load(std::memory_order_acquire)) {
        permanentPrivate = nullptr;
        appModeDaemonPid.store(0);
        appModeSocksPort = 0;
    } else {
        show_log_impl(tr("[Split] Private instance stop did not finish in time; "
                         "check Task Manager for the core process."));
    }
}
