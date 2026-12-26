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

namespace {
    QProcess *appDaemon = nullptr; // second nekoray_core/nekobox_core
#ifndef NKR_NO_GRPC
    NekoRay::rpc::Client *appClient = nullptr;
#endif
    std::list<QSharedPointer<NekoRay::sys::ExternalProcess>> appExts;
    QProcess *appCoreProc = nullptr; // only when GUI itself is admin

    QString ConfigDir() {
        auto dir = QDir::currentPath() + "/config";
        QDir().mkpath(dir);
        return dir;
    }
    QString AppModeJsonPath() { return ConfigDir() + "/appmode.json"; }
    QString AppModeLogPath() { return ConfigDir() + "/appmode.log"; }
    QString AppModeStopPath() { return ConfigDir() + "/appmode.stop"; }
    QString AppModeStatusPath() { return ConfigDir() + "/appmode.status"; }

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

    bool WaitPort(int port, int timeoutMs) {
        QElapsedTimer t;
        t.start();
        while (t.elapsed() < timeoutMs) {
            QTcpSocket probe;
            probe.connectToHost("127.0.0.1", (quint16) port);
            if (probe.waitForConnected(200)) {
                probe.disconnectFromHost();
                return true;
            }
            QThread::msleep(100);
        }
        return false;
    }

    void TeardownPrivateInstance() {
        for (auto &ext: appExts) ext->Kill();
        appExts.clear();
#ifndef NKR_NO_GRPC
        if (appClient != nullptr) {
            bool rpcOK = false;
            appClient->Stop(&rpcOK);
            appClient->Exit();
            delete appClient;
            appClient = nullptr;
        }
#endif
        if (appDaemon != nullptr) {
            appDaemon->kill();
            appDaemon->waitForFinished(3000);
            delete appDaemon;
            appDaemon = nullptr;
        }
    }
} // namespace

void MainWindow::refreshAppModeButton() {
    if (appModeButton == nullptr) return;
    // mod13: renamed from "App selection"; dot is green while
    // running, amber while starting, red while stopped.
    appModeButton->setText(appModeStarting ? tr("Split connection …") : tr("Split connection"));
    appModeButton->setIconSize(QSize(14, 14));
    appModeButton->setIcon(StatusDotIcon(appModeRunning    ? QColor(0x22, 0xc5, 0x5e)
                                         : appModeStarting ? QColor(0xf5, 0x9e, 0x0b)
                                                           : QColor(0xef, 0x44, 0x44)));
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
        if (appModeRunning) {
            appModeStatusLabel->setText(tr("Split connection active"));
            color = darkBg ? QStringLiteral("#4ade80") : QStringLiteral("#15803d");
        } else if (appModeStarting) {
            appModeStatusLabel->setText(tr("Split connection starting…"));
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
    QString extractError;
    auto extracted = NekoRay::appmode::EnsureAppModeFiles(
        QApplication::applicationDirPath(), &extractError);
    if (!extracted.isEmpty()) {
        show_log_impl(tr("[AppMode] Extracted embedded engine file(s): %1")
                          .arg(extracted.join(QStringLiteral(", "))));
    } else if (!extractError.isEmpty()) {
        show_log_impl(tr("[AppMode] %1").arg(extractError));
    }
    DialogAppMode dialog(this, this);
    dialog.exec();
    refreshAppModeButton();
}

bool MainWindow::startAppMode(QString *errorOut) {
    auto fail = [&](const QString &msg) {
        appModeStarting = false;
        appModeRunning = false;
        appModeSocksPort = 0;
        appModeStatusText = tr("Split connection failed: %1").arg(msg);
        if (!msg.contains(QStringLiteral("appmode.log")))
            appModeStatusText += tr(" See config/appmode.log.");
        show_log_impl("[AppMode] " + appModeStatusText);
        if (errorOut != nullptr) *errorOut = msg;
        refreshAppModeButton();
        return false;
    };
    if (appModeRunning || appModeStarting) return true;
#ifndef Q_OS_WIN
    return fail(tr("Split connection is Windows-only (WinDivert driver)."));
#else
    auto ent = NekoRay::profileManager->GetProfile(NekoRay::dataStore->appmode_profile_id);
    if (ent == nullptr) {
        return fail(tr("selected config no longer exists; pick another config in Split connection."));
    }
    auto group = NekoRay::profileManager->GetGroup(ent->gid);
    if (group != nullptr && group->archive) {
        return fail(tr("selected config is in an archived group."));
    }
    auto apps = NekoRay::ParseAppRoutingEntries(NekoRay::dataStore->appmode_apps);
    if (NekoRay::appmode::EnabledAppCount(apps) == 0) {
        return fail(tr("no enabled apps; add at least one app or folder first."));
    }
    auto appDir = QApplication::applicationDirPath();
    // mod11: engine embedded in nekoray.exe — extract whatever is
    // missing (incomplete ZIP self-heals), verify, never
    // partial-start.
    QString extractError;
    auto extracted = NekoRay::appmode::EnsureAppModeFiles(appDir, &extractError);
    if (!extracted.isEmpty()) {
        show_log_impl(tr("[AppMode] Extracted embedded engine file(s): %1")
                          .arg(extracted.join(QStringLiteral(", "))));
    }
    auto missing = NekoRay::appmode::MissingAppModeFiles(appDir);
    if (!missing.isEmpty()) {
        return fail(tr("missing file(s) next to nekoray.exe: %1. %2 "
                       "Split connection was not started.")
                        .arg(missing.join(QStringLiteral(", ")), extractError));
    }

    appModeStarting = true;
    appModeStatusText = tr("Split connection starting…");
    refreshAppModeButton();
    show_log_impl(tr("[AppMode] Starting: %1 app entr%2 through %3")
                      .arg(NekoRay::appmode::EnabledAppCount(apps))
                      .arg(NekoRay::appmode::EnabledAppCount(apps) == 1 ? "y" : "ies")
                      .arg(ent->bean->DisplayTypeAndName()));

    // 1) Private profile instance.
    auto result = NekoRay::BuildConfig(ent, false, false);
    if (!result->error.isEmpty()) {
        return fail(tr("config build error: %1").arg(result->error));
    }
    int socksPort = MkPort();
    int daemonPort = MkPort();
    if (socksPort <= 0 || daemonPort <= 0 || socksPort == daemonPort) {
        return fail(tr("could not allocate local ports."));
    }
    auto coreConfig = NekoRay::appmode::MakeAppModeCoreConfig(result->coreConfig, IS_NEKO_BOX, socksPort);

#ifndef NKR_NO_GRPC
    auto corePath = appDir + "/" + (IS_NEKO_BOX ? "nekobox_core" : "nekoray_core");
    appDaemon = new QProcess(this);
    appDaemon->setProcessChannelMode(QProcess::MergedChannels);
    connect(appDaemon, &QProcess::readyRead, this, [this] {
        if (appDaemon == nullptr) return;
        for (const auto &line: QString::fromLocal8Bit(appDaemon->readAll()).split('\n')) {
            if (!line.trimmed().isEmpty()) show_log_impl("[AppMode core] " + line.trimmed());
        }
    });
    appDaemon->start(corePath, {IS_NEKO_BOX ? "nekobox" : "nekoray", "-port", Int2String(daemonPort),
                                "-token", NekoRay::dataStore->core_token});
    if (!appDaemon->waitForStarted(5000) || !WaitPort(daemonPort, 8000)) {
        TeardownPrivateInstance();
        return fail(tr("private core instance did not start."));
    }
    appClient = new NekoRay::rpc::Client(
        [this](const QString &err) { show_log_impl("[AppMode] gRPC: " + err); },
        "127.0.0.1:" + Int2String(daemonPort), NekoRay::dataStore->core_token);
    libcore::LoadConfigReq req;
    req.set_core_config(QJsonObject2QString(coreConfig, true).toStdString());
    bool rpcOK = false;
    auto loadErr = appClient->Start(&rpcOK, req);
    if (!rpcOK || !loadErr.isEmpty()) {
        TeardownPrivateInstance();
        return fail(tr("private core rejected the config: %1").arg(loadErr));
    }
#endif
    for (const auto &ext: result->exts) {
        appExts.push_back(ext.second);
        ext.second->Start();
    }
    if (!WaitPort(socksPort, 8000)) {
        TeardownPrivateInstance();
        return fail(tr("private SOCKS inbound did not come up."));
    }
    appModeSocksPort = socksPort; // mod13: HTTP ping target while running

    // 2) appcore capture engine.
    QFile::remove(AppModeStopPath());
    QFile::remove(AppModeStatusPath());
    auto cfgJson = NekoRay::appmode::BuildAppCoreConfigJson(
        socksPort, apps, appDir, QCoreApplication::applicationPid(), AppModeLogPath(),
        AppModeStopPath(), AppModeStatusPath());
    QFile cfgFile(AppModeJsonPath());
    if (!cfgFile.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        TeardownPrivateInstance();
        return fail(tr("cannot write %1").arg(AppModeJsonPath()));
    }
    cfgFile.write(QJsonDocument(cfgJson).toJson(QJsonDocument::Indented));
    cfgFile.close();

    QStringList args{"-config", QDir::toNativeSeparators(AppModeJsonPath())};
    if (Windows_IsInAdmin()) {
        appCoreProc = new QProcess(this);
        appCoreProc->setProcessChannelMode(QProcess::MergedChannels);
        connect(appCoreProc, &QProcess::readyRead, this, [this] {
            if (appCoreProc == nullptr) return;
            for (const auto &line: QString::fromLocal8Bit(appCoreProc->readAll()).split('\n')) {
                if (!line.trimmed().isEmpty()) show_log_impl("[AppMode] " + line.trimmed());
            }
        });
        connect(appCoreProc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), this,
                [this](int code, QProcess::ExitStatus) {
                    if (appModeRunning || appModeStarting) {
                        show_log_impl(tr("[AppMode] appcore exited (code %1); selected apps are "
                                         "direct again (fail-open). See config/appmode.log.")
                                          .arg(code));
                        appModeRunning = false;
                        appModeStarting = false;
                        appModeSocksPort = 0;
                        appModeStatusText = tr("Stopped (appcore exited).");
                        TeardownPrivateInstance();
                        refreshAppModeButton();
                    }
                });
        appCoreProc->start(appDir + "/appcore.exe", args);
        if (!appCoreProc->waitForStarted(5000)) {
            TeardownPrivateInstance();
            return fail(tr("appcore.exe did not start."));
        }
    } else {
        show_log_impl(tr("[AppMode] Administrator approval (UAC) is needed to load the "
                         "WinDivert capture driver…"));
        WinCommander::runProcessElevated(appDir + "/appcore.exe", args, appDir,
                                         WinCommander::SW_HIDE, false);
    }

    // Wait for ready / error status (UAC may take a while).
    QElapsedTimer wait;
    wait.start();
    while (wait.elapsed() < 120000) {
        QFile status(AppModeStatusPath());
        if (status.open(QIODevice::ReadOnly)) {
            auto text = QString::fromLocal8Bit(status.readAll()).trimmed();
            if (text == "ready") break;
            if (text.startsWith("error:")) {
                auto msg = text.mid(6).trimmed();
                stopAppMode(false);
                return fail(msg.isEmpty() ? tr("appcore reported an error; see config/appmode.log.") : msg);
            }
        }
        if (appCoreProc != nullptr && appCoreProc->state() == QProcess::NotRunning) {
            TeardownPrivateInstance();
            return fail(tr("appcore exited during startup; see config/appmode.log."));
        }
        QThread::msleep(250);
        QCoreApplication::processEvents();
    }
    {
        QFile status(AppModeStatusPath());
        auto text = status.open(QIODevice::ReadOnly)
                        ? QString::fromLocal8Bit(status.readAll()).trimmed()
                        : QString();
        if (text != "ready") {
            stopAppMode(false);
            return fail(tr("appcore did not become ready (UAC declined, driver blocked, or "
                           "Base Filtering Engine stopped?). See config/appmode.log."));
        }
    }

    appModeStarting = false;
    appModeRunning = true;
    appModeProfileId = ent->id;
    appModeStatusText = tr("Running: %1 app entr%2 through %3.")
                            .arg(NekoRay::appmode::EnabledAppCount(apps))
                            .arg(NekoRay::appmode::EnabledAppCount(apps) == 1 ? "y" : "ies")
                            .arg(ent->bean->DisplayTypeAndName());
    show_log_impl("[AppMode] " + appModeStatusText);
    refreshAppModeButton();
    return true;
#endif
}

void MainWindow::stopAppMode(bool logIt) {
    if (!appModeRunning && !appModeStarting && appDaemon == nullptr && appCoreProc == nullptr) return;
    // Signal appcore first (it may be elevated; stop-file is the
    // reliable path), give it a moment to close WinDivert handles.
    QFile stop(AppModeStopPath());
    if (stop.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        stop.write("stop\n");
        stop.close();
    }
    if (appCoreProc != nullptr) {
        if (!appCoreProc->waitForFinished(4000)) {
            appCoreProc->kill();
            appCoreProc->waitForFinished(2000);
        }
        delete appCoreProc;
        appCoreProc = nullptr;
    } else {
        // Elevated appcore: wait until it reports stopped (handles
        // closed) before tearing the private SOCKS down, so
        // selected apps never point at a dead relay.
        QElapsedTimer t;
        t.start();
        while (t.elapsed() < 4000) {
            QFile status(AppModeStatusPath());
            if (status.open(QIODevice::ReadOnly) &&
                QString::fromLocal8Bit(status.readAll()).trimmed() == "stopped")
                break;
            QThread::msleep(100);
        }
    }
    TeardownPrivateInstance();
    appModeRunning = false;
    appModeStarting = false;
    appModeSocksPort = 0;
    appModeProfileId = -1919;
    appModeStatusText = tr("Stopped.");
    if (logIt) show_log_impl(tr("[AppMode] Stopped; selected apps follow the main connection again."));
    refreshAppModeButton();
}
