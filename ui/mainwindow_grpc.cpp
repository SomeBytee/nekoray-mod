#include "./ui_mainwindow.h"
#include "mainwindow.h"

#include "db/Database.hpp"
#include "db/ConfigBuilder.hpp"
#include "db/TrafficLooper.hpp"
#include "rpc/gRPC.h"
#include "main/ProfileTools.hpp"
#include "main/TestPolicy.hpp"

#include <QTimer>
#include <QThread>
#include <QInputDialog>
#include <QPushButton>
#include <QDesktopServices>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QProgressDialog>
#include <QElapsedTimer>
#include <QTcpSocket>
#include <QDateTime>
#include <QRegularExpression>

#ifndef NKR_NO_GRPC
using namespace NekoRay::rpc;
#endif

void MainWindow::setup_grpc() {
#ifndef NKR_NO_GRPC
    // Setup Connection
    defaultClient = new Client(
        [=](const QString &errStr) {
            MW_show_log("[Error] gRPC: " + errStr);
        },
        "127.0.0.1:" + Int2String(NekoRay::dataStore->core_port), NekoRay::dataStore->core_token);
    auto t = new QTimer();
    connect(t, &QTimer::timeout, this, [=]() {
        refresh_status();
    });
    t->start(2000);

    // Looper
    runOnNewThread([=] { NekoRay::traffic::trafficLooper->Loop(); });
#endif
}

// 测速

inline bool speedtesting = false;

#ifndef NKR_NO_GRPC
// mod13: one profile's URL/full/TCP test, shared by the group test
// and the Split connection panel HTTP ping. Runs on a worker thread.
// The config is built for-test and handed to the core's Test RPC,
// which runs it ephemerally: the running main profile is never
// stopped, switched or reconfigured, and a running Split connection
// (separate private core instance) is untouched. External cores
// (WireGuard/AmneziaWG/DNSTT/Slipstream/OpenVPN/SSH/...) are started
// just for the test and killed after, with the mod8 cold-start
// policy: wait for the external SOCKS port, longer timeout, retries
// while the external process stays alive.
struct ProfileTestOutcome {
    bool rpcOK = false;
    int ms = 0;
    QString error;
    QString fullReport;
};

inline ProfileTestOutcome RunProfileTest(
    const QSharedPointer<NekoRay::ProxyEntity> &profile, int mode,
    const QStringList &full_test_flags) {
    ProfileTestOutcome outcome;
    libcore::TestReq req;
    req.set_mode((libcore::TestMode) mode);
    req.set_timeout(3000);
    req.set_url(NekoRay::dataStore->test_url.toStdString());

    std::list<std::pair<NekoRay::fmt::ExternalBuildResult,
                        QSharedPointer<NekoRay::sys::ExternalProcess>>>
        exts;
    QString testType = profile->type; // mod8, may upgrade for chains

    if (mode == libcore::TestMode::UrlTest || mode == libcore::FullTest) {
        auto c = NekoRay::BuildConfig(profile, true, false);
        if (!c->error.isEmpty()) {
            outcome.rpcOK = true;
            outcome.error = c->error;
            return outcome;
        }
        for (const auto &ext: c->exts) {
            if (NekoRay::testpolicy::IsSlowColdStartProgram(ext.first.program)) {
                testType = "wireguard"; // slow cold-start class
            }
        }
        req.set_timeout(NekoRay::testpolicy::UrlTestTimeoutMs(testType, !c->exts.empty()));
        if (!c->exts.empty()) {
            exts = c->exts;
            for (const auto &ext: exts) {
                ext.second->Start();
            }
            // wait until each external SOCKS port accepts (max ~5 s),
            // instead of fixed 500 ms
            for (const auto &ext: exts) {
                if (ext.first.socks_port <= 0) continue;
                QElapsedTimer waitTimer;
                waitTimer.start();
                while (waitTimer.elapsed() < 5000) {
                    QTcpSocket probe;
                    probe.connectToHost("127.0.0.1", (quint16) ext.first.socks_port);
                    if (probe.waitForConnected(200)) {
                        probe.disconnectFromHost();
                        break;
                    }
                    QThread::msleep(100);
                }
            }
        }
        auto config = new libcore::LoadConfigReq;
        config->set_core_config(QJsonObject2QString(c->coreConfig, true).toStdString());
        req.set_allocated_config(config);
        req.set_in_address(profile->bean->serverAddress.toStdString());

        req.set_full_latency(full_test_flags.contains("1"));
        req.set_full_speed(full_test_flags.contains("2"));
        req.set_full_in_out(full_test_flags.contains("3"));
        req.set_full_udp_latency(full_test_flags.contains("4"));
    } else if (mode == libcore::TcpPing) {
        req.set_address(profile->bean->DisplayAddress().toStdString());
    }

    bool rpcOK = false;
    // mod8: retry URL tests for external profiles; the first attempt
    // triggers the WireGuard/AmneziaWG handshake (5 s retransmit
    // timer) + in-tunnel DNS, a later attempt measures the
    // established tunnel.
    int attempts = mode == libcore::TestMode::UrlTest
                       ? NekoRay::testpolicy::UrlTestAttempts(testType, !exts.empty())
                       : 1;
    auto result = defaultClient->Test(&rpcOK, req);
    for (int attempt = 2; attempt <= attempts && rpcOK && !result.error().empty(); attempt++) {
        QThread::msleep(700);
        result = defaultClient->Test(&rpcOK, req);
    }
    for (const auto &ext: exts) {
        ext.second->Kill();
    }
    outcome.rpcOK = rpcOK;
    outcome.ms = (int) result.ms();
    outcome.error = QString::fromStdString(result.error());
    outcome.fullReport = result.full_report().c_str();
    return outcome;
}
#endif

void MainWindow::speedtest_current_group(int mode) {
    auto profiles = get_selected_or_group();
    if (profiles.isEmpty()) return;
    auto group = NekoRay::profileManager->CurrentGroup();
    if (group->archive) return;

#ifndef NKR_NO_GRPC
    if (speedtesting) return;
    QStringList full_test_flags;
    if (mode == libcore::FullTest) {
        bool ok;
        auto s = QInputDialog::getText(nullptr, tr("Input"),
                                       tr("Please enter the items to be tested, separated by commas\n"
                                          "1. Latency\n"
                                          "2. Download speed\n"
                                          "3. In and Out IP\n"
                                          "4. UDP Latency"),
                                       QLineEdit::Normal, "1,4", &ok);
        full_test_flags = s.trimmed().split(",");
        if (!ok) return;
    }
    speedtesting = true;

    runOnNewThread([this, profiles, mode, full_test_flags]() {
        QMutex lock_write;
        QMutex lock_return;
        int threadN = NekoRay::dataStore->test_concurrent;
        int threadN_finished = 0;
        auto profiles_test = profiles; // copy

        // Threads
        lock_return.lock();
        for (int i = 0; i < threadN; i++) {
            runOnNewThread([&] {
                forever {
                    //
                    lock_write.lock();
                    if (profiles_test.isEmpty()) {
                        threadN_finished++;
                        if (threadN == threadN_finished) lock_return.unlock();
                        lock_write.unlock();
                        return;
                    }
                    auto profile = profiles_test.takeFirst();
                    lock_write.unlock();

                    auto outcome = RunProfileTest(profile, mode, full_test_flags);
                    if (!outcome.rpcOK) return;

                    if (outcome.error.isEmpty()) {
                        profile->latency = outcome.ms;
                        if (profile->latency == 0) profile->latency = 1; // nekoray use 0 to represents not tested
                    } else {
                        profile->latency = -1;
                    }
                    profile->full_test_report = outcome.fullReport; // higher priority
                    profile->Save();

                    if (!outcome.error.isEmpty()) {
                        MW_show_log(tr("[%1] test error: %2").arg(profile->bean->DisplayTypeAndName(), outcome.error));
                    }


                    auto profileId = profile->id;
                    runOnUiThread([this, profileId] {
                        refresh_proxy_list(profileId);
                    });
                }
            });
        }

        // Control
        lock_return.lock();
        lock_return.unlock();
        speedtesting = false;
    });
#endif
}

void MainWindow::speedtest_current() {
#ifndef NKR_NO_GRPC
    last_test_time = QTime::currentTime();
    ui->label_running->setText(tr("Testing"));

    runOnNewThread([=] {
        libcore::TestReq req;
        req.set_mode(libcore::UrlTest);
        req.set_timeout(3000);
        req.set_url(NekoRay::dataStore->test_url.toStdString());

        bool rpcOK;
        auto result = defaultClient->Test(&rpcOK, req);
        if (!rpcOK) return;

        auto latency = result.ms();
        last_test_time = QTime::currentTime();

        runOnUiThread([=] {
            if (!result.error().empty()) {
                MW_show_log(QString("UrlTest error: %1").arg(result.error().c_str()));
            }
            if (latency <= 0) {
                ui->label_running->setText(tr("Test Result") + ": " + tr("Unavailable"));
            } else if (latency > 0) {
                ui->label_running->setText(tr("Test Result") + ": " + QString("%1 ms").arg(latency));
            }
        });
    });
#endif
}

// mod13: HTTP ping for the Split connection config picker, so the
// user can see which config works before starting. Reuses the same
// URL-test machinery as the per-profile/group test (RunProfileTest:
// for-test config + core Test RPC + mod8 external warmup/retries),
// which never stops or switches the running main profile and never
// touches a running Split connection's private instance. Two cases
// avoid even a temporary second instance of a live tunnel (a second
// WireGuard/OpenVPN/... session with the same keys could disturb
// the live one):
//  - selected config is the one Split connection is running:
//    measure through its private SOCKS inbound instead;
//  - selected config is the running main profile: core Test with
//    no config, i.e. against the live outbound (speedtest_current).
// Result is persisted like a normal URL test (latency field).
// Caller is on the UI thread; done() is called back on the UI
// thread unless *cancel was set, in which case the result is
// dropped (not persisted) and done() is not called.
void MainWindow::httpPingProfile(int profileId,
                                 const QSharedPointer<std::atomic<bool>> &cancel,
                                 const std::function<void(bool, int, const QString &)> &done) {
    auto ent = NekoRay::profileManager->GetProfile(profileId);
    if (ent == nullptr) {
        done(false, 0, tr("selected config no longer exists"));
        return;
    }
    if (speedtesting) {
        done(false, 0, tr("another test is already running; try again in a moment"));
        return;
    }
    if (appModeState == AppModeState::Starting || appModeState == AppModeState::Stopping) {
        // The private instance is coming up / going down; a
        // temporary second instance of the same config could
        // disturb it. (mod15: gate on the state machine, so a
        // cancelled start no longer refuses pings as "starting"
        // forever.)
        done(false, 0,
             appModeState == AppModeState::Starting
                 ? tr("Split connection is starting; ping again once it is running")
                 : tr("Split connection is stopping; ping again once it has stopped"));
        return;
    }
    speedtesting = true;

    auto complete = [this, ent, cancel, done](bool ok, int ms, const QString &error) {
        runOnUiThread([this, ent, cancel, done, ok, ms, error] {
            speedtesting = false;
            if (cancel != nullptr && cancel->load()) return; // dropped
            if (ok) {
                ent->latency = ms > 0 ? ms : 1; // 0 means "not tested"
                show_log_impl(tr("[Split connection] HTTP ping %1: %2 ms")
                                  .arg(ent->bean->DisplayTypeAndName())
                                  .arg(ent->latency));
            } else {
                ent->latency = -1;
                show_log_impl(tr("[Split connection] HTTP ping %1 failed: %2")
                                  .arg(ent->bean->DisplayTypeAndName(), error));
            }
            ent->Save();
            refresh_proxy_list(ent->id);
            done(ok, ok ? ent->latency : 0, error);
        });
    };

    if (appModeState == AppModeState::Running && profileId == appModeProfileId && appModeSocksPort > 0) {
        // Live Split tunnel: plain HTTP request through its private
        // SOCKS inbound. Async on the UI thread, abortable on cancel.
        auto *nam = new QNetworkAccessManager(this);
        nam->setProxy(QNetworkProxy(QNetworkProxy::Socks5Proxy, "127.0.0.1",
                                    (quint16) appModeSocksPort));
        QNetworkRequest req(QUrl(NekoRay::dataStore->test_url));
        req.setHeader(QNetworkRequest::UserAgentHeader, "Nekoray HTTP ping");
        req.setRawHeader("Cache-Control", "no-store");
        req.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
                         QNetworkRequest::NoLessSafeRedirectPolicy);
        auto timer = QSharedPointer<QElapsedTimer>(new QElapsedTimer());
        timer->start();
        auto *reply = nam->get(req);
        auto timedOut = QSharedPointer<bool>(new bool(false));
        auto *timeout = new QTimer(reply);
        timeout->setSingleShot(true);
        connect(timeout, &QTimer::timeout, reply, [reply, timedOut] {
            *timedOut = true;
            reply->abort();
        });
        timeout->start(qMax(6000, NekoRay::testpolicy::UrlTestTimeoutMs(ent->type, false)));
        auto *cancelPoll = new QTimer(reply);
        connect(cancelPoll, &QTimer::timeout, reply, [reply, cancel] {
            if (cancel != nullptr && cancel->load()) reply->abort();
        });
        cancelPoll->start(200);
        connect(reply, &QNetworkReply::finished, this,
                [nam, reply, timer, timedOut, complete] {
                    auto elapsed = (int) timer->elapsed();
                    auto err = reply->error();
                    auto errStr = reply->errorString();
                    auto status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute)
                                      .toInt();
                    reply->readAll();
                    reply->deleteLater();
                    nam->deleteLater();
                    if (*timedOut) {
                        complete(false, 0, tr("timed out"));
                    } else if (err != QNetworkReply::NoError) {
                        complete(false, 0, errStr);
                    } else if (status >= 400) {
                        complete(false, 0, tr("HTTP %1").arg(status));
                    } else {
                        complete(true, elapsed, QString());
                    }
                });
        return;
    }

#ifndef NKR_NO_GRPC
    bool isMainRunning = profileId == NekoRay::dataStore->started_id;
    runOnNewThread([ent, isMainRunning, complete] {
        if (isMainRunning) {
            libcore::TestReq req;
            req.set_mode(libcore::UrlTest);
            req.set_timeout(NekoRay::testpolicy::UrlTestTimeoutMs(ent->type, false));
            req.set_url(NekoRay::dataStore->test_url.toStdString());
            bool rpcOK = false;
            auto result = defaultClient->Test(&rpcOK, req);
            if (!rpcOK) {
                complete(false, 0, QObject::tr("core did not answer the test request"));
            } else if (!result.error().empty()) {
                complete(false, 0, QString::fromStdString(result.error()));
            } else {
                complete(true, (int) result.ms(), QString());
            }
            return;
        }
        auto outcome = RunProfileTest(ent, libcore::TestMode::UrlTest, {});
        if (!outcome.rpcOK) {
            complete(false, 0, QObject::tr("core did not answer the test request"));
        } else if (!outcome.error.isEmpty()) {
            complete(false, 0, outcome.error);
        } else {
            complete(true, outcome.ms, QString());
        }
    });
#else
    complete(false, 0, tr("HTTP ping needs the core connection"));
#endif
}

void MainWindow::stop_core_daemon() {
#ifndef NKR_NO_GRPC
    NekoRay::rpc::defaultClient->Exit();
#endif
}

bool MainWindow::neko_start(int _id) {
    auto ents = get_now_selected();
    auto ent = (_id < 0 && !ents.isEmpty()) ? ents.first() : NekoRay::profileManager->GetProfile(_id);
    if (ent == nullptr) return false;

    if (select_mode) {
        emit profile_selected(ent->id);
        select_mode = false;
        refresh_status();
        return true;
    }

    auto group = NekoRay::profileManager->GetGroup(ent->gid);
    if (group == nullptr || group->archive) return false;

    // Config is built BEFORE the old profile is stopped, so a
    // build failure leaves the previous profile running
    // (mod21 VPN-toggle rollback relies on this).
    auto result = NekoRay::BuildConfig(ent, false, false);
    if (!result->error.isEmpty()) {
        MessageBoxWarning("BuildConfig return error", result->error);
        return false;
    }

    if (NekoRay::dataStore->started_id >= 0) neko_stop();
    show_log_impl(">>>>>>>> " + tr("Starting profile %1").arg(ent->bean->DisplayTypeAndName()));

#ifndef NKR_NO_GRPC
    libcore::LoadConfigReq req;
    req.set_core_config(QJsonObject2QString(result->coreConfig, true).toStdString());
    // mod55: connection tracking always on for the
    // connection log file (UI list still opt-in).
    req.set_enable_nekoray_connections(true);
    if (NekoRay::dataStore->traffic_loop_interval > 0) {
        req.add_stats_outbounds("proxy");
        req.add_stats_outbounds("bypass");
    }
    //
    bool rpcOK;
    QString error = defaultClient->Start(&rpcOK, req);
    if (rpcOK && !error.isEmpty()) {
        MessageBoxWarning("LoadConfig return error", error);
        return false;
    }
    //
    NekoRay::traffic::trafficLooper->proxy = result->outboundStat.get();
    NekoRay::traffic::trafficLooper->items = result->outboundStats;
    NekoRay::dataStore->ignoreConnTag = result->ignoreConnTag;
    NekoRay::traffic::trafficLooper->loop_enabled = true;
#endif

    for (const auto &ext: result->exts) {
        NekoRay::sys::running_ext.push_back(ext.second);
        ext.second->Start();
    }

    NekoRay::dataStore->UpdateStartedId(ent->id);
    running = ent;
    refresh_status();
    refresh_proxy_list(ent->id);
    return true;
}

void MainWindow::neko_stop(bool crash) {
    auto id = NekoRay::dataStore->started_id;
    if (id < 0) return;
    show_log_impl(">>>>>>>> " + tr("Stopping profile %1").arg(running->bean->DisplayTypeAndName()));

    while (!NekoRay::sys::running_ext.isEmpty()) {
        auto extC = NekoRay::sys::running_ext.takeFirst();
        extC->Kill();
    }

#ifndef NKR_NO_GRPC
    NekoRay::traffic::trafficLooper->loop_enabled = false;
    NekoRay::traffic::trafficLooper->loop_mutex.lock();
    if (NekoRay::dataStore->traffic_loop_interval != 0) {
        NekoRay::traffic::trafficLooper->UpdateAll();
        for (const auto &item: NekoRay::traffic::trafficLooper->items) {
            NekoRay::profileManager->GetProfile(item->id)->Save();
            refresh_proxy_list(item->id);
        }
    }
    NekoRay::traffic::trafficLooper->loop_mutex.unlock();

    if (!crash) {
        bool rpcOK;
        QString error = defaultClient->Stop(&rpcOK);
        if (rpcOK && !error.isEmpty()) {
            MessageBoxWarning("Stop return error", error);
            return;
        }
    }
#endif

    NekoRay::dataStore->UpdateStartedId(-1919);
    NekoRay::dataStore->need_keep_vpn_off = false;
    running = nullptr;
    refresh_status();
    refresh_proxy_list(id);
}


// mod4: individual download/upload speed test for one profile.
// Uses the live SOCKS inbound; if the profile is not the running one it
// is started temporarily and the previous state is restored afterwards.
// Endpoint: Cloudflare speed test (__down/__up), 10 MB down / 5 MB up.
void MainWindow::speedtest_profile_bandwidth(bool download, bool upload) {
    auto ents = get_now_selected_list();
    if (ents.isEmpty()) {
        show_log_impl(tr("[Speed] Select a profile first."));
        return;
    }
    static bool bandwidth_testing = false;
    if (bandwidth_testing || speedtesting) {
        show_log_impl(tr("[Speed] Another test is already running."));
        return;
    }
    auto ent = ents.first();
    bandwidth_testing = true;

    struct State {
        QSharedPointer<NekoRay::ProxyEntity> ent;
        int prevId = -1;
        bool needSwitch = false;
        bool doDownload = false;
        bool doUpload = false;
        bool cancelled = false;
        bool done = false;
        double downMbps = -1;
        double upMbps = -1;
        QNetworkAccessManager *nam = nullptr;
        QProgressDialog *dialog = nullptr;
        QNetworkReply *reply = nullptr;
    };
    auto st = QSharedPointer<State>(new State);
    st->ent = ent;
    st->prevId = NekoRay::dataStore->started_id;
    st->needSwitch = st->prevId != ent->id;
    st->doDownload = download;
    st->doUpload = upload;

    auto finish = QSharedPointer<std::function<void(const QString &)>>(
        new std::function<void(const QString &)>());
    auto runPhase = QSharedPointer<std::function<void(bool)>>(
        new std::function<void(bool)>());

    *finish = [=](const QString &error) {
        if (st->done) return;
        st->done = true;
        bandwidth_testing = false;
        if (st->dialog) st->dialog->close();
        if (!error.isEmpty()) {
            show_log_impl(tr("[Speed] %1: %2").arg(ent->bean->DisplayTypeAndName(), error));
        }
        // persist whatever succeeded, merged with previous report
        if (st->downMbps > 0 || st->upMbps > 0) {
            QString downPart, upPart;
            QRegularExpression reDown(QString::fromUtf8("↓ [^·]+"));
            QRegularExpression reUp(QString::fromUtf8("↑ [^·]+"));
            auto mDown = reDown.match(ent->speed_report);
            auto mUp = reUp.match(ent->speed_report);
            if (mDown.hasMatch()) downPart = mDown.captured(0).trimmed();
            if (mUp.hasMatch()) upPart = mUp.captured(0).trimmed();
            if (st->downMbps > 0)
                downPart = QString::fromUtf8("↓ ") + NekoRay::tools::FormatMbps(st->downMbps);
            if (st->upMbps > 0)
                upPart = QString::fromUtf8("↑ ") + NekoRay::tools::FormatMbps(st->upMbps);
            QStringList parts;
            if (!downPart.isEmpty()) parts << downPart;
            if (!upPart.isEmpty()) parts << upPart;
            ent->speed_report = parts.join(" ");
            ent->speed_test_time = QDateTime::currentSecsSinceEpoch();
            ent->Save();
            show_log_impl(tr("[Speed] %1: %2 (%3)")
                              .arg(ent->bean->DisplayTypeAndName(), ent->speed_report,
                                   QDateTime::fromSecsSinceEpoch(ent->speed_test_time)
                                       .toString("yyyy-MM-dd HH:mm")));
            refresh_proxy_list(ent->id);
        }
        // restore previous running state
        if (st->needSwitch) {
            if (st->prevId >= 0) {
                show_log_impl(tr("[Speed] Restoring previous profile..."));
                neko_start(st->prevId);
            } else {
                neko_stop();
            }
        }
        if (st->nam) st->nam->deleteLater();
        if (st->dialog) st->dialog->deleteLater();
    };

    *runPhase = [=](bool isDownload) {
        const qint64 totalBytes = isDownload ? 10000000 : 5000000;
        // __up needs bytes= exactly matching the body, otherwise the
        // server answers early and can reset the write side mid-upload
        QUrl url(QString("https://speed.cloudflare.com/%1?bytes=%2")
                     .arg(isDownload ? "__down" : "__up")
                     .arg(totalBytes));
        QNetworkRequest req(url);
        req.setHeader(QNetworkRequest::UserAgentHeader, "Nekoray speed test");
        req.setRawHeader("Cache-Control", "no-store");
        req.setRawHeader("Accept-Encoding", "identity");

        auto *timer = new QElapsedTimer();
        auto *firstByteMs = new qint64(-1);
        auto *counted = new qint64(0);
        timer->start();

        QNetworkReply *reply;
        if (isDownload) {
            reply = st->nam->get(req);
            connect(reply, &QNetworkReply::readyRead, this, [=] {
                auto data = reply->readAll();
                if (*firstByteMs < 0) *firstByteMs = timer->elapsed();
                *counted += data.size();
                if (st->dialog) st->dialog->setValue((int) qMin<qint64>(99, *counted * 100 / totalBytes));
            });
        } else {
            req.setHeader(QNetworkRequest::ContentTypeHeader, "application/octet-stream");
            // incompressible-ish payload (deterministic pseudo-random tile)
            auto *payload = new QByteArray((int) totalBytes, Qt::Uninitialized);
            quint32 seed = 0x9e3779b9;
            for (qint64 i = 0; i < totalBytes; i++) {
                seed = seed * 1664525 + 1013904223;
                (*payload)[(int) i] = (char) (seed >> 24);
            }
            reply = st->nam->post(req, *payload);
            connect(reply, &QNetworkReply::uploadProgress, this, [=](qint64 sent, qint64) {
                if (sent > 0 && *firstByteMs < 0) *firstByteMs = timer->elapsed();
                *counted = sent;
                if (st->dialog) st->dialog->setValue((int) qMin<qint64>(99, sent * 100 / totalBytes));
            });
            connect(reply, &QNetworkReply::finished, this, [=] { delete payload; });
        }
        st->reply = reply;
        st->dialog->setLabelText(tr("[Speed] %1 %2 via %3 ...")
                                     .arg(isDownload ? tr("Downloading") : tr("Uploading"),
                                          isDownload ? "10 MB" : "5 MB",
                                          ent->bean->DisplayTypeAndName()));
        st->dialog->setValue(0);
        show_log_impl(st->dialog->labelText());

        auto *timeout = new QTimer(reply);
        timeout->setSingleShot(true);
        connect(timeout, &QTimer::timeout, reply, &QNetworkReply::abort);
        timeout->start(30000);

        connect(reply, &QNetworkReply::finished, this, [=] {
            auto elapsed = timer->elapsed();
            auto transferMs = *firstByteMs >= 0 ? elapsed - *firstByteMs : elapsed;
            auto err = reply->error();
            auto errStr = reply->errorString();
            auto bytes = *counted;
            if (isDownload) bytes += reply->readAll().size();
            reply->deleteLater();
            delete timer;
            delete firstByteMs;
            delete counted;
            st->reply = nullptr;
            if (st->cancelled) {
                (*finish)(tr("cancelled by user"));
                return;
            }
            if (err != QNetworkReply::NoError || bytes <= 0) {
                (*finish)(tr("%1 failed: %2").arg(isDownload ? tr("Download") : tr("Upload"), errStr));
                return;
            }
            auto mbps = NekoRay::tools::Mbps(bytes, qMax<qint64>(transferMs, 1));
            show_log_impl(tr("[Speed] %1: %2 (%3 bytes in %4 ms)")
                              .arg(isDownload ? tr("Download") : tr("Upload"),
                                   NekoRay::tools::FormatMbps(mbps),
                                   QString::number(bytes), QString::number(transferMs)));
            if (isDownload) {
                st->downMbps = mbps;
                if (st->doUpload) {
                    (*runPhase)(false);
                    return;
                }
            } else {
                st->upMbps = mbps;
            }
            (*finish)("");
        });
    };

    // start profile if needed, then measure through live SOCKS inbound
    if (st->needSwitch) {
        show_log_impl(tr("[Speed] Temporarily starting %1 for the test (previous state will be restored)...")
                          .arg(ent->bean->DisplayTypeAndName()));
        neko_start(ent->id);
        if (NekoRay::dataStore->started_id != ent->id) {
            bandwidth_testing = false;
            show_log_impl(tr("[Speed] Could not start profile, test aborted."));
            return;
        }
    }
    st->nam = new QNetworkAccessManager(this);
    QNetworkProxy proxy(QNetworkProxy::Socks5Proxy, "127.0.0.1",
                        (quint16) NekoRay::dataStore->inbound_socks_port);
    if (NekoRay::dataStore->inbound_auth->NeedAuth()) {
        proxy.setUser(NekoRay::dataStore->inbound_auth->username);
        proxy.setPassword(NekoRay::dataStore->inbound_auth->password);
    }
    st->nam->setProxy(proxy);
    st->dialog = new QProgressDialog(this);
    st->dialog->setWindowTitle(tr("Speed test"));
    st->dialog->setRange(0, 100);
    st->dialog->setMinimumDuration(0);
    st->dialog->setWindowModality(Qt::ApplicationModal);
    connect(st->dialog, &QProgressDialog::canceled, this, [=] {
        st->cancelled = true;
        if (st->reply) st->reply->abort();
    });
    st->dialog->show();

    // mod8: warm the tunnel up before measuring. A just-started
    // WireGuard/AmneziaWG (or DNSTT/Slipstream/OpenVPN) profile has
    // no handshake/session yet; the first real request used to be
    // the download itself and failed during cold start, while the
    // already-connected profile measured fine. Send lightweight
    // requests through the same SOCKS inbound until one succeeds
    // (handshake + in-tunnel DNS done), then measure.
    if (!st->needSwitch) {
        (*runPhase)(st->doDownload);
        return;
    }
    auto warmup = QSharedPointer<std::function<void(qint64)>>(
        new std::function<void(qint64)>());
    auto warmupStart = QSharedPointer<QElapsedTimer>(new QElapsedTimer());
    warmupStart->start();
    const int warmupBudget = NekoRay::testpolicy::WarmupBudgetMs(ent->type);
    *warmup = [=](qint64 /*unused*/) {
        if (st->cancelled) {
            (*finish)(tr("cancelled by user"));
            return;
        }
        if (warmupStart->elapsed() > warmupBudget) {
            (*finish)(tr("tunnel did not come up within %1 s (handshake/DNS "
                         "cold start); connect the profile once and check "
                         "the log, then retry")
                          .arg(warmupBudget / 1000));
            return;
        }
        st->dialog->setLabelText(
            tr("[Speed] Waiting for %1 tunnel (handshake)...")
                .arg(ent->bean->DisplayTypeAndName()));
        QNetworkRequest req(QUrl(NekoRay::dataStore->test_url));
        req.setHeader(QNetworkRequest::UserAgentHeader, "Nekoray speed test warmup");
        req.setRawHeader("Cache-Control", "no-store");
        auto *reply = st->nam->get(req);
        st->reply = reply;
        auto *timeout = new QTimer(reply);
        timeout->setSingleShot(true);
        connect(timeout, &QTimer::timeout, reply, &QNetworkReply::abort);
        timeout->start(5000);
        connect(reply, &QNetworkReply::finished, this, [=] {
            auto err = reply->error();
            reply->readAll();
            reply->deleteLater();
            st->reply = nullptr;
            if (st->cancelled) {
                (*finish)(tr("cancelled by user"));
                return;
            }
            if (err == QNetworkReply::NoError) {
                show_log_impl(tr("[Speed] Tunnel is up after %1 ms, measuring...")
                                  .arg(warmupStart->elapsed()));
                (*runPhase)(st->doDownload);
            } else {
                QTimer::singleShot(500, this, [=] { (*warmup)(0); });
            }
        });
    };
    // brief settle for the external core process itself, then warm up
    QTimer::singleShot(800, this, [=] { (*warmup)(0); });
}
