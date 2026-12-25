#include "./ui_mainwindow.h"
#include "mainwindow.h"

#include "db/Database.hpp"
#include "db/ConfigBuilder.hpp"
#include "db/TrafficLooper.hpp"
#include "rpc/gRPC.h"
#include "main/ProfileTools.hpp"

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

                    //
                    libcore::TestReq req;
                    req.set_mode((libcore::TestMode) mode);
                    req.set_timeout(3000);
                    req.set_url(NekoRay::dataStore->test_url.toStdString());

                    //
                    std::list<std::pair<NekoRay::fmt::ExternalBuildResult, QSharedPointer<NekoRay::sys::ExternalProcess>>> exts;

                    if (mode == libcore::TestMode::UrlTest || mode == libcore::FullTest) {
                        auto c = NekoRay::BuildConfig(profile, true, false);
                        // TODO refactor external test
                        if (!c->exts.empty()) {
                            exts = c->exts;
                            for (const auto &ext: exts) {
                                ext.second->Start();
                            }
                            QThread::msleep(500);
                        }
                        //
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

                    bool rpcOK;
                    auto result = defaultClient->Test(&rpcOK, req);
                    for (const auto &ext: exts) {
                        ext.second->Kill();
                    }
                    if (!rpcOK) return;

                    if (result.error().empty()) {
                        profile->latency = result.ms();
                        if (profile->latency == 0) profile->latency = 1; // nekoray use 0 to represents not tested
                    } else {
                        profile->latency = -1;
                    }
                    profile->full_test_report = result.full_report().c_str(); // higher priority
                    profile->Save();

                    if (!result.error().empty()) {
                        MW_show_log(tr("[%1] test error: %2").arg(profile->bean->DisplayTypeAndName(), result.error().c_str()));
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

void MainWindow::stop_core_daemon() {
#ifndef NKR_NO_GRPC
    NekoRay::rpc::defaultClient->Exit();
#endif
}

void MainWindow::neko_start(int _id) {
    auto ents = get_now_selected();
    auto ent = (_id < 0 && !ents.isEmpty()) ? ents.first() : NekoRay::profileManager->GetProfile(_id);
    if (ent == nullptr) return;

    if (select_mode) {
        emit profile_selected(ent->id);
        select_mode = false;
        refresh_status();
        return;
    }

    auto group = NekoRay::profileManager->GetGroup(ent->gid);
    if (group == nullptr || group->archive) return;

    auto result = NekoRay::BuildConfig(ent, false, false);
    if (!result->error.isEmpty()) {
        MessageBoxWarning("BuildConfig return error", result->error);
        return;
    }

    if (NekoRay::dataStore->started_id >= 0) neko_stop();
    show_log_impl(">>>>>>>> " + tr("Starting profile %1").arg(ent->bean->DisplayTypeAndName()));

#ifndef NKR_NO_GRPC
    libcore::LoadConfigReq req;
    req.set_core_config(QJsonObject2QString(result->coreConfig, true).toStdString());
    req.set_enable_nekoray_connections(NekoRay::dataStore->connection_statistics);
    if (NekoRay::dataStore->traffic_loop_interval > 0) {
        req.add_stats_outbounds("proxy");
        req.add_stats_outbounds("bypass");
    }
    //
    bool rpcOK;
    QString error = defaultClient->Start(&rpcOK, req);
    if (rpcOK && !error.isEmpty()) {
        MessageBoxWarning("LoadConfig return error", error);
        return;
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

void MainWindow::CheckUpdate() {
    // on new thread...
#ifndef NKR_NO_GRPC
    bool ok;
    libcore::UpdateReq request;
    request.set_action(libcore::UpdateAction::Check);
    request.set_check_pre_release(NekoRay::dataStore->check_include_pre);
    auto response = NekoRay::rpc::defaultClient->Update(&ok, request);
    if (!ok) return;

    auto err = response.error();
    if (!err.empty()) {
        runOnUiThread([=] {
            MessageBoxWarning(QObject::tr("Update"), err.c_str());
        });
        return;
    }

    if (response.release_download_url() == nullptr) {
        runOnUiThread([=] {
            MessageBoxInfo(QObject::tr("Update"), QObject::tr("No update"));
        });
        return;
    }

    runOnUiThread([=] {
        auto allow_updater = !NekoRay::dataStore->flag_use_appdata;
        auto note_pre_release = response.is_pre_release() ? " (Pre-release)" : "";
        QMessageBox box(QMessageBox::Question, QObject::tr("Update") + note_pre_release,
                        QObject::tr("Update found: %1\nRelease note:\n%2").arg(response.assets_name().c_str(), response.release_note().c_str()));
        //
        QAbstractButton *btn1 = nullptr;
        if (allow_updater) {
            btn1 = box.addButton(QObject::tr("Update"), QMessageBox::AcceptRole);
        }
        QAbstractButton *btn2 = box.addButton(QObject::tr("Open in browser"), QMessageBox::AcceptRole);
        box.addButton(QObject::tr("Close"), QMessageBox::RejectRole);
        box.exec();
        //
        if (btn1 == box.clickedButton() && allow_updater) {
            // Download Update
            runOnNewThread([=] {
                bool ok2;
                libcore::UpdateReq request2;
                request2.set_action(libcore::UpdateAction::Download);
                auto response2 = NekoRay::rpc::defaultClient->Update(&ok2, request2);
                runOnUiThread([=] {
                    if (response2.error().empty()) {
                        auto q = QMessageBox::question(nullptr, QObject::tr("Update"),
                                                       QObject::tr("Update is ready, restart to install?"));
                        if (q == QMessageBox::StandardButton::Yes) {
                            this->exit_reason = 1;
                            on_menu_exit_triggered();
                        }
                    } else {
                        MessageBoxWarning(QObject::tr("Update"), response2.error().c_str());
                    }
                });
            });
        } else if (btn2 == box.clickedButton()) {
            QDesktopServices::openUrl(QUrl(response.release_url().c_str()));
        }
    });
#endif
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

    // give external cores a moment to come up
    QTimer::singleShot(st->needSwitch ? 1500 : 0, this, [=] {
        if (st->cancelled) {
            (*finish)(tr("cancelled by user"));
            return;
        }
        (*runPhase)(st->doDownload);
    });
}
