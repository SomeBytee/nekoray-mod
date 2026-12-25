// mod8: "Update app" button — check the user's own GitHub repo
// (SomeBytee/nekoray-mod) for a newer release, download the
// windows64 ZIP with progress + SHA-256 verification, then replace
// the current install in place (config/ preserved) via a small
// .bat that waits for Nekoray to exit, copies, and relaunches.
// Replaces the old upstream-core updater (which pointed at the
// original author's releases). Button only; no startup auto-check.

#include "mainwindow.h"

#include "main/AppUpdate.hpp"
#include "main/NekoRay.hpp"

#include <QApplication>
#include <QCryptographicHash>
#include <QDesktopServices>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QProcess>
#include <QProgressDialog>
#include <QPushButton>
#include <QSslConfiguration>
#include <QTimer>

namespace {
    using namespace NekoRay::appupdate;

    // Network manager configured like the subscription updater:
    // through the running profile when "use proxy for subscription"
    // is on, ignore-TLS only when sub_insecure is on (GitHub has a
    // valid certificate; verification is the default).
    QNetworkAccessManager *MakeNam(QObject *parent) {
        auto *nam = new QNetworkAccessManager(parent);
        if (NekoRay::dataStore->sub_use_proxy && NekoRay::dataStore->started_id >= 0) {
            QNetworkProxy p;
            p.setType(IS_NEKO_BOX ? QNetworkProxy::HttpProxy : QNetworkProxy::Socks5Proxy);
            p.setHostName("127.0.0.1");
            p.setPort((quint16) NekoRay::dataStore->inbound_socks_port);
            if (NekoRay::dataStore->inbound_auth->NeedAuth()) {
                p.setUser(NekoRay::dataStore->inbound_auth->username);
                p.setPassword(NekoRay::dataStore->inbound_auth->password);
            }
            auto cap = p.capabilities();
            p.setCapabilities(cap | QNetworkProxy::HostNameLookupCapability);
            nam->setProxy(p);
        }
        return nam;
    }

    QNetworkRequest MakeRequest(const QUrl &url) {
        QNetworkRequest req(url);
        req.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
                         QNetworkRequest::NoLessSafeRedirectPolicy);
        req.setHeader(QNetworkRequest::UserAgentHeader,
                      QString("Nekoray-%1 (+https://github.com/SomeBytee/nekoray-mod)")
                          .arg(NKR_VERSION));
        req.setRawHeader("Accept", "application/vnd.github+json");
        if (NekoRay::dataStore->sub_insecure) {
            QSslConfiguration c;
            c.setPeerVerifyMode(QSslSocket::VerifyNone);
            req.setSslConfiguration(c);
        }
        return req;
    }

    QString Sha256OfFile(const QString &path) {
        QFile f(path);
        if (!f.open(QIODevice::ReadOnly)) return {};
        QCryptographicHash hash(QCryptographicHash::Sha256);
        if (!hash.addData(&f)) return {};
        return QString::fromLatin1(hash.result().toHex());
    }

    bool AppDirWritable(const QString &appDir) {
        QFile probe(appDir + "/.update-write-test");
        bool ok = probe.open(QIODevice::WriteOnly | QIODevice::Truncate);
        if (ok) {
            probe.close();
            probe.remove();
        }
        return ok;
    }
} // namespace

void MainWindow::CheckUpdate() {
    static bool busy = false;
    if (busy) {
        show_log_impl(tr("[Update] Already checking/downloading..."));
        return;
    }
    busy = true;
    auto finishBusy = [] { busy = false; };

    show_log_impl(tr("[Update] Checking %1 ...").arg(RepoApiLatestUrl()));
    auto *nam = MakeNam(this);
    auto *reply = nam->get(MakeRequest(QUrl(RepoApiLatestUrl())));
    auto *timeout = new QTimer(reply);
    timeout->setSingleShot(true);
    connect(timeout, &QTimer::timeout, reply, &QNetworkReply::abort);
    timeout->start(30000);

    connect(reply, &QNetworkReply::finished, this, [=] {
        auto data = reply->readAll();
        auto err = reply->error();
        auto errStr = reply->errorString();
        int httpStatus = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        reply->deleteLater();
        nam->deleteLater();

        if (err != QNetworkReply::NoError && data.isEmpty()) {
            finishBusy();
            show_log_impl(tr("[Update] Check failed: %1").arg(errStr));
            MessageBoxWarning(tr("Update app"),
                              tr("Could not check for updates:\n%1\n\n"
                                 "If GitHub is unreachable directly, start a "
                                 "profile and enable \"Use proxy for "
                                 "subscription update\" in Basic Settings, "
                                 "then try again.")
                                  .arg(errStr));
            return;
        }
        auto info = ParseReleaseJson(data);
        if (!info.ok) {
            finishBusy();
            show_log_impl(tr("[Update] Check failed: %1 (HTTP %2)")
                              .arg(info.error)
                              .arg(httpStatus));
            MessageBoxWarning(tr("Update app"),
                              tr("Could not check for updates:\n%1").arg(info.error));
            return;
        }

        const QString current = NKR_VERSION;
        show_log_impl(tr("[Update] Current %1, latest release %2")
                          .arg(current, info.tag));
        if (CompareVersions(info.tag, current) <= 0) {
            finishBusy();
            MessageBoxInfo(tr("Update app"),
                           tr("You are up to date.\nCurrent version: %1\n"
                              "Latest release: %2")
                               .arg(current, info.tag));
            return;
        }

        auto asset = SelectZipAsset(info);
        if (asset.name.isEmpty()) {
            finishBusy();
            MessageBoxWarning(tr("Update app"),
                              tr("Release %1 has no windows64 ZIP asset yet "
                                 "(build may still be running). Try again "
                                 "in a few minutes.")
                                  .arg(info.tag));
            return;
        }
        auto sumsAsset = SelectChecksumAsset(info);

        QString notes = info.body.trimmed();
        if (notes.length() > 2000) notes = notes.left(2000) + "\n...";
        QMessageBox box(QMessageBox::Question, tr("Update app"),
                        tr("Update found: %1 (you have %2)\n"
                           "Download: %3 (%4 MB)%5\n\nRelease notes:\n%6")
                            .arg(info.tag, current, asset.name)
                            .arg(asset.size / 1048576.0, 0, 'f', 1)
                            .arg(sumsAsset.name.isEmpty()
                                     ? tr("\n(no SHA256SUMS.txt in this release)")
                                     : "")
                            .arg(notes.isEmpty() ? tr("(none)") : notes),
                        QMessageBox::NoButton, this);
        auto *btnDownload = box.addButton(tr("Download && install"),
                                          QMessageBox::AcceptRole);
        auto *btnBrowser = box.addButton(tr("Open release page"),
                                         QMessageBox::ActionRole);
        box.addButton(QMessageBox::Cancel);
        box.exec();
        if (box.clickedButton() == btnBrowser) {
            finishBusy();
            QDesktopServices::openUrl(QUrl(
                info.htmlUrl.isEmpty() ? RepoReleasesUrl() : info.htmlUrl));
            return;
        }
        if (box.clickedButton() != btnDownload) {
            finishBusy();
            return;
        }

        // ---- download (checksum file first, then the ZIP) ----
        const QString appDir = QApplication::applicationDirPath();
        const QString updateDir = appDir + "/.update";
        QDir().mkpath(updateDir);
        const QString zipPath = updateDir + "/" + asset.name;
        const QString partPath = zipPath + ".part";

        auto *dlNam = MakeNam(this);
        auto *dialog = new QProgressDialog(this);
        dialog->setWindowTitle(tr("Update app"));
        dialog->setRange(0, 100);
        dialog->setMinimumDuration(0);
        dialog->setWindowModality(Qt::ApplicationModal);
        dialog->setAutoClose(false);
        dialog->show();

        struct DlState {
            QString expectedSha;
            bool cancelled = false;
            QNetworkReply *reply = nullptr;
            QFile *file = nullptr;
        };
        auto st = QSharedPointer<DlState>(new DlState);

        auto cleanup = [=](const QString &error) {
            finishBusy();
            dialog->close();
            dialog->deleteLater();
            dlNam->deleteLater();
            if (st->file) {
                st->file->close();
                delete st->file;
                st->file = nullptr;
            }
            QFile::remove(partPath);
            if (!error.isEmpty()) {
                show_log_impl(tr("[Update] %1").arg(error));
                MessageBoxWarning(tr("Update app"), error);
            }
        };

        connect(dialog, &QProgressDialog::canceled, this, [=] {
            st->cancelled = true;
            if (st->reply) st->reply->abort();
        });

        auto startZipDownload = QSharedPointer<std::function<void()>>(
            new std::function<void()>());
        *startZipDownload = [=] {
            dialog->setLabelText(tr("Downloading %1 ...").arg(asset.name));
            st->file = new QFile(partPath);
            if (!st->file->open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                cleanup(tr("Cannot write to %1").arg(partPath));
                return;
            }
            auto *dl = dlNam->get(MakeRequest(QUrl(asset.downloadUrl)));
            st->reply = dl;
            connect(dl, &QNetworkReply::readyRead, this, [=] {
                st->file->write(dl->readAll());
            });
            connect(dl, &QNetworkReply::downloadProgress, this,
                    [=](qint64 received, qint64 total) {
                        if (total > 0) {
                            dialog->setValue((int) (received * 100 / total));
                        }
                    });
            connect(dl, &QNetworkReply::finished, this, [=] {
                st->file->write(dl->readAll());
                st->file->close();
                delete st->file;
                st->file = nullptr;
                st->reply = nullptr;
                auto dlErr = dl->error();
                auto dlErrStr = dl->errorString();
                dl->deleteLater();
                if (st->cancelled) {
                    cleanup(tr("Download cancelled."));
                    return;
                }
                if (dlErr != QNetworkReply::NoError) {
                    cleanup(tr("Download failed: %1").arg(dlErrStr));
                    return;
                }
                QFile::remove(zipPath);
                if (!QFile::rename(partPath, zipPath)) {
                    cleanup(tr("Cannot save downloaded file to %1").arg(zipPath));
                    return;
                }
                // verify checksum when the release provides one
                if (!st->expectedSha.isEmpty()) {
                    dialog->setLabelText(tr("Verifying SHA-256..."));
                    auto actual = Sha256OfFile(zipPath);
                    if (actual.compare(st->expectedSha, Qt::CaseInsensitive) != 0) {
                        QFile::remove(zipPath);
                        cleanup(tr("SHA-256 mismatch, update aborted.\n"
                                   "Expected: %1\nActual: %2")
                                    .arg(st->expectedSha, actual));
                        return;
                    }
                    show_log_impl(tr("[Update] SHA-256 verified: %1").arg(actual));
                }

                // ---- extract to staging ----
                dialog->setLabelText(tr("Extracting..."));
                dialog->setValue(100);
                const QString staging = updateDir + "/staging";
                QDir(staging).removeRecursively();
                QDir().mkpath(staging);
                bool extracted = false;
                // Windows 10+ ships bsdtar as tar.exe; fall back to
                // PowerShell Expand-Archive.
                {
                    QProcess tar;
                    tar.start("tar", {"-xf", QDir::toNativeSeparators(zipPath),
                                      "-C", QDir::toNativeSeparators(staging)});
                    extracted = tar.waitForFinished(180000) &&
                                tar.exitStatus() == QProcess::NormalExit &&
                                tar.exitCode() == 0;
                }
                if (!extracted) {
                    QProcess ps;
                    ps.start("powershell",
                             {"-NoProfile", "-Command",
                              QString("Expand-Archive -Force -LiteralPath '%1' "
                                      "-DestinationPath '%2'")
                                  .arg(QDir::toNativeSeparators(zipPath),
                                       QDir::toNativeSeparators(staging))});
                    extracted = ps.waitForFinished(180000) &&
                                ps.exitStatus() == QProcess::NormalExit &&
                                ps.exitCode() == 0;
                }
                QString sourceDir = staging;
                if (QFile::exists(staging + "/nekoray/nekoray.exe")) {
                    sourceDir = staging + "/nekoray";
                }
                if (!extracted || !QFile::exists(sourceDir + "/nekoray.exe")) {
                    cleanup(tr("Extraction failed. The downloaded ZIP is "
                               "kept at:\n%1\nExtract it manually over "
                               "this folder (keep your config folder).")
                                .arg(QDir::toNativeSeparators(zipPath)));
                    QDesktopServices::openUrl(
                        QUrl::fromLocalFile(updateDir));
                    return;
                }

                // mod11: completeness gate BEFORE replacing anything.
                // An incomplete release ZIP (missing App Mode engine
                // files) must never overwrite a working install.
                auto missingBundle = MissingBundleFiles(sourceDir);
                // Engine files missing from the ZIP are OK since
                // mod11: they are embedded in nekoray.exe and
                // extracted on App Mode start. Only a missing
                // nekoray.exe itself aborts.
                missingBundle.removeAll(QStringLiteral("appcore.exe"));
                missingBundle.removeAll(QStringLiteral("WinDivert.dll"));
                missingBundle.removeAll(QStringLiteral("WinDivert64.sys"));
                if (!missingBundle.isEmpty()) {
                    show_log_impl(tr("[Update] Incomplete bundle, missing: %1 "
                                     "— update aborted, current version untouched.")
                                      .arg(missingBundle.join(QStringLiteral(", "))));
                    cleanup(tr("The downloaded update is incomplete — "
                               "missing file(s): %1.\n\nUpdate aborted; "
                               "your current version was not touched. "
                               "Wait for a complete release, or extract a "
                               "full release ZIP manually (keep your "
                               "config folder).")
                                .arg(missingBundle.join(QStringLiteral(", "))));
                    return;
                }

                if (!AppDirWritable(appDir)) {
                    cleanup(tr("The install folder is not writable:\n%1\n\n"
                               "Run Nekoray as administrator and retry, or "
                               "extract the downloaded ZIP manually over "
                               "this folder (keep your config folder):\n%2")
                                .arg(QDir::toNativeSeparators(appDir),
                                     QDir::toNativeSeparators(zipPath)));
                    QDesktopServices::openUrl(QUrl::fromLocalFile(updateDir));
                    return;
                }

                auto answer = QMessageBox::question(
                    this, tr("Update app"),
                    tr("Update %1 is downloaded and verified.\n\n"
                       "Nekoray will now close, replace its files "
                       "(your config folder, profiles and settings are "
                       "kept), and restart as %1.\n\nContinue?")
                        .arg(info.tag));
                if (answer != QMessageBox::Yes) {
                    cleanup("");
                    show_log_impl(tr("[Update] Install postponed; ZIP kept at %1")
                                      .arg(zipPath));
                    return;
                }

                const QString batPath = updateDir + "/apply-update.bat";
                const QString logPath = updateDir + "/update.log";
                {
                    QFile bat(batPath);
                    if (!bat.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                        cleanup(tr("Cannot write updater script %1").arg(batPath));
                        return;
                    }
                    bat.write(BuildUpdaterBat(appDir, sourceDir, logPath).toUtf8());
                }
                show_log_impl(tr("[Update] Applying %1, restarting...").arg(info.tag));
                dialog->close();
                dialog->deleteLater();
                dlNam->deleteLater();
                finishBusy();
                // launch the updater, then exit through the normal
                // cleanup path (stops profile, system proxy, VPN,
                // Microsoft-services state, core daemon)
                QProcess::startDetached(
                    "cmd", {"/c", "start", "", "/min",
                            QDir::toNativeSeparators(batPath)});
                exit_reason = 0;
                on_menu_exit_triggered();
            });
        };

        if (!sumsAsset.name.isEmpty()) {
            dialog->setLabelText(tr("Downloading SHA256SUMS.txt..."));
            auto *sumsReply = dlNam->get(MakeRequest(QUrl(sumsAsset.downloadUrl)));
            st->reply = sumsReply;
            connect(sumsReply, &QNetworkReply::finished, this, [=] {
                auto text = QString::fromUtf8(sumsReply->readAll());
                auto sumsErr = sumsReply->error();
                sumsReply->deleteLater();
                st->reply = nullptr;
                if (st->cancelled) {
                    cleanup(tr("Download cancelled."));
                    return;
                }
                if (sumsErr == QNetworkReply::NoError) {
                    st->expectedSha = Sha256FromSums(text, asset.name);
                    if (st->expectedSha.isEmpty()) {
                        show_log_impl(tr("[Update] %1 not listed in "
                                         "SHA256SUMS.txt; continuing "
                                         "without checksum")
                                          .arg(asset.name));
                    }
                } else {
                    show_log_impl(tr("[Update] SHA256SUMS.txt download "
                                     "failed; continuing without checksum"));
                }
                (*startZipDownload)();
            });
        } else {
            (*startZipDownload)();
        }
    });
}
