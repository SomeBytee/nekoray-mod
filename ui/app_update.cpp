// mod8: "Update app" button — check the user's own GitHub repo
// (SomeBytee/nekoray-mod) for a newer release, download the
// windows64 ZIP with progress + SHA-256 verification, then replace
// the current install in place (config/ preserved) via a small
// .bat that waits for Nekoray to exit, copies, and relaunches.
// Replaces the old upstream-core updater (which pointed at the
// original author's releases). Button only; no startup auto-check.

#include "mainwindow.h"
#include "./ui_mainwindow.h"

#include "main/AppUpdate.hpp"
#include "main/NekoRay.hpp"

#include <QApplication>
#include <QCryptographicHash>
#include <QDesktopServices>
#include <QDialog>
#include <QDialogButtonBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QVBoxLayout>
#include <QDateTime>
#include <QGraphicsDropShadowEffect>
#include <QGroupBox>
#include <QRadioButton>
#include <QRandomGenerator>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPointer>
#include <QSettings>
#include <QProcess>
#include <QProgressDialog>
#include <QPushButton>
#include <QSslConfiguration>
#include <QTimer>

#include <atomic>

namespace {
    using namespace NekoRay::appupdate;

    // mod30: network manager for a chosen route. Direct sets
    // QNetworkProxy::NoProxy explicitly on the manager, so the
    // check, every redirect, SHA256SUMS and the ZIP all bypass
    // any proxy. ThroughProxy uses the connected profile's
    // local inbound even when "Use proxy for subscription
    // update" is off (the user just chose it). The silent
    // background glow check passes background=true and keeps
    // the old behaviour (proxy only if sub_use_proxy is on).
    QNetworkAccessManager *MakeNam(QObject *parent, UpdateRoute route,
                                   bool background = false) {
        auto *nam = new QNetworkAccessManager(parent);
        UpdateProxyConfig c;
        c.route = route;
        c.profileStarted = NekoRay::dataStore->started_id >= 0;
        c.useProxySetting = NekoRay::dataStore->sub_use_proxy;
        c.requireUseProxySetting = background;
        c.httpProxy = IS_NEKO_BOX;
        c.port = (quint16) NekoRay::dataStore->inbound_socks_port;
        if (NekoRay::dataStore->inbound_auth->NeedAuth()) {
            c.user = NekoRay::dataStore->inbound_auth->username;
            c.password = NekoRay::dataStore->inbound_auth->password;
        }
        nam->setProxy(ResolveUpdateProxy(c));
        return nam;
    }

    QString UpdateRouteLabel(UpdateRoute route) {
        return route == UpdateRoute::Direct
                   ? QObject::tr("Direct (no proxy)")
                   : QObject::tr("Through Nekoray proxy");
    }

    // mod31: route + channel live side by side here.
    QString UpdateIniPath() {
        return QApplication::applicationDirPath() + "/config/update.ini";
    }
    QString UpdateChannelLabel(UpdateChannel channel) {
        return channel == UpdateChannel::Prerelease
                   ? QObject::tr("Latest pre-release")
                   : QObject::tr("Latest stable");
    }

    // mod30: ask before any check/download. Remembers the last
    // choice in config/update.ini; default Through Nekoray
    // proxy. Cancel returns false and nothing happens.
    // mod31: when channelOut is given (Update app only), the
    // dialog also asks the update channel (Latest stable /
    // Latest pre-release, remembered the same way, default
    // stable). Downgrade version passes nullptr and keeps the
    // exact mod30 dialog; its list still shows every release.
    bool AskUpdateRoute(QWidget *parent, const QString &title,
                        UpdateRoute *out,
                        UpdateChannel *channelOut = nullptr) {
        QSettings settings(UpdateIniPath(), QSettings::IniFormat);
        if (channelOut != nullptr) {
            const UpdateRoute rememberedRoute = ParseUpdateRoute(
                settings.value("route", "proxy").toString());
            const UpdateChannel rememberedChannel =
                LoadUpdateChannel(UpdateIniPath());
            const bool profileStarted = NekoRay::dataStore->started_id >= 0;
            QDialog dialog(parent);
            dialog.setWindowTitle(title);
            auto *layout = new QVBoxLayout(&dialog);
            auto *intro = new QLabel(
                QObject::tr("How should Nekoray connect to GitHub for "
                            "this check and download, and which "
                            "releases should it look for?"),
                &dialog);
            intro->setWordWrap(true);
            layout->addWidget(intro);
            auto *routeBox = new QGroupBox(QObject::tr("Connection"), &dialog);
            auto *routeLayout = new QVBoxLayout(routeBox);
            auto *radioProxy = new QRadioButton(
                QObject::tr("Through Nekoray proxy (the profile "
                            "connected inside Nekoray)"),
                routeBox);
            auto *radioDirect = new QRadioButton(
                QObject::tr("Direct (no proxy) — your own internet "
                            "connection"),
                routeBox);
            routeLayout->addWidget(radioProxy);
            routeLayout->addWidget(radioDirect);
            if (!profileStarted) {
                auto *note = new QLabel(
                    QObject::tr("No profile is connected right now, so "
                                "Through Nekoray proxy is unavailable "
                                "— start a profile first, or use Direct."),
                    routeBox);
                note->setWordWrap(true);
                routeLayout->addWidget(note);
            }
            layout->addWidget(routeBox);
            auto *channelBox =
                new QGroupBox(QObject::tr("Update channel"), &dialog);
            auto *channelLayout = new QVBoxLayout(channelBox);
            auto *radioStable = new QRadioButton(
                QObject::tr("Latest stable (full releases only)"),
                channelBox);
            auto *radioPrerelease = new QRadioButton(
                QObject::tr("Latest pre-release (newest release, "
                            "including pre-releases / testing builds)"),
                channelBox);
            channelLayout->addWidget(radioStable);
            channelLayout->addWidget(radioPrerelease);
            layout->addWidget(channelBox);
            auto *buttons = new QDialogButtonBox(
                QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
            buttons->button(QDialogButtonBox::Ok)
                ->setText(QObject::tr("Check for updates"));
            layout->addWidget(buttons);
            QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog,
                             &QDialog::accept);
            QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog,
                             &QDialog::reject);
            radioProxy->setEnabled(profileStarted);
            (profileStarted && rememberedRoute == UpdateRoute::ThroughProxy
                 ? radioProxy
                 : radioDirect)
                ->setChecked(true);
            (rememberedChannel == UpdateChannel::Prerelease
                 ? radioPrerelease
                 : radioStable)
                ->setChecked(true);
            dialog.resize(460, dialog.sizeHint().height());
            if (dialog.exec() != QDialog::Accepted) return false;
            *out = radioDirect->isChecked() ? UpdateRoute::Direct
                                            : UpdateRoute::ThroughProxy;
            *channelOut = radioPrerelease->isChecked()
                              ? UpdateChannel::Prerelease
                              : UpdateChannel::Stable;
            settings.setValue("route", UpdateRouteName(*out));
            settings.setValue("channel", UpdateChannelName(*channelOut));
            settings.sync();
            return true;
        }
        const UpdateRoute remembered =
            ParseUpdateRoute(settings.value("route", "proxy").toString());
        const bool profileStarted = NekoRay::dataStore->started_id >= 0;
        QMessageBox box(QMessageBox::Question, title,
                        QObject::tr("How should Nekoray connect to GitHub "
                                    "for this check and download?\n\n"
                                    "Through Nekoray proxy: use the profile "
                                    "connected inside Nekoray.\n"
                                    "Direct (no proxy): your own internet "
                                    "connection, no proxy at all.%1")
                            .arg(profileStarted
                                     ? QString()
                                     : QObject::tr("\n\nNo profile is connected "
                                                   "right now, so Through "
                                                   "Nekoray proxy is "
                                                   "unavailable — start a "
                                                   "profile first, or use "
                                                   "Direct.")),
                        QMessageBox::NoButton, parent);
        auto *btnProxy = box.addButton(QObject::tr("Through Nekoray proxy"),
                                       QMessageBox::AcceptRole);
        auto *btnDirect = box.addButton(QObject::tr("Direct (no proxy)"),
                                        QMessageBox::AcceptRole);
        box.addButton(QMessageBox::Cancel);
        btnProxy->setEnabled(profileStarted);
        box.setDefaultButton(profileStarted &&
                                     remembered == UpdateRoute::ThroughProxy
                                 ? btnProxy
                                 : btnDirect);
        box.exec();
        if (box.clickedButton() == btnProxy) *out = UpdateRoute::ThroughProxy;
        else if (box.clickedButton() == btnDirect) *out = UpdateRoute::Direct;
        else return false;
        settings.setValue("route", UpdateRouteName(*out));
        settings.sync();
        return true;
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

    // mod15: one update flow at a time, whether it came from the
    // GitHub download or "Install update from ZIP...".
    bool updateBusy = false;

    // Extract a ZIP into a fresh staging dir. Worker-thread safe
    // (QProcess created/started/waited on the calling thread);
    // extraction of a ~50 MB bundle used to freeze the GUI.
    // Windows 10+ ships bsdtar as tar.exe; fall back to
    // PowerShell Expand-Archive.
    bool ExtractZipToStaging(const QString &zipPath, const QString &staging) {
        QDir(staging).removeRecursively();
        QDir().mkpath(staging);
        {
            QProcess tar;
            tar.start("tar", {"-xf", QDir::toNativeSeparators(zipPath),
                              "-C", QDir::toNativeSeparators(staging)});
            if (tar.waitForFinished(180000) &&
                tar.exitStatus() == QProcess::NormalExit && tar.exitCode() == 0)
                return true;
        }
        QProcess ps;
        ps.start("powershell",
                 {"-NoProfile", "-Command",
                  QString("Expand-Archive -Force -LiteralPath '%1' "
                          "-DestinationPath '%2'")
                      .arg(QDir::toNativeSeparators(zipPath),
                           QDir::toNativeSeparators(staging))});
        return ps.waitForFinished(180000) &&
               ps.exitStatus() == QProcess::NormalExit && ps.exitCode() == 0;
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

// ---- mod27: background check + gentle glow -------------------
// Silent: no dialog, no log spam on failure (one quiet log line
// only when an update is found). Uses the same proxy/TLS
// settings as the manual check (MakeNam/MakeRequest). The label
// space above the button is always reserved (fixTopBarButtonSizes)
// so showing it never shifts/clips the top row.
void MainWindow::setUpdateAvailableGlow(bool available,
                                        const QString &latestTag) {
    if (ui == nullptr || ui->toolButton_update == nullptr) return;
    auto *btn = ui->toolButton_update;
    auto *label = ui->label_update_available;
    if (!available) {
        updateGlowActive = false;
        if (updateGlowTimer != nullptr) updateGlowTimer->stop();
        btn->setGraphicsEffect(nullptr);
        btn->setStyleSheet(QString());
        btn->setToolTip(
            tr("Check for a new Nekoray version on GitHub and update"));
        if (label != nullptr) {
            label->setText(QString());
            label->setStyleSheet(QString());
        }
        return;
    }
    if (label != nullptr) label->setText(tr("Update available!"));
    btn->setToolTip(latestTag.isEmpty()
                        ? tr("Update available! Click to download and install")
                        : tr("Update available: %1 (you have %2). "
                             "Click to download and install")
                              .arg(latestTag, QString(NKR_VERSION)));
    if (updateGlowActive) return; // already glowing
    updateGlowActive = true;
    // Random order of the curated soft palette, reshuffled each
    // time the glow (re)starts; smooth 2.6 s fades, no flashing.
    updateGlowOrder.clear();
    for (int i = 0; i < UpdateGlowPalette().size(); i++)
        updateGlowOrder += i;
    for (int i = updateGlowOrder.size() - 1; i > 0; i--) {
        const int j = int(QRandomGenerator::global()->bounded(i + 1));
        qSwap(updateGlowOrder[i], updateGlowOrder[j]);
    }
    updateGlowStartMs = QDateTime::currentMSecsSinceEpoch();
    auto *shadow = new QGraphicsDropShadowEffect(btn);
    shadow->setOffset(0, 0);
    shadow->setBlurRadius(18);
    btn->setGraphicsEffect(shadow);
    if (updateGlowTimer == nullptr) {
        updateGlowTimer = new QTimer(this);
        updateGlowTimer->setInterval(50);
        connect(updateGlowTimer, &QTimer::timeout, this, [this] {
            if (!updateGlowActive || ui == nullptr) return;
            const qint64 elapsed =
                QDateTime::currentMSecsSinceEpoch() - updateGlowStartMs;
            const auto c = UpdateGlowColorAt(elapsed, updateGlowOrder);
            auto *btn = ui->toolButton_update;
            if (auto *fx = qobject_cast<QGraphicsDropShadowEffect *>(
                    btn->graphicsEffect())) {
                fx->setColor(QColor(c.r, c.g, c.b, 170));
            }
            // Soft tint + coloured border; text stays theme colour.
            btn->setStyleSheet(
                QStringLiteral(
                    "QToolButton { border: 2px solid %1; "
                    "border-radius: 8px; background-color: %2; }")
                    .arg(GlowCss(c, 0.85), GlowCss(c, 0.16)));
            if (ui->label_update_available != nullptr) {
                ui->label_update_available->setStyleSheet(
                    QStringLiteral("color: %1;").arg(GlowCss(c, 1.0)));
            }
        });
    }
    updateGlowTimer->start();
}

void MainWindow::backgroundUpdateCheckOnce() {
    if (updateBusy) return; // manual flow in progress
    // mod41: glow ONLY for a Latest stable release higher than
    // installed. Background check always releases/latest,
    // whatever channel the manual dialog remembers.
    const UpdateChannel channel = UpdateChannel::Stable;
    auto *nam = MakeNam(this, UpdateRoute::ThroughProxy, true);
    auto *reply = nam->get(MakeRequest(QUrl(UpdateChannelUrl(channel))));
    auto *timeout = new QTimer(reply);
    timeout->setSingleShot(true);
    connect(timeout, &QTimer::timeout, reply, &QNetworkReply::abort);
    timeout->start(30000);
    connect(reply, &QNetworkReply::finished, this, [this, reply, nam, channel] {
        const auto data = reply->readAll();
        const auto err = reply->error();
        reply->deleteLater();
        nam->deleteLater();
        if (err != QNetworkReply::NoError && data.isEmpty())
            return; // silent: offline/rate-limited, try in 6 h
        const auto info = ParseChannelResponse(data, channel);
        if (!info.ok) return; // silent
        if (IsUpdateAvailableForChannel(info, channel, NKR_VERSION)) {
            if (!updateGlowActive)
                show_log_impl(tr("[Update] Update available: %1 "
                                 "(you have %2) — click Update app")
                                  .arg(info.tag, QString(NKR_VERSION)));
            setUpdateAvailableGlow(true, info.tag);
        } else {
            setUpdateAvailableGlow(false);
        }
    });
}

void MainWindow::startBackgroundUpdateCheck() {
    // Test/screenshot hook: force the glow without network.
    if (qEnvironmentVariableIsSet("NKR_FORCE_UPDATE_GLOW")) {
        setUpdateAvailableGlow(true, QStringLiteral("2.28-mod99"));
        return;
    }
    if (qEnvironmentVariableIsSet("NKR_DISABLE_UPDATE_CHECK")) return;
    QTimer::singleShot(UpdateCheckStartupDelayMs, this,
                       [this] { backgroundUpdateCheckOnce(); });
    if (updateCheckTimer == nullptr) {
        updateCheckTimer = new QTimer(this);
        updateCheckTimer->setInterval(UpdateCheckIntervalMs);
        connect(updateCheckTimer, &QTimer::timeout, this,
                [this] { backgroundUpdateCheckOnce(); });
    }
    updateCheckTimer->start();
}

void MainWindow::CheckUpdate() {
    if (updateBusy) {
        show_log_impl(tr("[Update] Already checking/downloading..."));
        return;
    }
    UpdateRoute route;
    UpdateChannel channel;
    if (!AskUpdateRoute(this, tr("Update app"), &route, &channel)) return;
    updateBusy = true;
    auto finishBusy = [] { updateBusy = false; };

    show_log_impl(tr("[Update] Checking %1 (%2, channel: %3) ...")
                      .arg(UpdateChannelUrl(channel), UpdateRouteLabel(route),
                           UpdateChannelLabel(channel)));
    auto *nam = MakeNam(this, route);
    auto *reply = nam->get(MakeRequest(QUrl(UpdateChannelUrl(channel))));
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
                                 "Try again and pick the other connection "
                                 "option (Through Nekoray proxy / Direct).")
                                  .arg(errStr));
            return;
        }
        auto info = ParseChannelResponse(data, channel);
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
        show_log_impl(tr("[Update] Current %1, %2: %3")
                          .arg(current, UpdateChannelLabel(channel), info.tag));
        // mod31 gate: stable never offers a pre-release, neither
        // channel offers a downgrade or a known BUG version.
        if (!IsUpdateAvailableForChannel(info, channel, current)) {
            setUpdateAvailableGlow(false);
            finishBusy();
            MessageBoxInfo(tr("Update app"),
                           tr("You are up to date.\nCurrent version: %1\n"
                              "%2: %3")
                               .arg(current, UpdateChannelLabel(channel),
                                    info.tag));
            return;
        }

        setUpdateAvailableGlow(true, info.tag);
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
                        tr("Update found: %1%7 (you have %2)\n"
                           "Channel: %8\n"
                           "Download: %3 (%4 MB)%5\n\nRelease notes:\n%6")
                            .arg(info.tag, current, asset.name)
                            .arg(asset.size / 1048576.0, 0, 'f', 1)
                            .arg(sumsAsset.name.isEmpty()
                                     ? tr("\n(no SHA256SUMS.txt in this release)")
                                     : "")
                            .arg(notes.isEmpty() ? tr("(none)") : notes)
                            .arg(info.prerelease ? tr(" (pre-release)") : "")
                            .arg(UpdateChannelLabel(channel)),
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

        downloadAndInstallRelease(info, tr("Update app"), route);
    });
}

// mod20: shared download+install for a chosen GitHub release
// (Update app's latest, or any version picked in Downgrade
// version). Caller has already confirmed and set updateBusy;
// this owns clearing it. Download dialog shows total MB /
// downloaded / remaining / speed / ETA, SHA-256 is verified
// against the release SHA256SUMS.txt when present, then the
// staged bundle replaces the install preserving config/ and
// proxifyre/ (robocopy without /PURGE) and relaunches.
void MainWindow::downloadAndInstallRelease(const ReleaseInfo &info,
                                           const QString &dialogTitle,
                                           UpdateRoute route) {
    auto finishBusy = [] { updateBusy = false; };
    auto asset = SelectZipAsset(info);
    if (asset.name.isEmpty()) {
        finishBusy();
        MessageBoxWarning(dialogTitle,
                          tr("Release %1 has no windows64 ZIP asset yet "
                             "(build may still be running). Try again "
                             "in a few minutes.")
                              .arg(info.tag));
        return;
    }
    auto sumsAsset = SelectChecksumAsset(info);
    // ---- download (checksum file first, then the ZIP) ----
    const QString appDir = QApplication::applicationDirPath();
    const QString updateDir = appDir + "/.update";
    QDir().mkpath(updateDir);
    const QString zipPath = updateDir + "/" + asset.name;
    const QString partPath = zipPath + ".part";
    // mod31: sweep old app-downloaded ZIPs / failed-download
    // .part leftovers from .update/ before downloading anew
    // (known staging pattern only; user files are never touched,
    // see CleanupOldDownloadedZips). A postponed ZIP is
    // superseded by this fresh download.
    const auto sweptZips = CleanupOldDownloadedZips(appDir);
    if (!sweptZips.isEmpty())
        show_log_impl(tr("[Update] Cleaned old downloaded ZIP(s): %1")
                          .arg(sweptZips.join(QStringLiteral(", "))));

    auto *dlNam = MakeNam(this, route);
    auto *dialog = new QProgressDialog(this);
    dialog->setWindowTitle(dialogTitle);
    dialog->setRange(0, 100);
    dialog->setMinimumDuration(0);
    dialog->setWindowModality(Qt::ApplicationModal);
    dialog->setAutoClose(false);
    dialog->show();

    struct DlState {
        QString expectedSha;
        std::atomic<bool> cancelled{false};
        QNetworkReply *reply = nullptr;
        QFile *file = nullptr;
        // mod15: smoothed speed + label throttling (~4x/sec)
        DownloadSpeedMeter meter;
        QElapsedTimer timer;
        qint64 lastLabelMs = -1000;
        bool rangeKnown = true;
        bool cacheRetried = false; // mod41
    };
    auto st = QSharedPointer<DlState>(new DlState);

    // mod31: deleteZip=true for failed/cancelled downloads (no
    // leftovers); false keeps the downloaded ZIP for manual
    // recovery (extraction failed, folder not writable,
    // install postponed), as those messages say.
    auto cleanup = [=](const QString &error, bool deleteZip = false) {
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
        if (deleteZip &&
            ShouldDeleteDownloadedZip(zipPath, appDir, true))
            QFile::remove(zipPath);
        if (!error.isEmpty()) {
            show_log_impl(tr("[Update] %1").arg(error));
            MessageBoxWarning(dialogTitle, error);
        }
    };

    connect(dialog, &QProgressDialog::canceled, this, [=] {
        st->cancelled.store(true);
        if (st->reply) st->reply->abort();
    });

    auto startZipDownload = QSharedPointer<std::function<void()>>(
        new std::function<void()>());
    // mod41: shared verify+extract+install for a ZIP already
    // at zipPath (fresh download or cache copy).
    auto verifyExtractInstall = QSharedPointer<std::function<void()>>(
        new std::function<void()>());
    *verifyExtractInstall = [=] {
            // mod15: SHA-256 verify + extraction on a worker
            // thread (both used to freeze the GUI for seconds);
            // validation/confirm/apply continue on the UI
            // thread with the shared staged-update machinery.
            const QString staging = updateDir + "/staging";
            QPointer<QProgressDialog> dialogPtr(dialog);
            runOnNewThread([=] {
                runOnUiThread([dialogPtr] {
                    if (dialogPtr) dialogPtr->setLabelText(tr("Verifying SHA-256..."));
                });
                const QString shaActual = Sha256OfFile(zipPath);
                const bool shaOk = st->expectedSha.isEmpty() ||
                    shaActual.compare(st->expectedSha, Qt::CaseInsensitive) == 0;
                bool extracted = false;
                if (shaOk && !st->cancelled.load()) {
                    runOnUiThread([dialogPtr] {
                        if (dialogPtr) {
                            dialogPtr->setRange(0, 0);
                            dialogPtr->setLabelText(tr("Extracting..."));
                        }
                    });
                    extracted = ExtractZipToStaging(zipPath, staging);
                }
                runOnUiThread([=] {
                    if (st->cancelled.load()) {
                        cleanup(tr("Download cancelled."), true);
                        return;
                    }
                    if (!shaOk) {
                        QFile::remove(zipPath);
                        const QString cachedPath = CachedZipPath(appDir, asset.name);
                        if (!cachedPath.isEmpty() && QFile::exists(cachedPath) &&
                            !st->cacheRetried) {
                            // mod41: cached copy is corrupt/stale;
                            // drop it and download fresh once.
                            st->cacheRetried = true;
                            QFile::remove(cachedPath);
                            QFile::remove(cachedPath + ".sha256");
                            show_log_impl(tr("[Update] Cached ZIP failed SHA-256; "
                                             "downloading fresh copy."));
                            (*startZipDownload)();
                            return;
                        }
                        cleanup(tr("SHA-256 mismatch, update aborted.\n"
                                   "Expected: %1\nActual: %2")
                                    .arg(st->expectedSha, shaActual));
                        return;
                    }
                    // mod41: keep every verified release ZIP in
                    // config/update-cache/ for downgrade without
                    // re-downloading (survives the update copy).
                    if (const QString cachedPath =
                            StoreZipInCache(appDir, zipPath, shaActual);
                        !cachedPath.isEmpty())
                        show_log_impl(tr("[Update] ZIP cached at %1").arg(cachedPath));
                    if (!shaActual.isEmpty())
                        show_log_impl(tr("[Update] SHA-256 verified: %1").arg(shaActual));
                    const QString sourceDir = FindStagedSourceDir(staging);
                    if (!extracted || sourceDir.isEmpty()) {
                        cleanup(tr("Extraction failed. The downloaded ZIP is "
                                   "kept at:\n%1\nExtract it manually over "
                                   "this folder (keep your config folder).")
                                    .arg(QDir::toNativeSeparators(zipPath)));
                        QDesktopServices::openUrl(QUrl::fromLocalFile(updateDir));
                        return;
                    }
                    // mod11 completeness gate BEFORE replacing
                    // anything (engine files may be absent from
                    // the ZIP: proxifyre/ folder or Download engine).
                    auto missingBundle = EssentialMissingBundleFiles(sourceDir);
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
                        this, dialogTitle,
                        tr("%1 is downloaded and verified.\n\n"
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
                    dialog->close();
                    dialog->deleteLater();
                    dlNam->deleteLater();
                    finishBusy();
                    QString applyError;
                    // mod31: zipPath is app-downloaded staging;
                    // the apply bat deletes it (and old staging
                    // ZIPs) only after a successful install.
                    if (!applyStagedUpdate(sourceDir, info.tag, &applyError,
                                           zipPath))
                        MessageBoxWarning(dialogTitle, applyError);
                });
            });
    };
    *startZipDownload = [=] {
        // mod41: cached ZIP (config/update-cache/) installs
        // with no download; SHA-256 still verified against
        // SHA256SUMS.txt / the cache sidecar before use.
        if (!st->cacheRetried && IsZipCached(appDir, asset.name, asset.size)) {
            if (st->expectedSha.isEmpty())
                st->expectedSha = CachedZipSha256(appDir, asset.name);
            dialog->setRange(0, 0);
            dialog->setLabelText(tr("Using cached %1 (no download)...").arg(asset.name));
            QFile::remove(zipPath);
            if (QFile::copy(CachedZipPath(appDir, asset.name), zipPath)) {
                show_log_impl(tr("[Update] Using cached ZIP %1; no download needed.")
                                  .arg(CachedZipPath(appDir, asset.name)));
                (*verifyExtractInstall)();
                return;
            }
            show_log_impl(tr("[Update] Cached ZIP could not be copied; downloading."));
        }
        st->timer.start();
        dialog->setLabelText(tr("Downloading %1 ...\n%2")
                                 .arg(asset.name,
                                      FormatDownloadProgress(0, asset.size, 0)));
        st->file = new QFile(partPath);
        if (!st->file->open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            cleanup(tr("Cannot write to %1").arg(partPath), true);
            return;
        }
        auto *dl = dlNam->get(MakeRequest(QUrl(asset.downloadUrl)));
        st->reply = dl;
        connect(dl, &QNetworkReply::readyRead, this, [=] {
            st->file->write(dl->readAll());
        });
        connect(dl, &QNetworkReply::downloadProgress, this,
                [=](qint64 received, qint64 total) {
                    // mod15: total/downloaded/remaining MB,
                    // smoothed speed and ETA; label + bar
                    // updated at most ~4x/sec so the dialog
                    // stays smooth instead of repainting per
                    // network chunk.
                    const qint64 knownTotal = total > 0 ? total : asset.size;
                    st->meter.AddSample(received, st->timer.elapsed());
                    const bool last = knownTotal > 0 && received >= knownTotal;
                    if (!last && st->timer.elapsed() - st->lastLabelMs < 250) return;
                    st->lastLabelMs = st->timer.elapsed();
                    if (knownTotal > 0) {
                        if (!st->rangeKnown) {
                            dialog->setRange(0, 100);
                            st->rangeKnown = true;
                        }
                        dialog->setValue((int) qMin<qint64>(100, received * 100 / knownTotal));
                    } else if (st->rangeKnown) {
                        dialog->setRange(0, 0); // indeterminate
                        st->rangeKnown = false;
                    }
                    dialog->setLabelText(
                        tr("Downloading %1 ...\n%2")
                            .arg(asset.name,
                                 FormatDownloadProgress(received, knownTotal,
                                                        st->meter.SpeedBps())));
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
            if (st->cancelled.load()) {
                cleanup(tr("Download cancelled."), true);
                return;
            }
            if (dlErr != QNetworkReply::NoError) {
                cleanup(tr("Download failed: %1").arg(dlErrStr), true);
                return;
            }
            QFile::remove(zipPath);
            if (!QFile::rename(partPath, zipPath)) {
                cleanup(tr("Cannot save downloaded file to %1").arg(zipPath), true);
                return;
            }
            (*verifyExtractInstall)();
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
            if (st->cancelled.load()) {
                cleanup(tr("Download cancelled."), true);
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
}


// mod20: "Downgrade version" hyperlink under Update app. Lists
// every release in the repo (paginated), newest first, marking
// the current version, mod18 PERFECT BUILD and BUG mod10-16+23;
// the picked version (older or newer) downloads and installs
// through the same verified path as Update app.
// mod48: the picker also manages the mod41 update cache — it
// shows the total cache size, can delete the selected
// version's cached ZIP, and can clear the whole cache (both
// confirmed first, picker markers/size refreshed in place).
void MainWindow::DowngradeVersion() {
    if (updateBusy) {
        show_log_impl(tr("[Update] Already checking/downloading..."));
        return;
    }
    const QString title = tr("Downgrade version");
    UpdateRoute route;
    if (!AskUpdateRoute(this, title, &route)) return;
    updateBusy = true;
    show_log_impl(tr("[Update] Loading available versions (%1)...")
                      .arg(UpdateRouteLabel(route)));

    auto *nam = MakeNam(this, route);
    auto *dialog = new QProgressDialog(this);
    dialog->setWindowTitle(title);
    dialog->setLabelText(tr("Loading available versions from GitHub..."));
    dialog->setRange(0, 0);
    dialog->setMinimumDuration(0);
    dialog->setWindowModality(Qt::ApplicationModal);
    dialog->setAutoClose(false);
    dialog->show();

    struct ListState {
        QVector<ReleaseInfo> releases;
        QNetworkReply *reply = nullptr;
        bool cancelled = false;
        bool done = false;
    };
    auto st = QSharedPointer<ListState>(new ListState);

    auto cleanupFetch = [=] {
        dialog->close();
        dialog->deleteLater();
        nam->deleteLater();
    };
    connect(dialog, &QProgressDialog::canceled, this, [=] {
        st->cancelled = true;
        if (st->reply) st->reply->abort();
    });

    auto showPicker = QSharedPointer<std::function<void()>>(new std::function<void()>());
    *showPicker = [=] {
        cleanupFetch();
        if (st->releases.isEmpty()) {
            updateBusy = false;
            MessageBoxWarning(title, tr("No releases were found in the repository."));
            return;
        }
        const QString current = NKR_VERSION;
        const QString appDir = QApplication::applicationDirPath();
        QDialog picker(this);
        QDialog *pickerPtr = &picker; // for lambdas (picker is not copyable)
        picker.setWindowTitle(title);
        picker.resize(580, 480);
        auto *layout = new QVBoxLayout(&picker);
        auto *head = new QLabel(
            tr("You have %1. Pick any version below to download and "
               "install it instead (older or newer). Your config "
               "folder, profiles and settings are kept. "
               "💾 cached versions install with no download "
               "(kept in config/update-cache/).")
                .arg(current),
            &picker);
        head->setWordWrap(true);
        layout->addWidget(head);
        auto *list = new QListWidget(&picker);
        for (int i = 0; i < st->releases.size(); i++) {
            const auto &info = st->releases[i];
            const auto rowAsset = SelectZipAsset(info);
            auto *item = new QListWidgetItem(
                FormatReleaseRow(info, current,
                                 IsZipCached(appDir, rowAsset.name, rowAsset.size)),
                list);
            item->setData(Qt::UserRole, i);
            if (SelectZipAsset(info).name.isEmpty()) {
                item->setFlags(item->flags() & ~Qt::ItemIsEnabled & ~Qt::ItemIsSelectable);
            }
            if (IsCurrentVersion(info.tag, current) || IsPerfectBuild(info.tag)) {
                auto f = item->font();
                f.setBold(true);
                item->setFont(f);
            }
            if (IsBugVersion(info.tag)) {
                item->setForeground(QColor(0xc0, 0x39, 0x2b));
            }
        }
        layout->addWidget(list, 1);
        auto *detail = new QLabel(&picker);
        detail->setWordWrap(true);
        layout->addWidget(detail);
        // mod48: update-cache row — total size on the left,
        // delete-selected / clear-all on the right. Both ask
        // first and refresh the picker in place (see
        // refreshCacheUi below); the installed version and
        // config/ outside update-cache/ are never touched.
        auto *cacheRow = new QHBoxLayout();
        auto *cacheLabel = new QLabel(&picker);
        cacheLabel->setWordWrap(true);
        auto *btnDeleteCached =
            new QPushButton(tr("Delete cached version"), &picker);
        btnDeleteCached->setToolTip(
            tr("Delete the selected version's ZIP from "
               "config/update-cache/"));
        auto *btnClearCache = new QPushButton(tr("Clear cache"), &picker);
        btnClearCache->setToolTip(
            tr("Delete every cached ZIP in config/update-cache/"));
        cacheRow->addWidget(cacheLabel, 1);
        cacheRow->addWidget(btnDeleteCached);
        cacheRow->addWidget(btnClearCache);
        layout->addLayout(cacheRow);
        auto *buttons = new QDialogButtonBox(&picker);
        auto *btnInstall = buttons->addButton(tr("Download && install"),
                                              QDialogButtonBox::AcceptRole);
        auto *btnPage = buttons->addButton(tr("Open release page"),
                                           QDialogButtonBox::ActionRole);
        buttons->addButton(QDialogButtonBox::Cancel);
        layout->addWidget(buttons);
        auto selectedInfo = [=]() -> const ReleaseInfo * {
            auto *item = list->currentItem();
            if (item == nullptr) return nullptr;
            const int idx = item->data(Qt::UserRole).toInt();
            if (idx < 0 || idx >= st->releases.size()) return nullptr;
            return &st->releases[idx];
        };
        auto refreshDetail = [=] {
            const auto *info = selectedInfo();
            const auto selAsset =
                info != nullptr ? SelectZipAsset(*info) : ReleaseAsset();
            // mod48: same "cached" test as the 💾 row marker, so
            // Delete cached version is enabled exactly when the
            // selected row shows as cached.
            const bool selCached = info != nullptr &&
                                   IsZipCached(appDir, selAsset.name, selAsset.size);
            btnInstall->setEnabled(info != nullptr && !selAsset.name.isEmpty());
            btnPage->setEnabled(info != nullptr);
            btnDeleteCached->setEnabled(selCached);
            if (info == nullptr) {
                detail->setText(tr("Select a version."));
                return;
            }
            QString text;
            if (IsCurrentVersion(info->tag, current))
                text += tr("This is your current version.\n");
            if (IsPerfectBuild(info->tag))
                text += tr("Marked PERFECT BUILD.\n");
            if (selCached)
                text += tr("💾 Cached locally in "
                           "config/update-cache/ — installs with "
                           "no download.\n");
            if (IsBugVersion(info->tag))
                text += tr("BUG version: Split connection is broken in "
                           "mod10-mod15, mod16 is flagged by Windows "
                           "Defender, and mod23 Split fails to start "
                           "(could not allocate local ports). "
                           "Downloading it is not recommended.\n");
            QString notes = info->body.trimmed();
            if (notes.length() > 600) notes = notes.left(600) + "\n...";
            if (!notes.isEmpty()) text += notes;
            detail->setText(text.trimmed());
        };
        // mod48: re-read the cache from disk and refresh the
        // 💾 row markers, the total-size label, Clear cache's
        // enabled state and the detail/Delete-cached state.
        // Selection, order and row styling are left as they are.
        auto refreshCacheUi = [=] {
            for (int i = 0; i < list->count(); i++) {
                auto *item = list->item(i);
                const int idx = item->data(Qt::UserRole).toInt();
                if (idx < 0 || idx >= st->releases.size()) continue;
                const auto &info = st->releases[idx];
                const auto rowAsset = SelectZipAsset(info);
                item->setText(FormatReleaseRow(
                    info, current,
                    IsZipCached(appDir, rowAsset.name, rowAsset.size)));
            }
            const auto entries = ListUpdateCacheEntries(appDir);
            qint64 totalBytes = 0;
            int cachedVersions = 0;
            for (const auto &e: entries) {
                totalBytes += e.totalSize();
                if (e.hasZip) cachedVersions++;
            }
            if (entries.isEmpty()) {
                cacheLabel->setText(tr("💾 Update cache: empty (%1)")
                                        .arg(FormatUpdateCacheSize(0)));
            } else {
                cacheLabel->setText(
                    tr("💾 Update cache: %1 (%2 cached version%3)")
                        .arg(FormatUpdateCacheSize(totalBytes))
                        .arg(cachedVersions)
                        .arg(cachedVersions == 1 ? QString()
                                                 : QStringLiteral("s")));
            }
            btnClearCache->setEnabled(!entries.isEmpty());
            refreshDetail();
        };
        connect(btnDeleteCached, &QPushButton::clicked, &picker, [=] {
            const auto *info = selectedInfo();
            if (info == nullptr) return;
            const auto asset = SelectZipAsset(*info);
            if (!IsZipCached(appDir, asset.name, asset.size)) {
                refreshCacheUi(); // cache changed under us; resync
                return;
            }
            qint64 cachedBytes = 0;
            for (const auto &e: ListUpdateCacheEntries(appDir)) {
                if (e.name.compare(asset.name, Qt::CaseInsensitive) == 0)
                    cachedBytes = e.totalSize();
            }
            const auto answer = QMessageBox::question(
                pickerPtr, title,
                tr("Delete the cached %1 (%2) from "
                   "config/update-cache/?\n\n"
                   "Only the downloaded ZIP is deleted — your "
                   "installed version, config folder, profiles and "
                   "settings are not touched. You can download "
                   "this version again later.")
                    .arg(info->tag, FormatUpdateCacheSize(cachedBytes)));
            if (answer != QMessageBox::Yes) return;
            const auto result = RemoveCachedZip(appDir, asset.name);
            show_log_impl(tr("[Update] Deleted cached %1 (%2).")
                              .arg(asset.name,
                                   FormatUpdateCacheSize(result.removedBytes)));
            refreshCacheUi();
            if (!result.ok()) {
                QMessageBox::warning(
                    pickerPtr, title,
                    tr("Could not delete: %1\n\nThe file may be in "
                       "use. It is still in config/update-cache/.")
                        .arg(result.failedNames.join(QStringLiteral(", "))));
            }
        });
        connect(btnClearCache, &QPushButton::clicked, &picker, [=] {
            const auto entries = ListUpdateCacheEntries(appDir);
            if (entries.isEmpty()) {
                refreshCacheUi();
                return;
            }
            qint64 totalBytes = 0;
            int cachedVersions = 0;
            for (const auto &e: entries) {
                totalBytes += e.totalSize();
                if (e.hasZip) cachedVersions++;
            }
            const auto answer = QMessageBox::question(
                pickerPtr, title,
                tr("Clear the whole update cache (%1, %2 cached "
                   "version%3)?\n\n"
                   "Every cached ZIP in config/update-cache/ will "
                   "be deleted. Only those ZIPs are deleted — your "
                   "installed version, config folder, profiles and "
                   "settings are not touched. Versions can be "
                   "downloaded again later.")
                    .arg(FormatUpdateCacheSize(totalBytes))
                    .arg(cachedVersions)
                    .arg(cachedVersions == 1 ? QString()
                                             : QStringLiteral("s")));
            if (answer != QMessageBox::Yes) return;
            const auto result = ClearUpdateCache(appDir);
            show_log_impl(tr("[Update] Cleared update cache: %1 "
                             "file(s), %2.")
                              .arg(result.removedNames.size())
                              .arg(FormatUpdateCacheSize(result.removedBytes)));
            refreshCacheUi();
            if (!result.ok()) {
                QMessageBox::warning(
                    pickerPtr, title,
                    tr("Could not delete: %1\n\nThe file(s) may be "
                       "in use. They are still in "
                       "config/update-cache/.")
                        .arg(result.failedNames.join(QStringLiteral(", "))));
            }
        });
        connect(list, &QListWidget::currentItemChanged, &picker,
                [=](QListWidgetItem *, QListWidgetItem *) { refreshDetail(); });
        connect(list, &QListWidget::itemDoubleClicked, &picker,
                [&picker](QListWidgetItem *item) {
                    if (item != nullptr && (item->flags() & Qt::ItemIsEnabled))
                        picker.accept();
                });
        connect(btnInstall, &QPushButton::clicked, &picker, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &picker, &QDialog::reject);
        connect(btnPage, &QPushButton::clicked, &picker, [=] {
            const auto *info = selectedInfo();
            QDesktopServices::openUrl(QUrl(info != nullptr && !info->htmlUrl.isEmpty()
                                               ? info->htmlUrl
                                               : RepoReleasesUrl()));
        });
        // Preselect the perfect build when it is not current,
        // else the newest release.
        int preselect = 0;
        for (int i = 0; i < st->releases.size(); i++) {
            if (IsPerfectBuild(st->releases[i].tag) &&
                !IsCurrentVersion(st->releases[i].tag, current)) {
                preselect = i;
                break;
            }
        }
        list->setCurrentRow(preselect);
        refreshCacheUi(); // markers + cache size + detail/buttons

        while (true) {
            if (picker.exec() != QDialog::Accepted) {
                updateBusy = false;
                show_log_impl(tr("[Update] Downgrade cancelled; nothing changed."));
                return;
            }
            const auto *infoPtr = selectedInfo();
            if (infoPtr == nullptr) continue;
            const ReleaseInfo info = *infoPtr;
            auto asset = SelectZipAsset(info);
            if (asset.name.isEmpty()) continue;
            QString direction;
            const int cmp = CompareVersions(info.tag, current);
            if (cmp < 0)
                direction = tr("Downgrade from %1 to %2?").arg(current, info.tag);
            else if (cmp > 0)
                direction = tr("Install %1 (newer than your %2)?").arg(info.tag, current);
            else
                direction = tr("%1 is already your current version. "
                               "Download and reinstall it anyway?")
                                .arg(info.tag);
            QString warn;
            if (IsBugVersion(info.tag))
                warn = tr("\n\nWARNING: %1 is a BUG version (broken Split "
                          "connection / Defender-flagged). Install it only "
                          "if you know why.")
                           .arg(info.tag);
            auto answer = QMessageBox::question(
                this, title,
                tr("%1\n\n%2: %3 (%4 MB)%5%6\n\nNekoray will close, "
                   "replace its files (config folder, profiles and "
                   "settings kept), and restart as %6.")
                    .arg(direction,
                         IsZipCached(appDir, asset.name, asset.size)
                             ? tr("Cached locally, no download")
                             : tr("Download"),
                         asset.name)
                    .arg(asset.size / 1048576.0, 0, 'f', 1)
                    .arg(SelectChecksumAsset(info).name.isEmpty()
                             ? tr("\n(no SHA256SUMS.txt in this release)")
                             : tr("\nSHA-256 will be verified."))
                    .arg(warn, info.tag));
            if (answer != QMessageBox::Yes) continue; // back to the list
            show_log_impl(tr("[Update] Installing chosen version %1 (current %2)")
                              .arg(info.tag, current));
            downloadAndInstallRelease(info, title, route); // owns updateBusy
            return;
        }
    };

    auto fetchPage = QSharedPointer<std::function<void(const QString &)>>(
        new std::function<void(const QString &)>());
    *fetchPage = [=](const QString &url) {
        auto *reply = nam->get(MakeRequest(QUrl(url)));
        st->reply = reply;
        auto *timeout = new QTimer(reply);
        timeout->setSingleShot(true);
        connect(timeout, &QTimer::timeout, reply, &QNetworkReply::abort);
        timeout->start(30000);
        connect(reply, &QNetworkReply::finished, this, [=] {
            auto data = reply->readAll();
            auto err = reply->error();
            auto errStr = reply->errorString();
            const QString link = QString::fromLatin1(reply->rawHeader("Link"));
            reply->deleteLater();
            st->reply = nullptr;
            if (st->done) return;
            if (st->cancelled) {
                st->done = true;
                cleanupFetch();
                updateBusy = false;
                show_log_impl(tr("[Update] Loading versions cancelled."));
                return;
            }
            QString parseError;
            auto page = ParseReleaseListJson(data, &parseError);
            if ((err != QNetworkReply::NoError && data.isEmpty()) ||
                (!parseError.isEmpty() && page.isEmpty())) {
                const QString why = !parseError.isEmpty() ? parseError : errStr;
                if (st->releases.isEmpty()) {
                    st->done = true;
                    cleanupFetch();
                    updateBusy = false;
                    show_log_impl(tr("[Update] Loading versions failed: %1").arg(why));
                    MessageBoxWarning(
                        title,
                        tr("Could not load the version list:\n%1\n\n"
                           "Try again and pick the other connection "
                           "option (Through Nekoray proxy / Direct).")
                            .arg(why));
                    return;
                }
                // Partial list is still useful.
                show_log_impl(tr("[Update] Loading more versions failed (%1); "
                                 "showing %2 loaded.")
                                  .arg(why)
                                  .arg(st->releases.size()));
                st->done = true;
                (*showPicker)();
                return;
            }
            st->releases += page;
            dialog->setLabelText(tr("Loading available versions from GitHub... "
                                    "(%1 loaded)")
                                     .arg(st->releases.size()));
            const QString next = NextPageUrl(link);
            if (!next.isEmpty() && !page.isEmpty()) {
                (*fetchPage)(next);
                return;
            }
            st->done = true;
            show_log_impl(tr("[Update] %1 versions available.").arg(st->releases.size()));
            (*showPicker)();
        });
    };
    (*fetchPage)(RepoApiReleasesUrl(1));
}

// mod15: shared final step for both update paths (GitHub download
// and local ZIP). sourceDir is the already-validated staged bundle
// root under .update/staging. Writes apply-update.bat, launches
// it, and exits through the normal cleanup path (stops Split
// connection via stopAppModeSync, profile, system proxy, VPN,
// Microsoft-services state, core daemon). The bat waits for
// Nekoray to exit, copies the bundle over the install WITHOUT
// touching config/, and relaunches.
// mod31: downloadedZipPath is set only by the GitHub download
// path (app-downloaded staging ZIP, deleted by the bat after a
// successful copy). Install-from-ZIP leaves it empty, so the
// user-chosen ZIP file is never deleted.
bool MainWindow::applyStagedUpdate(const QString &sourceDir, const QString &versionLabel,
                                   QString *errorOut,
                                   const QString &downloadedZipPath) {
    const QString appDir = QApplication::applicationDirPath();
    const QString updateDir = appDir + "/.update";
    QDir().mkpath(updateDir);
    const QString batPath = updateDir + "/apply-update.bat";
    const QString logPath = updateDir + "/update.log";
    {
        QFile bat(batPath);
        if (!bat.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            if (errorOut != nullptr)
                *errorOut = tr("Cannot write updater script %1").arg(batPath);
            return false;
        }
        bat.write(BuildUpdaterBat(appDir, sourceDir, logPath,
                                  ShouldDeleteDownloadedZip(downloadedZipPath,
                                                            appDir, true)
                                      ? downloadedZipPath
                                      : QString())
                      .toUtf8());
    }
    show_log_impl(tr("[Update] Applying %1, restarting...")
                      .arg(versionLabel.isEmpty() ? tr("update from ZIP") : versionLabel));
    QProcess::startDetached("cmd", {"/c", "start", "", "/min",
                                    QDir::toNativeSeparators(batPath)});
    exit_reason = 0;
    on_menu_exit_triggered();
    return true;
}

// mod15: Program menu "Install update from ZIP..." — install a
// release ZIP from disk (e.g. downloaded in a browser / download
// manager, or copied from another PC) over the current install,
// preserving config/. Same staging, completeness gate and
// apply-update.bat swap/relaunch as the GitHub update path.
void MainWindow::installUpdateFromZip() {
    if (updateBusy) {
        show_log_impl(tr("[Update] Already checking/downloading..."));
        return;
    }
    const QString zipPath = QFileDialog::getOpenFileName(
        this, tr("Install update from ZIP"), QString(),
        tr("Nekoray update ZIP (*.zip);;All files (*)"));
    if (zipPath.isEmpty()) return;

    auto warn = [this](const QString &msg) {
        show_log_impl(tr("[Update] %1").arg(msg));
        MessageBoxWarning(tr("Install update from ZIP"), msg);
    };
    QFileInfo zipInfo(zipPath);
    if (!zipInfo.isFile() || zipInfo.size() <= 0) {
        warn(tr("That file does not exist or is empty:\n%1")
                 .arg(QDir::toNativeSeparators(zipPath)));
        return;
    }
    {
        QFile head(zipPath);
        if (!head.open(QIODevice::ReadOnly) || !IsZipMagic(head.read(4))) {
            warn(tr("That is not a ZIP file:\n%1\n\nPick a Nekoray release ZIP "
                    "(nekoray-<version>-windows64.zip).")
                     .arg(QDir::toNativeSeparators(zipPath)));
            return;
        }
    }

    const QString appDir = QApplication::applicationDirPath();
    const QString updateDir = appDir + "/.update";
    const QString staging = updateDir + "/staging";
    QDir().mkpath(updateDir);
    QString versionLabel = VersionFromFileName(zipInfo.fileName());

    updateBusy = true;
    auto *dialog = new QProgressDialog(this);
    dialog->setWindowTitle(tr("Install update from ZIP"));
    dialog->setRange(0, 0); // indeterminate while extracting
    dialog->setMinimumDuration(0);
    dialog->setWindowModality(Qt::ApplicationModal);
    dialog->setAutoClose(false);
    dialog->setCancelButton(nullptr); // extraction is not cancellable
    dialog->setLabelText(tr("Extracting %1 (%2 MB)...")
                             .arg(zipInfo.fileName(), FormatMb(zipInfo.size())));
    dialog->show();
    show_log_impl(tr("[Update] Installing from ZIP: %1").arg(zipPath));

    QPointer<QProgressDialog> dialogPtr(dialog);
    runOnNewThread([this, zipPath, staging, updateDir, appDir, versionLabel, dialogPtr] {
        const bool extracted = ExtractZipToStaging(zipPath, staging);
        runOnUiThread([this, zipPath, staging, appDir, versionLabel, dialogPtr, extracted] {
            auto finish = [dialogPtr] {
                updateBusy = false;
                if (dialogPtr) {
                    dialogPtr->close();
                    dialogPtr->deleteLater();
                }
            };
            auto warn = [this](const QString &msg) {
                show_log_impl(tr("[Update] %1").arg(msg));
                MessageBoxWarning(tr("Install update from ZIP"), msg);
            };
            if (!extracted) {
                finish();
                warn(tr("Could not extract that ZIP (invalid or corrupt?):\n%1\n\n"
                        "Your current version was not touched.")
                         .arg(QDir::toNativeSeparators(zipPath)));
                return;
            }
            const QString sourceDir = FindStagedSourceDir(staging);
            if (sourceDir.isEmpty()) {
                QStringList top = QDir(staging).entryList(QDir::AllEntries | QDir::NoDotAndDotDot);
                if (top.size() > 12) top = top.mid(0, 12) << QStringLiteral("...");
                finish();
                warn(tr("That ZIP does not contain nekoray.exe, so it is not a "
                        "Nekoray update bundle.\n\nTop level of the ZIP: %1\n\n"
                        "Your current version was not touched.")
                         .arg(top.isEmpty() ? tr("(empty)") : top.join(QStringLiteral(", "))));
                return;
            }
            // Completeness gate: only nekoray.exe is essential in
            // the ZIP; the proxifyre/ engine folder survives the
            // update copy or is fetched via Download engine.
            auto missingBundle = EssentialMissingBundleFiles(sourceDir);
            if (!missingBundle.isEmpty()) {
                finish();
                warn(tr("That update bundle is incomplete — missing file(s): %1.\n\n"
                        "Install aborted; your current version was not touched.")
                         .arg(missingBundle.join(QStringLiteral(", "))));
                return;
            }
            if (!AppDirWritable(appDir)) {
                finish();
                warn(tr("The install folder is not writable:\n%1\n\n"
                        "Run Nekoray as administrator and retry, or extract the "
                        "ZIP manually over this folder (keep your config folder).")
                         .arg(QDir::toNativeSeparators(appDir)));
                return;
            }
            QString version = versionLabel;
            if (version.isEmpty()) version = DetectStagedVersion(sourceDir);
            const QString current = NKR_VERSION;
            QString versionLine = version.isEmpty()
                                      ? tr("Version in the ZIP could not be detected "
                                           "(you have %1).")
                                            .arg(current)
                                      : tr("Install version %1 from the ZIP (you have %2).")
                                            .arg(version, current);
            if (!version.isEmpty() && CompareVersions(version, current) <= 0) {
                versionLine += tr("\nThis is the same as or older than your current "
                                  "version; installing it repairs/replaces the "
                                  "program files.");
            }
            auto answer = QMessageBox::question(
                this, tr("Install update from ZIP"),
                tr("%1\n\nNekoray will now close, replace its files with the "
                   "contents of the ZIP (your config folder, profiles and "
                   "settings are kept), and restart.\n\nContinue?")
                    .arg(versionLine));
            if (answer != QMessageBox::Yes) {
                finish();
                show_log_impl(tr("[Update] ZIP install cancelled; nothing changed."));
                return;
            }
            // mod41: keep a copy in config/update-cache/ (the
            // user-chosen file itself is never moved/deleted).
            if (const QString cachedPath = StoreZipInCache(appDir, zipPath);
                !cachedPath.isEmpty())
                show_log_impl(tr("[Update] ZIP cached at %1").arg(cachedPath));
            finish();
            QString applyError;
            if (!applyStagedUpdate(sourceDir, version, &applyError))
                MessageBoxWarning(tr("Install update from ZIP"), applyError);
        });
    });
}
