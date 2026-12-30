#pragma once

// mod8: software self-update from the user's own GitHub repo
// (SomeBytee/nekoray-mod). Pure helpers (version compare, release
// parsing, asset selection, checksum file parsing, updater script
// generation) live here header-only so the harness can test them;
// the GUI flow is in ui/app_update.cpp.

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkProxy>
#include <QRegularExpression>
#include <QSettings>
#include <QString>
#include <QStringList>
#include <QUrl>
#include <QVector>
#include <QtMath>

#include <algorithm>

namespace NekoRay::appupdate {

    inline const QString &RepoApiLatestUrl() {
        static const QString url =
            "https://api.github.com/repos/SomeBytee/nekoray-mod/releases/latest";
        return url;
    }
    inline const QString &RepoReleasesUrl() {
        static const QString url = "https://github.com/SomeBytee/nekoray-mod/releases";
        return url;
    }
    // mod20: all releases, newest first (GitHub default order).
    // 100/page is the API maximum; the GUI follows the Link
    // header's rel="next" until exhausted.
    inline QString RepoApiReleasesUrl(int page = 1) {
        return QStringLiteral("https://api.github.com/repos/SomeBytee/"
                              "nekoray-mod/releases?per_page=100&page=%1")
            .arg(qMax(1, page));
    }

    // "2.28-mod8" -> [2,28,8]; "v2.28-mod10" -> [2,28,10];
    // plain "2.28" -> [2,28] (older than any 2.28-modN).
    inline QVector<int> ParseVersionParts(const QString &v) {
        QVector<int> parts;
        const auto tokens = v.split(QRegularExpression("[^0-9]+"), Qt::SkipEmptyParts);
        for (const auto &t: tokens) parts += t.toInt();
        return parts;
    }

    // -1: a < b, 0: equal, 1: a > b. Numeric per component, so
    // 2.28-mod10 > 2.28-mod9 (string compare would get this wrong).
    inline int CompareVersions(const QString &a, const QString &b) {
        auto pa = ParseVersionParts(a);
        auto pb = ParseVersionParts(b);
        int n = qMax(pa.size(), pb.size());
        for (int i = 0; i < n; i++) {
            int va = i < pa.size() ? pa[i] : 0;
            int vb = i < pb.size() ? pb[i] : 0;
            if (va != vb) return va < vb ? -1 : 1;
        }
        // [2,28] vs [2,28,0]-style ties: more components = newer mod
        if (pa.size() != pb.size()) return pa.size() < pb.size() ? -1 : 1;
        return 0;
    }

    // Only https URLs on GitHub hosts from the API response are ever
    // fetched (asset downloads redirect github.com ->
    // *.githubusercontent.com, which Qt follows).
    inline bool IsAllowedUpdateUrl(const QUrl &url) {
        if (url.scheme() != "https") return false;
        auto host = url.host().toLower();
        return host == "api.github.com" || host == "github.com" ||
               host.endsWith(".githubusercontent.com");
    }

    struct ReleaseAsset {
        QString name;
        QString downloadUrl;
        qint64 size = 0;
    };

    struct ReleaseInfo {
        QString tag;
        QString name;
        QString body;
        QString htmlUrl;
        QString publishedAt; // ISO 8601 UTC, may be empty
        bool draft = false;
        bool prerelease = false;
        QVector<ReleaseAsset> assets;
        bool ok = false;
        QString error;
    };

    inline ReleaseInfo ParseReleaseObject(const QJsonObject &obj) {
        ReleaseInfo info;
        if (obj.contains("message") && !obj.contains("tag_name")) {
            // e.g. rate limit: {"message":"API rate limit exceeded ..."}
            info.error = "GitHub: " + obj["message"].toString();
            return info;
        }
        info.tag = obj["tag_name"].toString().trimmed();
        info.name = obj["name"].toString();
        info.body = obj["body"].toString();
        info.htmlUrl = obj["html_url"].toString();
        info.publishedAt = obj["published_at"].toString().trimmed();
        if (info.publishedAt.isEmpty())
            info.publishedAt = obj["created_at"].toString().trimmed();
        info.draft = obj["draft"].toBool();
        info.prerelease = obj["prerelease"].toBool();
        for (const auto &v: obj["assets"].toArray()) {
            auto a = v.toObject();
            ReleaseAsset asset;
            asset.name = a["name"].toString();
            asset.downloadUrl = a["browser_download_url"].toString();
            asset.size = (qint64) a["size"].toDouble();
            if (!asset.name.isEmpty() && IsAllowedUpdateUrl(QUrl(asset.downloadUrl))) {
                info.assets += asset;
            }
        }
        if (info.tag.isEmpty()) {
            info.error = "GitHub release has no tag_name";
            return info;
        }
        info.ok = true;
        return info;
    }

    inline ReleaseInfo ParseReleaseJson(const QByteArray &data) {
        QJsonParseError err;
        auto doc = QJsonDocument::fromJson(data, &err);
        if (err.error != QJsonParseError::NoError || !doc.isObject()) {
            ReleaseInfo info;
            info.error = "Invalid response from GitHub: " + err.errorString();
            return info;
        }
        return ParseReleaseObject(doc.object());
    }

    // mod20: parse one page of GET /releases (a JSON array).
    // Drafts and entries without a tag are skipped; order is
    // preserved (GitHub returns newest first). On failure the
    // result is empty and *errorOut (if given) says why — this
    // covers the rate-limit object shape too.
    inline QVector<ReleaseInfo> ParseReleaseListJson(const QByteArray &data,
                                                     QString *errorOut = nullptr) {
        QVector<ReleaseInfo> out;
        QJsonParseError err;
        auto doc = QJsonDocument::fromJson(data, &err);
        if (err.error != QJsonParseError::NoError) {
            if (errorOut) *errorOut = "Invalid response from GitHub: " + err.errorString();
            return out;
        }
        if (doc.isObject()) { // e.g. {"message":"API rate limit ..."}
            auto info = ParseReleaseObject(doc.object());
            if (errorOut)
                *errorOut = info.error.isEmpty()
                                ? QStringLiteral("Unexpected response from GitHub")
                                : info.error;
            return out;
        }
        if (!doc.isArray()) {
            if (errorOut) *errorOut = "Unexpected response from GitHub";
            return out;
        }
        for (const auto &v: doc.array()) {
            if (!v.isObject()) continue;
            auto info = ParseReleaseObject(v.toObject());
            if (!info.ok || info.draft) continue;
            out += info;
        }
        return out;
    }

    // mod20: extract rel="next" URL from a GitHub Link header,
    // "" when there is no next page. Only allowed GitHub URLs
    // are ever returned.
    inline QString NextPageUrl(const QString &linkHeader) {
        for (const auto &part: linkHeader.split(',')) {
            auto m = QRegularExpression(QStringLiteral("<([^>]+)>\\s*;\\s*rel=\"next\""))
                         .match(part.trimmed());
            if (m.hasMatch() && IsAllowedUpdateUrl(QUrl(m.captured(1))))
                return m.captured(1);
        }
        return QString();
    }

    // mod20: known-bad / known-good markers for the version
    // picker. mod10-mod15 Split (WinDivert) never worked on
    // Windows; mod16's exe is Defender-flagged; mod23 Split
    // fails to start ("could not allocate local ports", fixed
    // mod24) — marked BUGGED by the user 2026-12-26. mod18 is
    // the marked PERFECT BUILD.
    inline int ModNumberOf(const QString &tag) {
        auto m = QRegularExpression(QStringLiteral("-mod(\\d+)"),
                                    QRegularExpression::CaseInsensitiveOption)
                     .match(tag);
        return m.hasMatch() ? m.captured(1).toInt() : -1;
    }
    inline bool IsBugVersion(const QString &tag) {
        const int n = ModNumberOf(tag);
        return (n >= 10 && n <= 16) || n == 23 || (n >= 26 && n <= 28) || n == 38 || n == 39 || n == 40 || n == 59 || n == 60; // mod62: +59/60
    }
    // mod62: mod61 is Latest/stable and the sole perfect build.
    inline bool IsPerfectBuild(const QString &tag) { return ModNumberOf(tag) == 61; }
    inline bool IsCurrentVersion(const QString &tag, const QString &current) {
        return CompareVersions(tag, current) == 0;
    }

    // mod30: manual Update app / Downgrade version route choice.
    // ThroughProxy = the profile connected inside Nekoray (its
    // local inbound), regardless of the subscription-proxy
    // setting; Direct = explicitly no proxy at all, even if a
    // profile/System Proxy is on. The silent background glow
    // check keeps its old behaviour (proxy only when
    // sub_use_proxy is on) via requireUseProxySetting.
    enum class UpdateRoute { ThroughProxy, Direct };
    inline QString UpdateRouteName(UpdateRoute r) {
        return r == UpdateRoute::Direct ? QStringLiteral("direct")
                                        : QStringLiteral("proxy");
    }
    inline UpdateRoute ParseUpdateRoute(const QString &name) {
        return name.trimmed().compare(QStringLiteral("direct"),
                                      Qt::CaseInsensitive) == 0
                   ? UpdateRoute::Direct
                   : UpdateRoute::ThroughProxy; // default: proxy
    }
    struct UpdateProxyConfig {
        UpdateRoute route = UpdateRoute::ThroughProxy;
        bool profileStarted = false;
        bool useProxySetting = false;       // sub_use_proxy
        bool requireUseProxySetting = false; // background check only
        bool httpProxy = false;              // nekobox inbound
        quint16 port = 0;
        QString user;
        QString password;
    };
    inline QNetworkProxy ResolveUpdateProxy(const UpdateProxyConfig &c) {
        if (c.route == UpdateRoute::Direct)
            return QNetworkProxy(QNetworkProxy::NoProxy);
        if (!c.profileStarted ||
            (c.requireUseProxySetting && !c.useProxySetting))
            return QNetworkProxy(QNetworkProxy::NoProxy);
        QNetworkProxy p;
        p.setType(c.httpProxy ? QNetworkProxy::HttpProxy
                              : QNetworkProxy::Socks5Proxy);
        p.setHostName(QStringLiteral("127.0.0.1"));
        p.setPort(c.port);
        if (!c.user.isEmpty() || !c.password.isEmpty()) {
            p.setUser(c.user);
            p.setPassword(c.password);
        }
        p.setCapabilities(p.capabilities() |
                          QNetworkProxy::HostNameLookupCapability);
        return p;
    }

    // mod31: update channel. Stable (default, the old behaviour)
    // only ever offers full releases via releases/latest;
    // Prerelease offers the newest release including pre-releases
    // via the releases list. Persisted as channel=stable|prerelease
    // in config/update.ini alongside the mod30 route choice.
    // Downgrade version is unaffected (it lists every release).
    enum class UpdateChannel { Stable, Prerelease };
    inline QString UpdateChannelName(UpdateChannel c) {
        return c == UpdateChannel::Prerelease ? QStringLiteral("prerelease")
                                              : QStringLiteral("stable");
    }
    inline UpdateChannel ParseUpdateChannel(const QString &name) {
        const QString n = name.trimmed().toLower();
        return (n == QStringLiteral("prerelease") ||
                n == QStringLiteral("pre-release") ||
                n == QStringLiteral("pre_release") ||
                n == QStringLiteral("latest-prerelease") ||
                n == QStringLiteral("latest-pre-release"))
                   ? UpdateChannel::Prerelease
                   : UpdateChannel::Stable; // default: stable
    }
    inline UpdateChannel LoadUpdateChannel(const QString &iniPath) {
        QSettings settings(iniPath, QSettings::IniFormat);
        return ParseUpdateChannel(
            settings.value(QStringLiteral("channel"), QStringLiteral("stable"))
                .toString());
    }
    inline void SaveUpdateChannel(const QString &iniPath, UpdateChannel c) {
        QSettings settings(iniPath, QSettings::IniFormat);
        settings.setValue(QStringLiteral("channel"), UpdateChannelName(c));
        settings.sync();
    }
    // Endpoint for a channel check: stable = releases/latest
    // (GitHub: newest non-draft, non-prerelease), prerelease =
    // first page of the releases list (100, newest first; the
    // highest version is picked from it, see below).
    inline QString UpdateChannelUrl(UpdateChannel c) {
        return c == UpdateChannel::Prerelease ? RepoApiReleasesUrl(1)
                                              : RepoApiLatestUrl();
    }
    // A release may be offered on a channel when it is not a
    // draft, not a known BUG version (mod10-16/23/26-28 are
    // marked do-not-download, so no channel offers them), and
    // not a pre-release on the stable channel.
    inline bool IsReleaseEligibleForChannel(const ReleaseInfo &info,
                                            UpdateChannel c) {
        return info.ok && !info.draft && !IsBugVersion(info.tag) &&
               (c == UpdateChannel::Prerelease || !info.prerelease);
    }
    // Newest eligible release: highest version wins (so
    // 2.28-mod31 pre-release beats 2.28-mod30 stable on the
    // prerelease channel, and a newer stable beats an older
    // pre-release); ties keep GitHub's order (first = newest).
    // ok=false when nothing is eligible.
    inline ReleaseInfo PickReleaseForChannel(const QVector<ReleaseInfo> &list,
                                             UpdateChannel c) {
        ReleaseInfo best;
        for (const auto &info: list) {
            if (!IsReleaseEligibleForChannel(info, c)) continue;
            if (!best.ok || CompareVersions(info.tag, best.tag) > 0)
                best = info;
        }
        return best;
    }
    // Parse a channel-check response body. Stable: the single
    // releases/latest object, returned as-is (the availability
    // gate below refuses it if it is somehow a pre-release).
    // Prerelease: the releases list, picked as above.
    inline ReleaseInfo ParseChannelResponse(const QByteArray &data,
                                            UpdateChannel c) {
        if (c == UpdateChannel::Stable) return ParseReleaseJson(data);
        QString error;
        const auto list = ParseReleaseListJson(data, &error);
        auto best = PickReleaseForChannel(list, c);
        if (!best.ok && best.error.isEmpty())
            best.error = error.isEmpty()
                             ? QStringLiteral("No releases found on GitHub")
                             : error;
        return best;
    }
    // The one gate both the manual Update app check and the
    // silent glow check use: eligible for the channel AND newer
    // than the running version. So on stable, a mod31
    // pre-release is never offered over mod30; on prerelease it
    // is. A running pre-release is never offered a downgrade.
    inline bool IsUpdateAvailableForChannel(const ReleaseInfo &info,
                                            UpdateChannel c,
                                            const QString &current) {
        return IsReleaseEligibleForChannel(info, c) &&
               CompareVersions(info.tag, current) > 0;
    }

    // mod27: background update check + gentle glow. Pure logic
    // here so the harness can test it without a GUI.
    inline bool IsUpdateAvailable(const QString &latestTag, const QString &current) {
        return !latestTag.trimmed().isEmpty() &&
               CompareVersions(latestTag, current) > 0;
    }
    // Check shortly after startup (let the window/profile settle,
    // proxy may come up), then every 6 hours. Silent on failure.
    inline constexpr int UpdateCheckStartupDelayMs = 8000;
    inline constexpr int UpdateCheckIntervalMs = 6 * 60 * 60 * 1000;
    inline constexpr int UpdateGlowFadeMs = 2600; // per colour, smooth

    struct GlowRgb { int r, g, b; };
    // Curated soft colours: teal, violet, amber, rose, blue,
    // mint. Saturated enough to notice, none neon/eye-blinding.
    inline QVector<GlowRgb> UpdateGlowPalette() {
        return {{45, 212, 191},   // soft teal
                {167, 139, 250},  // soft violet
                {251, 191, 36},   // warm amber
                {251, 113, 133},  // soft rose
                {96, 165, 250},   // soft blue
                {110, 231, 183}}; // mint
    }
    inline GlowRgb BlendGlow(GlowRgb a, GlowRgb b, double t) {
        t = qBound(0.0, t, 1.0);
        // smoothstep: slow at both ends, no abrupt steps/flashing
        const double s = t * t * (3.0 - 2.0 * t);
        auto mix = [s](int x, int y) { return qRound(x + (y - x) * s); };
        return {mix(a.r, b.r), mix(a.g, b.g), mix(a.b, b.b)};
    }
    // Colour at elapsedMs given a (shuffled) palette order.
    inline GlowRgb UpdateGlowColorAt(qint64 elapsedMs,
                                     const QVector<int> &order) {
        const auto pal = UpdateGlowPalette();
        if (order.isEmpty() || pal.isEmpty()) return {45, 212, 191};
        const qint64 cycle = qMax<qint64>(0, elapsedMs) / UpdateGlowFadeMs;
        const double t = (qMax<qint64>(0, elapsedMs) % UpdateGlowFadeMs) /
                         double(UpdateGlowFadeMs);
        const int i = order[int(cycle % order.size())] % pal.size();
        const int j = order[int((cycle + 1) % order.size())] % pal.size();
        return BlendGlow(pal[qAbs(i)], pal[qAbs(j)], t);
    }
    inline QString GlowCss(GlowRgb c, double alpha) {
        return QStringLiteral("rgba(%1,%2,%3,%4)")
            .arg(c.r).arg(c.g).arg(c.b)
            .arg(qBound(0.0, alpha, 1.0), 0, 'f', 3);
    }

    // Prefer the exact bundle name for the tag, then any
    // *windows64.zip, then the largest .zip. Empty name = none.
    inline ReleaseAsset SelectZipAsset(const ReleaseInfo &info) {
        QString exact = "nekoray-" + info.tag + "-windows64.zip";
        ReleaseAsset best;
        for (const auto &a: info.assets) {
            if (a.name == exact) return a;
        }
        for (const auto &a: info.assets) {
            if (a.name.endsWith("windows64.zip", Qt::CaseInsensitive) &&
                a.size > best.size) {
                best = a;
            }
        }
        if (!best.name.isEmpty()) return best;
        for (const auto &a: info.assets) {
            if (a.name.endsWith(".zip", Qt::CaseInsensitive) && a.size > best.size) {
                best = a;
            }
        }
        return best;
    }

    inline ReleaseAsset SelectChecksumAsset(const ReleaseInfo &info) {
        for (const auto &a: info.assets) {
            if (a.name.compare("SHA256SUMS.txt", Qt::CaseInsensitive) == 0) return a;
        }
        return {};
    }

    // Parse "SHA256SUMS.txt" content: lines of
    // "<64-hex>  <name>" or "<64-hex> *<name>". Returns the hash for
    // fileName (lowercase hex) or "" if not listed.
    inline QString Sha256FromSums(const QString &sumsText, const QString &fileName) {
        for (auto line: sumsText.split('\n')) {
            line = line.trimmed();
            auto m = QRegularExpression("^([0-9a-fA-F]{64})[ \\t]+\\*?(.+)$").match(line);
            if (!m.hasMatch()) continue;
            auto name = m.captured(2).trimmed();
            // entries may carry a path; compare the base name too
            auto base = name.section('/', -1).section('\\', -1);
            if (name == fileName || base == fileName) return m.captured(1).toLower();
        }
        return {};
    }

    inline QString BatQuote(const QString &path) {
        auto p = path;
        p.replace('/', '\\');
        p.replace('"', "");
        return "\"" + p + "\"";
    }

    // mod11/mod16: bundle completeness gate. A release ZIP missing
    // any of these (e.g. built by an outdated workflow) must never
    // replace a working install. Since mod17 the Split engine
    // (ProxiFyre) is a plain proxifyre/ folder, never embedded;
    // a ZIP without it still installs (existing proxifyre/ is
    // kept by the copy, or Download engine fetches it), so the
    // exe is the only essential bundle file; older ZIPs carrying
    // appcore/WinDivert files still install (extra files copied,
    // ignored). MissingBundleFiles lists ALL absent files.
    inline QStringList RequiredBundleFiles() {
        return {QStringLiteral("nekoray.exe")};
    }
    inline QStringList MissingBundleFiles(const QString &dir) {
        QStringList missing;
        for (const auto &name: RequiredBundleFiles()) {
            if (!QFile::exists(dir + "/" + name)) missing << name;
        }
        return missing;
    }

    // mod15: download progress formatting + speed estimation for
    // the update dialog. Pure logic, harness-tested. MB here is
    // MiB (bytes / 1048576), matching the size shown in the
    // "update found" prompt.
    inline double BytesToMb(qint64 bytes) { return bytes / 1048576.0; }

    inline QString FormatMb(qint64 bytes) {
        return QString::number(BytesToMb(bytes), 'f', 1);
    }

    // mod20: one picker row, e.g.
    // "2.28-mod18  ⭐ PERFECT BUILD — 2026-12-26 — 120.7 MB"
    // "2.28-mod16  ⚠ BUG — do not download/test — ... "
    // "2.28-mod20  (current version) — ..."
    // Date is the ISO date part of publishedAt when present.
    inline QString FormatReleaseRow(const ReleaseInfo &info, const QString &current,
                                    bool cached = false) {
        QString row = info.tag;
        if (IsCurrentVersion(info.tag, current))
            row += QStringLiteral("  (current version)");
        if (IsPerfectBuild(info.tag))
            row += QStringLiteral("  \u2b50 PERFECT BUILD");
        if (IsBugVersion(info.tag))
            row += QStringLiteral("  \u26a0 BUG \u2014 do not download/test");
        if (info.prerelease)
            row += QStringLiteral("  (pre-release)");
        if (cached)
            row += QStringLiteral("  💾 cached");
        const QString date = info.publishedAt.left(10);
        if (QRegularExpression(QStringLiteral("^\\d{4}-\\d{2}-\\d{2}$"))
                .match(date)
                .hasMatch())
            row += QStringLiteral(" \u2014 ") + date;
        const auto zip = SelectZipAsset(info);
        if (!zip.name.isEmpty() && zip.size > 0)
            row += QStringLiteral(" \u2014 %1 MB").arg(FormatMb(zip.size));
        else
            row += QStringLiteral(" \u2014 (no ZIP asset)");
        return row;
    }

    inline QString FormatEta(qint64 seconds) {
        if (seconds < 0) return QStringLiteral("--");
        if (seconds < 60) return QStringLiteral("%1 s").arg(seconds);
        if (seconds < 3600)
            return QStringLiteral("%1 min %2 s").arg(seconds / 60).arg(seconds % 60);
        return QStringLiteral("%1 h %2 min").arg(seconds / 3600).arg((seconds % 3600) / 60);
    }

    // One label block for the progress dialog, e.g.
    //   "12.3 MB of 45.6 MB (27%) — 33.3 MB left\n2.4 MB/s, about 14 s left"
    // total <= 0 (server sent no length): downloaded + speed only.
    // speedBps <= 0: speed/ETA omitted until a sample exists.
    inline QString FormatDownloadProgress(qint64 received, qint64 total, double speedBps) {
        QStringList lines;
        if (total > 0) {
            const qint64 remaining = qMax<qint64>(0, total - received);
            const int pct = (int) qMin<qint64>(100, received * 100 / total);
            lines << QStringLiteral("%1 MB of %2 MB (%3%) — %4 MB left")
                         .arg(FormatMb(received), FormatMb(total))
                         .arg(pct)
                         .arg(FormatMb(remaining));
        } else {
            lines << QStringLiteral("%1 MB downloaded (total size unknown)")
                         .arg(FormatMb(received));
        }
        if (speedBps > 0) {
            QString speed = QStringLiteral("%1 MB/s")
                                .arg(QString::number(speedBps / 1048576.0, 'f', 2));
            if (total > received) {
                const qint64 eta = (qint64) ((total - received) / speedBps);
                speed += QStringLiteral(", about %1 left").arg(FormatEta(eta));
            }
            lines << speed;
        }
        return lines.join('\n');
    }

    // Exponentially smoothed download speed. Feed (bytesReceived,
    // elapsedMs) samples; SpeedBps() is 0 until two samples at
    // least ~200 ms apart exist, so the label does not flash a
    // wild first number.
    struct DownloadSpeedMeter {
        qint64 lastBytes = -1;
        qint64 lastMs = 0;
        double emaBps = 0;

        void AddSample(qint64 bytesReceived, qint64 elapsedMs) {
            if (lastBytes < 0) {
                lastBytes = bytesReceived;
                lastMs = elapsedMs;
                return;
            }
            const qint64 dtMs = elapsedMs - lastMs;
            if (dtMs < 200) return;
            const double instBps = (bytesReceived - lastBytes) * 1000.0 / dtMs;
            lastBytes = bytesReceived;
            lastMs = elapsedMs;
            if (instBps < 0) return;
            emaBps = emaBps <= 0 ? instBps : emaBps * 0.65 + instBps * 0.35;
        }
        double SpeedBps() const { return emaBps; }
    };

    // mod15: "Install update from ZIP..." helpers.
    // ZIP local-file / empty-archive / spanned signatures.
    inline bool IsZipMagic(const QByteArray &head) {
        return head.size() >= 4 && head[0] == 'P' && head[1] == 'K' &&
               ((head[2] == '\x03' && head[3] == '\x04') ||
                (head[2] == '\x05' && head[3] == '\x06') ||
                (head[2] == '\x07' && head[3] == '\x08'));
    }

    // "nekoray-2.28-mod15-windows64.zip" -> "2.28-mod15";
    // "README-2.28-mod15.md" -> "2.28-mod15"; "" when no version
    // pattern is present. Used only for display/confirmation.
    inline QString VersionFromFileName(const QString &name) {
        const QString base = QFileInfo(name).fileName();
        auto m = QRegularExpression(QStringLiteral("(\\d+\\.\\d+(?:-mod\\d+)?)"),
                                    QRegularExpression::CaseInsensitiveOption)
                     .match(base);
        return m.hasMatch() ? m.captured(1) : QString();
    }

    // Locate the staged bundle root: the directory that directly
    // contains nekoray.exe. Handles the release layout
    // (staging/nekoray/nekoray.exe), a flat ZIP
    // (staging/nekoray.exe) and one wrapping folder of any name
    // (staging/<folder>/nekoray.exe, optionally with a nekoray/
    // level inside). Returns "" when no nekoray.exe is found.
    inline QString FindStagedSourceDir(const QString &stagingDir) {
        auto hasExe = [](const QString &dir) {
            return QFile::exists(dir + QStringLiteral("/nekoray.exe"));
        };
        if (hasExe(stagingDir + QStringLiteral("/nekoray")))
            return stagingDir + QStringLiteral("/nekoray");
        if (hasExe(stagingDir)) return stagingDir;
        const auto subdirs = QDir(stagingDir).entryList(QDir::Dirs | QDir::NoDotAndDotDot);
        for (const auto &sub: subdirs) {
            const QString dir = stagingDir + "/" + sub;
            if (hasExe(dir)) return dir;
            if (hasExe(dir + QStringLiteral("/nekoray")))
                return dir + QStringLiteral("/nekoray");
        }
        return QString();
    }

    // Bundle files whose absence must abort an install. The Split
    // engine proxifyre/ folder is NOT essential in the ZIP: an
    // existing folder survives the update copy, and Download
    // engine in the Split panel fetches it verified if absent.
    inline QStringList EssentialMissingBundleFiles(const QString &dir) {
        return MissingBundleFiles(dir);
    }

    // Best-effort version of a staged bundle: a README-<version>.md
    // or version.txt in the bundle root. "" when undetectable.
    inline QString DetectStagedVersion(const QString &sourceDir) {
        const auto names = QDir(sourceDir).entryList(QDir::Files);
        for (const auto &name: names) {
            if (name.startsWith(QStringLiteral("README-"), Qt::CaseInsensitive)) {
                const QString v = VersionFromFileName(name);
                if (!v.isEmpty()) return v;
            }
        }
        QFile versionFile(sourceDir + QStringLiteral("/version.txt"));
        if (versionFile.open(QIODevice::ReadOnly)) {
            const QString text = QString::fromUtf8(versionFile.readAll()).trimmed();
            const QString v = VersionFromFileName(text);
            if (!v.isEmpty()) return v;
        }
        return QString();
    }

    // mod31: downloaded-ZIP cleanup. The app only ever downloads
    // a release ZIP into <appDir>/.update/ under the exact asset
    // name nekoray-<version>-windows64.zip (plus a .part file
    // while downloading). Only that known staging pattern, in
    // that folder, is ever deleted automatically: a ZIP in the
    // program folder root or anywhere else is indistinguishable
    // from the user's own download and is never touched, and a
    // user-chosen "Install update from ZIP..." file is never
    // deleted wherever it lives.
    inline bool IsAppDownloadedZipName(const QString &name) {
        return QRegularExpression(
                   QStringLiteral("^nekoray-\\d+\\.\\d+(?:-mod\\d+)?"
                                  "-windows64\\.zip(\\.part)?$"),
                   QRegularExpression::CaseInsensitiveOption)
            .match(QFileInfo(name).fileName())
            .hasMatch();
    }
    inline bool IsAppStagingZipPath(const QString &path, const QString &appDir) {
        if (!IsAppDownloadedZipName(path)) return false;
        const QString dir = QDir::cleanPath(QFileInfo(path).absolutePath());
        const QString staging =
            QDir::cleanPath(QDir(appDir + QStringLiteral("/.update")).absolutePath());
        // Windows paths are case-insensitive.
        return dir.compare(staging, Qt::CaseInsensitive) == 0;
    }
    // Delete-decision for one file: only a ZIP this app itself
    // downloaded into its staging folder (exact path known, so
    // even a fallback asset name counts; the name pattern above
    // is for sweeping files of unknown provenance).
    // appDownloaded=false (user-chosen Install-from-ZIP file)
    // always keeps the file, wherever it lives.
    inline bool ShouldDeleteDownloadedZip(const QString &path,
                                          const QString &appDir,
                                          bool appDownloaded) {
        if (!appDownloaded) return false;
        const QString name = QFileInfo(path).fileName();
        if (!name.endsWith(QStringLiteral(".zip"), Qt::CaseInsensitive) &&
            !name.endsWith(QStringLiteral(".zip.part"), Qt::CaseInsensitive))
            return false;
        const QString dir = QDir::cleanPath(QFileInfo(path).absolutePath());
        const QString staging =
            QDir::cleanPath(QDir(appDir + QStringLiteral("/.update")).absolutePath());
        return dir.compare(staging, Qt::CaseInsensitive) == 0;
    }
    // Sweep old app-downloaded ZIPs / failed-download .part
    // leftovers from <appDir>/.update/ only. Anything else in
    // that folder, and everything outside it, is left alone.
    // preservePath (cleaned-absolute compare) is kept if given.
    // Returns the file names actually removed.
    inline QStringList CleanupOldDownloadedZips(const QString &appDir,
                                                const QString &preservePath = {}) {
        QStringList removed;
        const QString updateDir = appDir + QStringLiteral("/.update");
        const QString preserve =
            preservePath.isEmpty()
                ? QString()
                : QDir::cleanPath(QFileInfo(preservePath).absoluteFilePath());
        const auto names = QDir(updateDir).entryList(QDir::Files);
        for (const auto &name: names) {
            if (!IsAppDownloadedZipName(name)) continue;
            const QString path = updateDir + "/" + name;
            if (!preserve.isEmpty() &&
                QDir::cleanPath(QFileInfo(path).absoluteFilePath())
                        .compare(preserve, Qt::CaseInsensitive) == 0)
                continue;
            if (QFile::remove(path)) removed << name;
        }
        return removed;
    }


    // mod41: update ZIP cache. Every release ZIP the app
    // downloads (Update app / Downgrade version) or installs
    // from a release-named local ZIP is kept in
    // <appDir>/config/update-cache/ so downgrading back to a
    // version already downloaded needs no re-download. config/
    // is excluded from the update copy, so the cache survives
    // every upgrade/downgrade. All versions are kept (no
    // automatic pruning); mod48 adds cache management to the
    // Downgrade version picker (total size, delete one cached
    // version, clear the whole cache) to reclaim space.
    // A "<zip>.sha256" sidecar records the verified hash.
    inline QString UpdateCacheDir(const QString &appDir) {
        return appDir + QStringLiteral("/config/update-cache");
    }
    // Cache path for an asset name, "" for names that are not
    // a known release ZIP name (never cache arbitrary files).
    inline QString CachedZipPath(const QString &appDir, const QString &assetName) {
        const QString name = QFileInfo(assetName).fileName();
        if (!IsAppDownloadedZipName(name) ||
            name.endsWith(QStringLiteral(".part"), Qt::CaseInsensitive))
            return QString();
        return UpdateCacheDir(appDir) + "/" + name;
    }
    inline bool IsZipCached(const QString &appDir, const QString &assetName,
                            qint64 expectedSize = 0) {
        const QString path = CachedZipPath(appDir, assetName);
        if (path.isEmpty()) return false;
        const QFileInfo fi(path);
        if (!fi.isFile() || fi.size() <= 0) return false;
        return expectedSize <= 0 || fi.size() == expectedSize;
    }
    inline QString CachedZipSha256(const QString &appDir, const QString &assetName) {
        const QString path = CachedZipPath(appDir, assetName);
        if (path.isEmpty()) return QString();
        QFile f(path + QStringLiteral(".sha256"));
        if (!f.open(QIODevice::ReadOnly)) return QString();
        const QString text = QString::fromUtf8(f.readAll()).trimmed();
        return QRegularExpression(QStringLiteral("^[0-9a-fA-F]{64}$"))
                       .match(text)
                       .hasMatch()
                   ? text.toLower()
                   : QString();
    }
    // Copy a verified ZIP into the cache (no-op when it already
    // is the cache file). Writes the hash sidecar when known.
    // Returns the cache path, "" on failure.
    inline QString StoreZipInCache(const QString &appDir, const QString &zipPath,
                                   const QString &sha256 = {}) {
        const QString dest = CachedZipPath(appDir, QFileInfo(zipPath).fileName());
        if (dest.isEmpty() || !QFile::exists(zipPath)) return QString();
        QDir().mkpath(UpdateCacheDir(appDir));
        const QString srcAbs =
            QDir::cleanPath(QFileInfo(zipPath).absoluteFilePath());
        const QString destAbs = QDir::cleanPath(QFileInfo(dest).absoluteFilePath());
        if (srcAbs.compare(destAbs, Qt::CaseInsensitive) != 0) {
            QFile::remove(dest);
            if (!QFile::copy(zipPath, dest)) return QString();
        }
        if (QRegularExpression(QStringLiteral("^[0-9a-fA-F]{64}$"))
                .match(sha256.trimmed())
                .hasMatch()) {
            QFile side(dest + QStringLiteral(".sha256"));
            if (side.open(QIODevice::WriteOnly | QIODevice::Truncate))
                side.write(sha256.trimmed().toLower().toUtf8() + "\n");
        }
        return dest;
    }

    // mod48: update-cache management for the Downgrade version
    // picker. Safety rule for every helper below: only a known
    // release ZIP name (nekoray-<version>-windows64.zip, exact
    // file name, no path separators, no .part) and its
    // "<zip>.sha256" sidecar, directly inside
    // config/update-cache/, are ever listed, counted or
    // deleted. Anything else there (the user's own files,
    // other ZIPs, .part leftovers, subfolders and their
    // contents, directories or symlinks wearing a cache name)
    // is never touched.
    inline bool IsKnownCacheZipName(const QString &name) {
        return QRegularExpression(
                   QStringLiteral("^nekoray-\\d+\\.\\d+(?:-mod\\d+)?"
                                  "-windows64\\.zip$"),
                   QRegularExpression::CaseInsensitiveOption)
            .match(name)
            .hasMatch();
    }
    inline bool IsKnownCacheSidecarName(const QString &name) {
        return name.endsWith(QStringLiteral(".sha256"), Qt::CaseInsensitive) &&
               IsKnownCacheZipName(name.left(name.size() - 7));
    }
    inline bool IsKnownCacheFileName(const QString &name) {
        return IsKnownCacheZipName(name) || IsKnownCacheSidecarName(name);
    }

    // One cached version: its ZIP plus sidecar (either may be
    // absent alone — an orphan sidecar is still listed/counted
    // so Clear cache can reclaim it). Sizes in bytes.
    struct UpdateCacheEntry {
        QString name; // ZIP file name, e.g. nekoray-2.28-mod42-windows64.zip
        QString path; // full path of the ZIP inside the cache dir
        qint64 zipSize = 0;
        qint64 sidecarSize = 0;
        bool hasZip = false;
        qint64 totalSize() const { return zipSize + sidecarSize; }
    };

    // All cache entries, oldest version first. A missing cache
    // dir lists as empty. Symlinks are not cache files and are
    // skipped (never counted, never deleted).
    inline QVector<UpdateCacheEntry> ListUpdateCacheEntries(const QString &appDir) {
        QVector<UpdateCacheEntry> entries;
        const QDir dir(UpdateCacheDir(appDir));
        const auto infos =
            dir.entryInfoList(QDir::Files | QDir::NoDotAndDotDot, QDir::Name);
        for (const auto &fi: infos) {
            const QString name = fi.fileName();
            if (fi.isSymLink() || !IsKnownCacheFileName(name)) continue;
            const bool sidecar = IsKnownCacheSidecarName(name);
            const QString base = sidecar ? name.left(name.size() - 7) : name;
            UpdateCacheEntry *entry = nullptr;
            for (auto &e: entries) {
                if (e.name == base) {
                    entry = &e;
                    break;
                }
            }
            if (entry == nullptr) {
                entries += UpdateCacheEntry{base, dir.filePath(base), 0, 0, false};
                entry = &entries.last();
            }
            if (sidecar) entry->sidecarSize = fi.size();
            else {
                entry->zipSize = fi.size();
                entry->hasZip = true;
            }
        }
        std::sort(entries.begin(), entries.end(),
                  [](const UpdateCacheEntry &a, const UpdateCacheEntry &b) {
                      const int cmp = CompareVersions(VersionFromFileName(a.name),
                                                      VersionFromFileName(b.name));
                      if (cmp != 0) return cmp < 0;
                      return a.name.compare(b.name, Qt::CaseInsensitive) < 0;
                  });
        return entries;
    }

    // Total bytes the cache occupies (ZIPs + sidecars, orphan
    // sidecars included; unknown files never counted).
    inline qint64 UpdateCacheTotalSize(const QString &appDir) {
        qint64 total = 0;
        for (const auto &e: ListUpdateCacheEntries(appDir)) total += e.totalSize();
        return total;
    }

    // "0 B", "512 B", "1.5 KB", "120.7 MB", "1.2 GB" (1024-based,
    // matching FormatMb's MiB).
    inline QString FormatUpdateCacheSize(qint64 bytes) {
        if (bytes < 1024) return QStringLiteral("%1 B").arg(qMax<qint64>(0, bytes));
        if (bytes < 1024 * 1024)
            return QStringLiteral("%1 KB")
                .arg(QString::number(bytes / 1024.0, 'f', 1));
        if (bytes < qint64(1024) * 1024 * 1024)
            return QStringLiteral("%1 MB").arg(FormatMb(bytes));
        return QStringLiteral("%1 GB")
            .arg(QString::number(bytes / 1073741824.0, 'f', 1));
    }

    struct UpdateCacheRemovalResult {
        QStringList removedNames;
        QStringList failedNames; // known cache files left in place
        qint64 removedBytes = 0;
        bool ok() const { return failedNames.isEmpty(); }
    };

    // Delete one known cache file by full path. Absent is fine
    // (idempotent); a directory/symlink wearing the name, or a
    // remove() failure (e.g. locked), is reported in
    // failedNames and left exactly as it was.
    inline void RemoveOneCacheFile(const QString &path, const QString &name,
                                   UpdateCacheRemovalResult *result) {
        const QFileInfo fi(path);
        if (!fi.exists() && !fi.isSymLink()) return;
        if (fi.isSymLink() || !fi.isFile() || !QFile::remove(path)) {
            result->failedNames << name;
            return;
        }
        result->removedNames << name;
        result->removedBytes += fi.size();
    }

    // Delete one cached version (ZIP + sidecar) by asset name.
    // The name must be an exact known release ZIP name — a
    // path, an unknown file or a .part is refused (reported in
    // failedNames, nothing deleted), so this can never reach
    // outside config/update-cache/. Deleting a version that is
    // not cached is a no-op success. If the ZIP cannot be
    // removed its sidecar is kept, so the pair stays coherent
    // for a retry.
    inline UpdateCacheRemovalResult RemoveCachedZip(const QString &appDir,
                                                    const QString &assetName) {
        UpdateCacheRemovalResult result;
        if (!IsKnownCacheZipName(assetName)) {
            result.failedNames << assetName;
            return result;
        }
        const QString path = UpdateCacheDir(appDir) + "/" + assetName;
        RemoveOneCacheFile(path, assetName, &result);
        if (result.ok())
            RemoveOneCacheFile(path + QStringLiteral(".sha256"),
                               assetName + QStringLiteral(".sha256"), &result);
        return result;
    }

    // Delete every cached ZIP + sidecar (orphan sidecars
    // included). Only known cache file names directly inside
    // config/update-cache/ are removed; every other file,
    // subfolder and symlink there is left alone. A missing
    // cache dir is a no-op success.
    inline UpdateCacheRemovalResult ClearUpdateCache(const QString &appDir) {
        UpdateCacheRemovalResult result;
        const QDir dir(UpdateCacheDir(appDir));
        const auto infos =
            dir.entryInfoList(QDir::Files | QDir::NoDotAndDotDot, QDir::Name);
        for (const auto &fi: infos) {
            if (!IsKnownCacheFileName(fi.fileName())) continue;
            RemoveOneCacheFile(fi.filePath(), fi.fileName(), &result);
        }
        return result;
    }

    // The apply-update .bat: waits for Nekoray + its cores to exit
    // (their exe/dll files are locked while running), backs up the
    // old nekoray.exe, copies the staged bundle over the install dir
    // WITHOUT touching config\ (profiles/settings/dialog sizes) or
    // any other user file (robocopy without /PURGE never deletes),
    // then relaunches. Everything is logged.
    // mod31: downloadedZipPath is the ZIP the app itself
    // downloaded into .update\ (empty for Install-from-ZIP, whose
    // user-chosen file must never be deleted). Only after a
    // successful copy (robocopy exit < 8) does the bat delete
    // that ZIP, any older app-downloaded ZIP/.part leftovers in
    // .update\, and the staging folder; on copy failure all of
    // them stay for manual recovery.
    inline QString BuildUpdaterBat(const QString &appDir, const QString &stagedSourceDir,
                                   const QString &logPath,
                                   const QString &downloadedZipPath = {}) {
        QString bat;
        bat += "@echo off\r\n";
        bat += "setlocal\r\n";
        bat += "set APPDIR=" + BatQuote(appDir) + "\r\n";
        bat += "set SRC=" + BatQuote(stagedSourceDir) + "\r\n";
        bat += "set LOG=" + BatQuote(logPath) + "\r\n";
        bat += "echo [%date% %time%] Nekoray update started >> %LOG%\r\n";
        // wait for the GUI and cores to exit (max ~120 s)
        bat += "set /a WAITED=0\r\n";
        bat += ":waitloop\r\n";
        bat += "tasklist /FI \"IMAGENAME eq nekoray.exe\" 2>nul | find /I \"nekoray.exe\" >nul\r\n";
        bat += "if not errorlevel 1 goto stillrunning\r\n";
        bat += "tasklist /FI \"IMAGENAME eq nekoray_core.exe\" 2>nul | find /I \"nekoray_core.exe\" >nul\r\n";
        bat += "if not errorlevel 1 goto stillrunning\r\n";
        bat += "tasklist /FI \"IMAGENAME eq nekobox_core.exe\" 2>nul | find /I \"nekobox_core.exe\" >nul\r\n";
        bat += "if not errorlevel 1 goto stillrunning\r\n";
        bat += "goto copyfiles\r\n";
        bat += ":stillrunning\r\n";
        bat += "if %WAITED% GEQ 120 goto copyfiles\r\n";
        bat += "timeout /t 2 /nobreak >nul\r\n";
        bat += "set /a WAITED+=2\r\n";
        bat += "goto waitloop\r\n";
        bat += ":copyfiles\r\n";
        bat += "echo [%date% %time%] copying %SRC% over %APPDIR% >> %LOG%\r\n";
        bat += "if exist %APPDIR%\\nekoray.exe copy /Y %APPDIR%\\nekoray.exe "
               "%APPDIR%\\nekoray.exe.bak >> %LOG% 2>&1\r\n";
        // /E subdirs, no /PURGE (user files survive), exclude config
        // and the update staging dir, retry locked files
        bat += "robocopy %SRC% %APPDIR% /E /R:10 /W:2 /NP "
               "/XD %APPDIR%\\config %APPDIR%\\.update >> %LOG% 2>&1\r\n";
        bat += "set RC=%ERRORLEVEL%\r\n";
        bat += "echo [%date% %time%] robocopy exit %RC% >> %LOG%\r\n";
        bat += "if %RC% GEQ 8 echo UPDATE FAILED, see log >> %LOG%\r\n";
        // mod31 cleanup, successful copy only (see above).
        if (!downloadedZipPath.isEmpty()) {
            bat += "if %RC% LSS 8 if exist " + BatQuote(downloadedZipPath) +
                   " del /F /Q " + BatQuote(downloadedZipPath) +
                   " >> %LOG% 2>&1\r\n";
            bat += "if %RC% LSS 8 del /F /Q "
                   "%APPDIR%\\.update\\nekoray-*-windows64.zip "
                   ">> %LOG% 2>&1\r\n";
            bat += "if %RC% LSS 8 del /F /Q "
                   "%APPDIR%\\.update\\nekoray-*-windows64.zip.part "
                   ">> %LOG% 2>&1\r\n";
        }
        bat += "if %RC% LSS 8 rmdir /S /Q %APPDIR%\\.update\\staging "
               ">> %LOG% 2>&1\r\n";
        bat += "if %RC% LSS 8 echo [%date% %time%] cleaned update "
               "staging >> %LOG%\r\n";
        bat += "start \"\" %APPDIR%\\nekoray.exe\r\n";
        bat += "echo [%date% %time%] relaunched nekoray.exe >> %LOG%\r\n";
        bat += "endlocal\r\n";
        return bat;
    }

} // namespace NekoRay::appupdate
