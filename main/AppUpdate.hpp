#pragma once

// mod8: software self-update from the user's own GitHub repo
// (SomeBytee/nekoray-mod). Pure helpers (version compare, release
// parsing, asset selection, checksum file parsing, updater script
// generation) live here header-only so the harness can test them;
// the GUI flow is in ui/app_update.cpp.

#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QString>
#include <QStringList>
#include <QUrl>
#include <QVector>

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
        QVector<ReleaseAsset> assets;
        bool ok = false;
        QString error;
    };

    inline ReleaseInfo ParseReleaseJson(const QByteArray &data) {
        ReleaseInfo info;
        QJsonParseError err;
        auto doc = QJsonDocument::fromJson(data, &err);
        if (err.error != QJsonParseError::NoError || !doc.isObject()) {
            info.error = "Invalid response from GitHub: " + err.errorString();
            return info;
        }
        auto obj = doc.object();
        if (obj.contains("message") && !obj.contains("tag_name")) {
            // e.g. rate limit: {"message":"API rate limit exceeded ..."}
            info.error = "GitHub: " + obj["message"].toString();
            return info;
        }
        info.tag = obj["tag_name"].toString().trimmed();
        info.name = obj["name"].toString();
        info.body = obj["body"].toString();
        info.htmlUrl = obj["html_url"].toString();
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

    // mod11: bundle completeness gate. A release ZIP missing any of
    // these (e.g. built by an outdated workflow) must never replace
    // a working install. MissingBundleFiles lists ALL absent files.
    inline QStringList RequiredBundleFiles() {
        return {QStringLiteral("nekoray.exe"), QStringLiteral("appcore.exe"),
                QStringLiteral("WinDivert.dll"), QStringLiteral("WinDivert64.sys")};
    }
    inline QStringList MissingBundleFiles(const QString &dir) {
        QStringList missing;
        for (const auto &name: RequiredBundleFiles()) {
            if (!QFile::exists(dir + "/" + name)) missing << name;
        }
        return missing;
    }

    // The apply-update .bat: waits for Nekoray + its cores to exit
    // (their exe/dll files are locked while running), backs up the
    // old nekoray.exe, copies the staged bundle over the install dir
    // WITHOUT touching config\ (profiles/settings/dialog sizes) or
    // any other user file (robocopy without /PURGE never deletes),
    // then relaunches. Everything is logged.
    inline QString BuildUpdaterBat(const QString &appDir, const QString &stagedSourceDir,
                                   const QString &logPath) {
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
        bat += "start \"\" %APPDIR%\\nekoray.exe\r\n";
        bat += "echo [%date% %time%] relaunched nekoray.exe >> %LOG%\r\n";
        bat += "endlocal\r\n";
        return bat;
    }

} // namespace NekoRay::appupdate
