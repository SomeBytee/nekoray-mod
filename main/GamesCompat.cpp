#include "GamesCompat.hpp"

#include "main/MsServices.hpp"
#include "main/NekoRay.hpp"

#include <QDir>
#include <QFile>
#include <QProcess>
#include <QSettings>

#ifdef Q_OS_WIN
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wininet.h>
// windows.h macros would clash with WinCommander::SW_* constants.
#undef SW_HIDE
#undef SW_NORMAL
#undef SW_SHOWMINIMIZED

#include "3rdparty/WinCommander.hpp"
#include "sys/windows/guihelper.h"
#endif

namespace NekoRay::games {

    // mod35: apex + wildcard pairs (WinINET "*.domain" does not
    // match the apex). See GamesCompat.hpp for sources.
    static const QStringList &RiotHostSuffixes() {
        static const QStringList suffixes = {
            "riotgames.com", "riotgames.net", "pvp.net",
            "riotcdn.net", "riotcdn.com", "riotstatic.net",
            "rstatic.net", "playvalorant.com", "valorant.com",
            "leagueoflegends.com", "rgpub.io", "rdatasrv.net",
            "vivox.com",
        };
        return suffixes;
    }

    QStringList RiotBypassEntries() {
        QStringList entries;
        for (const auto &suffix: RiotHostSuffixes()) {
            entries << suffix << ("*." + suffix);
        }
        return entries;
    }

    QStringList RiotDirectDomains() {
        QStringList domains;
        for (const auto &suffix: RiotHostSuffixes()) {
            domains << ("domain:" + suffix);
        }
        return domains;
    }

    QStringList RiotProcessNames() {
        // Lowercase exe names (core process matching is
        // case-insensitive). Riot Client + its CEF/UI helpers,
        // VALORANT shipping exe, Vanguard service/tray.
        return {
            "riotclientservices.exe", "riotclientux.exe",
            "riotclientuxrender.exe", "riotclientcrashhandler.exe",
            "valorant-win64-shipping.exe", "valorant.exe",
            "vgc.exe", "vgtray.exe",
        };
    }

    static QStringList SplitBypass(const QString &list) {
        QStringList result;
        for (const auto &part: list.split(';')) {
            auto entry = part.trimmed();
            if (!entry.isEmpty()) result << entry;
        }
        return result;
    }

    // Does bypass entry `existing` already cover entry `add`?
    // "*.d" covers "*.d", "*.x.d" and hosts under d; an exact host
    // entry covers only itself; "<local>" covers nothing here.
    static bool EntryCovers(const QString &existing, const QString &add) {
        auto e = existing.trimmed().toLower();
        auto a = add.trimmed().toLower();
        if (e == a) return true;
        if (!e.startsWith("*.")) return false;
        auto eSuffix = e.mid(2);
        // mod35: "*.d" covers subdomains of d, never the apex d
        // itself (WinINET semantics), so an apex entry must still
        // be merged beside an existing wildcard.
        if (a.startsWith("*.")) {
            auto aSuffix = a.mid(2);
            return aSuffix == eSuffix || aSuffix.endsWith("." + eSuffix);
        }
        return a.endsWith("." + eSuffix);
    }

    QString MergeBypassList(const QString &existing, const QStringList &add) {
        auto result = SplitBypass(existing);
        for (const auto &entry: add) {
            bool covered = false;
            for (const auto &have: result) {
                if (EntryCovers(have, entry)) covered = true;
            }
            if (!covered) result << entry;
        }
        return result.join(';');
    }

    QString RemoveBypassEntries(const QString &existing, const QStringList &remove) {
        QStringList result;
        for (const auto &entry: SplitBypass(existing)) {
            bool drop = false;
            for (const auto &r: remove) {
                if (entry.compare(r.trimmed(), Qt::CaseInsensitive) == 0) drop = true;
            }
            if (!drop) result << entry;
        }
        return result.join(';');
    }

    bool BypassListContainsAll(const QString &list, const QStringList &wanted) {
        auto have = SplitBypass(list);
        for (const auto &w: wanted) {
            bool found = false;
            for (const auto &h: have) {
                if (h.compare(w.trimmed(), Qt::CaseInsensitive) == 0) found = true;
            }
            if (!found) return false;
        }
        return true;
    }

    bool BypassListMatchesHost(const QString &list, const QString &host) {
        auto h = host.trimmed().toLower();
        for (const auto &entry: SplitBypass(list)) {
            auto e = entry.toLower();
            if (e == "<local>") {
                if (!h.contains('.')) return true;
            } else if (e.startsWith("*.")) {
                if (h.endsWith(e.mid(1))) return true; // ".domain" ending
            } else if (h == e || h.endsWith("." + e)) {
                return true;
            }
        }
        return false;
    }

    static QString BatQuote(const QString &path) {
        return "\"" + QString(path).replace('/', '\\') + "\"";
    }

    // Values come from netsh output / our own merge; strip anything
    // that could break out of the quoted bat argument.
    static QString BatSafe(const QString &value) {
        return QString(value).remove('"').remove('\r').remove('\n').trimmed();
    }

    QString BuildWinHttpApplyScript(const QString &proxy, const QString &mergedBypass,
                                    const QString &logPath) {
        auto p = BatSafe(proxy);
        auto bypass = BatSafe(mergedBypass);
        QStringList lines;
        lines << "@echo off";
        lines << "set LOG=" + BatQuote(logPath);
        lines << "echo === Nekoray games compatibility WinHTTP apply === > %LOG%";
        lines << "netsh winhttp show proxy >> %LOG% 2>&1";
        lines << QString("netsh winhttp set proxy proxy-server=\"%1\" bypass-list=\"%2\" >> %%LOG%% 2>&1")
                     .arg(p, bypass);
        lines << QString("netsh winhttp set advproxy setting-scope=machine settings={\"Proxy\":\"%1\",\"ProxyBypass\":\"%2\",\"AutoconfigUrl\":\"\",\"AutoDetect\":false} >> %%LOG%% 2>&1")
                     .arg(p, bypass);
        lines << "netsh winhttp show proxy >> %LOG% 2>&1";
        lines << "echo NEKORAY_GAMES_DONE >> %LOG%";
        return lines.join("\r\n") + "\r\n";
    }

    QString BuildWinHttpRestoreScript(const QString &prevProxy, const QString &prevBypass,
                                      const QString &logPath) {
        QStringList lines;
        lines << "@echo off";
        lines << "set LOG=" + BatQuote(logPath);
        lines << "echo === Nekoray games compatibility WinHTTP restore === > %LOG%";
        if (prevProxy.trimmed().isEmpty()) {
            lines << "netsh winhttp reset proxy >> %LOG% 2>&1";
            lines << "netsh winhttp set advproxy setting-scope=machine settings={\"Proxy\":\"\",\"ProxyBypass\":\"\",\"AutoconfigUrl\":\"\",\"AutoDetect\":false} >> %LOG% 2>&1";
        } else {
            auto bypass = prevBypass.trimmed().isEmpty() ? QString("<local>")
                                                         : BatSafe(prevBypass);
            lines << QString("netsh winhttp set proxy proxy-server=\"%1\" bypass-list=\"%2\" >> %%LOG%% 2>&1")
                         .arg(BatSafe(prevProxy), bypass);
            lines << QString("netsh winhttp set advproxy setting-scope=machine settings={\"Proxy\":\"%1\",\"ProxyBypass\":\"%2\",\"AutoconfigUrl\":\"\",\"AutoDetect\":false} >> %%LOG%% 2>&1")
                         .arg(BatSafe(prevProxy), bypass);
        }
        lines << "netsh winhttp show proxy >> %LOG% 2>&1";
        lines << "echo NEKORAY_GAMES_DONE >> %LOG%";
        return lines.join("\r\n") + "\r\n";
    }

#ifdef Q_OS_WIN
    static QString RunCapture(const QString &program, const QStringList &args, int timeoutMs = 20000) {
        QProcess proc;
        proc.setProcessChannelMode(QProcess::MergedChannels);
        proc.start(program, args);
        if (!proc.waitForStarted(5000)) return "";
        if (!proc.waitForFinished(timeoutMs)) {
            proc.kill();
            proc.waitForFinished(2000);
            return "";
        }
        return QString::fromLocal8Bit(proc.readAll());
    }

    // Write script, run it elevated (or directly when already admin),
    // return log contents; empty string + *error on failure.
    // (Same pattern as MsServices.)
    static QString RunScriptElevated(const QString &scriptName, const QString &script,
                                     const QString &logPath, QString *error) {
        auto scriptPath = QDir::currentPath() + "/" + scriptName;
        QFile::remove(logPath);
        QFile f(scriptPath);
        if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            if (error) *error = "cannot write " + scriptPath;
            return "";
        }
        f.write(script.toLocal8Bit());
        f.close();

        if (Windows_IsInAdmin()) {
            QProcess proc;
            proc.setProcessChannelMode(QProcess::MergedChannels);
            proc.start("cmd.exe", {"/c", QDir::toNativeSeparators(scriptPath)});
            if (!proc.waitForStarted(5000) || !proc.waitForFinished(120000)) {
                if (error) *error = "elevated script did not finish";
                return "";
            }
        } else {
            MW_show_log("[Games] Administrator approval (UAC) is needed to merge the "
                        "Riot/Valorant bypass into the WinHTTP bypass list...");
            auto ret = WinCommander::runProcessElevated(
                "cmd.exe", {"/c", QDir::toNativeSeparators(scriptPath)}, "",
                WinCommander::SW_HIDE, true);
            Q_UNUSED(ret)
        }
        QFile log(logPath);
        if (!log.open(QIODevice::ReadOnly)) {
            if (error) *error = "administrator approval was declined or the script did not run";
            return "";
        }
        auto content = QString::fromLocal8Bit(log.readAll());
        if (!content.contains("NEKORAY_GAMES_DONE")) {
            if (error) *error = "script did not complete; see " + logPath;
            return "";
        }
        return content;
    }

    static QSettings WinInetSettings() {
        return QSettings(
            QStringLiteral("HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\"
                           "CurrentVersion\\Internet Settings"),
            QSettings::NativeFormat);
    }

    static void NotifyWinInetChanged() {
        InternetSetOption(nullptr, INTERNET_OPTION_SETTINGS_CHANGED, nullptr, 0);
        InternetSetOption(nullptr, INTERNET_OPTION_REFRESH, nullptr, 0);
    }
#endif

    bool Apply(int httpPort, QString *error) {
#ifndef Q_OS_WIN
        Q_UNUSED(httpPort)
        if (error) *error = "Games compatibility option is Windows-only";
        MW_show_log("[Games] Games compatibility option is Windows-only; nothing applied.");
        return false;
#else
        const auto entries = RiotBypassEntries();
        bool ok = true;

        // 1. WinINET ProxyOverride (per-user; no admin needed).
        // Snapshot the exact previous value before first apply and
        // persist it before changing anything, so a crash can still
        // restore it exactly.
        {
            auto settings = WinInetSettings();
            auto existed = settings.contains("ProxyOverride");
            auto current = settings.value("ProxyOverride").toString();
            if (!dataStore->games_applied) {
                dataStore->games_prev_wininet_override = current;
                dataStore->games_prev_wininet_existed = existed;
                dataStore->games_applied = true;
                dataStore->Save();
            }
            auto merged = MergeBypassList(current, entries);
            if (merged != current) {
                settings.setValue("ProxyOverride", merged);
                settings.sync();
                if (settings.status() != QSettings::NoError) {
                    ok = false;
                    if (error) *error = "could not write WinINET ProxyOverride";
                    MW_show_log("[Games] Could NOT write WinINET ProxyOverride; Riot/Valorant "
                                "may still go through the system proxy.");
                } else {
                    NotifyWinInetChanged();
                }
            }
        }

        // 2. WinHTTP bypass list (machine-wide; admin needed when it
        // has to change). Only merged when a WinHTTP proxy is
        // actually configured: with direct WinHTTP there is nothing
        // to bypass, and netsh cannot set a bypass list alone
        // (proxy-server is required).
        QString curProxy, curBypass;
        NekoRay::ms::ParseWinHttpShow(
            RunCapture("netsh.exe", {"winhttp", "show", "proxy"}), &curProxy, &curBypass);
        auto ourProxy = IsValidPort(httpPort) ? QString("127.0.0.1:%1").arg(httpPort)
                                              : QString();
        if (curProxy.isEmpty()) {
            dataStore->games_winhttp_applied = false;
            dataStore->games_winhttp_via_ms = false;
            dataStore->games_prev_winhttp_proxy = "";
            dataStore->games_prev_winhttp_bypass = "";
            MW_show_log("[Games] WinHTTP is direct (no proxy), so there is no WinHTTP "
                        "bypass list to merge; WinINET bypass still applied.");
        } else if (BypassListContainsAll(curBypass, entries)) {
            // Already merged. When MsServices set this WinHTTP proxy
            // for Nekoray, its apply script carried our entries, so
            // the value to restore to is the same list without them
            // and no second UAC prompt is needed. Otherwise the
            // entries were already the user's: snapshot verbatim.
            bool viaMs = dataStore->ms_applied && curProxy == ourProxy;
            dataStore->games_winhttp_applied = true;
            dataStore->games_winhttp_via_ms = viaMs;
            dataStore->games_prev_winhttp_proxy = curProxy;
            dataStore->games_prev_winhttp_bypass =
                viaMs ? RemoveBypassEntries(curBypass, entries) : curBypass;
        } else {
            auto merged = MergeBypassList(curBypass, entries);
            dataStore->games_winhttp_applied = true;
            dataStore->games_winhttp_via_ms = false;
            dataStore->games_prev_winhttp_proxy = curProxy;
            dataStore->games_prev_winhttp_bypass = curBypass;
            dataStore->Save(); // snapshot persisted before the script runs
            auto logPath = QDir::currentPath() + "/games-compat.log";
            QString scriptError;
            auto log = RunScriptElevated("games-compat-apply.bat",
                                         BuildWinHttpApplyScript(curProxy, merged, logPath),
                                         logPath, &scriptError);
            if (log.isEmpty()) {
                ok = false;
                if (error) *error = scriptError;
                MW_show_log("[Games] WinHTTP bypass NOT merged: " + scriptError +
                            ". WinINET bypass is applied; services using WinHTTP may "
                            "still send Riot hosts through the proxy. Restore will "
                            "still put back the exact previous WinHTTP values.");
            } else {
                auto tail = log.mid(log.lastIndexOf("Current WinHTTP proxy settings"));
                if (!tail.contains(entries.first())) {
                    ok = false;
                    if (error) *error = "WinHTTP bypass not confirmed after apply";
                    MW_show_log("[Games] Script ran but the WinHTTP bypass list does not "
                                "show " + entries.first() +
                                " afterwards; check games-compat.log.");
                }
            }
        }
        dataStore->Save();
        if (ok) {
            MW_show_log("[Games] Applied: Riot/Valorant hosts bypass the system proxy "
                        "(WinINET ProxyOverride + WinHTTP bypass list, existing entries "
                        "kept). If Riot Client / VALORANT is already running, restart "
                        "it so it picks up the bypass.");
        }
        return ok;
#endif
    }

    bool Restore(QString *error, bool winHttpSubsumedByMsRestore) {
#ifndef Q_OS_WIN
        Q_UNUSED(error)
        Q_UNUSED(winHttpSubsumedByMsRestore)
        return true;
#else
        if (!dataStore->games_applied) return true;
        bool ok = true;

        // 1. WinINET ProxyOverride back to the exact snapshot
        // (removing the value again if it did not exist before).
        {
            auto settings = WinInetSettings();
            if (dataStore->games_prev_wininet_existed) {
                settings.setValue("ProxyOverride", dataStore->games_prev_wininet_override);
            } else {
                settings.remove("ProxyOverride");
            }
            settings.sync();
            if (settings.status() != QSettings::NoError) {
                ok = false;
                if (error) *error = "could not restore WinINET ProxyOverride";
                MW_show_log("[Games] Could NOT restore the previous WinINET ProxyOverride; "
                            "it will be retried on next start/exit.");
            } else {
                NotifyWinInetChanged();
            }
        }

        // 2. WinHTTP proxy/bypass back to the exact snapshot,
        // unless the Microsoft restore that follows rewrites the
        // whole WinHTTP state anyway.
        if (dataStore->games_winhttp_applied && winHttpSubsumedByMsRestore) {
            MW_show_log("[Games] WinHTTP bypass restore is covered by the Microsoft "
                        "services restore.");
        } else if (dataStore->games_winhttp_applied) {
            QString curProxy, curBypass;
            NekoRay::ms::ParseWinHttpShow(
                RunCapture("netsh.exe", {"winhttp", "show", "proxy"}), &curProxy, &curBypass);
            if (curProxy == dataStore->games_prev_winhttp_proxy &&
                curBypass == dataStore->games_prev_winhttp_bypass) {
                // Already exact (e.g. entries were the user's own);
                // no script / UAC needed.
            } else {
                auto logPath = QDir::currentPath() + "/games-compat.log";
                QString scriptError;
                auto log = RunScriptElevated(
                    "games-compat-restore.bat",
                    BuildWinHttpRestoreScript(dataStore->games_prev_winhttp_proxy,
                                              dataStore->games_prev_winhttp_bypass, logPath),
                    logPath, &scriptError);
                if (log.isEmpty()) {
                    ok = false;
                    if (error) *error = scriptError;
                    MW_show_log("[Games] WinHTTP restore did NOT complete: " + scriptError +
                                ". The Riot bypass may still be in the WinHTTP bypass "
                                "list; it will be retried on next start/exit.");
                }
            }
        }

        if (!ok) return false; // keep snapshot/state for the retry
        dataStore->games_applied = false;
        dataStore->games_winhttp_applied = false;
        dataStore->games_winhttp_via_ms = false;
        dataStore->games_prev_wininet_override = "";
        dataStore->games_prev_wininet_existed = false;
        dataStore->games_prev_winhttp_proxy = "";
        dataStore->games_prev_winhttp_bypass = "";
        dataStore->Save();
        MW_show_log("[Games] Restored previous WinINET ProxyOverride and WinHTTP bypass list.");
        return true;
#endif
    }

} // namespace NekoRay::games
