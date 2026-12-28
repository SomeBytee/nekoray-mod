#include "MsServices.hpp"

#include "main/NekoRay.hpp"
#include "main/VpnTun.hpp"

#include <QDir>
#include <QFile>
#include <QProcess>
#include <QRegularExpression>

#ifdef Q_OS_WIN
#include "3rdparty/WinCommander.hpp"
#include "sys/windows/guihelper.h"
#endif

namespace NekoRay::ms {

    QStringList FallbackPackageFamilies() {
        return {
            "Microsoft.WindowsStore_8wekyb3d8bbwe",
            "Microsoft.StorePurchaseApp_8wekyb3d8bbwe",
            "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe",
            "Microsoft.XboxIdentityProvider_8wekyb3d8bbwe",
            "Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy",
            "Microsoft.AccountsControl_cw5n1h2txyewy",
        };
    }

    static QString BatQuote(const QString &path) {
        return "\"" + QString(path).replace('/', '\\') + "\"";
    }

    QString BuildApplyScript(int httpPort, const QStringList &families, const QString &logPath,
                             const QStringList &extraBypass) {
        auto proxy = QString("127.0.0.1:%1").arg(httpPort);
        auto bypass = QString("<local>;localhost;127.0.0.1");
        for (const auto &entry: extraBypass) {
            auto e = entry.trimmed();
            if (!e.isEmpty() && !bypass.split(';').contains(e, Qt::CaseInsensitive)) {
                bypass += ";" + e;
            }
        }
        QStringList lines;
        lines << "@echo off";
        lines << "set LOG=" + BatQuote(logPath);
        lines << "echo === Nekoray Microsoft services apply === > %LOG%";
        lines << "netsh winhttp show proxy >> %LOG% 2>&1";
        lines << "CheckNetIsolation.exe LoopbackExempt -s >> %LOG% 2>&1";
        for (const auto &fam: families) {
            lines << "CheckNetIsolation.exe LoopbackExempt -a -n=" + fam + " >> %LOG% 2>&1";
        }
        lines << QString("netsh winhttp set proxy proxy-server=\"%1\" bypass-list=\"%2\" >> %%LOG%% 2>&1").arg(proxy, bypass);
        lines << QString("netsh winhttp set advproxy setting-scope=machine settings={\"Proxy\":\"%1\",\"ProxyBypass\":\"%2\",\"AutoconfigUrl\":\"\",\"AutoDetect\":false} >> %%LOG%% 2>&1").arg(proxy, bypass);
        lines << "netsh winhttp show proxy >> %LOG% 2>&1";
        lines << "echo NEKORAY_MS_DONE >> %LOG%";
        return lines.join("\r\n") + "\r\n";
    }

    QString BuildRestoreScript(const QString &prevProxy, const QString &prevBypass,
                               const QStringList &loopbackAdded, const QString &logPath) {
        QStringList lines;
        lines << "@echo off";
        lines << "set LOG=" + BatQuote(logPath);
        lines << "echo === Nekoray Microsoft services restore === > %LOG%";
        for (const auto &fam: loopbackAdded) {
            lines << "CheckNetIsolation.exe LoopbackExempt -d -n=" + fam + " >> %LOG% 2>&1";
        }
        if (prevProxy.trimmed().isEmpty()) {
            lines << "netsh winhttp reset proxy >> %LOG% 2>&1";
            lines << "netsh winhttp set advproxy setting-scope=machine settings={\"Proxy\":\"\",\"ProxyBypass\":\"\",\"AutoconfigUrl\":\"\",\"AutoDetect\":false} >> %LOG% 2>&1";
        } else {
            auto bypass = prevBypass.trimmed().isEmpty() ? QString("<local>") : prevBypass.trimmed();
            lines << QString("netsh winhttp set proxy proxy-server=\"%1\" bypass-list=\"%2\" >> %%LOG%% 2>&1")
                         .arg(prevProxy.trimmed(), bypass);
            lines << QString("netsh winhttp set advproxy setting-scope=machine settings={\"Proxy\":\"%1\",\"ProxyBypass\":\"%2\",\"AutoconfigUrl\":\"\",\"AutoDetect\":false} >> %%LOG%% 2>&1")
                         .arg(prevProxy.trimmed(), bypass);
        }
        lines << "netsh winhttp show proxy >> %LOG% 2>&1";
        lines << "echo NEKORAY_MS_DONE >> %LOG%";
        return lines.join("\r\n") + "\r\n";
    }

    bool ParseWinHttpShow(const QString &output, QString *proxy, QString *bypass) {
        if (proxy) *proxy = "";
        if (bypass) *bypass = "";
        if (output.contains("Direct access", Qt::CaseInsensitive)) return false;
        bool found = false;
        for (const auto &line: output.split('\n')) {
            auto idx = line.indexOf(':');
            if (idx < 0) continue;
            auto key = line.left(idx).trimmed().toLower();
            auto value = line.mid(idx + 1).trimmed();
            if (key.contains("proxy server")) {
                if (proxy) *proxy = value;
                found = !value.isEmpty();
            } else if (key.contains("bypass")) {
                if (bypass) *bypass = value;
            }
        }
        return found;
    }

    QStringList ParseLoopbackList(const QString &output) {
        QStringList result;
        static const QRegularExpression re("^\\s*Name:\\s*(\\S+)\\s*$",
                                           QRegularExpression::MultilineOption |
                                               QRegularExpression::CaseInsensitiveOption);
        auto it = re.globalMatch(output);
        while (it.hasNext()) {
            result << it.next().captured(1);
        }
        return result;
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

    static QStringList EnumerateMicrosoftFamilies() {
        auto out = RunCapture("powershell.exe",
                              {"-NoProfile", "-NonInteractive", "-Command",
                               "Get-AppxPackage | Where-Object { $_.Name -like 'Microsoft.*' -and "
                               "-not $_.IsFramework -and -not $_.IsResourcePackage } | "
                               "Select-Object -ExpandProperty PackageFamilyName"},
                              30000);
        QStringList families;
        for (const auto &line: out.split('\n')) {
            auto fam = line.trimmed();
            if (fam.startsWith("Microsoft.", Qt::CaseInsensitive) && fam.contains('_')) {
                families << fam;
            }
        }
        families.removeDuplicates();
        if (families.isEmpty()) {
            MW_show_log("[Microsoft] Could not enumerate Microsoft packages via PowerShell; "
                        "using the built-in Store package list.");
            return FallbackPackageFamilies();
        }
        return families;
    }

    // Write script, run it elevated (or directly when already admin),
    // return log contents; empty string + *error on failure.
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
            MW_show_log("[Microsoft] Administrator approval (UAC) is needed to set the WinHTTP "
                        "proxy and Store loopback exemption...");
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
        if (!content.contains("NEKORAY_MS_DONE")) {
            if (error) *error = "script did not complete; see " + logPath;
            return "";
        }
        return content;
    }
#endif

    bool Apply(int httpPort, QString *error, const QStringList &extraBypass) {
#ifndef Q_OS_WIN
        Q_UNUSED(httpPort)
        Q_UNUSED(extraBypass)
        if (error) *error = "Microsoft Store/services option is Windows-only";
        MW_show_log("[Microsoft] Store/services option is Windows-only; nothing applied.");
        return false;
#else
        if (!IsValidPort(httpPort)) {
            if (error) *error = "HTTP inbound port is not enabled";
            MW_show_log("[Microsoft] HTTP inbound is not enabled, cannot point WinHTTP/Store at Nekoray.");
            return false;
        }
        if (dataStore->inbound_auth->NeedAuth()) {
            if (error) *error = "inbound auth is enabled; WinHTTP/Store cannot authenticate";
            MW_show_log("[Microsoft] Inbound authentication is enabled; Windows services cannot "
                        "authenticate to the HTTP inbound, so WinHTTP/loopback were NOT applied.");
            return false;
        }

        auto ourProxy = QString("127.0.0.1:%1").arg(httpPort);
        // Capture previous WinHTTP state before first apply (show needs
        // no admin). If it already points at us and we have saved
        // state, keep the saved previous values.
        QString curProxy, curBypass;
        ParseWinHttpShow(RunCapture("netsh.exe", {"winhttp", "show", "proxy"}), &curProxy, &curBypass);
        if (dataStore->ms_applied && curProxy == ourProxy) {
            MW_show_log("[Microsoft] Already applied (WinHTTP -> " + ourProxy + "); skipping.");
            return true;
        }
        if (!dataStore->ms_applied && curProxy != ourProxy) {
            dataStore->ms_prev_winhttp_proxy = curProxy;
            dataStore->ms_prev_winhttp_bypass = curBypass;
        }

        auto families = EnumerateMicrosoftFamilies();
        auto existing = ParseLoopbackList(
            RunCapture("CheckNetIsolation.exe", {"LoopbackExempt", "-s"}));
        QStringList newlyAdded;
        for (const auto &fam: families) {
            bool already = false;
            for (const auto &e: existing) {
                if (e.compare(fam, Qt::CaseInsensitive) == 0) already = true;
            }
            if (!already && !dataStore->ms_loopback_added.contains(fam)) newlyAdded << fam;
        }

        auto logPath = QDir::currentPath() + "/ms-services.log";
        auto log = RunScriptElevated("ms-services-apply.bat",
                                     BuildApplyScript(httpPort, families, logPath, extraBypass),
                                     logPath, error);
        if (log.isEmpty()) {
            MW_show_log("[Microsoft] NOT applied: " + (error ? *error : QString("unknown error")) +
                        ". System Proxy (WinINET) still works; Store/Windows Update may bypass Nekoray.");
            return false;
        }
        // Verify final WinHTTP state from the log's last show output.
        auto tail = log.mid(log.lastIndexOf("Current WinHTTP proxy settings"));
        if (!tail.contains(ourProxy)) {
            MW_show_log("[Microsoft] Script ran but WinHTTP proxy does not show " + ourProxy +
                        " afterwards; check ms-services.log. Loopback exemptions may still be set.");
            if (error) *error = "WinHTTP proxy not confirmed after apply";
            // Still record loopback additions so restore can remove them.
            dataStore->ms_loopback_added += newlyAdded;
            dataStore->ms_loopback_added.removeDuplicates();
            dataStore->ms_applied = true;
            dataStore->Save();
            return false;
        }
        dataStore->ms_loopback_added += newlyAdded;
        dataStore->ms_loopback_added.removeDuplicates();
        dataStore->ms_applied = true;
        dataStore->Save();
        MW_show_log(QString("[Microsoft] Applied: WinHTTP proxy -> %1, loopback exemption for %2 "
                            "Microsoft package(s) (%3 newly added). Store/Windows Update traffic "
                            "now goes through Nekoray while System Proxy is on.")
                        .arg(ourProxy)
                        .arg(families.size())
                        .arg(newlyAdded.size()));
        return true;
#endif
    }

    bool Restore(QString *error) {
#ifndef Q_OS_WIN
        Q_UNUSED(error)
        return true;
#else
        if (!dataStore->ms_applied && dataStore->ms_loopback_added.isEmpty()) return true;
        auto logPath = QDir::currentPath() + "/ms-services.log";
        auto log = RunScriptElevated(
            "ms-services-restore.bat",
            BuildRestoreScript(dataStore->ms_prev_winhttp_proxy,
                               dataStore->ms_prev_winhttp_bypass,
                               dataStore->ms_loopback_added, logPath),
            logPath, error);
        if (log.isEmpty()) {
            MW_show_log("[Microsoft] Restore did NOT complete: " +
                        (error ? *error : QString("unknown error")) +
                        ". WinHTTP proxy / loopback exemptions may still point at Nekoray; "
                        "they will be retried on next start/exit.");
            return false;
        }
        dataStore->ms_applied = false;
        dataStore->ms_loopback_added.clear();
        dataStore->ms_prev_winhttp_proxy = "";
        dataStore->ms_prev_winhttp_bypass = "";
        dataStore->Save();
        MW_show_log("[Microsoft] Restored previous WinHTTP proxy and removed loopback exemptions added by Nekoray.");
        return true;
#endif
    }


    void CheckWinHttpForVpn() {
#ifndef Q_OS_WIN
        MW_show_log("[VPN] diag winhttp=n/a (not Windows)");
#else
        const int socksPort = dataStore->inbound_socks_port;
        const int httpPort = IS_NEKO_BOX ? socksPort : dataStore->inbound_http_port;
        QString curProxy, curBypass;
        ParseWinHttpShow(RunCapture("netsh.exe", {"winhttp", "show", "proxy"}),
                         &curProxy, &curBypass);
        MW_show_log(QString("[VPN] diag winhttp=%1 bypass=%2 system-proxy=%3 "
                            "ms-applied=%4 loopback-exemptions-added=%5")
                        .arg(curProxy.trimmed().isEmpty() ? "direct (no proxy)"
                                                          : curProxy.trimmed(),
                             curBypass.trimmed().isEmpty() ? "(none)" : curBypass.trimmed(),
                             dataStore->spmode_system_proxy ? "on" : "off",
                             dataStore->ms_applied ? "yes" : "no")
                        .arg(dataStore->ms_loopback_added.size()));
        using vpntun::WinHttpAction;
        switch (vpntun::DecideWinHttpForVpn(curProxy, httpPort, socksPort,
                                            dataStore->ms_applied,
                                            dataStore->spmode_system_proxy)) {
            case WinHttpAction::None:
                MW_show_log("[VPN] WinHTTP is direct; Store/login traffic uses the TUN. "
                            "No loopback exemption needed for TUN traffic.");
                break;
            case WinHttpAction::ConsistentSystemProxy:
                MW_show_log("[VPN] WinHTTP points at Nekoray and System Proxy is on: "
                            "Store/Windows services use the loopback proxy, everything "
                            "else the TUN, both through the same profile.");
                break;
            case WinHttpAction::RestoreOurs: {
                MW_show_log("[VPN] WinHTTP still points at Nekoray but System Proxy is "
                            "off (leftover). Restoring the previous WinHTTP proxy and "
                            "loopback exemptions so Store/login use the TUN instead "
                            "of a dead loopback proxy (0x800704cf)...");
                QString err;
                if (!Restore(&err)) {
                    MW_show_log("[VPN] WinHTTP leftover restore did not complete: " + err +
                                ". Store/login may still fail until WinHTTP is reset "
                                "(admin: netsh winhttp reset proxy).");
                }
                break;
            }
            case WinHttpAction::WarnOursUnknownPrev:
                MW_show_log("[VPN] WARNING: WinHTTP points at Nekoray (127.0.0.1) but "
                            "System Proxy is off and no saved previous value exists, "
                            "so it was NOT cleared automatically. If Store/login "
                            "fails with 0x800704cf, reset it as admin: "
                            "netsh winhttp reset proxy");
                break;
            case WinHttpAction::Foreign:
                MW_show_log("[VPN] WinHTTP points at another proxy (" + curProxy.trimmed() +
                            "); left untouched. Store/Windows services will use it "
                            "instead of the TUN.");
                break;
        }
#endif
    }

} // namespace NekoRay::ms
