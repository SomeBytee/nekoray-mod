#include "VpnTunDns.hpp"

#include "main/NekoRay.hpp"

#include <QDir>
#include <QFile>
#include <QProcess>
#include <QRegularExpression>
#include <QThread>

#include <atomic>

#ifdef Q_OS_WIN
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#undef SW_HIDE
#undef SW_NORMAL
#undef SW_SHOWMINIMIZED

#include "3rdparty/WinCommander.hpp"
#include "sys/windows/guihelper.h"
#endif

namespace NekoRay::vpntundns {

    QString AdapterName() { return QStringLiteral("nekoray-tun"); }

    QStringList DnsServers() {
        return {QStringLiteral("8.8.8.8"), QStringLiteral("8.8.4.4")};
    }

    QStringList ParseDnsServers(const QString &netshOutput, bool *automatic) {
        if (automatic) *automatic = false;
        QStringList servers;
        // Only look at the DNS section: lines after the
        // "DNS servers configured through DHCP/Statically" header
        // (or the whole output when the header is localized away).
        // IPv4 literals only; the adapter name/IP never appear in
        // this output, so every IPv4 literal is a DNS server.
        static const QRegularExpression ipRe(
            QStringLiteral(R"(\b(?:\d{1,3}\.){3}\d{1,3}\b)"));
        auto it = ipRe.globalMatch(netshOutput);
        while (it.hasNext()) {
            auto ip = it.next().captured(0);
            if (!servers.contains(ip)) servers << ip;
        }
        if (automatic) {
            *automatic = servers.isEmpty() ||
                         netshOutput.contains(QStringLiteral("DHCP"), Qt::CaseInsensitive);
        }
        return servers;
    }

    static QString BatQuote(const QString &s) {
        auto t = s;
        t.replace('"', "");
        return "\"" + t + "\"";
    }

    QString BuildApplyScript(const QString &logPath) {
        QStringList lines;
        lines << "@echo off";
        lines << "set LOG=" + BatQuote(logPath);
        lines << "echo === Nekoray VPN TUN DNS apply === > %LOG%";
        auto servers = DnsServers();
        lines << QString("netsh interface ipv4 set dnsservers name=\"%1\" static %2 primary validate=no >> %%LOG%% 2>&1")
                     .arg(AdapterName(), servers.at(0));
        for (int i = 1; i < servers.size(); i++) {
            lines << QString("netsh interface ipv4 add dnsservers name=\"%1\" %2 index=%3 validate=no >> %%LOG%% 2>&1")
                         .arg(AdapterName(), servers.at(i), QString::number(i + 1));
        }
        lines << QString("netsh interface ipv4 show dnsservers name=\"%1\" >> %%LOG%% 2>&1")
                     .arg(AdapterName());
        lines << "echo NEKORAY_VPNDNS_DONE >> %LOG%";
        return lines.join("\r\n") + "\r\n";
    }

    QString BuildRestoreScript(const QStringList &prev, const QString &logPath) {
        QStringList lines;
        lines << "@echo off";
        lines << "set LOG=" + BatQuote(logPath);
        lines << "echo === Nekoray VPN TUN DNS restore === > %LOG%";
        if (prev.isEmpty()) {
            lines << QString("netsh interface ipv4 set dnsservers name=\"%1\" dhcp >> %%LOG%% 2>&1")
                         .arg(AdapterName());
        } else {
            lines << QString("netsh interface ipv4 set dnsservers name=\"%1\" static %2 primary validate=no >> %%LOG%% 2>&1")
                         .arg(AdapterName(), prev.at(0));
            for (int i = 1; i < prev.size(); i++) {
                lines << QString("netsh interface ipv4 add dnsservers name=\"%1\" %2 index=%3 validate=no >> %%LOG%% 2>&1")
                             .arg(AdapterName(), prev.at(i), QString::number(i + 1));
            }
        }
        lines << QString("netsh interface ipv4 show dnsservers name=\"%1\" >> %%LOG%% 2>&1")
                     .arg(AdapterName());
        lines << "echo NEKORAY_VPNDNS_DONE >> %LOG%";
        return lines.join("\r\n") + "\r\n";
    }

#ifdef Q_OS_WIN
    static std::atomic<int> generation{0};

    static QString RunCapture(const QString &program, const QStringList &args,
                              int timeoutMs = 20000) {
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

    static bool AdapterExists() {
        auto out = RunCapture("netsh", {"interface", "ipv4", "show", "interfaces"});
        return out.contains(AdapterName(), Qt::CaseInsensitive);
    }

    static QString LogPath() {
        return QDir::toNativeSeparators(QDir::currentPath() + "/vpn-tun-dns.log");
    }

    // Same elevated-script pattern as MsServices/GamesCompat.
    static QString RunScriptElevated(const QString &scriptName, const QString &script,
                                     QString *error) {
        auto logPath = LogPath();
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
            MW_show_log("[VPN] dns: administrator approval (UAC) is needed to set "
                        "8.8.8.8 DNS on the " + AdapterName() + " adapter...");
            WinCommander::runProcessElevated(
                "cmd.exe", {"/c", QDir::toNativeSeparators(scriptPath)}, "",
                WinCommander::SW_HIDE, true);
        }
        QFile log(logPath);
        if (!log.open(QIODevice::ReadOnly)) {
            if (error) *error = "administrator approval was declined or the script did not run";
            return "";
        }
        auto content = QString::fromLocal8Bit(log.readAll());
        if (!content.contains("NEKORAY_VPNDNS_DONE")) {
            if (error) *error = "script did not complete; see " + logPath;
            return "";
        }
        return content;
    }

    static void ApplyBlocking(int gen) {
        // The sidecar/internal TUN creates the adapter
        // asynchronously; poll up to ~20s.
        for (int i = 0; i < 40; i++) {
            if (gen != generation.load()) return; // VPN stopped meanwhile
            if (AdapterExists()) break;
            if (i == 39) {
                MW_show_log("[VPN] dns: WARNING adapter " + AdapterName() +
                            " did not appear; TUN DNS not set. VPN keeps running.");
                return;
            }
            QThread::msleep(500);
        }
        if (gen != generation.load()) return;

        if (!dataStore->vpn_tun_dns_applied) {
            // Snapshot previous DNS and persist BEFORE changing
            // anything, so crash recovery can restore it.
            auto out = RunCapture("netsh", {"interface", "ipv4", "show", "dnsservers",
                                            "name=" + AdapterName()});
            bool automatic = false;
            auto prev = ParseDnsServers(out, &automatic);
            // If a previous crashed run already left our servers
            // on the adapter, they are not the user's previous.
            if (prev == DnsServers()) prev.clear();
            dataStore->vpn_tun_dns_prev = automatic ? QString() : prev.join(";");
            dataStore->vpn_tun_dns_applied = true;
            dataStore->Save();
        }

        QString error;
        auto content = RunScriptElevated("vpn-tun-dns-apply.bat",
                                         BuildApplyScript(LogPath()), &error);
        if (content.isEmpty()) {
            MW_show_log("[VPN] dns: WARNING could not set 8.8.8.8 DNS on " +
                        AdapterName() + " (" + error +
                        "). VPN keeps running; Store/Xbox login may still fail.");
            return;
        }
        auto now = ParseDnsServers(content);
        if (now.contains("8.8.8.8")) {
            MW_show_log("[VPN] dns: " + AdapterName() +
                        " DNS set to 8.8.8.8, 8.8.4.4 (previous restored on VPN stop).");
        } else {
            MW_show_log("[VPN] dns: WARNING script ran but " + AdapterName() +
                        " does not show 8.8.8.8; see " + LogPath() +
                        ". VPN keeps running.");
        }
    }

    void ApplyAsync() {
        int gen = ++generation;
        runOnNewThread([gen] { ApplyBlocking(gen); });
    }

    bool Restore() {
        ++generation; // cancel any pending apply poll
        if (!dataStore->vpn_tun_dns_applied) return true;
        auto prev = dataStore->vpn_tun_dns_prev.split(";", Qt::SkipEmptyParts);
        if (!AdapterExists()) {
            MW_show_log("[VPN] dns: adapter " + AdapterName() +
                        " already gone; clearing saved TUN DNS state.");
            dataStore->vpn_tun_dns_applied = false;
            dataStore->vpn_tun_dns_prev = "";
            dataStore->Save();
            return true;
        }
        QString error;
        auto content = RunScriptElevated("vpn-tun-dns-restore.bat",
                                         BuildRestoreScript(prev, LogPath()), &error);
        if (content.isEmpty()) {
            MW_show_log("[VPN] dns: WARNING could not restore previous DNS on " +
                        AdapterName() + " (" + error + "); will retry on next start.");
            return false;
        }
        dataStore->vpn_tun_dns_applied = false;
        dataStore->vpn_tun_dns_prev = "";
        dataStore->Save();
        MW_show_log("[VPN] dns: restored previous DNS on " + AdapterName() +
                    (prev.isEmpty() ? QString(" (automatic).")
                                    : " (" + prev.join(", ") + ")."));
        return true;
    }

    void RecoverOnStartup() {
        if (!dataStore->vpn_tun_dns_applied) return;
        MW_show_log("[VPN] dns: previous run left TUN DNS applied; restoring.");
        Restore();
    }
#else
    void ApplyAsync() {
        MW_show_log("[VPN] dns: TUN adapter DNS is Windows-only; nothing applied.");
    }
    bool Restore() { return true; }
    void RecoverOnStartup() {}
#endif

} // namespace NekoRay::vpntundns
