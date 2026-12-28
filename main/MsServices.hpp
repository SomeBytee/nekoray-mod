#pragma once

#include <QString>
#include <QStringList>

// mod5: "Microsoft Store & services" sub-option of System Proxy.
//
// Microsoft services ignore the per-user WinINET system proxy Nekoray
// sets: the Store app is a UWP AppContainer (cannot connect to
// 127.0.0.1 without a loopback exemption) and Windows Update / BITS /
// Delivery Optimization / Store Install Service run as SYSTEM and use
// the machine WinHTTP proxy. Applying therefore does, in one elevated
// script (admin/UAC required):
//   1. CheckNetIsolation LoopbackExempt -a for Microsoft.* packages
//   2. netsh winhttp set proxy (+ set advproxy) to 127.0.0.1:<httpPort>
// Microsoft-domain -> proxy routing rules are injected separately by
// ConfigBuilder when the option is on. Restore removes only the
// exemptions we added and puts back the previous WinHTTP values
// (persisted in DataStore so restore works after a crash).
namespace NekoRay::ms {

    // Fallback package families if PowerShell enumeration fails.
    QStringList FallbackPackageFamilies();

    // Pure script builders (unit-tested in the harness).
    // extraBypass (mod31): additional WinHTTP bypass entries merged
    // after the local defaults in the same elevated script, so the
    // Games compatibility Riot bypass does not need a second UAC
    // prompt when both sub-options are on. Empty = mod5 behaviour
    // exactly.
    QString BuildApplyScript(int httpPort, const QStringList &families, const QString &logPath,
                             const QStringList &extraBypass = {});
    QString BuildRestoreScript(const QString &prevProxy, const QString &prevBypass,
                               const QStringList &loopbackAdded, const QString &logPath);

    // Parse `netsh winhttp show proxy` output. Returns false when the
    // output shows direct access (proxy/bypass cleared) or is empty.
    bool ParseWinHttpShow(const QString &output, QString *proxy, QString *bypass);

    // Parse `CheckNetIsolation LoopbackExempt -s` output (Name: lines).
    QStringList ParseLoopbackList(const QString &output);

    // Windows only; on other platforms logs and returns false.
    // Updates DataStore ms_* state and saves it. Never throws; on
    // failure *error says exactly what did not apply.
    bool Apply(int httpPort, QString *error = nullptr,
               const QStringList &extraBypass = {});
    bool Restore(QString *error = nullptr);

    // mod31: VPN-enable WinHTTP leftover check. Reads the
    // machine WinHTTP proxy (no admin needed), logs it as
    // [VPN] diag, and restores our own Microsoft-services
    // leftover exactly when System Proxy is off (Store/UWP
    // would otherwise try a dead 127.0.0.1 proxy and report
    // 0x800704cf despite the TUN). A foreign WinHTTP proxy is
    // only logged. Decision logic: vpntun::DecideWinHttpForVpn.
    void CheckWinHttpForVpn();

} // namespace NekoRay::ms
