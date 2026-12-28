#pragma once

#include <QString>
#include <QStringList>

// mod36: give the VPN TUN adapter (nekoray-tun, 172.19.0.1/28)
// its own DNS servers (8.8.8.8 + 8.8.4.4) while VPN mode is on.
//
// Why: Microsoft Store / Xbox login fails in VPN mode with
// 0x800704cf. The TUN adapter itself has no DNS server assigned,
// so system-resolver queries go to the physical adapter's
// resolver (e.g. a LAN AdGuard) and get routed into the TUN /
// through the proxy, which cannot reach a LAN address. Browsers
// mask this with cache/DoH; the Store/WAM login does not. The
// user asked for exactly this fix: the sing-tun adapter gets
// 8.8.8.8 on itself. Nothing else about VPN changes (no DNS
// hijack rules, no MTU, no bypass rules -- the mod31 bundle of
// VPN changes broke VPN entirely and was reverted in mod34).
//
// Lifecycle: ApplyAsync() polls for the adapter after VPN start,
// snapshots its previous DNS servers into DataStore (persisted
// before anything changes, for crash recovery), then sets
// 8.8.8.8/8.8.4.4 via elevated netsh (validate=no; direct when
// already admin, one UAC prompt otherwise). Declining UAC only
// logs a [VPN] dns warning -- VPN keeps running. Restore() puts
// back the snapshotted servers (or automatic/DHCP when there
// were none) on VPN stop and exit; RecoverOnStartup() does the
// same after a crash (adapter gone = just clear the state).
namespace NekoRay::vpntundns {

    QString AdapterName();
    QStringList DnsServers();

    // Pure helpers (unit-tested in test/mod36_harness.cpp).
    // Parse `netsh interface ipv4 show dnsservers` output:
    // returns the configured IPv4 servers in order; *automatic
    // is set when the adapter uses DHCP/automatic (or none).
    QStringList ParseDnsServers(const QString &netshOutput, bool *automatic = nullptr);
    QString BuildApplyScript(const QString &logPath);
    // prev empty = restore automatic (DHCP).
    QString BuildRestoreScript(const QStringList &prev, const QString &logPath);

    // Windows only; other platforms log and do nothing.
    // Non-blocking: polls for the adapter on a worker thread.
    void ApplyAsync();
    // Synchronous restore; safe to call when nothing applied.
    bool Restore();
    // Crash recovery at startup (previous run left DNS applied
    // and VPN will not be restored this run).
    void RecoverOnStartup();

} // namespace NekoRay::vpntundns
