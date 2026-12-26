#pragma once

#include <QString>
#include <QStringList>

// mod21: VPN mode toggle while a profile is running.
//
// Before mod21, external-core profiles started without VPN
// (Hysteria2/WireGuard/AmneziaWG/DNSTT/Slipstream/OpenVPN/SSH/
// Xray/Naive/Hysteria1: NeedExternal stat 2, "direct external")
// set need_keep_vpn_off and toggling VPN Mode on was refused
// with "Current server is incompatible with VPN. Please stop
// the server first...". The user had to stop, toggle, restart
// by hand (or switch configs and back).
//
// The incompatibility was never fundamental: the external
// core's own server connection must bypass the TUN (otherwise
// it loops TUN -> sidecar -> main SOCKS -> external core).
// Two mechanisms already provide that bypass once the profile
// config is rebuilt with spmode_vpn set:
//   * stat 1 "mapping": external core connects to a loopback
//     mapping inbound, main core forwards direct to the server;
//   * stat 2 cases that stay direct even in VPN mode
//     (Hysteria2 port hopping, DNSTT DoH/DoT): the TUN sidecar
//     config now carries a process_name direct rule for every
//     bundled external core (ExternalCoreProcessNames below),
//     the same bypass the main cores already had.
// So the toggle simply restarts the running profile in the
// new mode, in an order that never leaves a direct external
// core exposed to a live TUN, and rolls back on failure.

namespace NekoRay::vpntoggle {

    // Bundled external cores whose own server connection must
    // bypass the TUN sidecar (direct), with and without .exe
    // for sing-box process_name matching on Windows/Linux.
    inline QStringList ExternalCoreProcessNames() {
        static const QStringList bases = {
            QStringLiteral("hysteria"), QStringLiteral("hysteria2"),
            QStringLiteral("xray"), QStringLiteral("xray-legacy"),
            QStringLiteral("sshcore"), QStringLiteral("wgcore"),
            QStringLiteral("dnstt-client"), QStringLiteral("slipstream-client"),
            QStringLiteral("ovpncore"), QStringLiteral("naive"),
        };
        QStringList names;
        for (const auto &b: bases) {
            names << b << (b + QStringLiteral(".exe"));
        }
        return names;
    }

    enum class Step {
        SetVpnFlag,        // dataStore->spmode_vpn = target
        RestartProfile,    // neko_start(runningId) in new mode
        StartSidecar,      // StartVPNProcess (external TUN)
        StopSidecar,       // StopVPNProcess (external TUN)
        SaveRemember,      // persist remember_spmode
        RollbackFlag,      // spmode_vpn = previous
        RollbackRestart,   // neko_start(runningId) in old mode
        RollbackSidecar,   // restore sidecar to previous state
    };

    struct Plan {
        bool noop = false;          // already in target state
        bool restartProfile = false;
        QList<Step> steps;          // happy-path order
        QList<Step> onRestartFail;  // rollback if profile restart fails
        QList<Step> onSidecarFail;  // rollback if sidecar start/stop fails
    };

    // Pure state machine for the toggle, unit-tested by
    // test/mod21_harness.cpp. internalTun = sing-box core with
    // internal TUN (no sidecar process; the main-core restart
    // itself adds/removes the TUN inbound).
    inline Plan MakePlan(bool enable, bool currentlyEnabled, bool profileRunning, bool internalTun) {
        Plan plan;
        if (enable == currentlyEnabled) {
            plan.noop = true;
            return plan;
        }
        plan.restartProfile = profileRunning;
        if (internalTun) {
            // Flag first so the rebuilt config carries (or drops)
            // the TUN inbound, then restart the profile into it.
            plan.steps = {Step::SetVpnFlag};
            if (profileRunning) plan.steps << Step::RestartProfile;
            plan.steps << Step::SaveRemember;
            if (profileRunning) {
                plan.onRestartFail = {Step::RollbackFlag, Step::RollbackRestart};
            }
            return plan;
        }
        if (enable) {
            // Restart FIRST with the flag set (mapping/process
            // bypass config), only then raise the TUN, so a
            // direct external core is never captured by it.
            plan.steps = {Step::SetVpnFlag};
            if (profileRunning) plan.steps << Step::RestartProfile;
            plan.steps << Step::StartSidecar << Step::SaveRemember;
            if (profileRunning) {
                plan.onRestartFail = {Step::RollbackFlag, Step::RollbackRestart};
                plan.onSidecarFail = {Step::RollbackFlag, Step::RollbackRestart};
            } else {
                plan.onSidecarFail = {Step::RollbackFlag};
            }
        } else {
            // Drop the TUN first, then restart the profile back
            // to its direct (non-mapping) form.
            plan.steps = {Step::StopSidecar, Step::SetVpnFlag};
            if (profileRunning) plan.steps << Step::RestartProfile;
            plan.steps << Step::SaveRemember;
            plan.onSidecarFail = {}; // nothing changed yet, just abort
            if (profileRunning) {
                plan.onRestartFail = {Step::RollbackFlag, Step::RollbackSidecar, Step::RollbackRestart};
            }
        }
        return plan;
    }

} // namespace NekoRay::vpntoggle
