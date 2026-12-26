// Test harness for mod21: VPN Mode toggle while a profile is
// running auto-restarts it (no more "Current server is
// incompatible with VPN" for external-core profiles).
// Covers: toggle plan state machine (enable/disable x
// running/not x external sidecar/internal TUN, rollback
// orders), external-core process bypass rule in the TUN
// sidecar config (incl. user template override + Split chain
// precedence), and NeedExternal mode switching that the
// restart relies on (Hysteria2 direct<->mapping, port-hop and
// DNSTT DoH staying direct, WG/SSH/Xray mapping).
// Build like test/mod19_harness.cpp (see its header), with
// this file instead; run in a scratch dir.
#include <QApplication>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include "db/ConfigBuilder.hpp"
#include "db/Database.hpp"
#include "fmt/includes.h"
#include "main/VpnToggle.hpp"

static int failures = 0;
static int checks = 0;

#define CHECK(cond, msg)                                                                 \
    do {                                                                                 \
        checks++;                                                                        \
        if (!(cond)) {                                                                   \
            failures++;                                                                  \
            qWarning() << "FAIL:" << msg << " (line" << __LINE__ << ")";                 \
        } else {                                                                         \
            qInfo() << "ok:" << msg;                                                     \
        }                                                                                \
    } while (0)

using namespace NekoRay::vpntoggle;

static bool stepsEq(const QList<Step> &a, std::initializer_list<Step> b) {
    return a == QList<Step>(b);
}

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    Q_INIT_RESOURCE(flags);
    MW_show_log = [](const QString &log) { qInfo() << "[log]" << log; };
    auto *ds = NekoRay::dataStore;

    // ---- toggle plan: external TUN sidecar ----
    {
        auto p = MakePlan(true, false, true, false);
        CHECK(!p.noop && p.restartProfile &&
                  stepsEq(p.steps, {Step::SetVpnFlag, Step::RestartProfile,
                                    Step::StartSidecar, Step::SaveRemember}),
              "enable+running: flag, restart profile, then TUN (never expose direct core)");
        CHECK(stepsEq(p.onRestartFail, {Step::RollbackFlag, Step::RollbackRestart}),
              "enable restart-fail rollback: flag back, restart old mode");
        CHECK(stepsEq(p.onSidecarFail, {Step::RollbackFlag, Step::RollbackRestart}),
              "enable sidecar-fail rollback: flag back, restart old mode");

        p = MakePlan(false, true, true, false);
        CHECK(stepsEq(p.steps, {Step::StopSidecar, Step::SetVpnFlag,
                                Step::RestartProfile, Step::SaveRemember}),
              "disable+running: TUN down first, then restart direct");
        CHECK(p.onSidecarFail.isEmpty(),
              "disable stop-fail: abort, nothing changed");
        CHECK(stepsEq(p.onRestartFail, {Step::RollbackFlag, Step::RollbackSidecar,
                                        Step::RollbackRestart}),
              "disable restart-fail rollback: flag, sidecar, restart VPN mode");

        p = MakePlan(true, false, false, false);
        CHECK(!p.restartProfile &&
                  stepsEq(p.steps, {Step::SetVpnFlag, Step::StartSidecar, Step::SaveRemember}),
              "enable+not running: no restart, just sidecar");
        p = MakePlan(false, true, false, false);
        CHECK(stepsEq(p.steps, {Step::StopSidecar, Step::SetVpnFlag, Step::SaveRemember}),
              "disable+not running: sidecar down, flag");
        CHECK(MakePlan(true, true, true, false).noop &&
                  MakePlan(false, false, true, false).noop,
              "same-state toggle is noop (no restart)");
    }

    // ---- toggle plan: sing-box internal TUN ----
    {
        auto p = MakePlan(true, false, true, true);
        CHECK(stepsEq(p.steps, {Step::SetVpnFlag, Step::RestartProfile, Step::SaveRemember}),
              "internal TUN enable+running: flag + restart (TUN inbound in config)");
        CHECK(stepsEq(p.onRestartFail, {Step::RollbackFlag, Step::RollbackRestart}),
              "internal TUN rollback restarts old mode");
        p = MakePlan(false, true, true, true);
        CHECK(stepsEq(p.steps, {Step::SetVpnFlag, Step::RestartProfile, Step::SaveRemember}),
              "internal TUN disable+running: flag + restart drops TUN");
        p = MakePlan(true, false, false, true);
        CHECK(stepsEq(p.steps, {Step::SetVpnFlag, Step::SaveRemember}),
              "internal TUN enable+not running: flag only");
    }

    // ---- external core bypass names ----
    {
        auto names = ExternalCoreProcessNames();
        for (const auto &want: {"hysteria2.exe", "wgcore.exe", "dnstt-client.exe",
                                "slipstream-client.exe", "ovpncore.exe", "sshcore.exe",
                                "xray.exe", "xray-legacy.exe", "naive.exe", "hysteria.exe"}) {
            CHECK(names.contains(want), qPrintable(QString("bypass names contain %1").arg(want)));
        }
    }

    // ---- NeedExternal switching the restart relies on ----
    {
        using namespace NekoRay::fmt;
        Hysteria2Bean hy2;
        ds->spmode_vpn = false;
        CHECK(hy2.NeedExternal(true) == 2, "hysteria2 no-VPN: direct external (old blocker)");
        ds->spmode_vpn = true;
        CHECK(hy2.NeedExternal(true) == 1, "hysteria2 VPN: mapping external (restart fixes)");
        hy2.hopPort = "20000-30000";
        CHECK(hy2.NeedExternal(true) == 2, "hysteria2 port-hop VPN: stays direct (sidecar bypass)");
        hy2.hopPort.clear();

        DnsttBean dnstt;
        dnstt.resolverType = "udp";
        CHECK(dnstt.NeedExternal(true) == 1, "dnstt udp resolver: mapping");
        dnstt.resolverType = "doh";
        CHECK(dnstt.NeedExternal(true) == 2, "dnstt DoH: direct (sidecar bypass)");

        WireGuardBean wg;
        CHECK(wg.NeedExternal(true) == 1, "wireguard/amneziawg: mapping");
        SSHBean ssh;
        CHECK(ssh.NeedExternal(true) == 1, "ssh: mapping");
        SlipstreamBean slip;
        CHECK(slip.NeedExternal(true) == 1, "slipstream: mapping");
        OpenVpnBean ovpn;
        CHECK(ovpn.NeedExternal(true) == 1, "openvpn: mapping");
        ds->spmode_vpn = false;
    }

    // ---- sidecar config: external bypass + split precedence ----
    {
        QDir().mkpath("vpn");
        QFile tpl("vpn/sing-box-vpn.json");
        tpl.open(QIODevice::WriteOnly | QIODevice::Truncate);
        // user-override style template WITHOUT external bypass
        tpl.write("{\"route\":{\"final\":\"%FINAL_OUT%\",\"rules\":["
                  "{\"process_name\":[\"nekoray_core.exe\"],\"outbound\":\"direct\"}"
                  "%PROCESS_NAME_RULE%%CIDR_RULE%]},"
                  "\"inbounds\":[{\"type\":\"tun\",\"interface_name\":\"%TUN_NAME%\","
                  "%IPV6_ADDRESS%\"mtu\":%MTU%,\"strict_route\":%STRICT_ROUTE%,"
                  "\"stack\":\"%STACK%\",\"sniff\":%SNIFF%,"
                  "\"sniff_override_destination\":%SNIFF_OVERRIDE%}],"
                  "\"outbounds\":[{\"type\":\"socks\",\"tag\":\"nekoray-socks\","
                  "%SOCKS_USER_PASS%\"server\":\"127.0.0.1\",\"server_port\":%PORT%},"
                  "{\"type\":\"direct\",\"tag\":\"direct\"}],"
                  "\"dns\":{\"servers\":[{\"tag\":\"dns-direct\",\"address\":\"%DNS_ADDRESS%\","
                  "\"detour\":\"direct\"}]}}");
        tpl.close();

        ds->split_exclusion_active = true;
        ds->split_socks_port = 25099;
        ds->split_exclusion_entries = "Discord.exe";
        ds->vpn_rule_white = false;
        ds->vpn_rule_process = "";
        auto path = NekoRay::WriteVPNSingBoxConfig();
        QFile out(path);
        out.open(QIODevice::ReadOnly);
        auto doc = QJsonDocument::fromJson(out.readAll());
        out.close();
        CHECK(!doc.isNull(), "sidecar config valid JSON");
        auto rules = doc.object()["route"].toObject()["rules"].toArray();
        auto ruleText = [&](int i) {
            return QString::fromUtf8(QJsonDocument(rules[i].toObject()).toJson(QJsonDocument::Compact));
        };
        int iSplit = -1, iExt = -1;
        for (int i = 0; i < rules.count(); i++) {
            auto t = ruleText(i);
            if (t.contains("discord.exe") && t.contains("\"outbound\":\"split-socks\"")) iSplit = i;
            if (t.contains("hysteria2.exe") && t.contains("\"outbound\":\"direct\"")) iExt = i;
        }
        CHECK(iExt >= 0, "sidecar: external cores direct bypass injected (override template too)");
        CHECK(iExt >= 0 && ruleText(iExt).contains("wgcore.exe") &&
                  ruleText(iExt).contains("dnstt-client.exe") &&
                  ruleText(iExt).contains("ovpncore.exe"),
              "sidecar: bypass covers WG/DNSTT/OpenVPN cores");
        CHECK(iSplit >= 0 && iSplit < iExt,
              "sidecar: split chain rule keeps precedence over core bypass");
        ds->split_exclusion_active = false;
        ds->split_socks_port = 0;
    }

    qInfo() << "checks:" << checks << "failures:" << failures;
    return failures == 0 ? 0 : 1;
}
