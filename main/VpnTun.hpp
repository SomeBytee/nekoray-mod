#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>

// mod31: VPN (TUN) Microsoft Store / login fix.
//
// Symptom: VPN mode on (System stack, MTU 1500, IPv6 off,
// Strict Route off, FakeDNS on, empty bypass list), Microsoft
// Store / account login fails with 0x800704cf ("you'll need
// the Internet for this") on every profile; Netch with Bypass
// LAN fails the same way, so Bypass LAN alone was never the
// difference. Ranked causes this code addresses, best-effort
// (Store login cannot be proven without real Windows; the
// [VPN] diagnostic lines below are what to send back):
//
//  1. AAAA answers into an IPv4-only TUN. With IPv6 off the
//     TUN has no inet6 address and Strict Route off, so
//     Windows still resolves AAAA (DNS was not hijacked in
//     the sidecar at all, see 2) and prefers IPv6 via the
//     physical adapter; where ISP/router IPv6 is broken or
//     filtered that is a blackhole. Browsers happy-eyeballs
//     around it, UWP/Store/NCSI often do not, and Windows
//     then reports "no Internet" (0x800704cf). Fix: in VPN
//     mode with IPv6 off, every DNS path we control is
//     IPv4-only (AAAA suppressed), so no AAAA answer can
//     strand an app on a route the TUN does not carry.
//  2. Sidecar DNS was never hijacked. The bundled sidecar
//     template only sent nekoray_core's own port-53 traffic
//     to dns-out (a dead "dns-in" inbound rule aside); app
//     DNS either leaked to the LAN/adapter resolver (real
//     A+AAAA answers, possibly filtered) or rode the SOCKS
//     inbound to the main core's dns-out. Fix: protocol:dns
//     hijack in the sidecar, AFTER the Split chain rules (so
//     split apps keep their own DNS path) and after an
//     external-core port-53 direct rule (so a core resolving
//     its own server never loops through the proxy it
//     provides), resolving via dns-remote detoured through
//     the main SOCKS inbound (consistent with the profile),
//     or dns-direct in white-list VPN mode.
//  3. NCSI / Store / login domains could take a different
//     route than everything else (bypass preset, FakeDNS
//     answer, direct DNS). If the NCSI probe
//     (msftconnecttest.com) fails, Windows declares no
//     Internet and Store/login refuse even while browsing
//     works. Fix: Microsoft Store/login/NCSI domains are
//     always routed to the proxy in VPN mode (the checkbox
//     still governs System Proxy mode), resolved for real
//     (never a FakeDNS answer), IPv4-only when IPv6 is off.
//  4. WinHTTP leftover. The Microsoft-services sub-option
//     points machine WinHTTP at 127.0.0.1:<httpPort>; turning
//     VPN on never looked at it. If System Proxy was turned
//     off incompletely (or the loopback exemption was
//     removed while WinHTTP still points at us), Store/UWP
//     tries a dead loopback proxy and gets exactly
//     0x800704cf, TUN or not. Fix: on VPN enable, read
//     WinHTTP (no admin needed), log it, and restore our
//     own leftover exactly when System Proxy is off; a
//     foreign WinHTTP proxy is only logged, never touched.
//     Loopback exemption is only needed for that loopback
//     proxy path; plain TUN traffic needs none.
//  5. MTU 1500 on the TUN plus proxy encapsulation is a
//     PMTUD blackhole for large TLS flights (login tokens,
//     Store payloads) on PPPoE/filtered paths. Fix: the
//     effective TUN MTU is clamped to 1400 (stored setting
//     untouched, logged); values <= 1400 are respected.
//  6. Empty bypass captured LAN/private/link-local/
//     multicast into the proxy, which cannot dial them
//     (router, LAN DNS, discovery, NCSI gateway checks).
//     Fix: Netch-style Bypass LAN by default in VPN mode
//     (private/LAN/link-local/CGNAT/multicast direct),
//     after the user's own VPN CIDR/process rules so a
//     custom white-list entry still wins, and after the
//     Split chain. DNS to a LAN resolver is still hijacked
//     first (rule order), so answers stay consistent.
//  7. Internal-TUN IPv6 bug: vpn_ipv6 overwrote
//     inet4_address with the IPv6 prefix instead of setting
//     inet6_address, so IPv6-on internal TUN was malformed.
//
// Everything here is pure (no DataStore, no processes) so
// test/mod31_vpn_harness.cpp can assert the generated
// configs for both cores and the sidecar. ConfigBuilder and
// MsServices/MainWindow supply the state.
namespace NekoRay::vpntun {

    // ---- Microsoft Store / login / NCSI domains ----
    // Suffix match unless full:. Broad microsoft.com/live.com/
    // windows.com suffixes are deliberate in VPN/MS mode: the
    // Store, account broker, licensing, WNS and update all
    // hop between subdomains, and a missed one taking the
    // direct route while the rest take the proxy is exactly
    // the inconsistency that breaks login.
    inline QStringList MicrosoftServiceDomains() {
        return {
            "domain:microsoft.com", "domain:live.com",
            "domain:microsoftonline.com", "domain:windows.com",
            "domain:msftconnecttest.com", "domain:msftncsi.com",
            "domain:windowsupdate.com", "domain:passport.net",
            "domain:xboxlive.com", "domain:xbox.com",
            "domain:msauth.net", "domain:msftauth.net",
            "domain:windows.net",
            "full:img-prod-cms-rt-microsoft-com.akamaized.net",
            "full:store-images.microsoft.com",
            "full:pti.store.microsoft.com",
        };
    }

    // Bare suffixes (for sing-box domain_suffix rules).
    inline QStringList MicrosoftDomainSuffixes() {
        QStringList out;
        for (const auto &d: MicrosoftServiceDomains()) {
            if (d.startsWith("domain:")) out << d.mid(7);
        }
        return out;
    }
    inline QStringList MicrosoftDomainFull() {
        QStringList out;
        for (const auto &d: MicrosoftServiceDomains()) {
            if (d.startsWith("full:")) out << d.mid(5);
        }
        return out;
    }

    // ---- Bypass LAN (private / LAN / link-local / multicast) ----
    inline QStringList PrivateBypassCidrsV4() {
        return {
            "0.0.0.0/8",        // "this host" / software scope
            "10.0.0.0/8",       // RFC1918
            "100.64.0.0/10",    // CGNAT shared address space
            "127.0.0.0/8",      // loopback
            "169.254.0.0/16",   // link-local
            "172.16.0.0/12",    // RFC1918 (incl. TUN 172.19.0.0/28)
            "192.0.0.0/24",     // IETF special registry
            "192.0.2.0/24",     // TEST-NET-1
            "192.168.0.0/16",   // RFC1918 LAN
            "198.18.0.0/15",    // benchmarking / FakeDNS pool: see below
            "198.51.100.0/24",  // TEST-NET-2
            "203.0.113.0/24",   // TEST-NET-3
            "240.0.0.0/4",      // reserved
            "255.255.255.255/32",
        };
    }
    // NOTE on 198.18.0.0/15: that is also the FakeDNS pool.
    // It is NOT in the direct list actually emitted (see
    // BypassLanCidrs): a cached fake answer must still reach
    // the main core so sniffing can map it back to its
    // domain. It stays listed above only for documentation;
    // BypassLanCidrs() excludes it.
    inline QStringList PrivateBypassCidrsV6() {
        return {
            "::1/128",      // loopback
            "fc00::/7",     // unique local
            "fe80::/10",    // link-local
        };
    }
    inline QStringList MulticastCidrs() {
        return {"224.0.0.0/4", "ff00::/8"};
    }
    // What is actually emitted as direct in VPN mode.
    inline QStringList BypassLanCidrs(bool ipv6) {
        QStringList out;
        for (const auto &c: PrivateBypassCidrsV4()) {
            if (c == "198.18.0.0/15") continue; // FakeDNS pool: proxy, sniff maps it back
            out << c;
        }
        if (ipv6) out << PrivateBypassCidrsV6();
        out << MulticastCidrs();
        return out;
    }

    // ---- MTU ----
    // Respect the user's value up to a safe ceiling; above it
    // the TUN+proxy path blackholes on PMTUD. Stored setting
    // is never rewritten, only the generated config clamps.
    inline constexpr int kMaxSafeVpnMtu = 1400;
    inline int EffectiveVpnMtu(int userMtu) {
        if (userMtu <= 0) return kMaxSafeVpnMtu;
        return userMtu > kMaxSafeVpnMtu ? kMaxSafeVpnMtu : userMtu;
    }

    // ---- DNS strategy (AAAA suppression) ----
    // VPN on + IPv6 off => IPv4-only on every DNS path we
    // generate, whatever the stored strategy says (logged).
    // Otherwise the user's strategy is passed through.
    inline QString V2RayDnsStrategy(bool vpn, bool ipv6, const QString &userStrategy) {
        if (vpn && !ipv6) return "UseIPv4";
        return userStrategy;
    }
    inline QString SingBoxDnsStrategy(bool vpn, bool ipv6, const QString &userStrategy) {
        if (vpn && !ipv6) return "ipv4_only";
        return userStrategy;
    }

    // ---- WinHTTP leftover decision (pure) ----
    enum class WinHttpAction {
        None,                    // direct access: nothing to do
        ConsistentSystemProxy,   // ours, System Proxy on: Store via loopback proxy, rest via TUN, same profile
        RestoreOurs,             // ours, System Proxy off, we applied it: restore previous exactly
        WarnOursUnknownPrev,     // ours, System Proxy off, no saved previous: warn, do not guess-clear
        Foreign,                 // someone else's proxy: log only, never touch
    };
    inline bool WinHttpPointsAtUs(const QString &proxy, int httpPort, int socksPort) {
        auto p = proxy.trimmed().toLower();
        if (p.isEmpty()) return false;
        // netsh may show "127.0.0.1:2081" or per-protocol forms.
        for (int port: {httpPort, socksPort}) {
            if (port <= 0) continue;
            if (p.contains(QString("127.0.0.1:%1").arg(port)) ||
                p.contains(QString("localhost:%1").arg(port))) {
                return true;
            }
        }
        return false;
    }
    inline WinHttpAction DecideWinHttpForVpn(const QString &curProxy, int httpPort, int socksPort,
                                             bool msApplied, bool systemProxyOn) {
        if (curProxy.trimmed().isEmpty()) return WinHttpAction::None;
        if (!WinHttpPointsAtUs(curProxy, httpPort, socksPort)) return WinHttpAction::Foreign;
        if (systemProxyOn) return WinHttpAction::ConsistentSystemProxy;
        return msApplied ? WinHttpAction::RestoreOurs : WinHttpAction::WarnOursUnknownPrev;
    }

    // ---- sing-box rule builders (internal TUN + sidecar) ----
    inline QJsonObject DnsHijackRule() {
        return {{"protocol", "dns"}, {"outbound", "dns-out"}};
    }
    inline QJsonObject BypassLanRule(bool ipv6, const QString &outbound) {
        QJsonArray cidrs;
        for (const auto &c: BypassLanCidrs(ipv6)) cidrs << c;
        return {{"ip_cidr", cidrs}, {"outbound", outbound}};
    }
    inline QJsonObject MicrosoftRouteRule(const QString &outbound) {
        QJsonArray suffix, full;
        for (const auto &s: MicrosoftDomainSuffixes()) suffix << s;
        for (const auto &f: MicrosoftDomainFull()) full << f;
        return {{"domain_suffix", suffix}, {"domain", full}, {"outbound", outbound}};
    }
    // External cores resolving their own server must not be
    // DNS-hijacked into the proxy they themselves provide.
    inline QJsonObject ExternalCoreDnsDirectRule(const QStringList &processNames) {
        QJsonArray names;
        for (const auto &n: processNames) names << n;
        return {{"port", 53}, {"process_name", names}, {"outbound", "direct"}};
    }

    // ---- internal TUN inbound (sing-box core) ----
    struct TunParams {
        QString interfaceName = "nekoray-tun";
        int userMtu = 1500;
        QString stack = "system";
        bool strictRoute = false;
        bool ipv6 = false;
        bool sniff = true;
        bool sniffOverride = true;
        QString domainStrategy; // sing-box name, may be empty
    };
    inline QJsonObject BuildInternalTunInbound(const TunParams &p) {
        QJsonObject o;
        o["tag"] = "tun-in";
        o["type"] = "tun";
        o["interface_name"] = p.interfaceName;
        o["auto_route"] = true;
        o["endpoint_independent_nat"] = true;
        o["mtu"] = EffectiveVpnMtu(p.userMtu);
        o["stack"] = p.stack;
        o["strict_route"] = p.strictRoute;
        o["inet4_address"] = "172.19.0.1/28";
        // mod31 fix: this used to overwrite inet4_address.
        if (p.ipv6) o["inet6_address"] = "fdfe:dcba:9876::1/126";
        if (p.sniff) {
            o["sniff"] = true;
            o["sniff_override_destination"] = p.sniffOverride;
        }
        // IPv4-only TUN must not resolve sniffed domains to AAAA.
        o["domain_strategy"] = SingBoxDnsStrategy(true, p.ipv6, p.domainStrategy);
        return o;
    }

    // ---- V2Ray/Xray DNS servers ----
    // Order is load-bearing: v2ray picks the first server
    // whose domains match (fallback disabled_if_any_match).
    // In VPN mode with FakeDNS on, Microsoft/NCSI domains get
    // a real remote server FIRST and are removed from the
    // FakeDNS domain list, so Store/login/NCSI never receive
    // a fake answer. Strategies are IPv4-only when the TUN
    // has no IPv6.
    struct V2RayDnsParams {
        bool vpn = false;
        bool ipv6 = false;
        bool fakeDns = false;
        bool forTest = false;
        QString remoteDns = "8.8.8.8";
        QString remoteStrategy;
        QString directDns = "localhost"; // already https+local-rewritten by caller
        QString directStrategy;
        QStringList remoteDomains; // proxy_domain (+ MS when active)
        QStringList directDomains;
    };
    inline QJsonArray BuildV2RayDnsServers(const V2RayDnsParams &p) {
        QJsonArray servers;
        auto toArray = [](const QStringList &l) {
            QJsonArray a;
            for (const auto &s: l) a << s;
            return a;
        };
        const QString remoteStrategy = V2RayDnsStrategy(p.vpn, p.ipv6, p.remoteStrategy);
        const QString directStrategy = V2RayDnsStrategy(p.vpn, p.ipv6, p.directStrategy);
        if (!p.forTest) {
            if (p.vpn && p.fakeDns) {
                // Real answers for Microsoft/NCSI, before FakeDNS.
                servers += QJsonObject{
                    {"address", p.remoteDns},
                    {"domains", toArray(MicrosoftServiceDomains())},
                    {"queryStrategy", remoteStrategy},
                };
                QStringList fakeDomains;
                for (const auto &d: p.remoteDomains) {
                    if (!MicrosoftServiceDomains().contains(d)) fakeDomains << d;
                }
                servers += QJsonObject{
                    {"address", "fakedns"},
                    {"domains", toArray(fakeDomains)},
                    {"queryStrategy", remoteStrategy},
                };
            } else {
                servers += QJsonObject{
                    {"address", p.fakeDns ? QString("fakedns") : p.remoteDns},
                    {"domains", toArray(p.remoteDomains)},
                    {"queryStrategy", remoteStrategy},
                };
            }
        }
        servers += QJsonObject{
            {"address", p.directDns},
            {"fallbackStrategy", "disabled"},
            {"queryStrategy", directStrategy},
            {"domains", toArray(p.directDomains)},
        };
        return servers;
    }

    // remote_dns is free text shared by both cores; v2ray
    // spellings must not make the sing-box sidecar refuse to
    // start (that would take the whole TUN down).
    inline QString SanitizeSidecarRemoteDns(const QString &remoteDns) {
        auto r = remoteDns.trimmed();
        if (r.isEmpty() || r == "localhost" || r == "fakedns") return "8.8.8.8";
        r.replace("https+local://", "https://");
        r.replace("tcp+local://", "tcp://");
        r.replace("udp+local://", "udp://");
        return r;
    }

    // ---- sidecar template rendering ----
    // Placeholder substitution only; ConfigBuilder builds the
    // rule strings (Split chain, user process/CIDR, external
    // cores) and passes them in. A user override template
    // without the new placeholders simply keeps its old DNS
    // behaviour (diagnostic line says so); injected rules
    // still reference dns-out, which old templates have.
    struct SidecarParams {
        bool ipv6 = false;
        int userMtu = 1500;
        QString stack = "system";
        bool strictRoute = false;
        bool whiteList = false; // vpn_rule_white
        QString tunName = "nekoray-tun";
        QString processNameRule; // leading-comma rule JSON(s)
        QString cidrRule;        // leading-comma rule JSON(s)
        QString splitSocksOutbound; // trailing-comma outbound JSON(s)
        QString socksUserPass;
        int socksPort = 2080;
        QString underlyingDns = "underlying://0.0.0.0";
        QString remoteDns = "8.8.8.8";
        bool sniff = true;
        bool sniffOverride = true;
    };
    inline QString RenderSidecarTemplate(QString config, const SidecarParams &p) {
        const QString strategy = SingBoxDnsStrategy(true, p.ipv6, "");
        config.replace("%IPV6_ADDRESS%",
                       p.ipv6 ? QString(R"("inet6_address": "fdfe:dcba:9876::1/126",)") : QString());
        config.replace("%MTU%", QString::number(EffectiveVpnMtu(p.userMtu)));
        config.replace("%STACK%", p.stack);
        config.replace("%PROCESS_NAME_RULE%", p.processNameRule);
        config.replace("%CIDR_RULE%", p.cidrRule);
        config.replace("%TUN_NAME%", p.tunName);
        config.replace("%STRICT_ROUTE%", p.strictRoute ? "true" : "false");
        config.replace("%SOCKS_USER_PASS%", p.socksUserPass);
        config.replace("%FINAL_OUT%", p.whiteList ? "direct" : "nekoray-socks");
        config.replace("%DNS_ADDRESS%", p.underlyingDns);
        config.replace("%DNS_REMOTE_ADDRESS%", p.remoteDns);
        // White-list mode: unlisted apps go direct, so their
        // DNS must too; otherwise DNS is remote-via-proxy.
        config.replace("%DNS_FINAL%", p.whiteList ? "dns-direct" : "dns-remote");
        config.replace("%DNS_STRATEGY_LINE%",
                       strategy.isEmpty() ? QString()
                                          : QString(R"("strategy": "%1",)").arg(strategy));
        config.replace("%TUN_DOMAIN_STRATEGY_LINE%",
                       strategy.isEmpty() ? QString()
                                          : QString(R"("domain_strategy": "%1",)").arg(strategy));
        config.replace("%SNIFF%", p.sniff ? "true" : "false");
        config.replace("%SNIFF_OVERRIDE%", p.sniffOverride ? "true" : "false");
        config.replace("%PORT%", QString::number(p.socksPort));
        if (config.contains("%SPLIT_SOCKS_OUTBOUND%")) {
            config.replace("%SPLIT_SOCKS_OUTBOUND%", p.splitSocksOutbound);
        } else if (!p.splitSocksOutbound.isEmpty()) {
            auto at = config.indexOf("\"outbounds\"");
            auto bracket = at >= 0 ? config.indexOf('[', at) : -1;
            if (bracket >= 0) config.insert(bracket + 1, p.splitSocksOutbound);
        }
        return config;
    }

    // ---- diagnostics ----
    // One block the user can copy from the log and send.
    struct DiagParams {
        QString path; // "internal-tun (sing-box)" / "sidecar (sing-box TUN -> main SOCKS)" / "main core (v2ray/xray)"
        QString tunName = "nekoray-tun";
        bool ipv6 = false;
        int userMtu = 1500;
        QString stack = "system";
        bool strictRoute = false;
        bool whiteList = false;
        bool fakeDns = false;
        bool fakeDnsApplicable = true; // false in sing-box mode
        QString remoteDns = "8.8.8.8";
        QString directDns = "localhost";
        int customCidrCount = 0;
        int customProcessCount = 0;
        bool systemProxyOn = false;
        bool splitActive = false;
        bool templateOverride = false; // user vpn/sing-box-vpn.json
        QString winHttpProxy;          // empty = direct / unknown (see winHttpKnown)
        bool winHttpKnown = false;
    };
    inline QStringList DiagnosticLines(const DiagParams &p) {
        QStringList lines;
        const int mtu = EffectiveVpnMtu(p.userMtu);
        lines << QString("[VPN] diag path=%1 tun=%2 addr4=172.19.0.1/28 addr6=%3 "
                         "auto_route=on routes=%4 stack=%5 strict_route=%6")
                     .arg(p.path, p.tunName,
                          p.ipv6 ? "fdfe:dcba:9876::1/126" : "none (IPv6 off)",
                          p.ipv6 ? "0.0.0.0/1+128.0.0.0/1,::/1+8000::/1"
                                 : "0.0.0.0/1+128.0.0.0/1 only",
                          p.stack, p.strictRoute ? "on" : "off");
        lines << QString("[VPN] diag mtu user=%1 effective=%2%3")
                     .arg(p.userMtu).arg(mtu)
                     .arg(mtu != p.userMtu
                              ? " (clamped: 1500-class TUN MTU + proxy encapsulation "
                                "blackholes on PMTUD; stored setting unchanged)"
                              : "");
        lines << QString("[VPN] diag dns hijack=protocol:dns->dns-out (after Split chain, "
                         "external-core port53 direct) final=%1 remote=%2 direct=%3 strategy=%4%5")
                     .arg(p.whiteList ? "dns-direct (white-list mode)" : "dns-remote (via proxy)",
                          p.remoteDns, p.directDns,
                          p.ipv6 ? "user" : "ipv4_only/UseIPv4",
                          p.ipv6 ? "" : " (AAAA suppressed: IPv4-only TUN)");
        lines << QString("[VPN] diag fakedns=%1 microsoft/ncsi route=proxy (forced in VPN mode, "
                         "%2 domain rules, real DNS answers, never fake)")
                     .arg(!p.fakeDnsApplicable ? "n/a (sing-box core)"
                          : p.fakeDns        ? "on (Microsoft/NCSI excluded)"
                                             : "off")
                     .arg(MicrosoftServiceDomains().size());
        lines << QString("[VPN] diag bypass-lan=direct (%1 ranges incl. private/LAN/link-local/"
                         "multicast; FakeDNS pool 198.18.0.0/15 stays proxied) "
                         "custom cidr=%2 process=%3 mode=%4")
                     .arg(BypassLanCidrs(p.ipv6).size())
                     .arg(p.customCidrCount).arg(p.customProcessCount)
                     .arg(p.whiteList ? "white-list" : "bypass-list");
        lines << QString("[VPN] diag system-proxy=%1 split=%2 winhttp=%3%4")
                     .arg(p.systemProxyOn ? "on" : "off",
                          p.splitActive ? "active (chain rules first)" : "off",
                          !p.winHttpKnown ? "unknown (not read on this path)"
                          : p.winHttpProxy.trimmed().isEmpty() ? "direct (no proxy)"
                                                                : p.winHttpProxy.trimmed(),
                          p.templateOverride
                              ? " WARNING: user vpn/sing-box-vpn.json override in use; "
                                "new DNS placeholders may be missing from it"
                              : "");
        if (!p.strictRoute) {
            lines << "[VPN] diag note: Strict Route is off; Windows multihomed DNS may still "
                     "query the physical adapter in parallel. If Store/login still fails with "
                     "the lines above, try Strict Route on and send this block either way.";
        }
        return lines;
    }

    inline int CountNonEmptyLines(const QString &text) {
        int n = 0;
        for (const auto &line: text.split('\n')) {
            auto t = line.trimmed();
            if (!t.isEmpty() && !t.startsWith('#')) n++;
        }
        return n;
    }

} // namespace NekoRay::vpntun
