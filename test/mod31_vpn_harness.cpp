// mod31 harness: VPN TUN Microsoft Store/login fix.
// Pure logic + generated-config assertions for both cores
// and the TUN sidecar (main/VpnTun.hpp, res/vpn template).
//   g++ -std=c++17 -fPIC -I. test/mod31_vpn_harness.cpp $(pkg-config --cflags --libs Qt5Widgets Qt5Network) -o /tmp/mod31_vpn_harness
// Run from the repo root (reads res/vpn/sing-box-vpn.json).
#include <QApplication>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <cstdio>
#include "main/VpnTun.hpp"
using namespace NekoRay::vpntun;
static int failures = 0, checks = 0;
#define CHECK(c, m) do { checks++; if (!(c)) { failures++; std::printf("FAIL %d %s\n", __LINE__, m); } } while (0)

static QJsonObject Parse(const QString &json, bool *ok) {
    QJsonParseError e;
    auto doc = QJsonDocument::fromJson(json.toUtf8(), &e);
    *ok = e.error == QJsonParseError::NoError && doc.isObject();
    return doc.object();
}
static bool ArrContains(const QJsonArray &a, const QString &v) {
    for (const auto &x : a) if (x.toString() == v) return true;
    return false;
}
// Index of first route rule matching a predicate-ish key/value.
static int RuleIndex(const QJsonArray &rules, const QString &key, const QString &value) {
    for (int i = 0; i < rules.size(); i++) {
        auto r = rules[i].toObject();
        if (r.value(key).toString() == value) return i;
        if (r.value(key).isArray() && ArrContains(r.value(key).toArray(), value)) return i;
    }
    return -1;
}

int main(int argc, char **argv) {
    QApplication app(argc, argv);

    // ---- Microsoft / NCSI domain list ----
    auto ms = MicrosoftServiceDomains();
    for (const char *d : {"domain:microsoft.com", "domain:live.com",
                          "domain:microsoftonline.com", "domain:msftconnecttest.com",
                          "domain:msftncsi.com", "domain:windowsupdate.com",
                          "domain:xboxlive.com"}) {
        CHECK(ms.contains(d), "MS/NCSI domain present");
    }
    CHECK(MicrosoftDomainSuffixes().contains("msftconnecttest.com"), "NCSI suffix");
    CHECK(!MicrosoftDomainSuffixes().contains("akamaized.net"), "no broad akamai suffix");

    // ---- Bypass LAN ranges ----
    auto bypass4 = BypassLanCidrs(false);
    for (const char *c : {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                          "169.254.0.0/16", "127.0.0.0/8", "100.64.0.0/10",
                          "224.0.0.0/4", "ff00::/8"}) {
        CHECK(bypass4.contains(c), "bypass-lan range present");
    }
    CHECK(!bypass4.contains("198.18.0.0/15"), "FakeDNS pool NOT bypassed (sniff maps it back)");
    CHECK(!bypass4.contains("fc00::/7"), "no v6 ranges when IPv6 off");
    auto bypass6 = BypassLanCidrs(true);
    CHECK(bypass6.contains("fc00::/7") && bypass6.contains("fe80::/10") &&
          bypass6.contains("::1/128"), "v6 private ranges when IPv6 on");
    CHECK(!bypass6.contains("::/0") && !bypass4.contains("0.0.0.0/0"), "no default-route bypass");

    // ---- MTU clamp ----
    CHECK(EffectiveVpnMtu(1500) == 1400, "MTU 1500 clamped to 1400");
    CHECK(EffectiveVpnMtu(9000) == 1400, "MTU 9000 clamped");
    CHECK(EffectiveVpnMtu(1400) == 1400, "MTU 1400 respected");
    CHECK(EffectiveVpnMtu(1280) == 1280, "MTU 1280 respected");
    CHECK(EffectiveVpnMtu(0) == 1400, "MTU unset defaults safe");

    // ---- DNS strategy / AAAA suppression ----
    CHECK(V2RayDnsStrategy(true, false, "") == "UseIPv4", "v2ray VPN no-v6 UseIPv4");
    CHECK(V2RayDnsStrategy(true, false, "UseIPv6") == "UseIPv4", "v2ray VPN no-v6 overrides user v6");
    CHECK(V2RayDnsStrategy(true, true, "PreferIPv6") == "PreferIPv6", "v2ray VPN v6 keeps user");
    CHECK(V2RayDnsStrategy(false, false, "PreferIPv6") == "PreferIPv6", "v2ray non-VPN untouched");
    CHECK(SingBoxDnsStrategy(true, false, "") == "ipv4_only", "sing-box VPN no-v6 ipv4_only");
    CHECK(SingBoxDnsStrategy(false, false, "prefer_ipv6") == "prefer_ipv6", "sing-box non-VPN untouched");

    // ---- WinHTTP leftover decision ----
    using WA = WinHttpAction;
    CHECK(DecideWinHttpForVpn("", 2081, 2080, false, false) == WA::None, "winhttp direct none");
    CHECK(DecideWinHttpForVpn("127.0.0.1:2081", 2081, 2080, true, false) == WA::RestoreOurs,
          "winhttp ours + sysproxy off + applied -> restore");
    CHECK(DecideWinHttpForVpn("127.0.0.1:2081", 2081, 2080, false, false) == WA::WarnOursUnknownPrev,
          "winhttp ours unknown prev -> warn only");
    CHECK(DecideWinHttpForVpn("127.0.0.1:2081", 2081, 2080, true, true) == WA::ConsistentSystemProxy,
          "winhttp ours + sysproxy on -> consistent");
    CHECK(DecideWinHttpForVpn("127.0.0.1:2080", 2081, 2080, true, false) == WA::RestoreOurs,
          "winhttp ours via socks port recognised");
    CHECK(DecideWinHttpForVpn("proxy.example.com:8080", 2081, 2080, true, false) == WA::Foreign,
          "winhttp foreign untouched");
    CHECK(DecideWinHttpForVpn("127.0.0.1:9999", 2081, 2080, true, false) == WA::Foreign,
          "winhttp other local port foreign");

    // ---- internal TUN inbound (sing-box core) ----
    {
        TunParams tp; tp.userMtu = 1500; tp.ipv6 = false; tp.stack = "system";
        auto o = BuildInternalTunInbound(tp);
        CHECK(o["inet4_address"].toString() == "172.19.0.1/28", "tun inet4");
        CHECK(!o.contains("inet6_address"), "tun no inet6 when IPv6 off");
        CHECK(o["mtu"].toInt() == 1400, "tun mtu clamped");
        CHECK(o["auto_route"].toBool() && o["stack"].toString() == "system", "tun auto_route/system");
        CHECK(o["domain_strategy"].toString() == "ipv4_only", "tun domain_strategy ipv4_only");
        tp.ipv6 = true;
        o = BuildInternalTunInbound(tp);
        CHECK(o["inet4_address"].toString() == "172.19.0.1/28", "tun inet4 kept with IPv6 on (bug fix)");
        CHECK(o["inet6_address"].toString() == "fdfe:dcba:9876::1/126", "tun inet6 set separately");
        CHECK(o["domain_strategy"].toString().isEmpty(), "tun v6 no forced strategy");
    }

    // ---- V2Ray DNS servers ----
    {
        V2RayDnsParams p;
        p.vpn = true; p.ipv6 = false; p.fakeDns = true;
        p.remoteDomains = QStringList{"domain:example.com", "domain:microsoft.com",
                                      "domain:msftconnecttest.com"};
        p.directDomains = QStringList{"domain:lan.example"};
        auto servers = BuildV2RayDnsServers(p);
        CHECK(servers.size() == 3, "v2ray dns: ms-real + fakedns + direct");
        auto msSrv = servers[0].toObject();
        CHECK(msSrv["address"].toString() == "8.8.8.8", "MS server real remote, first");
        CHECK(ArrContains(msSrv["domains"].toArray(), "domain:microsoft.com") &&
              ArrContains(msSrv["domains"].toArray(), "domain:msftconnecttest.com"),
              "MS/NCSI on real server");
        CHECK(msSrv["queryStrategy"].toString() == "UseIPv4", "MS server UseIPv4");
        auto fake = servers[1].toObject();
        CHECK(fake["address"].toString() == "fakedns", "fakedns second");
        CHECK(ArrContains(fake["domains"].toArray(), "domain:example.com"), "fake keeps user domains");
        CHECK(!ArrContains(fake["domains"].toArray(), "domain:microsoft.com"),
              "fake excludes Microsoft");
        CHECK(fake["queryStrategy"].toString() == "UseIPv4", "fakedns UseIPv4 in VPN no-v6");
        CHECK(servers[2].toObject()["queryStrategy"].toString() == "UseIPv4",
              "direct DNS UseIPv4 in VPN no-v6");
        // Non-VPN: exactly the old shape.
        p.vpn = false;
        servers = BuildV2RayDnsServers(p);
        CHECK(servers.size() == 2 && servers[0].toObject()["address"].toString() == "fakedns",
              "non-VPN fakedns unchanged");
        CHECK(servers[0].toObject()["queryStrategy"].toString().isEmpty(),
              "non-VPN strategy untouched");
        // VPN, FakeDNS off: single remote, still UseIPv4.
        p.vpn = true; p.fakeDns = false;
        servers = BuildV2RayDnsServers(p);
        CHECK(servers.size() == 2 && servers[0].toObject()["address"].toString() == "8.8.8.8" &&
              servers[0].toObject()["queryStrategy"].toString() == "UseIPv4",
              "VPN no-fake remote UseIPv4");
        // forTest: direct only.
        p.forTest = true;
        servers = BuildV2RayDnsServers(p);
        CHECK(servers.size() == 1, "forTest direct only");
    }

    // ---- sidecar template rendering ----
    QFile tpl("res/vpn/sing-box-vpn.json");
    CHECK(tpl.open(QIODevice::ReadOnly), "sidecar template readable (run from repo root)");
    const QString tplText = QString::fromUtf8(tpl.readAll());
    for (const char *ph : {"%DNS_REMOTE_ADDRESS%", "%DNS_FINAL%", "%DNS_STRATEGY_LINE%",
                           "%TUN_DOMAIN_STRATEGY_LINE%", "%PROCESS_NAME_RULE%", "%CIDR_RULE%",
                           "%SPLIT_SOCKS_OUTBOUND%", "%MTU%", "%IPV6_ADDRESS%"}) {
        CHECK(tplText.contains(ph), "template placeholder present");
    }
    auto ruleJson = [](const QJsonObject &o) {
        return "," + QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Compact));
    };
    // Assemble exactly as ConfigBuilder does: split chain,
    // external-core DNS direct, hijack, MS, user process,
    // external-core direct; user CIDR then Bypass LAN.
    auto assemble = [&](bool white) {
        SidecarParams sp;
        sp.ipv6 = false; sp.userMtu = 1500; sp.stack = "system";
        sp.strictRoute = false; sp.whiteList = white;
        sp.socksPort = 2080; sp.remoteDns = "8.8.8.8";
        QString proc;
        proc += ruleJson({{"process_name", QJsonArray{"splitapp.exe"}},
                          {"outbound", "split-socks-0"}}); // split chain marker
        proc += ruleJson(ExternalCoreDnsDirectRule({"xray.exe", "hysteria2.exe"}));
        proc += ruleJson(DnsHijackRule());
        proc += ruleJson(MicrosoftRouteRule("nekoray-socks"));
        proc += ruleJson({{"process_name", QJsonArray{"myapp.exe"}},
                          {"outbound", white ? "nekoray-socks" : "direct"}});
        proc += ruleJson({{"process_name", QJsonArray{"xray.exe"}}, {"outbound", "direct"}});
        sp.processNameRule = proc;
        sp.cidrRule = ruleJson({{"ip_cidr", QJsonArray{"45.33.32.0/24"}},
                                {"outbound", white ? "nekoray-socks" : "direct"}}) +
                      ruleJson(BypassLanRule(false, "direct"));
        sp.splitSocksOutbound =
            QString::fromUtf8(QJsonDocument(QJsonObject{
                {"type", "socks"}, {"tag", "split-socks-0"},
                {"server", "127.0.0.1"}, {"server_port", 21080}})
                                  .toJson(QJsonDocument::Compact)) + ",";
        return RenderSidecarTemplate(tplText, sp);
    };
    for (bool white : {false, true}) {
        bool ok = false;
        auto cfg = Parse(assemble(white), &ok);
        CHECK(ok, white ? "sidecar white-list JSON valid" : "sidecar JSON valid");
        auto tun = cfg["inbounds"].toArray()[0].toObject();
        CHECK(tun["mtu"].toInt() == 1400, "sidecar mtu clamped");
        CHECK(tun["inet4_address"].toString() == "172.19.0.1/28" &&
              !tun.contains("inet6_address"), "sidecar IPv4-only TUN");
        CHECK(tun["domain_strategy"].toString() == "ipv4_only", "sidecar tun ipv4_only");
        auto dns = cfg["dns"].toObject();
        CHECK(dns["final"].toString() == (white ? "dns-direct" : "dns-remote"),
              "sidecar dns final by mode");
        auto dnsServers = dns["servers"].toArray();
        CHECK(dnsServers.size() == 2, "sidecar dns remote+direct");
        CHECK(dnsServers[0].toObject()["detour"].toString() == "nekoray-socks" &&
              dnsServers[0].toObject()["strategy"].toString() == "ipv4_only",
              "sidecar dns-remote via socks, ipv4_only");
        CHECK(dnsServers[1].toObject()["detour"].toString() == "direct" &&
              dnsServers[1].toObject()["strategy"].toString() == "ipv4_only",
              "sidecar dns-direct ipv4_only");
        auto route = cfg["route"].toObject();
        CHECK(route["final"].toString() == (white ? "direct" : "nekoray-socks"),
              "sidecar final by mode");
        auto rules = route["rules"].toArray();
        int iSplit = RuleIndex(rules, "outbound", "split-socks-0");
        int iHijack = RuleIndex(rules, "protocol", "dns");
        int iMs = -1, iBypass = -1, iUserCidr = -1, iExtDns = -1;
        for (int i = 0; i < rules.size(); i++) {
            auto r = rules[i].toObject();
            if (ArrContains(r["domain_suffix"].toArray(), "msftconnecttest.com")) iMs = i;
            if (ArrContains(r["ip_cidr"].toArray(), "192.168.0.0/16")) iBypass = i;
            if (ArrContains(r["ip_cidr"].toArray(), "45.33.32.0/24")) iUserCidr = i;
            if (r["port"].toInt() == 53 && r["outbound"].toString() == "direct" &&
                ArrContains(r["process_name"].toArray(), "xray.exe")) iExtDns = i;
        }
        CHECK(iSplit >= 0 && iHijack > iSplit, "split chain before DNS hijack (split DNS untouched)");
        CHECK(iExtDns > iSplit && iExtDns < iHijack, "external-core DNS direct before hijack");
        CHECK(iMs > iHijack, "MS route after hijack");
        CHECK(rules[iMs].toObject()["outbound"].toString() == "nekoray-socks",
              "MS/NCSI -> proxy in sidecar");
        CHECK(iUserCidr >= 0 && iBypass > iUserCidr, "custom CIDR before Bypass LAN");
        CHECK(rules[iBypass].toObject()["outbound"].toString() == "direct", "Bypass LAN direct");
        CHECK(ArrContains(rules[iBypass].toObject()["ip_cidr"].toArray(), "224.0.0.0/4"),
              "multicast direct in Bypass LAN");
        // No multicast block, no mDNS port block, core DNS direct.
        bool multicastBlocked = false, mdnsBlocked = false;
        for (const auto &rv : rules) {
            auto r = rv.toObject();
            if (r["outbound"].toString() == "block" &&
                ArrContains(r["ip_cidr"].toArray(), "224.0.0.0/3")) multicastBlocked = true;
            if (r["outbound"].toString() == "block" && r["port"].isArray()) {
                for (const auto &pv : r["port"].toArray())
                    if (pv.toInt() == 5353) mdnsBlocked = true;
            }
        }
        CHECK(!multicastBlocked, "multicast not blocked in VPN sidecar");
        CHECK(!mdnsBlocked, "mDNS 5353 not blocked in VPN sidecar");
        // split-socks outbound present exactly once.
        int splitOut = 0;
        for (const auto &ov : cfg["outbounds"].toArray())
            if (ov.toObject()["tag"].toString() == "split-socks-0") splitOut++;
        CHECK(splitOut == 1, "split-socks outbound injected once");
    }
    // IPv6 on: inet6 present, no forced strategy.
    {
        SidecarParams sp; sp.ipv6 = true; sp.userMtu = 1280;
        bool ok = false;
        auto cfg = Parse(RenderSidecarTemplate(tplText, sp), &ok);
        CHECK(ok, "sidecar IPv6 JSON valid");
        auto tun = cfg["inbounds"].toArray()[0].toObject();
        CHECK(tun["inet6_address"].toString() == "fdfe:dcba:9876::1/126", "sidecar inet6");
        CHECK(tun["mtu"].toInt() == 1280, "sidecar mtu respected under ceiling");
        CHECK(!tun.contains("domain_strategy"), "sidecar v6 no forced strategy");
        CHECK(!cfg["dns"].toObject()["servers"].toArray()[0].toObject().contains("strategy"),
              "sidecar v6 dns strategy omitted");
    }
    // User override template without new placeholders: split
    // outbound still injected, rendering does not corrupt it.
    {
        SidecarParams sp;
        sp.splitSocksOutbound = "{\"type\":\"socks\",\"tag\":\"split-socks-0\"},";
        QString old = "{\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}],"
                      "\"route\":{\"rules\":[] %PROCESS_NAME_RULE% %CIDR_RULE%}}";
        // (old templates place placeholders inside rules array)
        old = "{\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}]}";
        auto rendered = RenderSidecarTemplate(old, sp);
        bool ok = false;
        auto cfg = Parse(rendered, &ok);
        CHECK(ok && cfg["outbounds"].toArray()[0].toObject()["tag"].toString() == "split-socks-0",
              "override template split outbound injection kept");
    }

    CHECK(SanitizeSidecarRemoteDns("") == "8.8.8.8", "remote dns empty fallback");
    CHECK(SanitizeSidecarRemoteDns("localhost") == "8.8.8.8", "remote dns localhost fallback");
    CHECK(SanitizeSidecarRemoteDns("https+local://dns.google/dns-query") ==
              "https://dns.google/dns-query", "remote dns +local stripped for sing-box");
    CHECK(SanitizeSidecarRemoteDns("1.1.1.1") == "1.1.1.1", "remote dns plain kept");

    // ---- diagnostics ----
    {
        DiagParams d;
        d.path = "sidecar (sing-box TUN -> main SOCKS)";
        d.ipv6 = false; d.userMtu = 1500; d.fakeDns = true;
        d.customCidrCount = 0; d.customProcessCount = 0;
        auto lines = DiagnosticLines(d);
        QString all = lines.join("\n");
        for (const char *needle : {"[VPN] diag", "addr4=172.19.0.1/28", "addr6=none",
                                   "mtu user=1500 effective=1400", "clamped",
                                   "dns hijack=protocol:dns", "AAAA suppressed",
                                   "fakedns=on (Microsoft/NCSI excluded)",
                                   "microsoft/ncsi route=proxy", "bypass-lan=direct",
                                   "custom cidr=0 process=0", "winhttp=unknown",
                                   "Strict Route is off"}) {
            CHECK(all.contains(needle), "diagnostic line content");
        }
        d.strictRoute = true; d.winHttpKnown = true; d.winHttpProxy = "";
        all = DiagnosticLines(d).join("\n");
        CHECK(all.contains("winhttp=direct (no proxy)"), "diag winhttp direct");
        CHECK(!all.contains("Strict Route is off"), "no strict note when on");
    }
    CHECK(CountNonEmptyLines("a\n\n# comment\n b \n") == 2, "count custom entries");

    std::printf("mod31_vpn %d/%d\n", checks - failures, checks);
    return failures ? 1 : 0;
}
