// mod31 Split DNS fix harness: capture-then-sniff.
//   g++ -std=c++17 -fPIC -I. test/mod31_split_harness.cpp \
//       $(pkg-config --cflags --libs Qt5Widgets) -o /tmp/mod31_split_harness
//   QT_QPA_PLATFORM=offscreen /tmp/mod31_split_harness
//
// Diagnosis being fixed: mod25 ProxiFyre dns Proxy mode captured
// ALL PC DNS (non-selected apps never reached the adapter /
// AdGuard resolver); mod28 removed the dns section, so port 53
// bypassed per-app rules, selected apps resolved direct through
// Dnscache, a poisoned/filtered private-range answer was never
// captured (engine bypassLan), and Discord stayed dead in every
// mode. mod31: engine config never has a dns key / empty rule,
// bypassLan always false; private core sniffs hostname, overrides
// destination, re-resolves remote-only through the tunnel;
// LAN-direct reimplemented in the private core.
#include <QApplication>
#include <QDebug>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStringList>

#include "main/AppMode.hpp"

using namespace NekoRay::appmode;
using NekoRay::AppRoutingEntry;
using NekoRay::SplitAppMode;

static int failures = 0, checks = 0;
#define CHECK(c, m)                                                        \
    do {                                                                   \
        checks++;                                                          \
        if (!(c)) {                                                        \
            failures++;                                                    \
            qWarning() << "FAIL:" << m << "(line" << __LINE__ << ")";      \
        } else {                                                           \
            qInfo() << "ok:" << m;                                         \
        }                                                                  \
    } while (0)

static QString Json(const QJsonObject &o) {
    return QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Compact));
}
static QJsonObject Outbound(const QJsonObject &cfg, const QString &tag) {
    for (const auto &v: cfg.value("outbounds").toArray())
        if (v.toObject().value("tag").toString() == tag) return v.toObject();
    return {};
}
static bool HasOutbound(const QJsonObject &cfg, const QString &tag) {
    return !Outbound(cfg, tag).isEmpty();
}
static QStringList Tags(const QJsonArray &a) {
    QStringList out;
    for (const auto &v: a) out << v.toString();
    return out;
}

// Enabled snapshot order: Discord(0) TCP-only, chrome(1) Full,
// game(2) UDP-only, tool(3) Direct; off.exe disabled.
static QList<AppRoutingEntry> Apps() {
    return {{"Discord.exe", true, SplitAppMode::TcpOnly},
            {"chrome.exe", true, SplitAppMode::Full},
            {"game.exe", true, SplitAppMode::UdpOnly},
            {"tool.exe", true, SplitAppMode::Direct},
            {"off.exe", false, SplitAppMode::Full}};
}
static const int kBase = 23456;
static const int kSpan = 13; // 4 enabled + base + 8 headroom

// Builder-like V2Ray config (main instance shape, pre-rewrite).
static QJsonObject SampleV2Ray() {
    return QJsonObject{
        {"inbounds",
         QJsonArray{
             QJsonObject{{"tag", "socks-in"}, {"protocol", "socks"}, {"port", 2080}},
             QJsonObject{{"tag", "http-in"}, {"protocol", "http"}, {"port", 2081}},
             QJsonObject{{"tag", "proxy-mapping"}, {"protocol", "dokodemo-door"}},
         }},
        {"outbounds",
         QJsonArray{
             QJsonObject{{"protocol", "vless"}, {"tag", "proxy"}},
             QJsonObject{{"protocol", "freedom"}, {"tag", "direct"}},
             QJsonObject{{"protocol", "freedom"}, {"tag", "bypass"}},
             QJsonObject{{"protocol", "blackhole"}, {"tag", "block"}},
             QJsonObject{
                 {"protocol", "dns"},
                 {"tag", "dns-out"},
                 {"settings", QJsonObject{{"network", "tcp"},
                                          {"port", 53},
                                          {"address", "8.8.8.8"}}},
                 {"proxySettings", QJsonObject{{"tag", "proxy"}}},
             },
         }},
        {"routing",
         QJsonObject{
             {"domainStrategy", "IPIfNonMatch"},
             {"domainMatcher", "mph"},
             {"rules",
              QJsonArray{
                  QJsonObject{{"type", "field"},
                              {"inboundTag", QJsonArray{"proxy-mapping"}},
                              {"outboundTag", "proxy"}},
                  QJsonObject{{"type", "field"},
                              {"port", "53"},
                              {"inboundTag", QJsonArray{"socks-in", "http-in"}},
                              {"outboundTag", "dns-out"}},
                  QJsonObject{{"type", "field"},
                              {"domain", QJsonArray{"domain:example.com"}},
                              {"outboundTag", "bypass"}},
              }},
         }},
        {"dns",
         QJsonObject{
             {"tag", "dns"},
             {"servers",
              QJsonArray{
                  QJsonObject{{"address", "fakedns"},
                              {"domains", QJsonArray{"domain:example.com"}}},
                  QJsonObject{{"address", "localhost"},
                              {"fallbackStrategy", "disabled"},
                              {"domains", QJsonArray{"domain:local.example"}}},
              }},
             {"fallbackStrategy", "disabled_if_any_match"},
         }},
        {"fakedns", QJsonArray{QJsonObject{{"ipPool", "198.18.0.0/15"}}}},
        {"api", QJsonObject{{"tag", "api"}}},
    };
}

// Builder-like sing-box config (main instance shape).
static QJsonObject SampleSingBox() {
    return QJsonObject{
        {"inbounds",
         QJsonArray{
             QJsonObject{{"type", "mixed"}, {"tag", "mixed-in"}, {"listen_port", 2080}},
             QJsonObject{{"type", "http"}, {"tag", "http-in"}, {"listen_port", 2081}},
             QJsonObject{{"type", "tun"}, {"tag", "tun-in"}},
             QJsonObject{{"type", "socks"}, {"tag", "proxy-mapping"}},
         }},
        {"outbounds",
         QJsonArray{
             QJsonObject{{"type", "vless"}, {"tag", "proxy"}},
             QJsonObject{{"type", "direct"}, {"tag", "direct"}},
             QJsonObject{{"type", "direct"}, {"tag", "bypass"}},
             QJsonObject{{"type", "block"}, {"tag", "block"}},
             QJsonObject{{"type", "dns"}, {"tag", "dns-out"}},
         }},
        {"route",
         QJsonObject{
             {"rules",
              QJsonArray{
                  QJsonObject{{"inbound", QJsonArray{"proxy-mapping"}},
                              {"outbound", "proxy"}},
                  QJsonObject{{"protocol", "dns"}, {"outbound", "dns-out"}},
                  QJsonObject{{"ip_cidr", QJsonArray{"10.0.0.0/8"}},
                              {"outbound", "bypass"}},
              }},
             {"final", "bypass"},
             {"auto_detect_interface", true},
             {"default_domain_resolver", "dns-direct"},
         }},
        {"dns",
         QJsonObject{
             {"servers",
              QJsonArray{
                  QJsonObject{{"tag", "dns-remote"},
                              {"address", "8.8.8.8"},
                              {"address_resolver", "dns-local"},
                              {"detour", "proxy"}},
                  QJsonObject{{"tag", "dns-direct"},
                              {"address", "underlying://0.0.0.0"},
                              {"address_resolver", "dns-local"},
                              {"detour", "direct"}},
                  QJsonObject{{"tag", "dns-local"},
                              {"address", "underlying://0.0.0.0"},
                              {"detour", "direct"}},
              }},
             {"rules",
              QJsonArray{QJsonObject{{"domain_suffix", QJsonArray{"example.com"}},
                                     {"server", "dns-direct"}}}},
             {"final", "dns-remote"},
         }},
        {"experimental",
         QJsonObject{{"cache_file", QJsonObject{{"enabled", true},
                                                {"store_fakeip", true}}}}},
    };
}

// Rule category ranks for order assertions.
static int RankV2Ray(const QJsonObject &r) {
    const auto in = Tags(r.value("inboundTag").toArray());
    for (const auto &t: in)
        if (t.endsWith("-mapping")) return 0; // chain
    if (in == QStringList{"dns"}) return 1;   // core DNS dials
    if (r.value("port").toString() == "53") return 2;
    const auto ip = Tags(r.value("ip").toArray());
    if (ip.contains("127.0.0.0/8")) return 3; // always-direct
    if (Tags(r.value("domain").toArray()).contains("regexp:.+")) return 4;
    if (ip.contains("10.0.0.0/8")) return 5; // LAN direct
    if (r.contains("attrs")) return 7;       // process fallback
    if (in.size() == 1 && in.first().startsWith("split-in-")) return 6;
    return 8; // final
}
static int RankSingBox(const QJsonObject &r) {
    const auto in = Tags(r.value("inbound").toArray());
    for (const auto &t: in)
        if (t.endsWith("-mapping")) return 0;
    if (!r.value("port").toArray().isEmpty()) return 2;
    const auto cidr = Tags(r.value("ip_cidr").toArray());
    if (cidr.contains("127.0.0.0/8")) return 3;
    if (!r.value("domain_regex").toArray().isEmpty()) return 4;
    if (cidr.contains("10.0.0.0/8")) return 5;
    if (r.contains("process_name") || r.contains("process_path") ||
        r.contains("process_path_prefix"))
        return 7;
    if (in.size() == 1 && in.first().startsWith("split-in-")) return 6;
    return 8;
}
static QList<int> Ranks(const QJsonArray &rules, bool sing) {
    QList<int> out;
    for (const auto &v: rules) out << (sing ? RankSingBox(v.toObject())
                                            : RankV2Ray(v.toObject()));
    return out;
}
static bool NonDecreasing(const QList<int> &ranks) {
    for (int i = 1; i < ranks.size(); i++)
        if (ranks[i] < ranks[i - 1]) return false;
    return true;
}
static QJsonObject FindRule(const QJsonArray &rules, bool sing, int rank,
                            const QString &outbound) {
    for (const auto &v: rules) {
        const auto r = v.toObject();
        const int rk = sing ? RankSingBox(r) : RankV2Ray(r);
        const QString out = sing ? r.value("outbound").toString()
                                 : r.value("outboundTag").toString();
        if (rk == rank && out == outbound) return r;
    }
    return {};
}

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    const auto apps = Apps();
    CHECK(NekoRay::splitstats::SplitPortSpan(apps) == kSpan, "span = enabled+1+8");

    // ---- engine config: every legacy option combo ----
    for (bool dnsProxy: {false, true})
        for (bool respect: {false, true})
            for (bool bypassLan: {false, true})
                for (bool children: {false, true}) {
                    ProxiFyreOptions opt;
                    opt.dnsProxy = dnsProxy;
                    opt.dnsRespectSystem = respect;
                    opt.dnsServerOverride =
                        ResolveDnsOverride(respect, {"185.154.155.160"});
                    opt.bypassLan = bypassLan;
                    opt.includeChildren = children;
                    const auto cfg =
                        BuildProxiFyreConfigJson(kBase, apps, opt, "C:/Nekoray");
                    const QString tag = QStringLiteral("legacy dns=%1 respect=%2 lan=%3 child=%4")
                                            .arg(dnsProxy).arg(respect).arg(bypassLan).arg(children);
                    CHECK(!cfg.contains("dns"), tag + ": no dns key ever");
                    CHECK(!Json(cfg).contains("serverOverride"),
                          tag + ": no serverOverride anywhere");
                    CHECK(cfg.value("bypassLan").toBool() == false,
                          tag + ": engine bypassLan always false");
                    const auto proxies = cfg.value("proxies").toArray();
                    CHECK(proxies.size() == 3, tag + ": entry rules only");
                    bool emptyRule = false;
                    for (const auto &v: proxies)
                        if (v.toObject().value("appNames").toArray().isEmpty())
                            emptyRule = true;
                    CHECK(!emptyRule, tag + ": no empty-appNames rule");
                }
    CHECK(ProxiFyreOptions{}.dnsProxy == false, "dnsProxy default off/ignored");
    CHECK(ProxiFyreOptions{}.bypassLan == true, "LAN checkbox default on");

    // Entry rules identical to mod30 (mode precedence order:
    // TCP-only, UDP-only, Full; own port base+1+enabled-index).
    {
        ProxiFyreOptions opt;
        opt.dnsProxy = true;   // legacy on must not add anything
        opt.bypassLan = true;  // must not reach the engine
        const auto cfg = BuildProxiFyreConfigJson(kBase, apps, opt, "C:/Nekoray");
        const auto proxies = cfg.value("proxies").toArray();
        auto rule = [&](int i) { return proxies[i].toObject(); };
        CHECK(rule(0).value("id").toString() == "nekoray-split-0" &&
                  Tags(rule(0).value("appNames").toArray()) == QStringList{"Discord.exe"} &&
                  Tags(rule(0).value("supportedProtocols").toArray()) == QStringList{"TCP"} &&
                  rule(0).value("socks5ProxyEndpoint").toString() == "127.0.0.1:23457" &&
                  rule(0).value("includeChildren").toBool() == true &&
                  Tags(rule(0).value("supportedAddressFamilies").toArray()) ==
                      QStringList({"IPv4", "IPv6"}),
              "mod30 entry rule: Discord TCP-only own port");
        CHECK(rule(1).value("id").toString() == "nekoray-split-2" &&
                  Tags(rule(1).value("supportedProtocols").toArray()) == QStringList{"UDP"} &&
                  rule(1).value("socks5ProxyEndpoint").toString() == "127.0.0.1:23459",
              "mod30 entry rule: game UDP-only own port");
        CHECK(rule(2).value("id").toString() == "nekoray-split-1" &&
                  Tags(rule(2).value("supportedProtocols").toArray()) ==
                      QStringList({"TCP", "UDP"}) &&
                  rule(2).value("socks5ProxyEndpoint").toString() == "127.0.0.1:23458",
              "mod30 entry rule: chrome Full own port");
        const auto excludes = Tags(cfg.value("excludes").toArray());
        CHECK(excludes.contains("tool.exe") && excludes.contains("nekoray.exe") &&
                  excludes.contains("ProxiFyre.exe") && !excludes.contains("Discord.exe") &&
                  !excludes.contains("off.exe"),
              "excludes = cores + Direct entry only");
        // Folder / path entries unchanged.
        const QList<AppRoutingEntry> folder = {
            {R"(C:\Users\SomeByte\AppData\Local\Discord)", true, SplitAppMode::TcpOnly}};
        const auto fcfg = BuildProxiFyreConfigJson(kBase, folder, opt, "C:/Nekoray");
        CHECK(Tags(fcfg.value("proxies").toArray().first().toObject()
                       .value("appNames").toArray()) ==
                  QStringList{R"(C:\Users\SomeByte\AppData\Local\Discord\**)"},
              "folder entry pattern unchanged");
        // Empty / only-Direct: no rules, still no dns, bypassLan false.
        for (const auto &set: {QList<AppRoutingEntry>{},
                               QList<AppRoutingEntry>{{"tool.exe", true, SplitAppMode::Direct}}}) {
            const auto c = BuildProxiFyreConfigJson(kBase, set, opt, "C:/Nekoray");
            CHECK(c.value("proxies").toArray().isEmpty() && !c.contains("dns") &&
                      c.value("bypassLan").toBool() == false,
                  "empty/direct-only: no capture rule, no dns");
        }
    }

    // ---- private core, both cores, LAN on and off ----
    for (bool sing: {false, true}) {
        for (bool lan: {true, false}) {
            ProxiFyreOptions opt;
            opt.bypassLan = lan;
            opt.dnsProxy = true; // legacy, must be ignored here too
            const auto cfg = MakeAppModeCoreConfig(
                sing ? SampleSingBox() : SampleV2Ray(), sing, kBase, apps, opt);
            const QString tag = QStringLiteral("%1 lan=%2").arg(sing ? "sing" : "v2ray").arg(lan);
            const QString whole = Json(cfg);

            // Inbounds: mapping kept, others dropped, base+entries.
            const auto inbounds = cfg.value("inbounds").toArray();
            CHECK(inbounds.size() == 1 + kSpan, tag + ": mapping + base + entry inbounds");
            bool sniffOk = true, httpTunGone = true;
            for (const auto &v: inbounds) {
                const auto o = v.toObject();
                const QString t = o.value("tag").toString();
                if (t == "http-in" || t == "tun-in") httpTunGone = false;
                if (t.endsWith("-mapping")) continue;
                if (sing) {
                    sniffOk = sniffOk && o.value("sniff").toBool() &&
                              o.value("sniff_override_destination").toBool();
                } else {
                    const auto sn = o.value("sniffing").toObject();
                    sniffOk = sniffOk && sn.value("enabled").toBool() &&
                              Tags(sn.value("destOverride").toArray()) ==
                                  QStringList{"http", "tls", "quic"} &&
                              sn.value("routeOnly").toBool() == false;
                }
            }
            CHECK(httpTunGone, tag + ": http/tun inbounds dropped");
            CHECK(sniffOk, tag + ": sniff override on, no fakedns override");

            // Outbounds.
            for (int i = 0; i < 4; i++)
                CHECK(HasOutbound(cfg, QStringLiteral("split-entry-%1").arg(i)),
                      tag + ": split-entry outbound duplicated");
            CHECK(HasOutbound(cfg, "bypass") && HasOutbound(cfg, "proxy"),
                  tag + ": bypass + proxy present");
            const auto dnsOut = Outbound(cfg, "dns-out");
            if (sing) {
                CHECK(dnsOut.value("type").toString() == "dns", tag + ": dns-out type dns");
            } else {
                const auto st = dnsOut.value("settings").toObject();
                CHECK(st.value("network").toString() == "tcp" &&
                          st.value("port").toInt() == 53 &&
                          st.value("address").toString() == "1.1.1.1" &&
                          dnsOut.value("proxySettings").toObject()
                                  .value("tag").toString() == "proxy",
                      tag + ": dns-out TCP via proxy to 1.1.1.1");
            }
            CHECK(!whole.contains("fakedns") && !whole.contains("localhost") &&
                      !whole.contains("underlying") && !whole.contains("dns-direct") &&
                      !whole.contains("dns-local") && !whole.contains("8.8.8.8\"") &&
                      !cfg.contains("fakedns") && !cfg.contains("experimental") &&
                      !cfg.contains("api"),
                  tag + ": no fakedns/localhost/underlying/direct resolver survives");

            // Resolver remote-only.
            const auto dns = cfg.value("dns").toObject();
            const auto servers = dns.value("servers").toArray();
            CHECK(servers.size() == 1, tag + ": exactly one DNS server");
            if (sing) {
                const auto srv = servers.first().toObject();
                CHECK(srv.value("tag").toString() == "dns-remote" &&
                          srv.value("address").toString() == "https://8.8.8.8/dns-query" &&
                          srv.value("detour").toString() == "proxy" &&
                          srv.value("strategy").toString() == "ipv4_only" &&
                          !srv.contains("address_resolver") &&
                          dns.value("final").toString() == "dns-remote" &&
                          !dns.contains("rules"),
                      tag + ": dns-remote DoH detour proxy ipv4_only final");
            } else {
                const auto srv = servers.first().toObject();
                CHECK(srv.value("address").toString() == "https://dns.google/dns-query" &&
                          srv.value("queryStrategy").toString() == "UseIPv4" &&
                          srv.value("fallbackStrategy").toString() == "disabled" &&
                          !srv.contains("domains") &&
                          dns.value("fallbackStrategy").toString() == "disabled",
                      tag + ": DoH UseIPv4 fallback disabled, no domain lists");
                const auto routing = cfg.value("routing").toObject();
                CHECK(routing.value("domainStrategy").toString() == "AsIs" &&
                          routing.value("domainMatcher").toString() == "linear",
                      tag + ": routing AsIs + linear matcher for regexp rule");
            }

            // Rule order + specific rules.
            const auto rules = sing ? cfg.value("route").toObject().value("rules").toArray()
                                    : cfg.value("routing").toObject().value("rules").toArray();
            const auto ranks = Ranks(rules, sing);
            CHECK(NonDecreasing(ranks), tag + ": rule order chain<dns53<always<sniffed<lan<entry<process<final");
            CHECK(ranks.first() == 0, tag + ": chain-mapping rule first, unchanged");
            CHECK(ranks.contains(2) && ranks.contains(3) && ranks.contains(4) &&
                      ranks.contains(6) && ranks.contains(7),
                  tag + ": dns53/always/sniffed/entry/process rules present");
            CHECK(ranks.contains(5) == lan, tag + ": LAN rule only when checkbox on");
            if (sing) {
                CHECK(cfg.value("route").toObject().value("final").toString() == "proxy" &&
                          !cfg.value("route").toObject().contains("auto_detect_interface") &&
                          cfg.value("route").toObject()
                                  .value("default_domain_resolver").toString() == "dns-remote",
                      tag + ": route final proxy, resolver dns-remote");
            } else {
                CHECK(ranks.contains(1) && ranks.last() == 8,
                      tag + ": core-DNS dial rule + explicit final proxy rule");
                const auto fin = rules.last().toObject();
                CHECK(Tags(fin.value("inboundTag").toArray()).size() == kSpan &&
                          fin.value("outboundTag").toString() == "proxy",
                      tag + ": final covers every Split inbound");
            }
            // DNS53 covers every Split inbound.
            const auto dns53 = FindRule(rules, sing, 2, "dns-out");
            const auto dns53In = Tags(dns53.value(sing ? "inbound" : "inboundTag").toArray());
            CHECK(dns53In.size() == kSpan && dns53In.contains(sing ? "mixed-in" : "socks-in") &&
                      dns53In.contains("split-in-0") && dns53In.contains("split-in-11"),
                  tag + ": port53 rule on all Split inbounds");
            // Always-direct + LAN CIDR sets exact.
            const auto always = FindRule(rules, sing, 3, "bypass");
            CHECK(Tags(always.value(sing ? "ip_cidr" : "ip").toArray()) ==
                      NekoRay::splitstats::SplitAlwaysDirectCidrs(),
                  tag + ": always-direct CIDRs (loopback/link-local/multicast)");
            if (lan) {
                const auto lanRule = FindRule(rules, sing, 5, "bypass");
                CHECK(Tags(lanRule.value(sing ? "ip_cidr" : "ip").toArray()) ==
                          QStringList({"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                       "100.64.0.0/10", "fc00::/7"}),
                      tag + ": LAN/private CIDRs exact");
            }
            // Sniffed-domain rules per checkbox.
            const auto discord = FindRule(rules, sing, 4, "split-entry-0");
            CHECK(discord.value("network").toString() == "tcp" &&
                      Tags(discord.value(sing ? "inbound" : "inboundTag").toArray()) ==
                          QStringList{"split-in-0"},
                  tag + ": sniffed Discord TCP-only -> split-entry-0");
            const auto chrome = FindRule(rules, sing, 4, "split-entry-1");
            CHECK(!chrome.contains("network"), tag + ": sniffed chrome Full unrestricted");
            const auto game = FindRule(rules, sing, 4, "split-entry-2");
            CHECK(game.value("network").toString() == "udp",
                  tag + ": sniffed game UDP-only -> split-entry-2");
            CHECK(FindRule(rules, sing, 4, "split-entry-3").isEmpty(),
                  tag + ": no sniffed rule for Direct entry");
            const auto unattr = FindRule(rules, sing, 4, "proxy");
            const auto unattrIn = Tags(unattr.value(sing ? "inbound" : "inboundTag").toArray());
            CHECK(unattrIn.contains(sing ? "mixed-in" : "socks-in") &&
                      unattrIn.contains("split-in-3") && unattrIn.contains("split-in-11") &&
                      !unattrIn.contains("split-in-0"),
                  tag + ": sniffed base/headroom/Direct -> proxy");
            if (sing) {
                CHECK(Tags(discord.value("domain_regex").toArray()) == QStringList{".+"},
                      tag + ": sniffed match is domain_regex .+");
            } else {
                CHECK(Tags(discord.value("domain").toArray()) == QStringList{"regexp:.+"},
                      tag + ": sniffed match is domain regexp:.+");
            }
        }
    }

    // No proxy outbound (custom config): no invented dns-out,
    // no entry rules, sniffed rescue still targets proxy/final.
    for (bool sing: {false, true}) {
        QJsonObject cfg = sing ? SampleSingBox() : SampleV2Ray();
        QJsonArray outs;
        for (const auto &v: cfg.value("outbounds").toArray())
            if (v.toObject().value("tag").toString() != "proxy" &&
                v.toObject().value("tag").toString() != "dns-out")
                outs += v;
        cfg["outbounds"] = outs;
        const auto priv = MakeAppModeCoreConfig(cfg, sing, kBase, apps, ProxiFyreOptions{});
        const QString tag = sing ? "sing no-proxy" : "v2ray no-proxy";
        CHECK(!HasOutbound(priv, "dns-out") && !HasOutbound(priv, "split-entry-0"),
              tag + ": no invented dns-out/entry outbounds");
        const auto rules = sing ? priv.value("route").toObject().value("rules").toArray()
                                : priv.value("routing").toObject().value("rules").toArray();
        CHECK(!Ranks(rules, sing).contains(2), tag + ": no dangling port53 rule");
        CHECK(Ranks(rules, sing).contains(4), tag + ": sniffed rule still present");
    }

    // Empty apps: unattributed only, still capture-then-sniff.
    for (bool sing: {false, true}) {
        const auto priv = MakeAppModeCoreConfig(sing ? SampleSingBox() : SampleV2Ray(),
                                                sing, kBase, {}, ProxiFyreOptions{});
        const auto rules = sing ? priv.value("route").toObject().value("rules").toArray()
                                : priv.value("routing").toObject().value("rules").toArray();
        CHECK(Ranks(rules, sing).contains(4) && NonDecreasing(Ranks(rules, sing)),
              (sing ? QStringLiteral("sing empty apps: sniffed+order")
                    : QStringLiteral("v2ray empty apps: sniffed+order")));
    }

    // ---- direct-mode private config preserved (Split off) ----
    {
        const auto sing = MakeSplitDirectCoreConfig(true, kBase, apps);
        const auto dns = sing.value("dns").toObject();
        const auto srv = dns.value("servers").toArray().first().toObject();
        CHECK(srv.value("tag").toString() == "dns-direct" &&
                  srv.value("address").toString() == "underlying://0.0.0.0" &&
                  srv.value("detour").toString() == "bypass" &&
                  dns.value("final").toString() == "dns-direct" &&
                  sing.value("route").toObject().value("final").toString() == "bypass" &&
                  sing.value("inbounds").toArray().size() == kSpan &&
                  HasOutbound(sing, "dns-out"),
              "direct sing-box config preserved (underlying DNS, final bypass)");
        const auto v2 = MakeSplitDirectCoreConfig(false, kBase, apps);
        CHECK(!v2.contains("dns") && v2.value("inbounds").toArray().size() == kSpan &&
                  v2.value("routing").toObject().value("domainStrategy").toString() == "AsIs",
              "direct v2ray config preserved (no dns section, AsIs)");
        const auto rules = v2.value("routing").toObject().value("rules").toArray();
        CHECK(rules.size() == 1 &&
                  rules.first().toObject().value("outboundTag").toString() == "bypass" &&
                  Tags(rules.first().toObject().value("inboundTag").toArray()).size() == kSpan,
              "direct v2ray: everything bypass");
        bool sniffOk = true;
        for (const auto &v: v2.value("inbounds").toArray()) {
            const auto sn = v.toObject().value("sniffing").toObject();
            sniffOk = sniffOk &&
                      Tags(sn.value("destOverride").toArray()) ==
                          QStringList{"http", "tls", "quic"};
        }
        CHECK(sniffOk, "direct v2ray sniff destOverride preserved");
    }

    qInfo() << checks - failures << "/" << checks;
    return failures ? 1 : 0;
}
