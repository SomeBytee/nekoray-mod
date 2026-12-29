#pragma once

// mod22: Split connection statistics + no-refresh option helpers.
//
// Pure logic only (no dataStore, no logging, no processes), so the
// option capture, permanent-chain emission decision, per-entry
// outbound/rule generation and stats aggregation are
// harness-tested (test/mod22_harness.cpp). ui/app_mode.cpp owns
// the worker that polls the private daemon; db/ConfigBuilder.cpp
// wires the chain decision into both core builders and the
// external VPN (TUN sidecar) config; main/AppMode.hpp wires the
// per-entry outbounds/rules into the private instance config.
//
// Statistics model (real numbers only, nothing estimated):
// the private profile config duplicates the "proxy" outbound once
// per enabled Split entry, tagged split-entry-<i> (i = index in
// the enabled-entries snapshot order), and process rules for that
// entry (exe name / exact path / folder, restricted to the
// entry's checked protocols) route to its duplicate before the
// final proxy outbound. Traffic that matches no entry rule lands
// on the plain "proxy" outbound: the unattributed bucket.
// The worker polls the private daemon's gRPC QueryStats for
// "proxy" + every split-entry-<i>, uplink and downlink, about
// once a second. QueryStats is a DELTA since the previous query
// for that tag/direction, verified in both cores:
//   v2ray (go/cmd/nekoray_core/grpc_ray.go):
//     counter.Set(0) returns the accumulated value and resets it.
//   sing-box (sing-box-extra/boxapi): GetStats(name, reset=true)
//     counter.Swap(0), same semantics. Counters exist only for
//     the tags passed as stats_outbounds in the Start request.
// So totals are the sum of polled deltas since Split start, and
// rates are delta / measured poll interval. A failed query
// returns 0 (rpc/gRPC.cpp) and simply contributes nothing; the
// next successful query still returns everything accumulated in
// the core meanwhile, so totals stay exact, only that interval's
// rate is understated.
//
// mod23 attribution by construction (the mod22 process rules
// never matched real ProxiFyre traffic: the engine itself dials
// the private SOCKS, so the private core sees ProxiFyre.exe as
// the owning process, not Steam/Discord — every row stayed zero
// and everything landed unattributed). Each enabled entry now
// gets its OWN private SOCKS inbound port (base+1+i) and its
// own ProxiFyre rule pointing at that port; the main-core /
// sidecar chain likewise uses per-entry split-socks-<i>
// outbounds to the entry port. The inbound a connection arrives
// on identifies the entry exactly, for ProxiFyre-captured,
// system-proxy-chained and VPN-chained traffic alike, child
// processes included (they inherit the entry's engine rule).
// Process rules remain only as a fallback on the base inbound.
// Unattributed is now just base-port traffic matching no entry
// (HTTP ping, headroom ports, core DNS dials).
//
// mod31 capture-then-sniff DNS fix: Split never captures DNS.
// ProxiFyre's dns Proxy mode is global (every process incl.
// Dnscache, mod25 BUG: non-selected apps' DNS went through the
// Split config and never reached the adapter/AdGuard resolver),
// and with no dns section port 53 bypasses per-app rules
// entirely (mod28 BUG: selected apps resolve through Dnscache
// direct, a filtered/poisoned private-range answer is then
// never captured because engine bypassLan skips private
// destinations, so Discord stayed dead in every mode). There
// is no per-app conventional-DNS mode in the ProxiFyre schema,
// so mod31 captures the selected apps' connections instead:
// engine bypassLan is always false (private destinations of
// selected apps ARE captured; non-selected apps are untouched
// because no rule matches them), the private core sniffs the
// hostname (TLS SNI / HTTP Host / QUIC) and overrides the
// destination with it, and the sniffed-domain rules below send
// it to the entry outbound, which dials by hostname and
// re-resolves through the tunnel with a remote-only resolver
// (see main/AppMode.hpp). LAN-direct is reimplemented here in
// the private core: a private destination with NO sniffed
// domain goes direct (when the LAN checkbox is on), while a
// sniffed domain always wins over the private IP it arrived
// with -- that ordering is the poisoned-answer rescue. Limits:
// an adapter answer of NXDOMAIN/no-answer means the app never
// connects, so there is nothing to capture or rescue; a
// no-SNI / IP-literal connection keeps its IP as-is.

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMap>
#include <QString>
#include <QStringList>

#include "main/AppRoutingEntries.hpp"
#include "main/SplitExclusion.hpp"
#include "main/SplitDomainRules.hpp"

namespace NekoRay::splitstats {

    // ---- no-refresh option ----

    // The persisted option is captured once at program/MainWindow
    // startup into DataStore::split_no_refresh_effective.
    // Changing the persisted value afterwards has no effect until
    // the next start (the panel checkbox says "requires
    // restart"). Split is Windows-only (ProxiFyre), so the
    // permanent chain/private instance never activate elsewhere.
    inline bool CaptureNoRefreshEffective(bool persisted, bool platformSupported) {
        return persisted && platformSupported;
    }

    inline bool IsValidSplitPort(int port) { return port > 0 && port <= 65535; }

    // Should this config build carry the Split chain rules +
    // split-socks outbound?
    //  - Default mode (noRefreshEffective=false): exactly the
    //    mod18-21 behavior: only while Split is Running
    //    (exclusionActive, snapshot entries, session port).
    //  - No-refresh mode: permanent chain. Every main/sidecar
    //    build carries the rules (from the CURRENT enabled
    //    appmode_apps entries, fixed private port), whether
    //    Split is on or off; while off, the private instance
    //    runs a direct config, so chained traffic goes direct.
    //    Split start/stop therefore never reloads the main core
    //    or the sidecar; a profile switch / VPN toggle rebuild
    //    picks up the then-current entries.
    // Never into the private Split instance itself
    // (excludeSplit=false), profile tests or exported configs,
    // and never without a valid port to chain to.
    inline bool SplitChainShouldEmit(bool noRefreshEffective, bool exclusionActive,
                                     int splitSocksPort, bool excludeSplit,
                                     bool forTest, bool forExport) {
        if (!excludeSplit || forTest || forExport) return false;
        if (!IsValidSplitPort(splitSocksPort)) return false;
        return noRefreshEffective || exclusionActive;
    }

    // ---- per-entry tags / snapshot order ----

    inline QString SplitEntryTag(int index) {
        return QStringLiteral("split-entry-%1").arg(index);
    }
    inline QString SplitProxyTag() { return QStringLiteral("proxy"); }

    // mod23 per-entry inbound: tag split-in-<i>, port base+1+i
    // (base = split_socks_port, the unattributed/DNS inbound).
    inline QString SplitEntryInboundTag(int index) {
        return QStringLiteral("split-in-%1").arg(index);
    }
    inline int SplitEntryPort(int basePort, int index) {
        return basePort + 1 + index;
    }
    // Ports the private instance listens on: base + one per
    // entry + small headroom (8) so entry edits in no-refresh
    // mode (chain rebuilt from current entries while the
    // private config is the start snapshot / direct config)
    // still land on a listening port (extra inbounds route to
    // proxy/bypass unattributed instead of connection-refused).
    // mod24: headroom was 65 total in mod23; requiring 65
    // CONSECUTIVE free ports starting at an ephemeral MkPort()
    // base failed on real Windows ("could not allocate local
    // ports", Split dead) because the ephemeral range is
    // fragmented by in-use sockets and Windows excluded/reserved
    // port ranges (Hyper-V/WSL/Docker). Keep the span as small
    // as the feature allows: 6 entries -> 15 ports, not 65.
    inline int SplitPortSpan(const QList<AppRoutingEntry> &apps) {
        int enabled = 0;
        for (const auto &e: apps) if (e.enabled) enabled++;
        return enabled + 1 + 8;
    }
    inline bool SplitPortRangeValid(int basePort, int span) {
        return IsValidSplitPort(basePort) && span > 0 &&
               basePort + span - 1 <= 65535;
    }
    inline bool SplitRangeContainsAvoid(int basePort, int span,
                                        const QList<int> &avoid) {
        for (int port: avoid) {
            if (port >= basePort && port < basePort + span) return true;
        }
        return false;
    }

    // mod24 robust base-port search (pure; isFree(port) is the
    // caller's bind test, harness passes a fake occupied set).
    // Never rely on one ephemeral base: scan deterministic
    // ranges BELOW the Windows ephemeral range (49152+), where
    // excluded ranges are far sparser:
    //   phase 1: aligned blocks (step = span) in
    //            21000-45000, then 10240-21000, then 45000-49151;
    //   phase 2: single-pass consecutive-run scan 21000-49151
    //            (finds unaligned gaps phase 1 steps over),
    //            then 10240-21000.
    // avoid ports (main SOCKS/HTTP/core/daemon) are never inside
    // a returned range. Returns 0 only if no run of span free
    // ports exists in any scanned range. triedOut (optional)
    // counts candidate bases examined, for the failure log.
    template<typename IsFree>
    int FindSplitBasePort(int span, const QList<int> &avoid, IsFree isFree,
                          int *triedOut = nullptr) {
        int tried = 0;
        auto finish = [&](int base) {
            if (triedOut != nullptr) *triedOut = tried;
            return base;
        };
        if (span <= 0) return finish(0);
        auto rangeFree = [&](int base) {
            if (!SplitPortRangeValid(base, span)) return false;
            if (SplitRangeContainsAvoid(base, span, avoid)) return false;
            for (int port = base; port < base + span; port++) {
                if (!isFree(port)) return false;
            }
            return true;
        };
        const int blockRanges[][2] = {{21000, 45000}, {10240, 21000}, {45000, 49151}};
        for (const auto &range: blockRanges) {
            for (int base = range[0]; base + span - 1 <= range[1]; base += span) {
                tried++;
                if (rangeFree(base)) return finish(base);
            }
        }
        const int runRanges[][2] = {{21000, 49151}, {10240, 21000}};
        for (const auto &range: runRanges) {
            int runStart = range[0];
            int run = 0;
            for (int port = range[0]; port <= range[1]; port++) {
                if (avoid.contains(port) || !isFree(port)) {
                    run = 0;
                    runStart = port + 1;
                    continue;
                }
                if (run == 0) runStart = port;
                if (++run >= span) {
                    tried++;
                    return finish(runStart);
                }
            }
            tried++;
        }
        return finish(0);
    }

    // Enabled entries in stored order: index i in this list is
    // the <i> in split-entry-<i> and the key in the stats
    // snapshot's entries map. Disabled entries get no outbound,
    // no rules and no stats row.
    inline QList<AppRoutingEntry> SplitEnabledEntries(const QList<AppRoutingEntry> &apps) {
        QList<AppRoutingEntry> enabled;
        for (const auto &e: apps) {
            if (e.enabled) enabled << e;
        }
        return enabled;
    }

    // Tags to pass as stats_outbounds when starting the private
    // profile instance (sing-box only counts listed outbounds;
    // v2ray counts via policy, the list is harmless there).
    inline QStringList SplitStatsTags(const QList<AppRoutingEntry> &apps) {
        QStringList tags{SplitProxyTag()};
        const auto enabled = SplitEnabledEntries(apps);
        for (int i = 0; i < enabled.size(); i++) tags << SplitEntryTag(i);
        return tags;
    }

    // Duplicate the "proxy" outbound once per enabled entry,
    // retagged split-entry-<i>. The copy is exact (server,
    // transport, proxySettings/detour chain hop, external-core
    // SOCKS target, mux, custom merges), so entry traffic exits
    // through the selected profile exactly like unattributed
    // traffic; only the stats counter differs. Returns false
    // (config untouched) when there is no "proxy" outbound to
    // duplicate (e.g. a custom internal-full config): then no
    // entry rules may be emitted either, everything is
    // unattributed, and the snapshot entry rows stay zero.
    inline bool AddSplitEntryOutbounds(QJsonObject &cfg,
                                       const QList<AppRoutingEntry> &apps) {
        const auto enabled = SplitEnabledEntries(apps);
        if (enabled.isEmpty()) return true; // nothing to add, rules none
        auto outbounds = cfg.value(QStringLiteral("outbounds")).toArray();
        QJsonObject proxy;
        for (const auto &v: outbounds) {
            auto obj = v.toObject();
            if (obj.value(QStringLiteral("tag")).toString() == SplitProxyTag()) {
                proxy = obj;
                break;
            }
        }
        if (proxy.isEmpty()) return false;
        for (int i = 0; i < enabled.size(); i++) {
            auto copy = proxy;
            copy[QStringLiteral("tag")] = SplitEntryTag(i);
            outbounds += copy;
        }
        cfg[QStringLiteral("outbounds")] = outbounds;
        return true;
    }

    // Process rules for one entry, restricted to its checked
    // protocols: Full = both (no network restriction), TCP-only
    // = network tcp, UDP-only = network udp, Direct (neither
    // checked) = no rules at all (its duplicate outbound exists
    // but nothing routes to it; Direct traffic must not enter
    // the Split profile). Caller places these after the
    // chain-mapping and DNS rules and before the final proxy
    // rule/final, preserving their precedence.
    inline QStringList SplitEntryNetworks(const AppRoutingEntry &e) {
        QStringList networks;
        if (SplitModeTcpViaConfig(e.mode)) networks << QStringLiteral("tcp");
        if (SplitModeUdpViaConfig(e.mode)) networks << QStringLiteral("udp");
        return networks;
    }

    // V2Ray rules via the patched core's process_name/process_path
    // attrs, on the private SOCKS inbound only. Within an entry:
    // exact path > folder (longest first) > exe name, matching
    // the mod5/mod6 specificity order. Across entries, snapshot
    // order wins (earlier entry's rules first).
    inline QJsonArray SplitEntryRulesV2Ray(const QList<AppRoutingEntry> &apps) {
        QJsonArray rules;
        const auto enabled = SplitEnabledEntries(apps);
        for (int i = 0; i < enabled.size(); i++) {
            const auto &e = enabled[i];
            const auto networks = SplitEntryNetworks(e);
            if (networks.isEmpty()) continue; // Direct entry
            ProcessEntrySet set;
            ClassifyProcessEntries(e.text, set.names, set.paths, set.folders);
            const QString tag = SplitEntryTag(i);
            auto addRule = [&](const QStringList &entries, const QString &attr,
                               const QString &network) {
                if (entries.isEmpty()) return;
                auto listJson = QString::fromUtf8(
                    QJsonDocument(QJsonArray::fromStringList(entries))
                        .toJson(QJsonDocument::Compact));
                QJsonObject rule{
                    {QStringLiteral("type"), QStringLiteral("field")},
                    {QStringLiteral("inboundTag"), QJsonArray{QStringLiteral("socks-in")}},
                    {QStringLiteral("attrs"),
                     QStringLiteral("attrs.get(\"%1\",\"\") in %2").arg(attr, listJson)},
                    {QStringLiteral("outboundTag"), tag},
                };
                if (!network.isEmpty()) rule[QStringLiteral("network")] = network;
                rules += rule;
            };
            auto addFolder = [&](const QString &folder, const QString &network) {
                auto folderJson = QString::fromUtf8(
                    QJsonDocument(QJsonArray{folder}).toJson(QJsonDocument::Compact));
                auto folderLiteral = folderJson.mid(1, folderJson.length() - 2);
                QJsonObject rule{
                    {QStringLiteral("type"), QStringLiteral("field")},
                    {QStringLiteral("inboundTag"), QJsonArray{QStringLiteral("socks-in")}},
                    {QStringLiteral("attrs"),
                     QStringLiteral("attrs.get(\"process_path\",\"\").startswith(%1)")
                         .arg(folderLiteral)},
                    {QStringLiteral("outboundTag"), tag},
                };
                if (!network.isEmpty()) rule[QStringLiteral("network")] = network;
                rules += rule;
            };
            // Full: one unrestricted rule per spec. Partial: the
            // checked protocol only, so the unchecked protocol
            // falls through to the final proxy rule if it ever
            // reaches the private instance (it should not: the
            // engine/main chain keep it direct; the final rule
            // is the honest unattributed bucket, never direct
            // from inside the Split instance).
            const QStringList ruleNetworks =
                networks.size() == 2 ? QStringList{QString()} : networks;
            for (const auto &network: ruleNetworks) {
                addRule(set.paths, QStringLiteral("process_path"), network);
                for (const auto &folder: OrderedExclusionFolders(set.folders)) {
                    addFolder(folder, network);
                }
                addRule(set.names, QStringLiteral("process_name"), network);
            }
        }
        return rules;
    }

    // sing-box rules (native process_name/process_path/
    // process_path_prefix of the patched core), on the private
    // mixed inbound only. Same ordering as V2Ray.
    inline QJsonArray SplitEntryRulesSingBox(const QList<AppRoutingEntry> &apps) {
        QJsonArray rules;
        const auto enabled = SplitEnabledEntries(apps);
        for (int i = 0; i < enabled.size(); i++) {
            const auto &e = enabled[i];
            const auto networks = SplitEntryNetworks(e);
            if (networks.isEmpty()) continue; // Direct entry
            ProcessEntrySet set;
            ClassifyProcessEntries(e.text, set.names, set.paths, set.folders);
            const QString tag = SplitEntryTag(i);
            auto addRule = [&](const QStringList &entries, const QString &field,
                               const QString &network) {
                if (entries.isEmpty()) return;
                QJsonObject rule{
                    {QStringLiteral("inbound"), QJsonArray{QStringLiteral("mixed-in")}},
                    {QStringLiteral("outbound"), tag},
                };
                if (!network.isEmpty()) rule[QStringLiteral("network")] = network;
                rule[field] = QJsonArray::fromStringList(entries);
                rules += rule;
            };
            const QStringList ruleNetworks =
                networks.size() == 2 ? QStringList{QString()} : networks;
            for (const auto &network: ruleNetworks) {
                addRule(set.paths, QStringLiteral("process_path"), network);
                for (const auto &folder: OrderedExclusionFolders(set.folders)) {
                    addRule({folder}, QStringLiteral("process_path_prefix"), network);
                }
                addRule(set.names, QStringLiteral("process_name"), network);
            }
        }
        return rules;
    }

    // mod23: inbound rules for the per-entry ports. Checked
    // protocols arriving on split-in-<i> go to split-entry-<i>;
    // extra headroom inbounds (>= enabled count) and Direct
    // entries' inbounds go to the plain proxy (unattributed) so
    // nothing is connection-refused. mod31 caller places these
    // after the DNS-port / always-direct / sniffed-domain / LAN
    // rules (see the mod31 rule order above); attribution of
    // ordinary entry traffic is unchanged because those earlier
    // rules either target the same entry outbound or are the
    // deliberate direct exceptions.
    inline QJsonArray SplitEntryInboundRulesV2Ray(const QList<AppRoutingEntry> &apps,
                                                  int span,
                                                  const QList<SplitDomainRule> &domainRules = {}) {
        QJsonArray rules;
        const auto enabled = SplitEnabledEntries(apps);
        for (int i = 0; i < span - 1; i++) {
            QStringList networks;
            QString outbound = SplitProxyTag();
            if (i < enabled.size()) {
                networks = SplitEntryNetworks(enabled[i]);
                if (!networks.isEmpty()) outbound = SplitEntryTag(i);
            }
            const QStringList ruleNetworks =
                networks.size() == 2 || networks.isEmpty()
                    ? QStringList{QString()}
                    : networks;
            for (const auto &network: ruleNetworks) {
                QJsonObject rule{
                    {QStringLiteral("type"), QStringLiteral("field")},
                    {QStringLiteral("inboundTag"),
                     QJsonArray{SplitEntryInboundTag(i)}},
                    {QStringLiteral("outboundTag"), outbound},
                };
                if (!network.isEmpty()) rule[QStringLiteral("network")] = network;
                rules += rule;
            }
            // mod43: with domain rules, protocols the app leaves
            // direct stay direct in the private core too (they
            // were captured only so domain rules could match).
            if (HasEnabledSplitDomainRules(domainRules) && i < enabled.size()) {
                for (const auto &network : {QStringLiteral("tcp"), QStringLiteral("udp")}) {
                    if (networks.contains(network)) continue;
                    rules += QJsonObject{
                        {QStringLiteral("type"), QStringLiteral("field")},
                        {QStringLiteral("inboundTag"), QJsonArray{SplitEntryInboundTag(i)}},
                        {QStringLiteral("network"), network},
                        {QStringLiteral("outboundTag"), QStringLiteral("bypass")},
                    };
                }
            }
        }
        return rules;
    }
    inline QJsonArray SplitEntryInboundRulesSingBox(const QList<AppRoutingEntry> &apps,
                                                    int span,
                                                    const QList<SplitDomainRule> &domainRules = {}) {
        QJsonArray rules;
        const auto enabled = SplitEnabledEntries(apps);
        for (int i = 0; i < span - 1; i++) {
            QStringList networks;
            QString outbound = SplitProxyTag();
            if (i < enabled.size()) {
                networks = SplitEntryNetworks(enabled[i]);
                if (!networks.isEmpty()) outbound = SplitEntryTag(i);
            }
            const QStringList ruleNetworks =
                networks.size() == 2 || networks.isEmpty()
                    ? QStringList{QString()}
                    : networks;
            for (const auto &network: ruleNetworks) {
                QJsonObject rule{
                    {QStringLiteral("inbound"),
                     QJsonArray{SplitEntryInboundTag(i)}},
                    {QStringLiteral("outbound"), outbound},
                };
                if (!network.isEmpty()) rule[QStringLiteral("network")] = network;
                rules += rule;
            }
            if (HasEnabledSplitDomainRules(domainRules) && i < enabled.size()) {
                for (const auto &network : {QStringLiteral("tcp"), QStringLiteral("udp")}) {
                    if (networks.contains(network)) continue;
                    rules += QJsonObject{
                        {QStringLiteral("inbound"), QJsonArray{SplitEntryInboundTag(i)}},
                        {QStringLiteral("network"), network},
                        {QStringLiteral("outbound"), QStringLiteral("bypass")},
                    };
                }
            }
        }
        return rules;
    }

    QJsonArray SplitAllInboundTags(const QString &baseTag, int span);
    // ---- mod43 domain/IP rule builders ----
    // Per-app rules first (own inbound only), then global rules
    // (per inbound, routed traffic attributed to that entry).
    // Direct rule -> bypass: destination hostname is resolved
    // by the direct outbound via system/underlying DNS (wired
    // in AppMode.hpp), never Split DNS. Routed rule -> entry
    // outbound, hostname re-resolved through Split config.
    inline QJsonArray SplitDomainRulesV2Ray(const QList<AppRoutingEntry> &apps, int span,
                                            bool entryOutbounds,
                                            const QList<SplitDomainRule> &domainRules) {
        QJsonArray rules;
        if (!HasEnabledSplitDomainRules(domainRules)) return rules;
        const auto enabled = SplitEnabledEntries(apps);
        auto add = [&](const SplitDomainRule &r, const QString &inbound, const QString &outbound) {
            QStringList networks;
            if (r.mode == SplitAppMode::Direct) networks = QStringList{QString()};
            else {
                if (SplitModeTcpViaConfig(r.mode)) networks << QStringLiteral("tcp");
                if (SplitModeUdpViaConfig(r.mode)) networks << QStringLiteral("udp");
                if (networks.size() == 2) networks = QStringList{QString()};
            }
            for (const auto &network : networks) {
                QJsonObject rule{{QStringLiteral("type"), QStringLiteral("field")},
                                 {QStringLiteral("inboundTag"), QJsonArray{inbound}},
                                 {QStringLiteral("outboundTag"), outbound}};
                if (r.isIp()) rule[QStringLiteral("ip")] = QJsonArray{r.pattern};
                else rule[QStringLiteral("domain")] =
                    QJsonArray{QStringLiteral("domain:") + r.domainSuffix()};
                if (!network.isEmpty()) rule[QStringLiteral("network")] = network;
                rules += rule;
            }
        };
        // Per-app first.
        for (int i = 0; i < enabled.size(); i++)
            for (const auto &r : domainRules)
                if (r.enabled && !r.scope.isEmpty() && SplitDomainRuleAppliesTo(r, enabled[i]))
                    add(r, SplitEntryInboundTag(i),
                        r.mode == SplitAppMode::Direct ? QStringLiteral("bypass")
                        : entryOutbounds ? SplitEntryTag(i) : SplitProxyTag());
        // Global, per inbound.
        for (const auto &r : domainRules) {
            if (!r.enabled || !r.scope.isEmpty()) continue;
            if (r.mode == SplitAppMode::Direct) {
                // one rule, all inbounds
                QJsonObject rule{{QStringLiteral("type"), QStringLiteral("field")},
                                 {QStringLiteral("inboundTag"), SplitAllInboundTags(QStringLiteral("socks-in"), span)},
                                 {QStringLiteral("outboundTag"), QStringLiteral("bypass")}};
                if (r.isIp()) rule[QStringLiteral("ip")] = QJsonArray{r.pattern};
                else rule[QStringLiteral("domain")] = QJsonArray{QStringLiteral("domain:") + r.domainSuffix()};
                rules += rule;
            } else {
                for (int i = 0; i < enabled.size(); i++)
                    add(r, SplitEntryInboundTag(i), entryOutbounds ? SplitEntryTag(i) : SplitProxyTag());
                add(r, QStringLiteral("socks-in"), SplitProxyTag());
            }
        }
        return rules;
    }
    inline QJsonArray SplitDomainRulesSingBox(const QList<AppRoutingEntry> &apps, int span,
                                              bool entryOutbounds,
                                              const QList<SplitDomainRule> &domainRules) {
        QJsonArray rules;
        if (!HasEnabledSplitDomainRules(domainRules)) return rules;
        const auto enabled = SplitEnabledEntries(apps);
        auto add = [&](const SplitDomainRule &r, const QJsonArray &inbounds, const QString &outbound) {
            QStringList networks;
            if (r.mode == SplitAppMode::Direct) networks = QStringList{QString()};
            else {
                if (SplitModeTcpViaConfig(r.mode)) networks << QStringLiteral("tcp");
                if (SplitModeUdpViaConfig(r.mode)) networks << QStringLiteral("udp");
                if (networks.size() == 2) networks = QStringList{QString()};
            }
            for (const auto &network : networks) {
                QJsonObject rule{{QStringLiteral("inbound"), inbounds},
                                 {QStringLiteral("outbound"), outbound}};
                if (r.isIp()) rule[QStringLiteral("ip_cidr")] = QJsonArray{r.pattern};
                else rule[QStringLiteral("domain_suffix")] = QJsonArray{r.domainSuffix()};
                if (!network.isEmpty()) rule[QStringLiteral("network")] = network;
                rules += rule;
            }
        };
        for (int i = 0; i < enabled.size(); i++)
            for (const auto &r : domainRules)
                if (r.enabled && !r.scope.isEmpty() && SplitDomainRuleAppliesTo(r, enabled[i]))
                    add(r, QJsonArray{SplitEntryInboundTag(i)},
                        r.mode == SplitAppMode::Direct ? QStringLiteral("bypass")
                        : entryOutbounds ? SplitEntryTag(i) : SplitProxyTag());
        for (const auto &r : domainRules) {
            if (!r.enabled || !r.scope.isEmpty()) continue;
            if (r.mode == SplitAppMode::Direct) {
                add(r, SplitAllInboundTags(QStringLiteral("mixed-in"), span), QStringLiteral("bypass"));
            } else {
                for (int i = 0; i < enabled.size(); i++)
                    add(r, QJsonArray{SplitEntryInboundTag(i)}, entryOutbounds ? SplitEntryTag(i) : SplitProxyTag());
                add(r, QJsonArray{QStringLiteral("mixed-in")}, SplitProxyTag());
            }
        }
        return rules;
    }

    // ---- mod31 capture-then-sniff rule builders ----
    //
    // Rule order in the private profile config (both cores,
    // wired in main/AppMode.hpp MakeAppModeCoreConfig):
    //   1. chain-mapping rules (unchanged, highest precedence)
    //   2. V2Ray only: core-internal DNS dials (inboundTag
    //      "dns") -> proxy, so DoH never falls to a default
    //   3. port 53 on every Split inbound -> dns-out (only a
    //      selected app's OWN DNS query can arrive here, via
    //      capture or the main-core chain; Dnscache traffic of
    //      any app is never captured)
    //   4. loopback/link-local/multicast -> bypass, always:
    //      proxying the user's own loopback is meaningless and
    //      mod25 kept it direct at the engine; a poisoned
    //      answer is private-range (10/8 etc.), not loopback
    //   5. sniffed domain -> split-entry-<i> (network per the
    //      entry's TCP/UDP checkboxes), base/headroom -> proxy
    //   6. private/LAN CIDR, no sniffed domain (rule 5 already
    //      took every domain) -> bypass, only when the LAN
    //      checkbox is on; off = private destinations are
    //      proxied like everything else (rule 4 still direct)
    //   7. per-entry inbound rules (mod23, attribution)
    //   8. process fallback on the base inbound (mod22)
    //   9. final -> proxy

    // Destinations that stay direct even for selected apps,
    // whatever the LAN checkbox says.
    inline QStringList SplitAlwaysDirectCidrs() {
        return {QStringLiteral("127.0.0.0/8"), QStringLiteral("::1/128"),
                QStringLiteral("169.254.0.0/16"), QStringLiteral("fe80::/10"),
                QStringLiteral("224.0.0.0/4"), QStringLiteral("ff00::/8")};
    }
    // Private/LAN destinations: direct only while the LAN
    // checkbox is on, and only when no domain was sniffed
    // (rule order above). CGNAT included: carrier/filter
    // answers land there too, and a genuine CGNAT service is
    // reached by IP literal, i.e. without a sniffed domain.
    inline QStringList SplitLanDirectCidrs() {
        return {QStringLiteral("10.0.0.0/8"), QStringLiteral("172.16.0.0/12"),
                QStringLiteral("192.168.0.0/16"), QStringLiteral("100.64.0.0/10"),
                QStringLiteral("fc00::/7")};
    }

    // Every inbound tag of the private instance: base first,
    // then split-in-<i> for i in [0, span-1) (entry ports plus
    // headroom). baseTag is "socks-in" (V2Ray) / "mixed-in"
    // (sing-box).
    inline QJsonArray SplitAllInboundTags(const QString &baseTag, int span) {
        QJsonArray tags{baseTag};
        for (int i = 0; i < span - 1; i++) tags += SplitEntryInboundTag(i);
        return tags;
    }

    // Port 53 arriving on any Split inbound -> dns-out. No
    // network restriction: UDP and TCP DNS both. This does NOT
    // capture DNS of any app by itself -- the engine has no dns
    // section (mod31), so only traffic already captured/chained
    // as a selected app can reach these inbounds.
    inline QJsonObject SplitDnsPortRuleV2Ray(int span) {
        return QJsonObject{
            {QStringLiteral("type"), QStringLiteral("field")},
            {QStringLiteral("port"), QStringLiteral("53")},
            {QStringLiteral("inboundTag"),
             SplitAllInboundTags(QStringLiteral("socks-in"), span)},
            {QStringLiteral("outboundTag"), QStringLiteral("dns-out")},
        };
    }
    inline QJsonObject SplitDnsPortRuleSingBox(int span) {
        return QJsonObject{
            {QStringLiteral("inbound"),
             SplitAllInboundTags(QStringLiteral("mixed-in"), span)},
            {QStringLiteral("port"), QJsonArray{53}},
            {QStringLiteral("outbound"), QStringLiteral("dns-out")},
        };
    }

    inline QJsonObject SplitCidrDirectRuleV2Ray(const QStringList &cidrs, int span) {
        return QJsonObject{
            {QStringLiteral("type"), QStringLiteral("field")},
            {QStringLiteral("inboundTag"),
             SplitAllInboundTags(QStringLiteral("socks-in"), span)},
            {QStringLiteral("ip"), QJsonArray::fromStringList(cidrs)},
            {QStringLiteral("outboundTag"), QStringLiteral("bypass")},
        };
    }
    inline QJsonObject SplitCidrDirectRuleSingBox(const QStringList &cidrs, int span) {
        return QJsonObject{
            {QStringLiteral("inbound"),
             SplitAllInboundTags(QStringLiteral("mixed-in"), span)},
            {QStringLiteral("ip_cidr"), QJsonArray::fromStringList(cidrs)},
            {QStringLiteral("outbound"), QStringLiteral("bypass")},
        };
    }

    // Sniffed-domain rules. "A domain was sniffed" is expressed
    // as a match-any-domain pattern (V2Ray domain regexp:.+,
    // sing-box domain_regex .+): with no sniffed domain the
    // destination is a bare IP and these rules do not match, so
    // the LAN rule below still sees genuine LAN traffic; with a
    // sniffed domain they match whatever IP the app arrived
    // with (including a poisoned private-range answer), and
    // sniff_override_destination / destOverride has already
    // replaced the destination with the hostname, so the entry
    // outbound re-resolves it through the tunnel.
    // Per entry: restricted to the checked protocols, exactly
    // like the per-entry inbound rules (TCP-only entry: sniffed
    // UDP keeps following its checkbox, i.e. direct). Base,
    // headroom and Direct entries' inbounds -> plain proxy
    // (unattributed rescue; Direct traffic should never arrive,
    // but if chained it must not fall into the LAN rule with a
    // poisoned IP). entryOutbounds=false (no "proxy" outbound
    // to duplicate): one rule, everything -> proxy.
    inline QJsonArray SplitSniffedDomainRulesV2Ray(const QList<AppRoutingEntry> &apps,
                                                   int span, bool entryOutbounds,
                                                   const QList<SplitDomainRule> &domainRules = {}) {
        QJsonArray rules;
        const auto enabled = SplitEnabledEntries(apps);
        QJsonArray unattributed{QStringLiteral("socks-in")};
        for (int i = 0; i < span - 1; i++) {
            const bool entryRule = entryOutbounds && i < enabled.size() &&
                                   !SplitEntryNetworks(enabled[i]).isEmpty();
            if (!entryRule) {
                if (HasEnabledSplitDomainRules(domainRules) && i < enabled.size() &&
                    enabled[i].mode == SplitAppMode::Direct) {
                    // mod43: Direct app captured only for domain
                    // rules; unmatched sniffed domains stay direct.
                    rules += QJsonObject{
                        {QStringLiteral("type"), QStringLiteral("field")},
                        {QStringLiteral("inboundTag"), QJsonArray{SplitEntryInboundTag(i)}},
                        {QStringLiteral("domain"), QJsonArray{QStringLiteral("regexp:.+")}},
                        {QStringLiteral("outboundTag"), QStringLiteral("bypass")},
                    };
                } else unattributed += SplitEntryInboundTag(i);
                continue;
            }
            const auto networks = SplitEntryNetworks(enabled[i]);
            const QStringList ruleNetworks =
                networks.size() == 2 ? QStringList{QString()} : networks;
            for (const auto &network: ruleNetworks) {
                QJsonObject rule{
                    {QStringLiteral("type"), QStringLiteral("field")},
                    {QStringLiteral("inboundTag"),
                     QJsonArray{SplitEntryInboundTag(i)}},
                    {QStringLiteral("domain"),
                     QJsonArray{QStringLiteral("regexp:.+")}},
                    {QStringLiteral("outboundTag"), SplitEntryTag(i)},
                };
                if (!network.isEmpty()) rule[QStringLiteral("network")] = network;
                rules += rule;
            }
            if (HasEnabledSplitDomainRules(domainRules)) {
                for (const auto &network : {QStringLiteral("tcp"), QStringLiteral("udp")}) {
                    if (networks.contains(network)) continue;
                    rules += QJsonObject{
                        {QStringLiteral("type"), QStringLiteral("field")},
                        {QStringLiteral("inboundTag"), QJsonArray{SplitEntryInboundTag(i)}},
                        {QStringLiteral("domain"), QJsonArray{QStringLiteral("regexp:.+")}},
                        {QStringLiteral("network"), network},
                        {QStringLiteral("outboundTag"), QStringLiteral("bypass")},
                    };
                }
            }
        }
        rules += QJsonObject{
            {QStringLiteral("type"), QStringLiteral("field")},
            {QStringLiteral("inboundTag"), unattributed},
            {QStringLiteral("domain"), QJsonArray{QStringLiteral("regexp:.+")}},
            {QStringLiteral("outboundTag"), SplitProxyTag()},
        };
        return rules;
    }
    inline QJsonArray SplitSniffedDomainRulesSingBox(const QList<AppRoutingEntry> &apps,
                                                     int span, bool entryOutbounds,
                                                     const QList<SplitDomainRule> &domainRules = {}) {
        QJsonArray rules;
        const auto enabled = SplitEnabledEntries(apps);
        QJsonArray unattributed{QStringLiteral("mixed-in")};
        for (int i = 0; i < span - 1; i++) {
            const bool entryRule = entryOutbounds && i < enabled.size() &&
                                   !SplitEntryNetworks(enabled[i]).isEmpty();
            if (!entryRule) {
                if (HasEnabledSplitDomainRules(domainRules) && i < enabled.size() &&
                    enabled[i].mode == SplitAppMode::Direct) {
                    rules += QJsonObject{
                        {QStringLiteral("inbound"), QJsonArray{SplitEntryInboundTag(i)}},
                        {QStringLiteral("domain_regex"), QJsonArray{QStringLiteral(".+")}},
                        {QStringLiteral("outbound"), QStringLiteral("bypass")},
                    };
                } else unattributed += SplitEntryInboundTag(i);
                continue;
            }
            const auto networks = SplitEntryNetworks(enabled[i]);
            const QStringList ruleNetworks =
                networks.size() == 2 ? QStringList{QString()} : networks;
            for (const auto &network: ruleNetworks) {
                QJsonObject rule{
                    {QStringLiteral("inbound"),
                     QJsonArray{SplitEntryInboundTag(i)}},
                    {QStringLiteral("domain_regex"), QJsonArray{QStringLiteral(".+")}},
                    {QStringLiteral("outbound"), SplitEntryTag(i)},
                };
                if (!network.isEmpty()) rule[QStringLiteral("network")] = network;
                rules += rule;
            }
            if (HasEnabledSplitDomainRules(domainRules)) {
                for (const auto &network : {QStringLiteral("tcp"), QStringLiteral("udp")}) {
                    if (networks.contains(network)) continue;
                    rules += QJsonObject{
                        {QStringLiteral("inbound"), QJsonArray{SplitEntryInboundTag(i)}},
                        {QStringLiteral("domain_regex"), QJsonArray{QStringLiteral(".+")}},
                        {QStringLiteral("network"), network},
                        {QStringLiteral("outbound"), QStringLiteral("bypass")},
                    };
                }
            }
        }
        rules += QJsonObject{
            {QStringLiteral("inbound"), unattributed},
            {QStringLiteral("domain_regex"), QJsonArray{QStringLiteral(".+")}},
            {QStringLiteral("outbound"), SplitProxyTag()},
        };
        return rules;
    }

    // ---- aggregation ----

    struct EntryStats {
        quint64 up = 0;
        quint64 down = 0;
        double upRate = 0;   // bytes/sec, last poll interval
        double downRate = 0; // bytes/sec, last poll interval
        QString entryText;
    };

    struct Snapshot {
        bool running = false;
        quint64 totalUp = 0;   // entries + unattributed, since start
        quint64 totalDown = 0;
        quint64 unattributedUp = 0;   // plain "proxy" outbound
        quint64 unattributedDown = 0;
        double upRate = 0;   // total bytes/sec, last poll interval
        double downRate = 0;
        QMap<int, EntryStats> entries; // key = enabled snapshot index
    };

    // Worker-owned aggregator. Reset at Split start (rows for the
    // enabled snapshot, zero totals, running), ApplyPoll per
    // QueryStats round, Freeze on stop (final totals kept, rates
    // zeroed, running=false; further polls ignored until the
    // next Reset).
    class Aggregator {
    public:
        void Reset(const QList<AppRoutingEntry> &apps) {
            snapshot_ = Snapshot();
            snapshot_.running = true;
            const auto enabled = SplitEnabledEntries(apps);
            for (int i = 0; i < enabled.size(); i++) {
                EntryStats row;
                row.entryText = enabled[i].text;
                snapshot_.entries[i] = row;
            }
        }

        // Re-key rows for a config change while running, keeping
        // totals only when the enabled entry texts are unchanged
        // (profile-only change: counters in the new private
        // instance restart at zero, deltas keep adding here).
        // Changed entries reset everything: old indices would
        // otherwise be attributed to different apps.
        void Reconfigure(const QList<AppRoutingEntry> &apps) {
            const auto enabled = SplitEnabledEntries(apps);
            bool same = enabled.size() == snapshot_.entries.size();
            if (same) {
                for (int i = 0; i < enabled.size(); i++) {
                    if (snapshot_.entries.value(i).entryText != enabled[i].text) {
                        same = false;
                        break;
                    }
                }
            }
            if (!same) {
                Reset(apps);
                return;
            }
            snapshot_.running = true;
        }

        // deltas: tag -> (uplinkDelta, downlinkDelta) as returned
        // by QueryStats (delta since previous query). Unknown
        // tags are ignored; negative values (never expected from
        // either core) clamp to zero rather than corrupting
        // totals. intervalSec is the measured time since the
        // previous poll; rates are delta/interval (0 when the
        // interval is not positive, totals still accumulate).
        void ApplyPoll(const QMap<QString, QPair<qint64, qint64>> &deltas,
                       double intervalSec) {
            if (!snapshot_.running) return;
            quint64 pollUp = 0, pollDown = 0;
            auto rate = [intervalSec](quint64 delta) {
                return intervalSec > 0 ? double(delta) / intervalSec : 0.0;
            };
            // Unattributed bucket: plain proxy outbound.
            {
                const auto d = deltas.value(SplitProxyTag(), {0, 0});
                const quint64 up = d.first > 0 ? quint64(d.first) : 0;
                const quint64 down = d.second > 0 ? quint64(d.second) : 0;
                snapshot_.unattributedUp += up;
                snapshot_.unattributedDown += down;
                pollUp += up;
                pollDown += down;
            }
            for (auto it = snapshot_.entries.begin(); it != snapshot_.entries.end(); ++it) {
                const auto d = deltas.value(SplitEntryTag(it.key()), {0, 0});
                const quint64 up = d.first > 0 ? quint64(d.first) : 0;
                const quint64 down = d.second > 0 ? quint64(d.second) : 0;
                it->up += up;
                it->down += down;
                it->upRate = rate(up);
                it->downRate = rate(down);
                pollUp += up;
                pollDown += down;
            }
            snapshot_.totalUp += pollUp;
            snapshot_.totalDown += pollDown;
            snapshot_.upRate = rate(pollUp);
            snapshot_.downRate = rate(pollDown);
        }

        void Freeze() {
            snapshot_.running = false;
            snapshot_.upRate = 0;
            snapshot_.downRate = 0;
            for (auto &row: snapshot_.entries) {
                row.upRate = 0;
                row.downRate = 0;
            }
        }

        [[nodiscard]] Snapshot snapshot() const { return snapshot_; }
        [[nodiscard]] bool running() const { return snapshot_.running; }

    private:
        Snapshot snapshot_;
    };

} // namespace NekoRay::splitstats
