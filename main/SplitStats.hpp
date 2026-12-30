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
// per Split entry position, tagged split-entry-<i> (i = slot;
// mod45, see below), and process rules for that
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
// mod54 correction to mod31 below: conventional DNS is
// owned by Windows Dnscache (svchost), not the routed app,
// so capture-then-sniff alone left it on the adapter
// resolver (poisoned answers, Twitch icons) whenever
// Everything was off. Engine DNS Proxy now runs whenever
// any routed entry exists (SplitDnsProxyNeeded), via a
// dedicated DNS-only rule to the private base inbound,
// whose port-53 rule below sends it to dns-out through the
// pinned Split config. Global scope is honest: Direct/
// unlisted conventional DNS queries may be tunneled too,
// their traffic stays direct. No routed entry = no DNS
// proxy, exactly mod50.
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
//
// mod45 core enforcement (live edits without engine restart):
// capture is a SUPERSET and the private core enforces mode.
// ProxiFyre and the main-core chain capture EVERY entry
// (SplitCaptureSupersetApps: all enabled, Full TCP+UDP, no
// Direct excludes) to its stable slot port base+1+slot, and
// this private config decides per slot: protocols the entry
// mode does not route (incl. every protocol of a Direct or
// disabled entry) go bypass, EXCEPT destinations an earlier
// domain/IP rule routes (per-app > global > app mode, mod43).
// Changing mode/enabled/domain rules therefore only reloads
// this private config; the engine capture set never changes.
// Index model: list POSITION = slot everywhere below (entry
// outbound split-entry-<slot>, inbound split-in-<slot>, stats
// tag/row <slot>). Disabled entries are no longer compressed
// out of the index space. A live snapshot is padded to the
// allocated span with filler entries (SplitPaddedSnapshotApps)
// so slotCount stay put when entries are removed/disabled.
// Headroom/filler inbounds (no entry owns the slot) bypass,
// never proxy: nothing legitimate arrives there under
// superset capture, and proxying stale traffic from a removed
// entry would tunnel an app the user no longer selected.
// (Pre-mod45 headroom proxied so no-refresh entry edits still
// tunneled; stable slotCount make that unnecessary and unsafe.)
// The base inbound stays proxy (unattributed chain bucket).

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
    // entry + small headroom (8). mod45: ALL entries count,
    // disabled/Direct included, because superset capture gives
    // every entry a slot port (the private core bypasses what
    // the mode does not route). Headroom inbounds bypass (see
    // header). NOTE: do not feed a padded snapshot (already
    // span-1 long) back into this -- pass the allocated span
    // explicitly to the config builders instead, or the span
    // would grow by 8 on every live reload.
    // mod24: headroom was 65 total in mod23; requiring 65
    // CONSECUTIVE free ports starting at an ephemeral MkPort()
    // base failed on real Windows ("could not allocate local
    // ports", Split dead) because the ephemeral range is
    // fragmented by in-use sockets and Windows excluded/reserved
    // port ranges (Hyper-V/WSL/Docker). Keep the span as small
    // as the feature allows: 6 entries -> 15 ports, not 65.
    inline int SplitPortSpan(const QList<AppRoutingEntry> &apps) {
        return int(apps.size()) + 1 + 8;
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

    // Enabled entries in stored order. Legacy helper (counts /
    // display); mod45 slot indices are list positions in the
    // uncompressed/padded snapshot, NOT indices into this
    // compressed list.
    inline QList<AppRoutingEntry> SplitEnabledEntries(const QList<AppRoutingEntry> &apps) {
        QList<AppRoutingEntry> enabled;
        for (const auto &e: apps) {
            if (e.enabled) enabled << e;
        }
        return enabled;
    }

    // mod45 capture superset: every entry enabled + Full, order
    // and text preserved. Feed this to the engine config and
    // serialize it as the main-chain snapshot, so both capture
    // all entries TCP+UDP to their slot ports regardless of the
    // user's mode/enabled/domain edits; the private core then
    // enforces the real mode (bypass vs entry outbound). Live
    // mode/domain edits need no engine/chain restart as long
    // as the entry set (slot assignment) is unchanged.
    inline QList<AppRoutingEntry> SplitCaptureSupersetApps(
        const QList<AppRoutingEntry> &apps) {
        auto superset = apps;
        for (auto &e: superset) {
            e.enabled = true;
            e.mode = SplitAppMode::Full;
        }
        return superset;
    }

    // mod52: main-chain exclusion snapshot entries. Superset
    // (all enabled Full) plus chainSlot = the entry's stable
    // core slot from slotMap (list position when no slotMap,
    // which is exactly AssignSlots order at a fresh start).
    // With Everything ON, a disabled listed entry chains to
    // the Everything slot (treated as not there); enabled
    // entries chain to their own slot, so Everything ignores
    // them. Everything OFF: own slot for all, exactly mod50.
    inline QList<AppRoutingEntry> SplitExclusionSnapshotApps(
        const QList<AppRoutingEntry> &apps,
        const QMap<QString, int> &slotMap = {}) {
        auto out = SplitCaptureSupersetApps(apps);
        const bool catchAllOn = SplitCatchAllEnabled(apps);
        int catchAllSlot = -1;
        for (int i = 0; i < apps.size(); i++)
            if (IsSplitCatchAllScope(apps[i].text))
                catchAllSlot = slotMap.value(AppRoutingEntryKey(apps[i].text), i);
        for (int i = 0; i < apps.size(); i++) {
            const int own = slotMap.value(AppRoutingEntryKey(apps[i].text), i);
            out[i].chainSlot = (catchAllOn && !apps[i].enabled &&
                                !IsSplitCatchAllScope(apps[i].text) &&
                                catchAllSlot >= 0)
                                   ? catchAllSlot : own;
        }
        return out;
    }

    // Filler = padded-snapshot placeholder for an unowned slot
    // (empty text, disabled, Direct). Builders treat any
    // empty-text entry as no-entry: its inbound bypasses all
    // (domain rules included) and it gets no process/domain/
    // sniffed/DNS rules, only a positional outbound/tag so
    // indices stay aligned.
    inline bool SplitIsFillerEntry(const AppRoutingEntry &e) {
        return e.text.trimmed().isEmpty();
    }
    inline AppRoutingEntry SplitFillerEntry() {
        return AppRoutingEntry{QString(), false, SplitAppMode::Direct};
    }

    // mod45 padded live snapshot: result position = stable
    // slot. slotMap key = AppRoutingEntryKey(entry.text),
    // value = slot assigned when capture started. Every entry
    // with a usable slot sits at that index with its CURRENT
    // enabled/mode (disabled entries keep their slot too, so
    // re-enabling and domain-rule exceptions stay per-slot);
    // unowned slotCount inside the span are filler entries.
    // Entries without a usable slot -- no map entry, negative
    // slot, or a slot already claimed by an earlier entry --
    // are APPENDED after the padded region in stored order.
    // A slot >= span-1 extends the result to that slot instead
    // of renumbering it. Either way, result.size() > span-1
    // means those tail entries have no captured inbound yet:
    // they stay inert (builders emit no inbound/domain/sniffed
    // rules past span-1) until capture restarts with a span
    // that covers them. span <= 1 means no entry inbounds:
    // everything is appended.
    inline QList<AppRoutingEntry> SplitPaddedSnapshotApps(
        const QList<AppRoutingEntry> &apps,
        const QMap<QString, int> &slotMap, int span) {
        const int slotCount = span > 1 ? span - 1 : 0;
        QList<AppRoutingEntry> out;
        for (int i = 0; i < slotCount; i++) out << SplitFillerEntry();
        QList<AppRoutingEntry> appended;
        QMap<int, bool> claimed;
        for (const auto &e: apps) {
            const int slot = slotMap.value(AppRoutingEntryKey(e.text), -1);
            if (slot < 0 || claimed.contains(slot)) {
                appended << e;
                continue;
            }
            claimed[slot] = true;
            while (out.size() <= slot) out << SplitFillerEntry();
            out[slot] = e;
        }
        out += appended;
        return out;
    }

    // Tags to pass as stats_outbounds when starting the private
    // profile instance (sing-box only counts listed outbounds;
    // v2ray counts via policy, the list is harmless there).
    // mod45: one tag per list position (slot), disabled/filler
    // included, so tags align with slot ports on live reload.
    inline QStringList SplitStatsTags(const QList<AppRoutingEntry> &apps) {
        QStringList tags{SplitProxyTag()};
        for (int i = 0; i < apps.size(); i++) tags << SplitEntryTag(i);
        return tags;
    }

    // Duplicate the "proxy" outbound once per entry position
    // (slot; disabled/filler included, mod45), retagged
    // split-entry-<i>. The copy is exact (server,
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
        if (apps.isEmpty()) return true; // nothing to add, rules none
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
        for (int i = 0; i < apps.size(); i++) {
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
    // mod45 enforcement: protocols this entry actually routes
    // through the Split config. Disabled and filler entries
    // route nothing by themselves (earlier domain/IP rules may
    // still route matched destinations on their inbound).
    inline QStringList SplitEntryRoutedNetworks(const AppRoutingEntry &e) {
        if (!e.enabled || SplitIsFillerEntry(e)) return {};
        return SplitEntryNetworks(e);
    }

    // V2Ray rules via the patched core's process_name/process_path
    // attrs, on the private SOCKS inbound only. Within an entry:
    // exact path > folder (longest first) > exe name, matching
    // the mod5/mod6 specificity order. Across entries, snapshot
    // order wins (earlier entry's rules first).
    inline QJsonArray SplitEntryRulesV2Ray(const QList<AppRoutingEntry> &apps) {
        QJsonArray rules;
        for (int i = 0; i < apps.size(); i++) {
            const auto &e = apps[i];
            const auto networks = SplitEntryRoutedNetworks(e);
            if (networks.isEmpty()) continue; // Direct/disabled/filler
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
            // checked protocol only. This is only the base-
            // inbound fallback; per-slot enforcement (unchecked
            // protocol -> bypass) lives in the inbound rules.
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
        for (int i = 0; i < apps.size(); i++) {
            const auto &e = apps[i];
            const auto networks = SplitEntryRoutedNetworks(e);
            if (networks.isEmpty()) continue; // Direct/disabled/filler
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

    // mod23 inbound rules, mod45 enforcement: on split-in-<i>
    // the protocols the entry routes go to split-entry-<i>
    // (or plain proxy when entryOutbounds is false -- no proxy
    // outbound to duplicate) and every other protocol goes
    // bypass, ALWAYS, not only when domain rules exist.
    // Direct/disabled entries therefore bypass all; filler and
    // headroom inbounds (i past the entry list, or empty text)
    // bypass all too, never proxy (see header). Domain/IP
    // rules are emitted BEFORE these by the caller, so a
    // destination a domain rule routes still wins over this
    // bypass; domainRules is accepted for signature
    // compatibility and deliberately not consulted here.
    inline QJsonArray SplitEntryInboundRulesV2Ray(const QList<AppRoutingEntry> &apps,
                                                  int span,
                                                  const QList<SplitDomainRule> &domainRules = {},
                                                  bool entryOutbounds = true) {
        Q_UNUSED(domainRules);
        QJsonArray rules;
        for (int i = 0; i < span - 1; i++) {
            const QStringList networks =
                i < apps.size() ? SplitEntryRoutedNetworks(apps[i]) : QStringList{};
            for (const auto &network :
                 {QStringLiteral("tcp"), QStringLiteral("udp")}) {
                const bool routed = networks.contains(network);
                // Full entry: one unrestricted routed rule.
                if (routed && networks.size() == 2 && network == QStringLiteral("udp"))
                    continue;
                QJsonObject rule{
                    {QStringLiteral("type"), QStringLiteral("field")},
                    {QStringLiteral("inboundTag"),
                     QJsonArray{SplitEntryInboundTag(i)}},
                    {QStringLiteral("outboundTag"),
                     routed ? (entryOutbounds ? SplitEntryTag(i) : SplitProxyTag())
                            : QStringLiteral("bypass")},
                };
                if (!(routed && networks.size() == 2))
                    rule[QStringLiteral("network")] = network;
                rules += rule;
            }
        }
        return rules;
    }
    inline QJsonArray SplitEntryInboundRulesSingBox(const QList<AppRoutingEntry> &apps,
                                                    int span,
                                                    const QList<SplitDomainRule> &domainRules = {},
                                                    bool entryOutbounds = true) {
        Q_UNUSED(domainRules);
        QJsonArray rules;
        for (int i = 0; i < span - 1; i++) {
            const QStringList networks =
                i < apps.size() ? SplitEntryRoutedNetworks(apps[i]) : QStringList{};
            for (const auto &network :
                 {QStringLiteral("tcp"), QStringLiteral("udp")}) {
                const bool routed = networks.contains(network);
                if (routed && networks.size() == 2 && network == QStringLiteral("udp"))
                    continue;
                QJsonObject rule{
                    {QStringLiteral("inbound"),
                     QJsonArray{SplitEntryInboundTag(i)}},
                    {QStringLiteral("outbound"),
                     routed ? (entryOutbounds ? SplitEntryTag(i) : SplitProxyTag())
                            : QStringLiteral("bypass")},
                };
                if (!(routed && networks.size() == 2))
                    rule[QStringLiteral("network")] = network;
                rules += rule;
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
        // mod45: positional slotCount, real entries only (filler /
        // headroom inbounds get no domain rules and bypass in
        // the inbound rules), Direct/disabled entries included
        // -- a routed domain rule is their exception. Entries
        // at/past span-1 have no inbound yet and are skipped.
        const int slotCount = qMin(int(apps.size()), span - 1);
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
        // Per-app first, then mod51 expanded global-group rules.
        for (int pass = 0; pass < 2; pass++)
        for (int i = 0; i < slotCount; i++) {
            if (SplitIsFillerEntry(apps[i])) continue;
            for (const auto &r : domainRules)
                if (r.enabled && !r.scope.isEmpty() && r.fromGlobalGroup == (pass == 1) && SplitDomainRuleAppliesTo(r, apps[i]))
                    add(r, SplitEntryInboundTag(i),
                        r.mode == SplitAppMode::Direct ? QStringLiteral("bypass")
                        : entryOutbounds ? SplitEntryTag(i) : SplitProxyTag());
        }
        // Global, per inbound.
        for (const auto &r : domainRules) {
            if (!r.enabled || !r.scope.isEmpty()) continue;
            if (r.mode == SplitAppMode::Direct) {
                // one rule, base + real entry inbounds (filler/
                // headroom bypass unconditionally anyway)
                QJsonArray inbounds{QStringLiteral("socks-in")};
                for (int i = 0; i < slotCount; i++)
                    if (!SplitIsFillerEntry(apps[i])) inbounds += SplitEntryInboundTag(i);
                QJsonObject rule{{QStringLiteral("type"), QStringLiteral("field")},
                                 {QStringLiteral("inboundTag"), inbounds},
                                 {QStringLiteral("outboundTag"), QStringLiteral("bypass")}};
                if (r.isIp()) rule[QStringLiteral("ip")] = QJsonArray{r.pattern};
                else rule[QStringLiteral("domain")] = QJsonArray{QStringLiteral("domain:") + r.domainSuffix()};
                rules += rule;
            } else {
                for (int i = 0; i < slotCount; i++)
                    if (!SplitIsFillerEntry(apps[i]))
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
        const int slotCount = qMin(int(apps.size()), span - 1); // mod45, as V2Ray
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
        for (int pass = 0; pass < 2; pass++)
        for (int i = 0; i < slotCount; i++) {
            if (SplitIsFillerEntry(apps[i])) continue;
            for (const auto &r : domainRules)
                if (r.enabled && !r.scope.isEmpty() && r.fromGlobalGroup == (pass == 1) && SplitDomainRuleAppliesTo(r, apps[i]))
                    add(r, QJsonArray{SplitEntryInboundTag(i)},
                        r.mode == SplitAppMode::Direct ? QStringLiteral("bypass")
                        : entryOutbounds ? SplitEntryTag(i) : SplitProxyTag());
        }
        for (const auto &r : domainRules) {
            if (!r.enabled || !r.scope.isEmpty()) continue;
            if (r.mode == SplitAppMode::Direct) {
                QJsonArray inbounds{QStringLiteral("mixed-in")};
                for (int i = 0; i < slotCount; i++)
                    if (!SplitIsFillerEntry(apps[i])) inbounds += SplitEntryInboundTag(i);
                add(r, inbounds, QStringLiteral("bypass"));
            } else {
                for (int i = 0; i < slotCount; i++)
                    if (!SplitIsFillerEntry(apps[i]))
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
    //   3. port 53 -> dns-out: base inbound (mod54 dedicated
    //      engine DNS Proxy rule lands here) plus every
    //      routed entry on BOTH protocols (DNS is the
    //      exception to TCP/UDP-only; other traffic keeps
    //      its mode). Direct/disabled/filler/headroom app-own
    //      DNS falls through to bypass and reaches the
    //      resolver it addressed; a Direct entry with a
    //      routed domain rule is the exception (both
    //      protocols -> dns-out, its traffic stays direct)
    //   4. loopback/link-local/multicast -> bypass, always:
    //      proxying the user's own loopback is meaningless and
    //      mod25 kept it direct at the engine; a poisoned
    //      answer is private-range (10/8 etc.), not loopback
    //   5. sniffed domain -> split-entry-<i> (routed protocols
    //      only; non-routed/Direct/disabled/filler/headroom
    //      sniffed -> bypass, mod45), base -> proxy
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

    // Port 53 -> dns-out. Base inbound always: mod54 the
    // dedicated engine DNS Proxy rule (nekoray-split-dns)
    // forwards every conventional DNS query the engine
    // intercepts (Dnscache/svchost included) to the base
    // port, so it must reach dns-out through the pinned
    // Split config, never the adapter resolver. Per entry:
    // a routed entry (enabled, mode != Direct) gets BOTH
    // protocols -- DNS is the exception to TCP-only/UDP-only
    // (their other traffic keeps its mode) -- and so does a
    // Direct entry carrying an enabled routed domain rule.
    // Direct/disabled/filler/headroom app-own DNS gets NO
    // rule here and falls through to the inbound bypass,
    // reaching the resolver it addressed directly. (Global
    // Dnscache queries are already tunneled by the engine
    // DNS Proxy while any routed entry exists; Windows
    // cannot attribute them per app.) This does NOT capture
    // DNS by itself -- capture is the engine dns section,
    // emitted only when SplitDnsProxyNeeded (mod54).
    inline bool SplitEntryDnsRouted(
            const AppRoutingEntry &e,
            const QList<SplitDomainRule> &domainRules) {
        if (SplitEntryRouted(e)) return true;
        if (!e.enabled || SplitIsFillerEntry(e)) return false;
        for (const auto &r : domainRules)
            if (r.enabled && r.mode != SplitAppMode::Direct &&
                SplitDomainRuleAppliesTo(r, e))
                return true;
        return false;
    }
    inline QJsonArray SplitDnsPortRulesV2Ray(
            const QList<AppRoutingEntry> &apps, int span,
            const QList<SplitDomainRule> &domainRules = {}) {
        QJsonArray full{QStringLiteral("socks-in")};
        const int slotCount = qMin(int(apps.size()), span - 1);
        for (int i = 0; i < slotCount; i++)
            if (SplitEntryDnsRouted(apps[i], domainRules))
                full += SplitEntryInboundTag(i);
        return QJsonArray{QJsonObject{
            {QStringLiteral("type"), QStringLiteral("field")},
            {QStringLiteral("port"), QStringLiteral("53")},
            {QStringLiteral("inboundTag"), full},
            {QStringLiteral("outboundTag"), QStringLiteral("dns-out")},
        }};
    }
    inline QJsonArray SplitDnsPortRulesSingBox(
            const QList<AppRoutingEntry> &apps, int span,
            const QList<SplitDomainRule> &domainRules = {}) {
        QJsonArray full{QStringLiteral("mixed-in")};
        const int slotCount = qMin(int(apps.size()), span - 1);
        for (int i = 0; i < slotCount; i++)
            if (SplitEntryDnsRouted(apps[i], domainRules))
                full += SplitEntryInboundTag(i);
        return QJsonArray{QJsonObject{
            {QStringLiteral("inbound"), full},
            {QStringLiteral("port"), QJsonArray{53}},
            {QStringLiteral("outbound"), QStringLiteral("dns-out")},
        }};
    }
    // Legacy pre-mod45 shape (every inbound -> dns-out). Kept
    // only so old references compile; do not use in configs.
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
    // Per entry: routed protocols -> entry outbound, other
    // protocols -> bypass, always (mod45). Direct/disabled/
    // filler/headroom sniffed domains -> bypass (they must not
    // fall into the LAN rule with a poisoned IP either: bypass
    // dials the sniffed hostname via the direct outbound's
    // system resolver). Base inbound -> plain proxy
    // (unattributed rescue). entryOutbounds=false (no "proxy"
    // outbound to duplicate): routed/base -> proxy, the rest
    // still bypass.
    inline QJsonArray SplitSniffedDomainRulesV2Ray(const QList<AppRoutingEntry> &apps,
                                                   int span, bool entryOutbounds,
                                                   const QList<SplitDomainRule> &domainRules = {}) {
        Q_UNUSED(domainRules); // domain rules precede these; see header
        QJsonArray rules;
        QJsonArray bypassInbounds;
        for (int i = 0; i < span - 1; i++) {
            const QStringList networks =
                i < apps.size() ? SplitEntryRoutedNetworks(apps[i]) : QStringList{};
            if (networks.isEmpty()) {
                // Direct/disabled/filler/headroom: sniffed
                // domains stay direct (mod45; pre-mod45 these
                // proxied unattributed, and mod43 only bypassed
                // Direct when domain rules existed). Domain/IP
                // rules emitted earlier still win for matched
                // destinations. mod43: Direct app captured only
                // for domain rules; unmatched stays direct.
                bypassInbounds += SplitEntryInboundTag(i);
                continue;
            }
            for (const auto &network :
                 {QStringLiteral("tcp"), QStringLiteral("udp")}) {
                const bool routed = networks.contains(network);
                if (routed && networks.size() == 2 &&
                    network == QStringLiteral("udp"))
                    continue;
                QJsonObject rule{
                    {QStringLiteral("type"), QStringLiteral("field")},
                    {QStringLiteral("inboundTag"),
                     QJsonArray{SplitEntryInboundTag(i)}},
                    {QStringLiteral("domain"),
                     QJsonArray{QStringLiteral("regexp:.+")}},
                    {QStringLiteral("outboundTag"),
                     routed ? (entryOutbounds ? SplitEntryTag(i) : SplitProxyTag())
                            : QStringLiteral("bypass")},
                };
                if (!(routed && networks.size() == 2))
                    rule[QStringLiteral("network")] = network;
                rules += rule;
            }
        }
        if (!bypassInbounds.isEmpty()) {
            rules += QJsonObject{
                {QStringLiteral("type"), QStringLiteral("field")},
                {QStringLiteral("inboundTag"), bypassInbounds},
                {QStringLiteral("domain"),
                 QJsonArray{QStringLiteral("regexp:.+")}},
                {QStringLiteral("outboundTag"), QStringLiteral("bypass")},
            };
        }
        rules += QJsonObject{
            {QStringLiteral("type"), QStringLiteral("field")},
            {QStringLiteral("inboundTag"), QJsonArray{QStringLiteral("socks-in")}},
            {QStringLiteral("domain"), QJsonArray{QStringLiteral("regexp:.+")}},
            {QStringLiteral("outboundTag"), SplitProxyTag()},
        };
        return rules;
    }
    inline QJsonArray SplitSniffedDomainRulesSingBox(const QList<AppRoutingEntry> &apps,
                                                     int span, bool entryOutbounds,
                                                     const QList<SplitDomainRule> &domainRules = {}) {
        Q_UNUSED(domainRules);
        QJsonArray rules;
        QJsonArray bypassInbounds;
        for (int i = 0; i < span - 1; i++) {
            const QStringList networks =
                i < apps.size() ? SplitEntryRoutedNetworks(apps[i]) : QStringList{};
            if (networks.isEmpty()) {
                bypassInbounds += SplitEntryInboundTag(i);
                continue;
            }
            for (const auto &network :
                 {QStringLiteral("tcp"), QStringLiteral("udp")}) {
                const bool routed = networks.contains(network);
                if (routed && networks.size() == 2 &&
                    network == QStringLiteral("udp"))
                    continue;
                QJsonObject rule{
                    {QStringLiteral("inbound"),
                     QJsonArray{SplitEntryInboundTag(i)}},
                    {QStringLiteral("domain_regex"), QJsonArray{QStringLiteral(".+")}},
                    {QStringLiteral("outbound"),
                     routed ? (entryOutbounds ? SplitEntryTag(i) : SplitProxyTag())
                            : QStringLiteral("bypass")},
                };
                if (!(routed && networks.size() == 2))
                    rule[QStringLiteral("network")] = network;
                rules += rule;
            }
        }
        if (!bypassInbounds.isEmpty()) {
            rules += QJsonObject{
                {QStringLiteral("inbound"), bypassInbounds},
                {QStringLiteral("domain_regex"), QJsonArray{QStringLiteral(".+")}},
                {QStringLiteral("outbound"), QStringLiteral("bypass")},
            };
        }
        rules += QJsonObject{
            {QStringLiteral("inbound"), QJsonArray{QStringLiteral("mixed-in")}},
            {QStringLiteral("domain_regex"), QJsonArray{QStringLiteral(".+")}},
            {QStringLiteral("outbound"), SplitProxyTag()},
        };
        return rules;
    }

    // mod57: QUIC (UDP/443) for routed entries is blocked so
    // browsers fall back to TCP, where SNI/Host sniff-override
    // dials the hostname through the Split config and the
    // poisoned adapter-DNS IP (10.10.34.35 / IPv6 form) is
    // ignored -- Proxifier "resolve hostnames through proxy"
    // effect. Discord voice etc. (UDP non-443) untouched.
    // Direct/disabled entries keep QUIC direct.
    inline QJsonArray SplitQuicBlockRulesV2Ray(const QList<AppRoutingEntry> &apps, int span) {
        QJsonArray inbounds{QStringLiteral("socks-in")};
        for (int i = 0; i < qMin(int(apps.size()), span - 1); i++)
            if (apps[i].hostnameRescue && SplitEntryRoutedNetworks(apps[i]).contains(QStringLiteral("tcp")))
                inbounds += SplitEntryInboundTag(i);
        return QJsonArray{QJsonObject{
            {QStringLiteral("type"), QStringLiteral("field")},
            {QStringLiteral("inboundTag"), inbounds},
            {QStringLiteral("network"), QStringLiteral("udp")},
            {QStringLiteral("port"), QStringLiteral("443")},
            {QStringLiteral("outboundTag"), QStringLiteral("block")},
        }};
    }
    inline QJsonArray SplitQuicBlockRulesSingBox(const QList<AppRoutingEntry> &apps, int span) {
        QJsonArray inbounds{QStringLiteral("mixed-in")};
        for (int i = 0; i < qMin(int(apps.size()), span - 1); i++)
            if (apps[i].hostnameRescue && SplitEntryRoutedNetworks(apps[i]).contains(QStringLiteral("tcp")))
                inbounds += SplitEntryInboundTag(i);
        return QJsonArray{QJsonObject{
            {QStringLiteral("inbound"), inbounds},
            {QStringLiteral("network"), QStringLiteral("udp")},
            {QStringLiteral("port"), QJsonArray{443}},
            {QStringLiteral("outbound"), QStringLiteral("block")},
        }};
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
        QMap<int, EntryStats> entries; // key = slot (list position, mod45)
    };

    // Worker-owned aggregator. Reset at Split start (rows for the
    // enabled snapshot, zero totals, running), ApplyPoll per
    // QueryStats round, Freeze on stop (final totals kept, rates
    // zeroed, running=false; further polls ignored until the
    // next Reset).
    class Aggregator {
    public:
        // Rows keyed by slot (list position), disabled/filler
        // included (filler entryText is empty; a disabled
        // entry's row only moves for domain-rule-routed
        // traffic). UI skips filler rows.
        void Reset(const QList<AppRoutingEntry> &apps) {
            snapshot_ = Snapshot();
            snapshot_.running = true;
            for (int i = 0; i < apps.size(); i++) {
                EntryStats row;
                row.entryText = apps[i].text;
                snapshot_.entries[i] = row;
            }
        }

        // Re-key rows for a config change while running, keeping
        // totals only when the positional entry texts are unchanged
        // (mode/enabled/domain-only live edits keep totals)
        // (profile-only change: counters in the new private
        // instance restart at zero, deltas keep adding here).
        // Changed entries reset everything: old indices would
        // otherwise be attributed to different apps.
        void Reconfigure(const QList<AppRoutingEntry> &apps) {
            bool same = apps.size() == snapshot_.entries.size();
            if (same) {
                for (int i = 0; i < apps.size(); i++) {
                    if (snapshot_.entries.value(i).entryText != apps[i].text) {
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
