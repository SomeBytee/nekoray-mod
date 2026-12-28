#pragma once

// Split conflict-avoidance routing (mod18: chain, not direct).
//
// While a Split connection (ProxiFyre) is Running, the enabled
// split apps/folders belong to Split exclusively. But ProxiFyre
// cannot capture everything an app does: apps honoring the
// Windows system proxy (Chrome, Discord/Electron, ...) connect to
// 127.0.0.1:<main HTTP port> instead of the real destination, and
// loopback/LAN bypass means the driver never sees that traffic.
// VPN TUN mode likewise captures split apps before the driver.
// mod16/17 sent such traffic direct/bypass in the main core,
// which broke the apps (direct is not the Split config: Discord
// would not open, Chrome ignored Split). mod18 instead CHAINS it:
// highest-precedence process rules in the main config send split
// apps to the "split-socks" outbound, a SOCKS5 client to the
// private Split instance (127.0.0.1:<split_socks_port>), so the
// traffic still exits through the selected Split profile exactly
// as if ProxiFyre had captured it. The rules win over app
// Proxy/Direct/Block lists, Microsoft rules, domain/IP/DNS rules
// and user custom rules. When Split stops, the chain is removed
// (main reloaded first, engine stopped after) and routing is
// exactly as before.
//
// Process identification on the proxy inbounds: both patched
// cores resolve the owning process from the connection's source
// IP/port (V2Ray: app/router process_windows.go lookup in the
// extended TCP/UDP table, cached in attrs; sing-box: router
// match0 -> process.FindProcessInfo, same table). That works for
// HTTP/SOCKS/mixed inbounds, not only TUN: a system-proxy
// connection's source socket is owned by the app itself. UDP
// (SOCKS associate / TUN) resolves via the UDP table.
//
// Loop prevention: the private Split instance builds with
// excludeSplit=false (never chains to itself), and ProxiFyre
// excludes nekoray.exe + every core exe by name, so the main
// core's loopback connection to the private instance is never
// captured by the driver.
//
// mod19 per-entry protocol modes ([TCP] [UDP] checkboxes):
// each checked protocol chains to split-socks, each unchecked
// protocol routes direct/bypass at the same highest precedence,
// so System Proxy/VPN TUN cannot capture it. Full = both chain
// (mod18), TCP-only = Proxy-style (Discord voice direct),
// UDP-only = UDP via config / TCP direct (game), neither =
// direct/excluded (both direct here; ProxiFyre excludes it).
// UDP port 53 reaching a core follows the UDP checkbox; TCP
// port 53 follows the TCP checkbox. The global Route-DNS
// switch is separate: ProxiFyre captures DNS before the cores
// when on, for every app (see dialog help). Rule order matches
// the ProxiFyre rule order (Direct, TCP-only, UDP-only, Full),
// so overlapping opposite-mode entries behave the same in the
// engine and the main core; avoid overlapping partial modes
// (exact duplicates union their protocols in storage parsing).
//
// Runtime state lives in DataStore (split_exclusion_active /
// split_exclusion_entries / split_exclusion_count /
// split_socks_port, NOT persisted): a snapshot of the enabled
// split entries + the private SOCKS port, set when Split reaches
// Running (private instance already listening), cleared on stop
// before teardown. Editing the split list while Running does not
// change the snapshot (same as the engine config).
//
// This header is pure (no dataStore, no logging) so the
// classification, rule emission and outbound emission are
// harness-tested (test/mod18_harness.cpp). db/ConfigBuilder.cpp
// wires it into both core builders and the external VPN (TUN
// sidecar) config.

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QString>
#include <QStringList>

#include <algorithm>

#include "main/AppRoutingEntries.hpp"

namespace NekoRay {

    // One classified set of process entries (mod5/mod6 semantics):
    // exe names, exact exe paths, folders (normalized: lowercase,
    // backslashes, exactly one trailing backslash, so prefix
    // matching is boundary-aware).
    struct ProcessEntrySet {
        QStringList names;
        QStringList paths;
        QStringList folders;
        [[nodiscard]] bool any() const {
            return !names.isEmpty() || !paths.isEmpty() || !folders.isEmpty();
        }
    };

    inline QString NormalizeProcessFolder(QString line) {
        line = line.toLower().replace('/', '\\');
        while (line.length() > 1 && line.endsWith('\\') && !line.endsWith(":\\")) {
            line.chop(1);
        }
        if (!line.endsWith('\\')) line += '\\';
        return line;
    }

    // Classify one entry per line (exe name / exe path / folder,
    // "folder:" prefix, quotes, # comment and #disabled: lines
    // skipped) into names/paths/folders. This is the exact
    // classification the mod5/mod6 app-routing lists use;
    // db/ConfigBuilder.cpp ParseAppEntries is a logging wrapper
    // around it. Problems are reported in *warnings (without a
    // log prefix) instead of being logged here.
    inline void ClassifyProcessEntries(const QString &text, QStringList &names,
                                       QStringList &paths, QStringList &folders,
                                       QStringList *warnings = nullptr) {
        auto warn = [&](const QString &msg) {
            if (warnings != nullptr) *warnings << msg;
        };
        for (auto line: text.split(QRegularExpression(QStringLiteral("[\\r\\n]")),
                                   Qt::SkipEmptyParts)) {
            if (line.trimmed().startsWith('#')) continue;
            line = line.trimmed();
            if (line.startsWith('"') && line.endsWith('"') && line.length() > 2) {
                line = line.mid(1, line.length() - 2).trimmed();
            }
            if (line.isEmpty()) continue;
            if (line.contains('*') || line.contains('?')) {
                warn("Wildcards are not supported for process matching, entry ignored: " + line);
                continue;
            }
            bool explicitFolder = false;
            if (line.startsWith("folder:", Qt::CaseInsensitive)) {
                explicitFolder = true;
                line = line.mid(7).trimmed();
                if (line.isEmpty()) continue;
            }
            line = line.toLower();
            if (line.contains('\\') || line.contains('/')) {
                auto native = QString(line).replace('/', '\\');
                auto lastComponent = native.section('\\', -1);
                bool isAbsolute = (native.length() > 2 && native[1] == ':' && native[2] == '\\') ||
                                  native.startsWith("\\\\");
                if (!isAbsolute) {
                    warn("Entry is not an absolute path and will not match a running process: " + native);
                }
                if (explicitFolder || native.endsWith('\\') || !lastComponent.contains('.')) {
                    folders << NormalizeProcessFolder(native);
                } else {
                    paths << native;
                }
            } else if (explicitFolder) {
                // A bare name cannot be a folder; treat as exe name.
                warn("Folder entry needs a full path, treated as exe name: " + line);
                names << line;
                if (!line.contains('.')) names << line + ".exe";
            } else {
                names << line;
                if (!line.contains('.')) names << line + ".exe";
            }
        }
        names.removeDuplicates();
        paths.removeDuplicates();
        folders.removeDuplicates();
    }

    // Snapshot text for the runtime exclusion state: enabled
    // split entries only, serialized in the stored appmode_apps
    // format (mod19 mode prefixes preserved, disabled
    // entries dropped). *enabledCount gets the number of enabled
    // entries (for the log line).
    inline QString SplitExclusionSnapshot(const QList<AppRoutingEntry> &apps,
                                          int *enabledCount = nullptr) {
        QList<AppRoutingEntry> enabled;
        for (const auto &e: apps) {
            if (e.enabled) enabled << e;
        }
        if (enabledCount != nullptr) *enabledCount = enabled.count();
        return SerializeAppRoutingEntries(enabled);
    }

    // Classified split entries split by mod19 protocol mode.
    struct SplitEntrySets {
        ProcessEntrySet full;    // TCP+UDP chain
        ProcessEntrySet tcpOnly; // TCP chain, UDP direct
        ProcessEntrySet udpOnly; // UDP chain, TCP direct
        ProcessEntrySet direct;  // both direct/excluded
        [[nodiscard]] bool any() const {
            return full.any() || tcpOnly.any() || udpOnly.any() || direct.any();
        }
        // Any entry that needs the split-socks outbound.
        [[nodiscard]] bool anyChain() const {
            return full.any() || tcpOnly.any() || udpOnly.any();
        }
    };

    inline SplitEntrySets SplitExclusionEntrySets(const QString &snapshot,
                                                  QStringList *warnings = nullptr) {
        SplitEntrySets sets;
        for (const auto &e: ParseAppRoutingEntries(snapshot)) {
            if (!e.enabled) continue;
            auto &set = e.mode == SplitAppMode::TcpOnly   ? sets.tcpOnly
                        : e.mode == SplitAppMode::UdpOnly ? sets.udpOnly
                        : e.mode == SplitAppMode::Direct  ? sets.direct
                                                          : sets.full;
            ClassifyProcessEntries(e.text, set.names, set.paths, set.folders, warnings);
        }
        return sets;
    }

    // Back-compat: every enabled entry in one set, mode ignored.
    inline ProcessEntrySet SplitExclusionEntrySet(const QString &snapshot,
                                                  QStringList *warnings = nullptr) {
        auto sets = SplitExclusionEntrySets(snapshot, warnings);
        ProcessEntrySet set = sets.full;
        for (const auto *part: {&sets.tcpOnly, &sets.udpOnly, &sets.direct}) {
            set.names += part->names;
            set.paths += part->paths;
            set.folders += part->folders;
        }
        set.names.removeDuplicates();
        set.paths.removeDuplicates();
        set.folders.removeDuplicates();
        return set;
    }

    // Folders longest-first (most specific first), matching the
    // mod6 folder ordering. All exclusion rules share one outbound,
    // so order inside the set only matters for readability.
    inline QStringList OrderedExclusionFolders(QStringList folders) {
        std::stable_sort(folders.begin(), folders.end(),
                         [](const QString &a, const QString &b) {
                             return a.length() > b.length();
                         });
        return folders;
    }

    // Outbound tag of the chain to the private Split instance,
    // in both cores and the external TUN sidecar.
    inline QString SplitSocksTag() { return QStringLiteral("split-socks"); }
    // mod23: per-entry chain outbound split-socks-<i> to the
    // entry's own private inbound port (base+1+i), so chained
    // traffic is attributed to its entry in the private core.
    inline QString SplitSocksTagFor(int index) {
        return QStringLiteral("split-socks-%1").arg(index);
    }
    inline int SplitEntryChainPort(int basePort, int index) {
        return basePort + 1 + index;
    }

    // Enabled entries in snapshot order (index = entry index).
    inline QList<AppRoutingEntry> SplitChainEntries(const QString &snapshot) {
        QList<AppRoutingEntry> out;
        for (const auto &e: ParseAppRoutingEntries(snapshot)) {
            if (e.enabled) out << e;
        }
        return out;
    }
    inline bool SplitChainAny(const QList<AppRoutingEntry> &entries) {
        for (const auto &e: entries) {
            if (e.mode != SplitAppMode::Direct) return true;
        }
        return false;
    }
    // Specificity for overlapping entries: exact exe path >
    // folder (longer first) > exe name. Used to order per-entry
    // rules (chain + ProxiFyre) so e.g. steam.exe wins over a
    // Steam folder entry and a cef exe wins over both.
    inline int SplitEntrySpecificity(const AppRoutingEntry &e) {
        ProcessEntrySet set;
        ClassifyProcessEntries(e.text, set.names, set.paths, set.folders);
        int score = 0;
        for (const auto &path: set.paths) score = qMax(score, 300000 + int(path.length()));
        for (const auto &folder: set.folders) score = qMax(score, 200000 + int(folder.length()));
        if (!set.names.isEmpty()) score = qMax(score, 100000);
        return score;
    }
    // Entry indices in rule-emission order: mode precedence
    // Direct > TCP-only > UDP-only > Full (mod19), specificity
    // descending inside each mode, snapshot order on ties.
    inline QList<int> SplitEntryRuleOrder(const QList<AppRoutingEntry> &entries) {
        QList<int> order;
        for (int i = 0; i < entries.size(); i++) order << i;
        auto modeRank = [](SplitAppMode m) {
            return m == SplitAppMode::Direct   ? 0
                   : m == SplitAppMode::TcpOnly ? 1
                   : m == SplitAppMode::UdpOnly ? 2
                                                : 3;
        };
        std::stable_sort(order.begin(), order.end(), [&](int a, int b) {
            const int ra = modeRank(entries[a].mode), rb = modeRank(entries[b].mode);
            if (ra != rb) return ra < rb;
            return SplitEntrySpecificity(entries[a]) >
                   SplitEntrySpecificity(entries[b]);
        });
        return order;
    }

    // V2Ray chain outbound: SOCKS5 client to the private Split
    // instance. The socks outbound speaks UDP ASSOCIATE for UDP
    // destinations, so SOCKS-associate/TUN UDP from split apps
    // (voice, QUIC) chains too, not only TCP.
    inline QJsonObject SplitSocksOutboundV2Ray(int port, const QString &tag = SplitSocksTag()) {
        return QJsonObject{
            {"protocol", "socks"},
            {"tag", tag},
            {"settings", QJsonObject{
                             {"servers", QJsonArray{QJsonObject{
                                             {"address", "127.0.0.1"},
                                             {"port", port},
                                         }}},
                         }},
        };
    }

    // sing-box chain outbound (main config + TUN sidecar).
    // udp_fragment mirrors the sidecar's nekoray-socks outbound.
    inline QJsonObject SplitSocksOutboundSingBox(int port, const QString &tag = SplitSocksTag()) {
        return QJsonObject{
            {"type", "socks"},
            {"tag", tag},
            {"server", "127.0.0.1"},
            {"server_port", port},
            {"udp_fragment", true},
        };
    }

    // V2Ray chain rules via the mod5-patched core's
    // process_name/process_path attrs, on the user inbounds only
    // (chain-mapping inbounds are never chained). Caller prepends
    // these before every other routing rule. mod19: Direct / TCP-only /
    // UDP-only / Full in that order (matching the ProxiFyre
    // rule order); checked protocols -> split-socks, unchecked
    // -> bypass. Full entries exactly as mod18.
    inline QJsonArray SplitExclusionRulesV2Ray(const SplitEntrySets &sets) {
        QJsonArray rules;
        auto addRule = [&](const QStringList &entries, const QString &attr,
                           const QString &outbound, const QString &network = QString()) {
            if (entries.isEmpty()) return;
            auto listJson = QString::fromUtf8(
                QJsonDocument(QJsonArray::fromStringList(entries)).toJson(QJsonDocument::Compact));
            QJsonObject rule{
                {"type", "field"},
                {"inboundTag", QJsonArray{"socks-in", "http-in"}},
                {"attrs", QString("attrs.get(\"%1\",\"\") in %2").arg(attr, listJson)},
                {"outboundTag", outbound},
            };
            if (!network.isEmpty()) rule["network"] = network;
            rules += rule;
        };
        auto addFolder = [&](const QString &folder, const QString &outbound,
                             const QString &network = QString()) {
            auto folderJson = QString::fromUtf8(
                QJsonDocument(QJsonArray{folder}).toJson(QJsonDocument::Compact));
            auto folderLiteral = folderJson.mid(1, folderJson.length() - 2);
            QJsonObject rule{
                {"type", "field"},
                {"inboundTag", QJsonArray{"socks-in", "http-in"}},
                {"attrs", QString("attrs.get(\"process_path\",\"\").startswith(%1)").arg(folderLiteral)},
                {"outboundTag", outbound},
            };
            if (!network.isEmpty()) rule["network"] = network;
            rules += rule;
        };
        auto addSet = [&](const ProcessEntrySet &set, bool tcpChain, bool udpChain) {
            // Each spec emits its TCP/UDP pair adjacently so a
            // more specific spec of the same mode wins for both
            // networks before a less specific one is consulted.
            auto emitRules = [&](auto &&addOne) {
                if (tcpChain == udpChain) {
                    addOne(tcpChain ? SplitSocksTag() : QStringLiteral("bypass"), QString());
                } else {
                    addOne(tcpChain ? SplitSocksTag() : QStringLiteral("bypass"),
                           QStringLiteral("tcp"));
                    addOne(udpChain ? SplitSocksTag() : QStringLiteral("bypass"),
                           QStringLiteral("udp"));
                }
            };
            emitRules([&](const QString &out, const QString &net) { addRule(set.paths, "process_path", out, net); });
            for (const auto &folder: OrderedExclusionFolders(set.folders)) {
                emitRules([&](const QString &out, const QString &net) { addFolder(folder, out, net); });
            }
            emitRules([&](const QString &out, const QString &net) { addRule(set.names, "process_name", out, net); });
        };
        addSet(sets.direct, false, false);
        addSet(sets.tcpOnly, true, false);
        addSet(sets.udpOnly, false, true);
        addSet(sets.full, true, true);
        return rules;
    }

    // sing-box chain rules (native process_name/process_path/
    // process_path_prefix of the patched core). inbounds restricts
    // the rules to the user inbounds (mixed/http/tun); pass an
    // empty array for the external VPN TUN sidecar, whose only
    // inbound is the TUN. Full entries chain to split-socks (the
    // sidecar talks to the private instance directly, bypassing
    // the main core entirely). mod19: Direct / TCP-only /
    // UDP-only / Full in that order (matching the ProxiFyre
    // rule order); checked protocols -> split-socks, unchecked
    // -> directTag ("bypass" main, "direct" sidecar, which has
    // no bypass outbound), so VPN TUN cannot capture direct
    // voice/game traffic.
    inline QJsonArray SplitExclusionRulesSingBox(const SplitEntrySets &sets,
                                                 const QJsonArray &inbounds,
                                                 const QString &directTag = QStringLiteral("bypass")) {
        QJsonArray rules;
        auto addRule = [&](const QStringList &entries, const QString &field,
                           const QString &outbound, const QString &network = QString()) {
            if (entries.isEmpty()) return;
            QJsonObject rule{{"outbound", outbound}};
            if (!inbounds.isEmpty()) rule["inbound"] = inbounds;
            if (!network.isEmpty()) rule["network"] = network;
            rule[field] = QJsonArray::fromStringList(entries);
            rules += rule;
        };
        auto addSet = [&](const ProcessEntrySet &set, bool tcpChain, bool udpChain) {
            auto emitRules = [&](auto &&addOne) {
                if (tcpChain == udpChain) {
                    addOne(tcpChain ? SplitSocksTag() : directTag, QString());
                } else {
                    addOne(tcpChain ? SplitSocksTag() : directTag, QStringLiteral("tcp"));
                    addOne(udpChain ? SplitSocksTag() : directTag, QStringLiteral("udp"));
                }
            };
            emitRules([&](const QString &out, const QString &net) { addRule(set.paths, "process_path", out, net); });
            for (const auto &folder: OrderedExclusionFolders(set.folders)) {
                emitRules([&](const QString &out, const QString &net) { addRule({folder}, "process_path_prefix", out, net); });
            }
            emitRules([&](const QString &out, const QString &net) { addRule(set.names, "process_name", out, net); });
        };
        addSet(sets.direct, false, false);
        addSet(sets.tcpOnly, true, false);
        addSet(sets.udpOnly, false, true);
        addSet(sets.full, true, true);
        return rules;
    }

    // mod23 per-entry chain outbounds: base split-socks plus
    // split-socks-<i> per chainable entry to its entry port.
    inline QJsonArray SplitChainOutboundsV2Ray(int basePort,
                                               const QList<AppRoutingEntry> &entries) {
        QJsonArray out;
        out += SplitSocksOutboundV2Ray(basePort);
        for (int i = 0; i < entries.size(); i++) {
            if (entries[i].mode == SplitAppMode::Direct) continue;
            out += SplitSocksOutboundV2Ray(SplitEntryChainPort(basePort, i),
                                           SplitSocksTagFor(i));
        }
        return out;
    }
    inline QJsonArray SplitChainOutboundsSingBox(int basePort,
                                                 const QList<AppRoutingEntry> &entries) {
        QJsonArray out;
        out += SplitSocksOutboundSingBox(basePort);
        for (int i = 0; i < entries.size(); i++) {
            if (entries[i].mode == SplitAppMode::Direct) continue;
            out += SplitSocksOutboundSingBox(SplitEntryChainPort(basePort, i),
                                             SplitSocksTagFor(i));
        }
        return out;
    }

    // mod23 per-entry chain rules: same precedence/modes as the
    // grouped mod18/19 rules, but checked protocols chain to
    // split-socks-<i> (entry port) instead of the shared base.
    inline QJsonArray SplitExclusionRulesV2RayEntries(
        const QList<AppRoutingEntry> &entries) {
        QJsonArray rules;
        auto addRule = [&](const QStringList &list, const QString &attr,
                           const QString &outbound, const QString &network) {
            if (list.isEmpty()) return;
            auto listJson = QString::fromUtf8(
                QJsonDocument(QJsonArray::fromStringList(list))
                    .toJson(QJsonDocument::Compact));
            QJsonObject rule{
                {"type", "field"},
                {"inboundTag", QJsonArray{"socks-in", "http-in"}},
                {"attrs", QString("attrs.get(\"%1\",\"\") in %2").arg(attr, listJson)},
                {"outboundTag", outbound},
            };
            if (!network.isEmpty()) rule["network"] = network;
            rules += rule;
        };
        auto addFolder = [&](const QString &folder, const QString &outbound,
                             const QString &network) {
            auto folderJson = QString::fromUtf8(
                QJsonDocument(QJsonArray{folder}).toJson(QJsonDocument::Compact));
            auto folderLiteral = folderJson.mid(1, folderJson.length() - 2);
            QJsonObject rule{
                {"type", "field"},
                {"inboundTag", QJsonArray{"socks-in", "http-in"}},
                {"attrs", QString("attrs.get(\"process_path\",\"\").startswith(%1)")
                              .arg(folderLiteral)},
                {"outboundTag", outbound},
            };
            if (!network.isEmpty()) rule["network"] = network;
            rules += rule;
        };
        for (const int i: SplitEntryRuleOrder(entries)) {
            const auto &e = entries[i];
            const bool tcpChain = SplitModeTcpViaConfig(e.mode);
            const bool udpChain = SplitModeUdpViaConfig(e.mode);
            ProcessEntrySet set;
            ClassifyProcessEntries(e.text, set.names, set.paths, set.folders);
            auto emitRules = [&](auto &&addOne) {
                if (tcpChain == udpChain) {
                    addOne(tcpChain ? SplitSocksTagFor(i)
                                    : QStringLiteral("bypass"),
                           QString());
                } else {
                    addOne(tcpChain ? SplitSocksTagFor(i)
                                    : QStringLiteral("bypass"),
                           QStringLiteral("tcp"));
                    addOne(udpChain ? SplitSocksTagFor(i)
                                    : QStringLiteral("bypass"),
                           QStringLiteral("udp"));
                }
            };
            emitRules([&](const QString &out, const QString &net) {
                addRule(set.paths, "process_path", out, net);
            });
            for (const auto &folder: OrderedExclusionFolders(set.folders)) {
                emitRules([&](const QString &out, const QString &net) {
                    addFolder(folder, out, net);
                });
            }
            emitRules([&](const QString &out, const QString &net) {
                addRule(set.names, "process_name", out, net);
            });
        }
        return rules;
    }
    // mod39: sing-box 1.14 removed process_path_prefix; the VPN
    // sidecar (singbox_core) needs process_path_regex instead.
    // Main/private old nekobox_core keeps prefix (default false).
    inline QString ProcessPathPrefixRegex(const QString &folder) {
        QString esc;
        for (const QChar c: folder) {
            if (QStringLiteral("\\.+*?()|[]{}^$").contains(c)) esc += '\\';
            esc += c;
        }
        return QStringLiteral("(?i)^") + esc + QStringLiteral(".*");
    }
    inline QJsonArray SplitExclusionRulesSingBoxEntries(
        const QList<AppRoutingEntry> &entries, const QJsonArray &inbounds,
        const QString &directTag = QStringLiteral("bypass"),
        bool newSingBoxFormat = false) {
        QJsonArray rules;
        auto addRule = [&](const QStringList &list, const QString &field,
                           const QString &outbound, const QString &network) {
            if (list.isEmpty()) return;
            QJsonObject rule{{"outbound", outbound}};
            if (!inbounds.isEmpty()) rule["inbound"] = inbounds;
            if (!network.isEmpty()) rule["network"] = network;
            rule[field] = QJsonArray::fromStringList(list);
            rules += rule;
        };
        for (const int i: SplitEntryRuleOrder(entries)) {
            const auto &e = entries[i];
            const bool tcpChain = SplitModeTcpViaConfig(e.mode);
            const bool udpChain = SplitModeUdpViaConfig(e.mode);
            ProcessEntrySet set;
            ClassifyProcessEntries(e.text, set.names, set.paths, set.folders);
            auto emitRules = [&](auto &&addOne) {
                if (tcpChain == udpChain) {
                    addOne(tcpChain ? SplitSocksTagFor(i) : directTag, QString());
                } else {
                    addOne(tcpChain ? SplitSocksTagFor(i) : directTag,
                           QStringLiteral("tcp"));
                    addOne(udpChain ? SplitSocksTagFor(i) : directTag,
                           QStringLiteral("udp"));
                }
            };
            emitRules([&](const QString &out, const QString &net) {
                addRule(set.paths, "process_path", out, net);
            });
            for (const auto &folder: OrderedExclusionFolders(set.folders)) {
                emitRules([&](const QString &out, const QString &net) {
                    if (newSingBoxFormat) {
                    addRule({ProcessPathPrefixRegex(folder)},
                            "process_path_regex", out, net);
                } else {
                    addRule({folder}, "process_path_prefix", out, net);
                }
                });
            }
            emitRules([&](const QString &out, const QString &net) {
                addRule(set.names, "process_name", out, net);
            });
        }
        return rules;
    }

} // namespace NekoRay
