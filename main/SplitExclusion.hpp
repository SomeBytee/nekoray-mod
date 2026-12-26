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

    // Snapshot text for the runtime exclusion state: enabled split
    // entries only, one per line (the stored appmode_apps format
    // minus disabled entries). *enabledCount gets the number of
    // enabled entries (for the log line).
    inline QString SplitExclusionSnapshot(const QList<AppRoutingEntry> &apps,
                                          int *enabledCount = nullptr) {
        QStringList lines;
        for (const auto &e: apps) {
            if (e.enabled) lines << e.text;
        }
        if (enabledCount != nullptr) *enabledCount = lines.count();
        return lines.join("\n");
    }

    inline ProcessEntrySet SplitExclusionEntrySet(const QString &snapshot,
                                                  QStringList *warnings = nullptr) {
        ProcessEntrySet set;
        ClassifyProcessEntries(snapshot, set.names, set.paths, set.folders, warnings);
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

    // V2Ray chain outbound: SOCKS5 client to the private Split
    // instance. The socks outbound speaks UDP ASSOCIATE for UDP
    // destinations, so SOCKS-associate/TUN UDP from split apps
    // (voice, QUIC) chains too, not only TCP.
    inline QJsonObject SplitSocksOutboundV2Ray(int port) {
        return QJsonObject{
            {"protocol", "socks"},
            {"tag", SplitSocksTag()},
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
    inline QJsonObject SplitSocksOutboundSingBox(int port) {
        return QJsonObject{
            {"type", "socks"},
            {"tag", SplitSocksTag()},
            {"server", "127.0.0.1"},
            {"server_port", port},
            {"udp_fragment", true},
        };
    }

    // V2Ray chain rules via the mod5-patched core's
    // process_name/process_path attrs, on the user inbounds only
    // (chain-mapping inbounds are never chained). Caller prepends
    // these before every other routing rule.
    inline QJsonArray SplitExclusionRulesV2Ray(const ProcessEntrySet &set) {
        QJsonArray rules;
        auto addRule = [&](const QStringList &entries, const QString &attr) {
            if (entries.isEmpty()) return;
            auto listJson = QString::fromUtf8(
                QJsonDocument(QJsonArray::fromStringList(entries)).toJson(QJsonDocument::Compact));
            rules += QJsonObject{
                {"type", "field"},
                {"inboundTag", QJsonArray{"socks-in", "http-in"}},
                {"attrs", QString("attrs.get(\"%1\",\"\") in %2").arg(attr, listJson)},
                {"outboundTag", SplitSocksTag()},
            };
        };
        addRule(set.paths, "process_path");
        for (const auto &folder: OrderedExclusionFolders(set.folders)) {
            auto folderJson = QString::fromUtf8(
                QJsonDocument(QJsonArray{folder}).toJson(QJsonDocument::Compact));
            auto folderLiteral = folderJson.mid(1, folderJson.length() - 2);
            rules += QJsonObject{
                {"type", "field"},
                {"inboundTag", QJsonArray{"socks-in", "http-in"}},
                {"attrs", QString("attrs.get(\"process_path\",\"\").startswith(%1)").arg(folderLiteral)},
                {"outboundTag", SplitSocksTag()},
            };
        }
        addRule(set.names, "process_name");
        return rules;
    }

    // sing-box chain rules (native process_name/process_path/
    // process_path_prefix of the patched core). inbounds restricts
    // the rules to the user inbounds (mixed/http/tun); pass an
    // empty array for the external VPN TUN sidecar, whose only
    // inbound is the TUN. Both chain to split-socks: the sidecar
    // talks to the private instance directly, bypassing the main
    // core entirely.
    inline QJsonArray SplitExclusionRulesSingBox(const ProcessEntrySet &set,
                                                 const QJsonArray &inbounds,
                                                 const QString &outboundTag = QStringLiteral("split-socks")) {
        QJsonArray rules;
        auto addRule = [&](const QStringList &entries, const QString &field) {
            if (entries.isEmpty()) return;
            QJsonObject rule{{"outbound", outboundTag}};
            if (!inbounds.isEmpty()) rule["inbound"] = inbounds;
            rule[field] = QJsonArray::fromStringList(entries);
            rules += rule;
        };
        addRule(set.paths, "process_path");
        for (const auto &folder: OrderedExclusionFolders(set.folders)) {
            addRule({folder}, "process_path_prefix");
        }
        addRule(set.names, "process_name");
        return rules;
    }

} // namespace NekoRay
