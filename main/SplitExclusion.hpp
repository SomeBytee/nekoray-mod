#pragma once

// Split conflict-avoidance routing.
//
// While a Split connection (ProxiFyre) is Running, the enabled
// split apps/folders are handled exclusively by Split. The main
// connection (System Proxy / VPN TUN) must not touch them: if such
// an app's traffic still reaches the main core (it explicitly uses
// the system proxy, the TUN captures it, DNS leaks, ...), the main
// routing sends it direct/bypass instead of applying the app
// Proxy/Direct/Block lists, Microsoft rules, domain/IP rules or
// even user custom rules. Exclusion rules therefore have the
// highest precedence in the generated main config. When Split
// stops, the exclusion is removed and routing is exactly as
// before.
//
// Runtime state lives in DataStore (split_exclusion_active /
// split_exclusion_entries / split_exclusion_count, NOT persisted):
// a snapshot of the enabled split entries taken when Split reaches
// Running, cleared when the session ends. Editing the split list
// while Running does not change the snapshot (same as the engine
// config, which is also fixed at start).
//
// This header is pure (no dataStore, no logging) so the
// classification and rule emission are harness-tested
// (test/mod16_harness.cpp). db/ConfigBuilder.cpp wires it into
// both core builders and the external VPN (TUN sidecar) config;
// the private Split instance build opts out (excludeSplit=false)
// so its traffic still goes through the selected profile.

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

    // V2Ray exclusion rules: direct/bypass via the mod5-patched
    // core's process_name/process_path attrs, on the user inbounds
    // only (chain-mapping inbounds are never excluded). Caller
    // prepends these before every other routing rule.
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
                {"outboundTag", "bypass"},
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
                {"outboundTag", "bypass"},
            };
        }
        addRule(set.names, "process_name");
        return rules;
    }

    // sing-box exclusion rules (native process_name/process_path/
    // process_path_prefix of the patched core). inbounds restricts
    // the rules to the user inbounds (mixed/http/tun); pass an
    // empty array for the external VPN TUN sidecar, whose only
    // inbound is the TUN. outboundTag is "bypass" in the main
    // config and "direct" in the sidecar config (which has no
    // bypass outbound).
    inline QJsonArray SplitExclusionRulesSingBox(const ProcessEntrySet &set,
                                                 const QJsonArray &inbounds,
                                                 const QString &outboundTag = QStringLiteral("bypass")) {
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
