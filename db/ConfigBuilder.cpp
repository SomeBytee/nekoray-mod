#include "db/ConfigBuilder.hpp"
#include "db/Database.hpp"
#include "fmt/includes.h"
#include "fmt/Preset.hpp"
#include "main/QJS.hpp"
#include "main/GamesCompat.hpp"
#include "main/SplitExclusion.hpp"
#include "main/SplitStats.hpp"
#include "main/VpnToggle.hpp"

#include <QApplication>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <algorithm>

#define BOX_UNDERLYING_DNS NekoRay::dataStore->core_box_underlying_dns.isEmpty() ? "underlying://0.0.0.0" : NekoRay::dataStore->core_box_underlying_dns
#define BOX_UNDERLYING_DNS_EXPORT NekoRay::dataStore->core_box_underlying_dns.isEmpty() ? (status->forExport ? "local" : "underlying://0.0.0.0") : NekoRay::dataStore->core_box_underlying_dns

namespace NekoRay {

    QStringList getAutoBypassExternalProcessPaths(const QSharedPointer<BuildConfigResult> &result) {
        QStringList paths;
        for (const auto &ext: result->exts) {
            auto path = ext.first.program;
            if (path.trimmed().isEmpty()) continue;
            paths << path.replace("\\", "/");
        }
        return paths;
    }

    QString genTunName() {
        auto tun_name = "nekoray-tun";
#ifdef Q_OS_MACOS
        tun_name = "utun9";
#endif
        return tun_name;
    }

    // mod4: Proxifier compatibility forces sniffing with destination
    // override on every inbound, for every profile type (incl. external
    // cores reached through the SOCKS mapping outbound).
    // v2ray strategy names -> sing-box names ("AsIs" is invalid there)
    inline QString SingBoxDomainStrategy(const QString &v) {
        if (v == "AsIs") return "";
        if (v == "UseIPv4") return "ipv4_only";
        if (v == "UseIPv6") return "ipv6_only";
        if (v == "PreferIPv4") return "prefer_ipv4";
        if (v == "PreferIPv6") return "prefer_ipv6";
        return v;
    }

    inline int EffectiveSniffingMode() {
        return dataStore->proxifier_compat ? SniffingMode::FOR_DESTINATION : dataStore->sniffing_mode;
    }


    // mod5: app/process routing + Microsoft services domain rules.
    // mod6: folder rules (like Netch): everything launched from a
    // folder, including subfolders, matches that action.
    // Entries: one per line, in the same three lists as before
    // (mod5 settings load unchanged):
    //   exe name     "chrome.exe"
    //   exe path     "C:\\Games\\game.exe"
    //   folder       "D:\\Games\\"  (trailing slash, as Browse folder
    //                writes), "folder:D:\\Games", or a path whose last
    //                component has no extension ("D:\\Games")
    // Matching is case-insensitive, / and \\ are equivalent, folder
    // matching is boundary-aware ("d:\\games\\" never matches
    // "d:\\games2\\app.exe"), no wildcards.
    // Precedence (most specific wins): exact exe path > longer folder
    // > shorter folder > exe name; within one tier block > direct >
    // proxy. Folders are stored normalized: lowercase, backslashes,
    // exactly one trailing backslash.
    struct AppProcessRules {
        QStringList blockNames, blockPaths, blockFolders;
        QStringList directNames, directPaths, directFolders;
        QStringList proxyNames, proxyPaths, proxyFolders;
        bool any() const {
            return !(blockNames.isEmpty() && blockPaths.isEmpty() && blockFolders.isEmpty() &&
                     directNames.isEmpty() && directPaths.isEmpty() && directFolders.isEmpty() &&
                     proxyNames.isEmpty() && proxyPaths.isEmpty() && proxyFolders.isEmpty());
        }
    };

    // Classification lives in main/SplitExclusion.hpp (pure,
    // harness-tested); this wrapper only adds the log prefix.
    inline void ParseAppEntries(const QString &text, QStringList &names, QStringList &paths, QStringList &folders) {
        QStringList warnings;
        ClassifyProcessEntries(text, names, paths, folders, &warnings);
        for (const auto &w: warnings) MW_show_log("[App routing] " + w);
    }

    inline AppProcessRules LoadAppProcessRules() {
        AppProcessRules r;
        ParseAppEntries(dataStore->app_block_process, r.blockNames, r.blockPaths, r.blockFolders);
        ParseAppEntries(dataStore->app_direct_process, r.directNames, r.directPaths, r.directFolders);
        ParseAppEntries(dataStore->app_proxy_process, r.proxyNames, r.proxyPaths, r.proxyFolders);
        return r;
    }

    // Split conflict-avoidance (mod18 chain): applies only to the
    // main connection's config while Split is Running and the
    // private instance's SOCKS port is known. Never to the private
    // Split instance itself (excludeSplit=false: it must not chain
    // to itself), profile tests or exported configs. Without a
    // valid port there is nothing to chain to, so no rules are
    // emitted at all (never fall back to direct: that was the
    // mod16/17 bug).
    // mod22 no-refresh (split_no_refresh_effective, captured at
    // startup): the chain is permanent instead. Every main/
    // sidecar build carries it, from the CURRENT enabled
    // appmode_apps entries to the fixed private port, Split on
    // or off (off = private instance runs a direct config), so
    // Split start/stop never reloads the main core/sidecar and
    // a profile switch / VPN toggle picks up current entries.
    // Default mode is exactly the mod18-21 behavior above.
    inline bool SplitExclusionApplies(const QSharedPointer<BuildConfigStatus> &status) {
        return splitstats::SplitChainShouldEmit(
            dataStore->split_no_refresh_effective, dataStore->split_exclusion_active,
            dataStore->split_socks_port, status->excludeSplit, status->forTest,
            status->forExport);
    }

    inline QList<AppRoutingEntry> LoadSplitExclusionEntries() {
        QStringList warnings;
        // No-refresh: current enabled entries (edits apply on
        // the next main/sidecar build: profile switch, VPN
        // toggle). Default: the snapshot fixed at Split start.
        const QString snapshot =
            dataStore->split_no_refresh_effective
                ? SplitExclusionSnapshot(ParseAppRoutingEntries(dataStore->appmode_apps))
                : dataStore->split_exclusion_entries;
        QStringList classifyWarnings;
        (void)SplitExclusionEntrySets(snapshot, &classifyWarnings);
        for (const auto &w: classifyWarnings) MW_show_log("[Split] " + w);
        // mod23: enabled entries in snapshot order; index i
        // chains to split-socks-<i> / entry port base+1+i.
        return SplitChainEntries(snapshot);
    }

    inline const QList<AppRoutingEntry> &SplitEntries(const QSharedPointer<BuildConfigStatus> &status) {
        if (!status->splitEntrySetLoaded) {
            status->splitChainEntries = LoadSplitExclusionEntries();
            status->splitEntrySetLoaded = true;
        }
        return status->splitChainEntries;
    }

    // mod6: folder rules of all actions merged and ordered for
    // emission: longer folder first; equal length block > direct >
    // proxy. Each entry is (folder, outboundTag) with the caller's
    // tag names substituted by the caller via the action index
    // (0=block, 1=direct, 2=proxy).
    inline QList<QPair<QString, int>> OrderedAppFolders(const AppProcessRules &r) {
        QList<QPair<QString, int>> all;
        for (const auto &f: r.blockFolders) all << qMakePair(f, 0);
        for (const auto &f: r.directFolders) all << qMakePair(f, 1);
        for (const auto &f: r.proxyFolders) all << qMakePair(f, 2);
        std::stable_sort(all.begin(), all.end(), [](const QPair<QString, int> &a, const QPair<QString, int> &b) {
            if (a.first.length() != b.first.length()) return a.first.length() > b.first.length();
            return a.second < b.second;
        });
        return all;
    }

    // mod5: Microsoft Store / Windows Update / licensing / account
    // domains forced to the proxy outbound when the "Microsoft Store &
    // services" option is on, so a bypass-style preset cannot send
    // them direct. Suffix match unless full:.
    inline QStringList MicrosoftServiceDomains() {
        return {
            "domain:mp.microsoft.com", "domain:store.microsoft.com",
            "domain:windowsupdate.com", "domain:update.microsoft.com",
            "domain:windowsupdate.microsoft.com", "domain:download.microsoft.com",
            "domain:delivery.mp.microsoft.com", "domain:do.dsp.mp.microsoft.com",
            "domain:emdl.ws.microsoft.com", "domain:trafficshaping.dsp.mp.microsoft.com",
            "domain:sls.microsoft.com", "domain:login.live.com",
            "domain:account.live.com", "domain:login.microsoftonline.com",
            "domain:login.microsoft.com", "domain:account.microsoft.com",
            "domain:go.microsoft.com", "domain:crl.microsoft.com",
            "domain:settings-win.data.microsoft.com", "domain:data.microsoft.com",
            "domain:wns.windows.com", "domain:notify.windows.com",
            "domain:passport.net", "domain:xboxlive.com", "domain:xbox.com",
            "domain:storequality.microsoft.com",
            "full:img-prod-cms-rt-microsoft-com.akamaized.net",
            "full:store-images.microsoft.com", "full:pti.store.microsoft.com",
        };
    }

    inline bool MicrosoftRulesActive() {
        return dataStore->ms_services_proxy;
    }

    // mod35: Games compatibility direct rules in the MAIN core.
    // User report (mod34): VAL 59 with System Proxy on Hysteria2,
    // fine on VMess. The WinINET bypass list missed Riot hosts,
    // so those platform calls entered the proxy and exited
    // through the selected config; Riot's login queue rejects
    // some exits and accepts others, hence config-dependent.
    // While the option is on (same gating pattern as Microsoft
    // above), Riot domains + Riot process names route direct in
    // both main cores -- internal (VMess/VLESS) and external
    // mapping profiles (Hysteria2/WG/AWG/...) alike, since the
    // rule sits before the proxy outbound either way -- and Riot
    // domains resolve via direct DNS, never FakeDNS/remote.
    // Split chain rules are prepended before these, so a
    // Split-selected app still uses the Split profile; the
    // private Split instance (excludeSplit=false) and profile
    // tests/exports get no rule. VPN sidecar template untouched.
    inline bool GamesRulesActive(const QSharedPointer<BuildConfigStatus> &status) {
        return dataStore->games_compat_proxy && !status->forTest &&
               !status->forExport && status->excludeSplit;
    }

    void MergeJson(const QJsonObject &custom, QJsonObject &outbound) {
        // 合并
        if (custom.isEmpty()) return;
        for (const auto &key: custom.keys()) {
            if (outbound.contains(key)) {
                auto v = custom[key];
                auto v_orig = outbound[key];
                if (v.isObject() && v_orig.isObject()) { // isObject 则合并？
                    auto vo = v.toObject();
                    QJsonObject vo_orig = v_orig.toObject();
                    MergeJson(vo, vo_orig);
                    outbound[key] = vo_orig;
                } else {
                    outbound[key] = v;
                }
            } else {
                outbound[key] = custom[key];
            }
        }
    }

    // Common

    QSharedPointer<BuildConfigResult> BuildConfig(const QSharedPointer<ProxyEntity> &ent, bool forTest, bool forExport, bool excludeSplit) {
        auto result = QSharedPointer<BuildConfigResult>(new BuildConfigResult);
        auto status = QSharedPointer<BuildConfigStatus>(new BuildConfigStatus);
        status->ent = ent;
        status->result = result;
        status->forTest = forTest;
        status->forExport = forExport;
        status->excludeSplit = excludeSplit;

        if (!forTest && EffectiveSniffingMode() == SniffingMode::DISABLE) {
            MW_show_log("[Proxifier] WARNING: sniffing is disabled and Proxifier compatibility is off. "
                        "Apps connecting through Proxifier to Nekoray may fail on this profile, "
                        "especially external-core profiles (AmneziaWG/WireGuard/etc). "
                        "Enable Routing Settings -> Proxifier compatibility (force sniffing).");
        }

        auto customBean = dynamic_cast<fmt::CustomBean *>(ent->bean.get());
        if (customBean != nullptr && customBean->core == "internal-full") {
            result->coreConfig = QString2QJsonObject(customBean->config_simple);
        } else {
            if (IS_NEKO_BOX) {
                BuildConfigSingBox(status);
            } else {
                BuildConfigV2Ray(status);
            }
        }

        // apply custom config
        MergeJson(QString2QJsonObject(ent->bean->custom_config), result->coreConfig);

        // hook.js
        if (result->error.isEmpty() && !forTest) {
            auto source = qjs::ReadHookJS();
            if (!source.isEmpty()) {
                qjs::QJS js(source);
                auto js_result = js.EvalFunction("hook.hook_core_config", QJsonObject2QString(result->coreConfig, true));
                auto js_result_json = QString2QJsonObject(js_result);
                if (!js_result_json.isEmpty() && result->coreConfig != js_result_json) {
                    MW_show_log("hook.js modified your " + software_core_name + " json config.");
                    result->coreConfig = js_result_json;
                }
            }
        }
        return result;
    }

    QString BuildChain(int chainId, const QSharedPointer<BuildConfigStatus> &status) {
        // Make list
        QList<QSharedPointer<ProxyEntity>> ents;
        auto ent = status->ent;
        auto result = status->result;

        if (ent->type == "chain") {
            auto list = ent->ChainBean()->list;
            std::reverse(std::begin(list), std::end(list));
            for (auto id: list) {
                ents += profileManager->GetProfile(id);
                if (ents.last() == nullptr) {
                    status->result->error = QString("chain missing ent: %1").arg(id);
                    return {};
                }
                if (ents.last()->type == "chain") {
                    status->result->error = QString("chain in chain is not allowed: %1").arg(id);
                    return {};
                }
            }
        } else {
            ents += ent;
        }

        // BuildChain
        QString chainTagOut = BuildChainInternal(0, ents, status);

        // Chain ent traffic stat
        if (ents.length() > 1) {
            status->ent->traffic_data->id = status->ent->id;
            status->ent->traffic_data->tag = chainTagOut.toStdString();
            status->result->outboundStats += status->ent->traffic_data;
        }

        return chainTagOut;
    }

#define DOMAIN_USER_RULE                                                             \
    for (const auto &line: SplitLinesSkipSharp(dataStore->routing->proxy_domain)) {  \
        if (dataStore->dns_routing) status->domainListDNSRemote += line;             \
        status->domainListRemote += line;                                            \
    }                                                                                \
    for (const auto &line: SplitLinesSkipSharp(dataStore->routing->direct_domain)) { \
        if (dataStore->dns_routing) status->domainListDNSDirect += line;             \
        status->domainListDirect += line;                                            \
    }                                                                                \
    for (const auto &line: SplitLinesSkipSharp(dataStore->routing->block_domain)) {  \
        status->domainListBlock += line;                                             \
    }

#define IP_USER_RULE                                                             \
    for (const auto &line: SplitLinesSkipSharp(dataStore->routing->block_ip)) {  \
        status->ipListBlock += line;                                             \
    }                                                                            \
    for (const auto &line: SplitLinesSkipSharp(dataStore->routing->proxy_ip)) {  \
        status->ipListRemote += line;                                            \
    }                                                                            \
    for (const auto &line: SplitLinesSkipSharp(dataStore->routing->direct_ip)) { \
        status->ipListDirect += line;                                            \
    }

    // V2Ray

    void BuildConfigV2Ray(const QSharedPointer<BuildConfigStatus> &status) {
        // Log
        auto logObj = QJsonObject{{"loglevel", dataStore->log_level}};
        status->result->coreConfig.insert("log", logObj);

        // Inbounds
        auto sniffMode = EffectiveSniffingMode();
        QJsonObject sniffing{
            {"destOverride", (dataStore->fake_dns || dataStore->proxifier_compat)
                                 ? QJsonArray{"fakedns", "http", "tls", "quic"}
                                 : QJsonArray{"http", "tls", "quic"}},
            {"enabled", true},
            {"metadataOnly", false},
            {"routeOnly", sniffMode == SniffingMode::FOR_ROUTING},
        };

        // socks-in
        if (IsValidPort(dataStore->inbound_socks_port) && !status->forTest) {
            QJsonObject inboundObj;
            inboundObj["tag"] = "socks-in";
            inboundObj["protocol"] = "socks";
            inboundObj["listen"] = dataStore->inbound_address;
            inboundObj["port"] = dataStore->inbound_socks_port;
            QJsonObject socksSettings = {{"udp", true}};
            if (dataStore->fake_dns || sniffMode != SniffingMode::DISABLE) {
                inboundObj["sniffing"] = sniffing;
            }
            if (dataStore->inbound_auth->NeedAuth()) {
                socksSettings["auth"] = "password";
                socksSettings["accounts"] = QJsonArray{
                    QJsonObject{
                        {"user", dataStore->inbound_auth->username},
                        {"pass", dataStore->inbound_auth->password},
                    },
                };
            }
            inboundObj["settings"] = socksSettings;
            status->inbounds += inboundObj;
        }
        // http-in
        if (IsValidPort(dataStore->inbound_http_port) && !status->forTest) {
            QJsonObject inboundObj;
            inboundObj["tag"] = "http-in";
            inboundObj["protocol"] = "http";
            inboundObj["listen"] = dataStore->inbound_address;
            inboundObj["port"] = dataStore->inbound_http_port;
            if (dataStore->fake_dns || sniffMode != SniffingMode::DISABLE) {
                inboundObj["sniffing"] = sniffing;
            }
            if (dataStore->inbound_auth->NeedAuth()) {
                inboundObj["settings"] = QJsonObject{
                    {"accounts", QJsonArray{
                                     QJsonObject{
                                         {"user", dataStore->inbound_auth->username},
                                         {"pass", dataStore->inbound_auth->password},
                                     },
                                 }},
                };
            }
            status->inbounds += inboundObj;
        }

        // Outbounds
        auto tagProxy = BuildChain(0, status);
        if (!status->result->error.isEmpty()) return;

        // direct & bypass & block
        status->outbounds += QJsonObject{
            {"protocol", "freedom"},
            {"tag", "direct"},
        };
        status->outbounds += QJsonObject{
            {"protocol", "freedom"},
            {"tag", "bypass"},
        };
        status->outbounds += QJsonObject{
            {"protocol", "blackhole"},
            {"tag", "block"},
        };
        // mod18: chain outbound to the private Split instance.
        // Split apps that reach this core via System Proxy/VPN are
        // routed here (rules prepended at final assembly), so they
        // still exit through the Split profile.
        if (SplitExclusionApplies(status) && SplitChainAny(SplitEntries(status))) {
            for (const auto &o: SplitChainOutboundsV2Ray(dataStore->split_socks_port,
                                                         SplitEntries(status)))
                status->outbounds += o;
        }

        // DNS out
        if (!status->forTest) {
            QJsonObject dnsOut;
            dnsOut["protocol"] = "dns";
            dnsOut["tag"] = "dns-out";
            QJsonObject dnsOut_settings;
            dnsOut_settings["network"] = "tcp";
            dnsOut_settings["port"] = 53;
            dnsOut_settings["address"] = "8.8.8.8";
            dnsOut_settings["userLevel"] = 1;
            dnsOut["settings"] = dnsOut_settings;
            dnsOut["proxySettings"] = QJsonObject{{"tag", tagProxy},
                                                  {"transportLayer", true}};

            status->outbounds += dnsOut;
            status->routingRules += QJsonObject{
                {"type", "field"},
                {"port", "53"},
                {"inboundTag", QJsonArray{"socks-in", "http-in"}},
                {"outboundTag", "dns-out"},
            };
        }

        // custom inbound
        if (!status->forTest) QJSONARRAY_ADD(status->inbounds, QString2QJsonObject(dataStore->custom_inbound)["inbounds"].toArray())

        status->result->coreConfig.insert("inbounds", status->inbounds);
        status->result->coreConfig.insert("outbounds", status->outbounds);

        // user rule
        if (!status->forTest) {
            DOMAIN_USER_RULE
            IP_USER_RULE
            // mod5: Microsoft domains resolve via remote/FakeDNS too
            if (MicrosoftRulesActive() && dataStore->dns_routing) {
                status->domainListDNSRemote += MicrosoftServiceDomains();
            }
            // mod35: Riot domains resolve direct (never FakeDNS)
            if (GamesRulesActive(status)) {
                status->domainListDNSDirect += games::RiotDirectDomains();
            }
        }

        // final add DNS
        QJsonObject dns;
        QJsonArray dnsServers;

        // Remote or FakeDNS
        QJsonObject dnsServerRemote;
        dnsServerRemote["address"] = dataStore->fake_dns ? "fakedns" : dataStore->remote_dns;
        dnsServerRemote["domains"] = QList2QJsonArray<QString>(status->domainListDNSRemote);
        dnsServerRemote["queryStrategy"] = dataStore->remote_dns_strategy;
        if (!status->forTest) dnsServers += dnsServerRemote;

        // Direct
        auto directDnsAddress = dataStore->direct_dns;
        if (directDnsAddress.contains("://")) {
            auto directDnsIp = SubStrBefore(SubStrAfter(directDnsAddress, "://"), "/");
            if (IsIpAddress(directDnsIp)) {
                status->routingRules.push_front(QJsonObject{
                    {"type", "field"},
                    {"ip", QJsonArray{directDnsIp}},
                    {"outboundTag", "direct"},
                });
            } else {
                status->routingRules.push_front(QJsonObject{
                    {"type", "field"},
                    {"domain", QJsonArray{directDnsIp}},
                    {"outboundTag", "direct"},
                });
            }
        } else if (directDnsAddress != "localhost") {
            status->routingRules.push_front(QJsonObject{
                {"type", "field"},
                {"ip", QJsonArray{directDnsAddress}},
                {"outboundTag", "direct"},
            });
        }
        dnsServers += QJsonObject{
            {"address", directDnsAddress.replace("https://", "https+local://")},
            {"fallbackStrategy", "disabled"},
            {"queryStrategy", dataStore->direct_dns_strategy},
            {"domains", QList2QJsonArray<QString>(status->domainListDNSDirect)},
        };

        dns["fallbackStrategy"] = "disabled_if_any_match";
        dns["servers"] = dnsServers;
        dns["tag"] = "dns";
        status->result->coreConfig.insert("dns", dns);

        // Routing
        QJsonObject routing;
        routing["domainStrategy"] = dataStore->domain_strategy;
        routing["domainMatcher"] = "mph";
        if (status->forTest) routing["domainStrategy"] = "AsIs";

        // mod5: app/process rules + Microsoft domain rules come after
        // chain-mapping/DNS rules already in routingRules and before
        // user domain/IP rules (explicit app choice wins). Process
        // matching uses the mod5-patched core: attrs process_name /
        // process_path resolved from the connection's source port.
        // Split chain rules are collected separately and
        // prepended before everything at final assembly, so they
        // also win over chain-mapping/DNS/custom rules (incl. a
        // Direct app-list entry) for split apps.
        if (SplitExclusionApplies(status)) {
            status->splitExclusionRules = SplitExclusionRulesV2RayEntries(SplitEntries(status));
        }
        if (GamesRulesActive(status)) {
            // mod35: Riot direct by domain and by process, before
            // app/Microsoft/user rules (Split chain still first).
            status->routingRules += QJsonObject{
                {"type", "field"},
                {"inboundTag", QJsonArray{"socks-in", "http-in"}},
                {"domain", QList2QJsonArray<QString>(games::RiotDirectDomains())},
                {"outboundTag", "bypass"},
            };
            auto riotJson = QString::fromUtf8(
                QJsonDocument(QJsonArray::fromStringList(games::RiotProcessNames()))
                    .toJson(QJsonDocument::Compact));
            status->routingRules += QJsonObject{
                {"type", "field"},
                {"inboundTag", QJsonArray{"socks-in", "http-in"}},
                {"attrs", QString("attrs.get(\"process_name\",\"\") in %1").arg(riotJson)},
                {"outboundTag", "bypass"},
            };
        }
        if (!status->forTest) {
            auto appRules = LoadAppProcessRules();
            auto addAppRuleV2Ray = [&](const QStringList &entries, const QString &attr, const QString &out) {
                if (entries.isEmpty()) return;
                auto listJson = QString::fromUtf8(
                    QJsonDocument(QJsonArray::fromStringList(entries)).toJson(QJsonDocument::Compact));
                status->routingRules += QJsonObject{
                    {"type", "field"},
                    {"inboundTag", QJsonArray{"socks-in", "http-in"}},
                    {"attrs", QString("attrs.get(\"%1\",\"\") in %2").arg(attr, listJson)},
                    {"outboundTag", out},
                };
            };
            // mod6 precedence: exact exe path > folder (longer first)
            // > exe name; block > direct > proxy within each tier.
            addAppRuleV2Ray(appRules.blockPaths, "process_path", "block");
            addAppRuleV2Ray(appRules.directPaths, "process_path", "bypass");
            addAppRuleV2Ray(appRules.proxyPaths, "process_path", tagProxy);
            for (const auto &folderAction: OrderedAppFolders(appRules)) {
                // Folder prefix match in the attrs expression; the
                // normalized folder ends with a backslash, so this
                // is boundary-aware. JSON-encode the folder as a
                // Starlark string literal.
                auto folderJson = QString::fromUtf8(
                    QJsonDocument(QJsonArray{folderAction.first}).toJson(QJsonDocument::Compact));
                auto folderLiteral = folderJson.mid(1, folderJson.length() - 2);
                const QString out = folderAction.second == 0 ? "block"
                                    : folderAction.second == 1 ? "bypass" : tagProxy;
                status->routingRules += QJsonObject{
                    {"type", "field"},
                    {"inboundTag", QJsonArray{"socks-in", "http-in"}},
                    {"attrs", QString("attrs.get(\"process_path\",\"\").startswith(%1)").arg(folderLiteral)},
                    {"outboundTag", out},
                };
            }
            addAppRuleV2Ray(appRules.blockNames, "process_name", "block");
            addAppRuleV2Ray(appRules.directNames, "process_name", "bypass");
            addAppRuleV2Ray(appRules.proxyNames, "process_name", tagProxy);
            if (MicrosoftRulesActive()) {
                status->routingRules += QJsonObject{
                    {"type", "field"},
                    {"domain", QList2QJsonArray<QString>(MicrosoftServiceDomains())},
                    {"outboundTag", tagProxy},
                };
            }
        }

        // final add user rule (block)
        QJsonObject routingRule_tmp;
        routingRule_tmp["type"] = "field";
        routingRule_tmp["outboundTag"] = "block";
        if (!status->ipListBlock.isEmpty()) {
            auto tmp = routingRule_tmp;
            tmp["ip"] = QList2QJsonArray<QString>(status->ipListBlock);
            status->routingRules += tmp;
        }
        if (!status->domainListBlock.isEmpty()) {
            auto tmp = routingRule_tmp;
            tmp["domain"] = QList2QJsonArray<QString>(status->domainListBlock);
            status->routingRules += tmp;
        }

        // final add user rule (proxy)
        routingRule_tmp["outboundTag"] = "proxy";
        if (!status->ipListRemote.isEmpty()) {
            auto tmp = routingRule_tmp;
            tmp["ip"] = QList2QJsonArray<QString>(status->ipListRemote);
            status->routingRules += tmp;
        }
        if (!status->domainListRemote.isEmpty()) {
            auto tmp = routingRule_tmp;
            tmp["domain"] = QList2QJsonArray<QString>(status->domainListRemote);
            status->routingRules += tmp;
        }

        // final add user rule (bypass)
        routingRule_tmp["outboundTag"] = "bypass";
        if (!status->ipListDirect.isEmpty()) {
            auto tmp = routingRule_tmp;
            tmp["ip"] = QList2QJsonArray<QString>(status->ipListDirect);
            status->routingRules += tmp;
        }
        if (!status->domainListDirect.isEmpty()) {
            auto tmp = routingRule_tmp;
            tmp["domain"] = QList2QJsonArray<QString>(status->domainListDirect);
            status->routingRules += tmp;
        }

        // def_outbound
        if (!status->forTest) status->routingRules += QJsonObject{
                                  {"type", "field"},
                                  {"port", "0-65535"},
                                  {"outboundTag", dataStore->routing->def_outbound},
                              };

        // final add routing rule (Split exclusion first: highest
        // precedence, before custom/global and generated rules)
        QJsonArray routingRules = status->splitExclusionRules;
        auto customRules = QString2QJsonObject(dataStore->routing->custom)["rules"].toArray();
        if (status->forTest) customRules = {};
        QJSONARRAY_ADD(routingRules, customRules)
        if (!status->forTest) QJSONARRAY_ADD(routingRules, QString2QJsonObject(dataStore->custom_route_global)["rules"].toArray())
        QJSONARRAY_ADD(routingRules, status->routingRules)
        routing["rules"] = routingRules;
        status->result->coreConfig.insert("routing", routing);

        // Policy & stats
        QJsonObject policy;
        QJsonObject levels;
        QJsonObject level1;
        level1["connIdle"] = 30;
        levels["1"] = level1;
        policy["levels"] = levels;

        QJsonObject policySystem;
        policySystem["statsOutboundDownlink"] = true;
        policySystem["statsOutboundUplink"] = true;
        policy["system"] = policySystem;
        status->result->coreConfig.insert("policy", policy);
        status->result->coreConfig.insert("stats", QJsonObject());
    }

    QString BuildChainInternal(int chainId, const QList<QSharedPointer<ProxyEntity>> &ents,
                               const QSharedPointer<BuildConfigStatus> &status) {
        QString chainTag = "c-" + Int2String(chainId);
        QString chainTagOut;
        bool muxApplied = false;

        QString pastTag;
        int pastExternalStat = 0;
        int index = 0;

        for (const auto &ent: ents) {
            // tagOut: v2ray outbound tag for a profile
            // profile2 (in) (global)   tag g-(id)
            // profile1                 tag (chainTag)-(id)
            // profile0 (out)           tag (chainTag)-(id) / single: chainTag=g-(id)
            auto tagOut = chainTag + "-" + Int2String(ent->id);

            // needGlobal: can only contain one?
            bool needGlobal = false;

            // first profile set as global
            auto isFirstProfile = index == ents.length() - 1;
            if (isFirstProfile) {
                needGlobal = true;
                tagOut = "g-" + Int2String(ent->id);
            }

            // last profile set as "proxy"
            if (chainId == 0 && index == 0) {
                needGlobal = false;
                tagOut = "proxy";
            }

            // ignoreConnTag
            if (index != 0) {
                status->result->ignoreConnTag << tagOut;
            }

            if (needGlobal) {
                if (status->globalProfiles.contains(ent->id)) {
                    continue;
                }
                status->globalProfiles += ent->id;
            }

            if (index > 0) {
                // chain rules: past
                if (pastExternalStat == 0) {
                    auto replaced = status->outbounds.last().toObject();
                    if (IS_NEKO_BOX) {
                        replaced["detour"] = tagOut;
                    } else {
                        replaced["proxySettings"] = QJsonObject{
                            {"tag", tagOut},
                            {"transportLayer", true},
                        };
                    }
                    status->outbounds.removeLast();
                    status->outbounds += replaced;
                } else {
                    if (IS_NEKO_BOX) {
                        status->routingRules += QJsonObject{
                            {"inbound", QJsonArray{pastTag + "-mapping"}},
                            {"outbound", tagOut},
                        };
                    } else {
                        status->routingRules += QJsonObject{
                            {"type", "field"},
                            {"inboundTag", QJsonArray{pastTag + "-mapping"}},
                            {"outboundTag", tagOut},
                        };
                    }
                }
            } else {
                // index == 0 means last profile in chain / not chain
                chainTagOut = tagOut;
                status->result->outboundStat = ent->traffic_data;
            }

            // chain rules: this
            auto ext_mapping_port = 0;
            auto ext_socks_port = 0;
            auto thisExternalStat = ent->bean->NeedExternal(isFirstProfile);
            if (thisExternalStat < 0) {
                status->result->error = "This configuration cannot be set automatically, please try another.";
                return {};
            }

            // determine port
            if (thisExternalStat > 0) {
                if (ent->type == "custom") {
                    auto bean = ent->CustomBean();
                    if (IsValidPort(bean->mapping_port)) {
                        ext_mapping_port = bean->mapping_port;
                    } else {
                        ext_mapping_port = MkPort();
                    }
                    if (IsValidPort(bean->socks_port)) {
                        ext_socks_port = bean->socks_port;
                    } else {
                        ext_socks_port = MkPort();
                    }
                } else {
                    ext_mapping_port = MkPort();
                    ext_socks_port = MkPort();
                }
            }
            if (thisExternalStat == 2) dataStore->need_keep_vpn_off = true;
            if (thisExternalStat == 1) {
                // mapping
                if (IS_NEKO_BOX) {
                    status->inbounds += QJsonObject{
                        {"type", "direct"},
                        {"tag", tagOut + "-mapping"},
                        {"listen", "127.0.0.1"},
                        {"listen_port", ext_mapping_port},
                        {"override_address", ent->bean->serverAddress},
                        {"override_port", ent->bean->serverPort},
                    };
                } else {
                    status->inbounds += QJsonObject{
                        {"protocol", "dokodemo-door"},
                        {"tag", tagOut + "-mapping"},
                        {"listen", "127.0.0.1"},
                        {"port", ext_mapping_port},
                        {"settings", QJsonObject{
                                         // to
                                         {"address", ent->bean->serverAddress},
                                         {"port", ent->bean->serverPort},
                                         {"network", "tcp,udp"},
                                     }},
                    };
                }
                // no chain rule and not outbound, so need to set to direct
                if (isFirstProfile) {
                    if (IS_NEKO_BOX) {
                        status->routingRules += QJsonObject{
                            {"inbound", QJsonArray{tagOut + "-mapping"}},
                            {"outbound", "direct"},
                        };
                    } else {
                        status->routingRules += QJsonObject{
                            {"type", "field"},
                            {"inboundTag", QJsonArray{tagOut + "-mapping"}},
                            {"outboundTag", "direct"},
                        };
                    }
                }
            }

            // Outbound

            QJsonObject outbound;

            if (thisExternalStat > 0) {
                auto extR = ent->bean->BuildExternal(ext_mapping_port, ext_socks_port, thisExternalStat);
                extR.mapping_port = ext_mapping_port; // mod8
                extR.socks_port = ext_socks_port;     // mod8
                if (extR.program.isEmpty()) {
                    status->result->error = QObject::tr("Core not found: %1").arg(ent->bean->DisplayType());
                    return {};
                }
                if (!extR.error.isEmpty()) { // rejected
                    status->result->error = extR.error;
                    return {};
                }

                // SOCKS OUTBOUND
                // DNSTT/Slipstream may need auth for the server-side SOCKS
                QString extSocksUser, extSocksPass;
                if (ent->type == "dnstt") {
                    extSocksUser = ent->DnsttBean()->socksUsername;
                    extSocksPass = ent->DnsttBean()->socksPassword;
                } else if (ent->type == "slipstream") {
                    extSocksUser = ent->SlipstreamBean()->socksUsername;
                    extSocksPass = ent->SlipstreamBean()->socksPassword;
                }
                if (IS_NEKO_BOX) {
                    outbound["type"] = "socks";
                    outbound["server"] = "127.0.0.1";
                    outbound["server_port"] = ext_socks_port;
                    if (!extSocksUser.isEmpty()) {
                        outbound["username"] = extSocksUser;
                        outbound["password"] = extSocksPass;
                    }
                } else {
                    outbound["protocol"] = "socks";
                    QJsonObject settings;
                    QJsonArray servers;
                    QJsonObject server;
                    server["address"] = "127.0.0.1";
                    server["port"] = ext_socks_port;
                    if (!extSocksUser.isEmpty()) {
                        server["users"] = QJsonArray{QJsonObject{
                            {"user", extSocksUser},
                            {"pass", extSocksPass},
                        }};
                    }
                    servers.push_back(server);
                    settings["servers"] = servers;
                    outbound["settings"] = settings;
                }

                // EXTERNAL PROCESS
                QSharedPointer<sys::ExternalProcess> extC(new sys::ExternalProcess());
                extC->tag = ent->bean->DisplayType();
                extC->program = extR.program;
                extC->arguments = extR.arguments;
                extC->env = extR.env;
                status->result->exts.emplace_back(extR, extC);
            } else {
                const auto coreR = IS_NEKO_BOX ? ent->bean->BuildCoreObjSingBox() : ent->bean->BuildCoreObjV2Ray();
                if (coreR.outbound.isEmpty()) {
                    status->result->error = "unsupported outbound";
                    return {};
                }
                if (!coreR.error.isEmpty()) { // rejected
                    status->result->error = coreR.error;
                    return {};
                }
                outbound = coreR.outbound;
            }

            // outbound misc
            outbound["tag"] = tagOut;
            ent->traffic_data->id = ent->id;
            ent->traffic_data->tag = tagOut.toStdString();
            status->result->outboundStats += ent->traffic_data;

            if (IS_NEKO_BOX) {
                // apply domain_strategy
                outbound["domain_strategy"] = SingBoxDomainStrategy(dataStore->outbound_domain_strategy);
                // TODO apply mux
            } else {
                if (!status->forTest) outbound["domainStrategy"] = dataStore->outbound_domain_strategy;
                // apply mux
                if (dataStore->mux_cool > 0 && !muxApplied && thisExternalStat == 0) {
                    // TODO refactor mux settings
                    if (ent->type == "vmess" || ent->type == "trojan" || ent->type == "vless") {
                        auto muxObj = QJsonObject{
                            {"enabled", true},
                            {"concurrency", dataStore->mux_cool},
                        };
                        auto stream = GetStreamSettings(ent->bean.data());
                        if (stream != nullptr && !stream->packet_encoding.isEmpty()) {
                            muxObj["packetEncoding"] = stream->packet_encoding;
                        }
                        if (stream != nullptr && stream->network == "grpc") {
                            // ignore mux.cool for gRPC
                        } else {
                            outbound["mux"] = muxObj;
                            muxApplied = true;
                        }
                    }
                }
            }

            // apply custom outbound settings
            MergeJson(QString2QJsonObject(ent->bean->custom_outbound), outbound);

            // Bypass Lookup for the first profile
            auto serverAddress = ent->bean->serverAddress;

            auto customBean = dynamic_cast<fmt::CustomBean *>(ent->bean.get());
            if (customBean != nullptr && customBean->core == "internal") {
                auto server = QString2QJsonObject(customBean->config_simple)["server"].toString();
                if (!server.isEmpty()) serverAddress = server;
            }

            if (isFirstProfile && !IsIpAddress(serverAddress)) {
                status->domainListDNSDirect += "full:" + serverAddress;
            }

            status->outbounds += outbound;
            pastTag = tagOut;
            pastExternalStat = thisExternalStat;
            index++;
        }

        return chainTagOut;
    }

    // SingBox

    void BuildConfigSingBox(const QSharedPointer<BuildConfigStatus> &status) {
        // Log
        status->result->coreConfig["log"] = QJsonObject{{"level", dataStore->log_level}};

        // Inbounds

        // mixed-in
        if (IsValidPort(dataStore->inbound_socks_port) && !status->forTest) {
            QJsonObject inboundObj;
            inboundObj["tag"] = "mixed-in";
            inboundObj["type"] = "mixed";
            inboundObj["listen"] = dataStore->inbound_address;
            inboundObj["listen_port"] = dataStore->inbound_socks_port;
            if (EffectiveSniffingMode() != SniffingMode::DISABLE) {
                inboundObj["sniff"] = true;
                inboundObj["sniff_override_destination"] = EffectiveSniffingMode() == SniffingMode::FOR_DESTINATION;
            }
            if (dataStore->inbound_auth->NeedAuth()) {
                inboundObj["users"] = QJsonArray{
                    QJsonObject{
                        {"username", dataStore->inbound_auth->username},
                        {"password", dataStore->inbound_auth->password},
                    },
                };
            }
            inboundObj["domain_strategy"] = SingBoxDomainStrategy(dataStore->domain_strategy);
            status->inbounds += inboundObj;
        }

        // http-in (mod4: sing-box mode ignored the HTTP port before;
        // Proxifier/apps may connect to it, so serve it with sniffing)
        if (IsValidPort(dataStore->inbound_http_port) && !status->forTest &&
            dataStore->inbound_http_port != dataStore->inbound_socks_port) {
            QJsonObject inboundObj;
            inboundObj["tag"] = "http-in";
            inboundObj["type"] = "http";
            inboundObj["listen"] = dataStore->inbound_address;
            inboundObj["listen_port"] = dataStore->inbound_http_port;
            if (EffectiveSniffingMode() != SniffingMode::DISABLE) {
                inboundObj["sniff"] = true;
                inboundObj["sniff_override_destination"] = EffectiveSniffingMode() == SniffingMode::FOR_DESTINATION;
            }
            if (dataStore->inbound_auth->NeedAuth()) {
                inboundObj["users"] = QJsonArray{
                    QJsonObject{
                        {"username", dataStore->inbound_auth->username},
                        {"password", dataStore->inbound_auth->password},
                    },
                };
            }
            inboundObj["domain_strategy"] = SingBoxDomainStrategy(dataStore->domain_strategy);
            status->inbounds += inboundObj;
        }

        // tun-in
        if (IS_NEKO_BOX_INTERNAL_TUN && dataStore->spmode_vpn) {
            QJsonObject inboundObj;
            inboundObj["tag"] = "tun-in";
            inboundObj["type"] = "tun";
            inboundObj["interface_name"] = genTunName();
            inboundObj["auto_route"] = true;
            inboundObj["endpoint_independent_nat"] = true;
            inboundObj["mtu"] = dataStore->vpn_mtu;
            inboundObj["stack"] = Preset::SingBox::VpnImplementation.value(dataStore->vpn_implementation);
            inboundObj["strict_route"] = dataStore->vpn_strict_route;
            inboundObj["inet4_address"] = "172.19.0.1/28";
            if (dataStore->vpn_ipv6) inboundObj["inet4_address"] = "fdfe:dcba:9876::1/126";
            if (EffectiveSniffingMode() != SniffingMode::DISABLE) {
                inboundObj["sniff"] = true;
                inboundObj["sniff_override_destination"] = EffectiveSniffingMode() == SniffingMode::FOR_DESTINATION;
            }
            inboundObj["domain_strategy"] = SingBoxDomainStrategy(dataStore->domain_strategy);
            status->inbounds += inboundObj;
        }

        // Outbounds
        auto tagProxy = BuildChain(0, status);
        if (!status->result->error.isEmpty()) return;

        // direct & bypass & block
        status->outbounds += QJsonObject{
            {"type", "direct"},
            {"tag", "direct"},
        };
        status->outbounds += QJsonObject{
            {"type", "direct"},
            {"tag", "bypass"},
        };
        status->outbounds += QJsonObject{
            {"type", "block"},
            {"tag", "block"},
        };
        // mod18: chain outbound to the private Split instance
        // (see the V2Ray builder).
        if (SplitExclusionApplies(status) && SplitChainAny(SplitEntries(status))) {
            for (const auto &o: SplitChainOutboundsSingBox(dataStore->split_socks_port,
                                                           SplitEntries(status)))
                status->outbounds += o;
        }
        if (!status->forTest) {
            status->outbounds += QJsonObject{
                {"type", "dns"},
                {"tag", "dns-out"},
            };
        }

        // custom inbound
        if (!status->forTest) QJSONARRAY_ADD(status->inbounds, QString2QJsonObject(dataStore->custom_inbound)["inbounds"].toArray())

        status->result->coreConfig.insert("inbounds", status->inbounds);
        status->result->coreConfig.insert("outbounds", status->outbounds);

        // user rule
        if (!status->forTest) {
            DOMAIN_USER_RULE
            IP_USER_RULE
            if (MicrosoftRulesActive() && dataStore->dns_routing) {
                status->domainListDNSRemote += MicrosoftServiceDomains();
            }
            // mod35: Riot domains resolve direct (never FakeDNS)
            if (GamesRulesActive(status)) {
                status->domainListDNSDirect += games::RiotDirectDomains();
            }
        }

        // sing-box common rule object
        auto make_rule = [&](const QStringList &list, bool isIP = false) {
            QJsonObject rule;
            //
            QJsonArray ip_cidr;
            QJsonArray geoip;
            //
            QJsonArray domain_keyword;
            QJsonArray domain_subdomain;
            QJsonArray domain_regexp;
            QJsonArray domain_full;
            QJsonArray geosite;
            for (auto item: list) {
                if (isIP) {
                    if (item.startsWith("geoip:")) {
                        geoip += item.replace("geoip:", "");
                    } else {
                        ip_cidr += item;
                    }
                } else {
                    // https://www.v2fly.org/config/dns.html#dnsobject
                    if (item.startsWith("geosite:")) {
                        geosite += item.replace("geosite:", "");
                    } else if (item.startsWith("full:")) {
                        domain_full += item.replace("full:", "").toLower();
                    } else if (item.startsWith("domain:")) {
                        domain_subdomain += item.replace("domain:", "").toLower();
                    } else if (item.startsWith("regexp:")) {
                        domain_regexp += item.replace("regexp:", "").toLower();
                    } else if (item.startsWith("keyword:")) {
                        domain_keyword += item.replace("keyword:", "").toLower();
                    } else {
                        domain_full += item.toLower();
                    }
                }
            }
            if (isIP) {
                if (ip_cidr.isEmpty() && geoip.isEmpty()) return rule;
                rule["ip_cidr"] = ip_cidr;
                rule["geoip"] = geoip;
            } else {
                if (domain_keyword.isEmpty() && domain_subdomain.isEmpty() && domain_regexp.isEmpty() && domain_full.isEmpty() && geosite.isEmpty()) {
                    return rule;
                }
                rule["domain"] = domain_full;
                rule["domain_suffix"] = domain_subdomain; // v2ray Subdomain => sing-box suffix
                rule["domain_keyword"] = domain_keyword;
                rule["domain_regex"] = domain_regexp;
                rule["geosite"] = geosite;
            }
            return rule;
        };

        // final add DNS
        QJsonObject dns;
        QJsonArray dnsServers;
        QJsonArray dnsRules;

        // Remote
        if (!status->forTest)
            dnsServers += QJsonObject{
                {"tag", "dns-remote"},
                {"address_resolver", "dns-local"},
                {"strategy", dataStore->remote_dns_strategy},
                {"address", dataStore->remote_dns},
                {"detour", tagProxy},
            };

        // Direct
        auto directDNSAddress = dataStore->direct_dns;
        if (directDNSAddress == "localhost") directDNSAddress = BOX_UNDERLYING_DNS_EXPORT;
        if (!status->forTest)
            dnsServers += QJsonObject{
                {"tag", "dns-direct"},
                {"address_resolver", "dns-local"},
                {"strategy", dataStore->direct_dns_strategy},
                {"address", directDNSAddress.replace("+local://", "://")},
                {"detour", "direct"},
            };

        // Underlying 100% Working DNS
        dnsServers += QJsonObject{
            {"tag", "dns-local"},
            {"address", BOX_UNDERLYING_DNS_EXPORT},
            {"detour", "direct"},
        };

        // sing-box dns rule object
        auto add_rule_dns = [&](const QStringList &list, const QString &server) {
            auto rule = make_rule(list, false);
            if (rule.isEmpty()) return;
            rule["server"] = server;
            dnsRules += rule;
        };

        add_rule_dns(status->domainListDNSRemote, "dns-remote");
        add_rule_dns(status->domainListDNSDirect, "dns-direct");

        dns["servers"] = dnsServers;
        dns["rules"] = dnsRules;
        status->result->coreConfig.insert("dns", dns);

        // Routing

        // dns hijack
        if (!status->forTest) {
            status->routingRules += QJsonObject{
                {"protocol", "dns"},
                {"outbound", "dns-out"},
            };
        }

        // sing-box routing rule object
        auto add_rule_route = [&](const QStringList &list, bool isIP, const QString &out) {
            auto rule = make_rule(list, isIP);
            if (rule.isEmpty()) return;
            rule["outbound"] = out;
            status->routingRules += rule;
        };

        // mod5: app/process rules (native sing-box process_name/path,
        // case-insensitive in the mod5-patched core) + Microsoft
        // domain rules, before user domain/IP rules.
        // Split chain rules are collected separately and
        // prepended before everything at final assembly (incl.
        // the DNS-hijack and VPN TUN process rules below), on the
        // same user inbounds incl. tun-in in VPN mode.
        if (SplitExclusionApplies(status)) {
            QJsonArray userInbounds{"mixed-in", "http-in"};
            if (IS_NEKO_BOX_INTERNAL_TUN && dataStore->spmode_vpn) userInbounds += "tun-in";
            status->splitExclusionRules =
                SplitExclusionRulesSingBoxEntries(SplitEntries(status), userInbounds);
        }
        if (GamesRulesActive(status)) {
            // mod35: Riot direct by domain and by process, before
            // app/Microsoft/user rules (Split chain still first;
            // DNS-hijack rule above only captures port 53).
            add_rule_route(games::RiotDirectDomains(), false, "bypass");
            QJsonArray gamesInbounds{"mixed-in", "http-in"};
            if (IS_NEKO_BOX_INTERNAL_TUN && dataStore->spmode_vpn) gamesInbounds += "tun-in";
            QJsonObject riotProc{{"inbound", gamesInbounds}, {"outbound", "bypass"}};
            riotProc["process_name"] = QJsonArray::fromStringList(games::RiotProcessNames());
            status->routingRules += riotProc;
        }
        if (!status->forTest) {
            auto appRules = LoadAppProcessRules();
            QJsonArray userInbounds{"mixed-in", "http-in"};
            if (IS_NEKO_BOX_INTERNAL_TUN && dataStore->spmode_vpn) userInbounds += "tun-in";
            auto addAppRuleBox = [&](const QStringList &entries, const QString &field, const QString &out) {
                if (entries.isEmpty()) return;
                QJsonObject rule{{"inbound", userInbounds}, {"outbound", out}};
                rule[field] = QJsonArray::fromStringList(entries);
                status->routingRules += rule;
            };
            // mod6 precedence: exact exe path > folder (longer first,
            // process_path_prefix in the patched core) > exe name;
            // block > direct > proxy within each tier.
            addAppRuleBox(appRules.blockPaths, "process_path", "block");
            addAppRuleBox(appRules.directPaths, "process_path", "bypass");
            addAppRuleBox(appRules.proxyPaths, "process_path", tagProxy);
            for (const auto &folderAction: OrderedAppFolders(appRules)) {
                const QString out = folderAction.second == 0 ? "block"
                                    : folderAction.second == 1 ? "bypass" : tagProxy;
                addAppRuleBox({folderAction.first}, "process_path_prefix", out);
            }
            addAppRuleBox(appRules.blockNames, "process_name", "block");
            addAppRuleBox(appRules.directNames, "process_name", "bypass");
            addAppRuleBox(appRules.proxyNames, "process_name", tagProxy);
            if (MicrosoftRulesActive()) {
                add_rule_route(MicrosoftServiceDomains(), false, tagProxy);
            }
        }

        // final add user rule
        add_rule_route(status->ipListBlock, true, "block");
        add_rule_route(status->ipListRemote, true, tagProxy);
        add_rule_route(status->ipListDirect, true, "bypass");
        add_rule_route(status->domainListBlock, false, "block");
        add_rule_route(status->domainListRemote, false, tagProxy);
        add_rule_route(status->domainListDirect, false, "bypass");

        // built-in rules
        status->routingRules += QJsonObject{
            {"network", "udp"},
            {"port", QJsonArray{135, 137, 138, 139, 5353}},
            {"outbound", "block"},
        };
        status->routingRules += QJsonObject{
            {"ip_cidr", QJsonArray{"224.0.0.0/3", "ff00::/8"}},
            {"outbound", "block"},
        };
        status->routingRules += QJsonObject{
            {"source_ip_cidr", QJsonArray{"224.0.0.0/3", "ff00::/8"}},
            {"outbound", "block"},
        };

        // tun user rule
        if (IS_NEKO_BOX_INTERNAL_TUN && dataStore->spmode_vpn) {
            auto match_out = NekoRay::dataStore->vpn_rule_white ? "proxy" : "bypass";

            QString process_name_rule = dataStore->vpn_rule_process.trimmed();
            if (!process_name_rule.isEmpty()) {
                auto arr = SplitLinesSkipSharp(process_name_rule);
                QJsonObject rule{{"outbound", match_out},
                                 {"process_name", QList2QJsonArray(arr)}};
                status->routingRules += rule;
            }

            QString cidr_rule = dataStore->vpn_rule_cidr.trimmed();
            if (!cidr_rule.isEmpty()) {
                auto arr = SplitLinesSkipSharp(cidr_rule);
                QJsonObject rule{{"outbound", match_out},
                                 {"ip_cidr", QList2QJsonArray(arr)}};
                status->routingRules += rule;
            }

            auto autoBypassExternalProcessPaths = getAutoBypassExternalProcessPaths(status->result);
            if (!autoBypassExternalProcessPaths.isEmpty()) {
                // mod5 fix: these are full paths; process_name compares
                // basenames and never matched. Use process_path.
                QStringList nativePaths;
                for (auto path: autoBypassExternalProcessPaths) {
                    nativePaths << path.replace('/', '\\');
                }
                QJsonObject rule{{"outbound", "bypass"},
                                 {"process_path", QList2QJsonArray(nativePaths)}};
                status->routingRules += rule;
            }
        }

        // geopath
        auto geoip = FindCoreAsset("geoip.db");
        auto geosite = FindCoreAsset("geosite.db");
        if (geoip.isEmpty()) status->result->error = +"geoip.db not found";
        if (geosite.isEmpty()) status->result->error = +"geosite.db not found";

        // final add routing rule (Split exclusion first: highest
        // precedence, before custom/global and generated rules)
        QJsonArray routingRules = status->splitExclusionRules;
        auto customRules = QString2QJsonObject(dataStore->routing->custom)["rules"].toArray();
        if (status->forTest) customRules = {};
        QJSONARRAY_ADD(routingRules, customRules)
        if (!status->forTest) QJSONARRAY_ADD(routingRules, QString2QJsonObject(dataStore->custom_route_global)["rules"].toArray())
        QJSONARRAY_ADD(routingRules, status->routingRules)
        auto routeObj = QJsonObject{
            {"rules", routingRules},
            {"auto_detect_interface", dataStore->spmode_vpn},
            {
                "geoip",
                QJsonObject{
                    {"path", geoip},
                },
            },
            {
                "geosite",
                QJsonObject{
                    {"path", geosite},
                },
            }};
        if (!status->forTest) routeObj["final"] = dataStore->routing->def_outbound;
        if (status->forExport) {
            routeObj.remove("geoip");
            routeObj.remove("geosite");
            routeObj.remove("auto_detect_interface");
        }
        status->result->coreConfig.insert("route", routeObj);

        // experimental
        QJsonObject experimentalObj;

        if (!status->forTest && NekoRay::dataStore->core_box_clash_api > 0) {
            QJsonObject clash_api = {
                {"external_controller", "127.0.0.1:" + Int2String(NekoRay::dataStore->core_box_clash_api)},
                {"secret", NekoRay::dataStore->core_box_clash_api_secret},
                {"external_ui", "dashboard"},
            };
            experimentalObj["clash_api"] = clash_api;
        }

        if (!experimentalObj.isEmpty()) status->result->coreConfig.insert("experimental", experimentalObj);
    }

    QString WriteVPNSingBoxConfig() {
        // tun user rule
        auto match_out = NekoRay::dataStore->vpn_rule_white ? "nekoray-socks" : "direct";
        auto no_match_out = NekoRay::dataStore->vpn_rule_white ? "direct" : "nekoray-socks";

        QString process_name_rule = dataStore->vpn_rule_process.trimmed();
        if (!process_name_rule.isEmpty()) {
            auto arr = SplitLinesSkipSharp(process_name_rule);
            QJsonObject rule{{"outbound", match_out},
                             {"process_name", QList2QJsonArray(arr)}};
            process_name_rule = "," + QJsonObject2QString(rule, false);
        }

        // Split conflict-avoidance in the external TUN sidecar
        // (mod18 chain): split apps captured by the TUN are chained
        // straight to the private Split instance (split-socks),
        // before the VPN process/CIDR rules, so they never enter
        // the main SOCKS inbound and still exit through the Split
        // profile (mod19 Proxy-style entries: TCP chained, UDP direct
        // here too, so TUN cannot capture voice/game UDP; win over
        // a white-list VPN process rule naming
        // them; direct here was the mod16/17 bug). Injected through
        // the same placeholder so a user-supplied
        // vpn/sing-box-vpn.json override gets the rules too; the
        // split-socks outbound is injected below even if the
        // override template lacks the placeholder. The sidecar is
        // restarted on Split start/stop to pick this up
        // (ui/app_mode.cpp reloadMainForSplitExclusion).
        // mod22: same emission decision as the main builders
        // (permanent in no-refresh mode, Running-only by
        // default); LoadSplitExclusionEntries picks current
        // entries vs the start snapshot accordingly. The
        // sidecar is only restarted on Split start/stop in
        // default mode; in no-refresh mode a VPN toggle rebuild
        // is what picks up entry edits.
        const bool splitChainSidecar = splitstats::SplitChainShouldEmit(
            dataStore->split_no_refresh_effective, dataStore->split_exclusion_active,
            dataStore->split_socks_port, true, false, false);
        if (splitChainSidecar) {
            QString exclusion_rules;
            for (const auto &rule: SplitExclusionRulesSingBoxEntries(LoadSplitExclusionEntries(),
                                                              QJsonArray(),
                                                              QStringLiteral("direct"),
                                                              dataStore->vpn_adapter_mode == 2)) { // mod40
                exclusion_rules += "," + QJsonObject2QString(rule.toObject(), false);
            }
            process_name_rule = exclusion_rules + process_name_rule;
        }

        QString cidr_rule = dataStore->vpn_rule_cidr.trimmed();
        if (!cidr_rule.isEmpty()) {
            auto arr = SplitLinesSkipSharp(cidr_rule);
            QJsonObject rule{{"outbound", match_out},
                             {"ip_cidr", QList2QJsonArray(arr)}};
            cidr_rule = "," + QJsonObject2QString(rule, false);
        }

        // mod21: bypass external-core processes in the TUN
        // sidecar, same as the main cores in the template.
        // Direct-external profiles that stay direct in VPN
        // mode (Hysteria2 port hopping, DNSTT DoH/DoT) would
        // otherwise loop TUN -> sidecar -> main SOCKS ->
        // external core. Injected here (not only in the
        // bundled template) so user vpn/sing-box-vpn.json
        // overrides get it too. Split chain rules above keep
        // precedence; loopback mapping traffic never enters
        // the TUN, so chain profiles are unaffected.
        {
            QJsonArray names;
            for (const auto &n: vpntoggle::ExternalCoreProcessNames()) names << n;
            QJsonObject rule{{"outbound", "direct"}, {"process_name", names}};
            process_name_rule += "," + QJsonObject2QString(rule, false);
        }

        // auth
        QString socks_user_pass;
        if (dataStore->inbound_auth->NeedAuth()) {
            socks_user_pass = dataStore->vpn_adapter_mode == 2
                ? R"(, "username": "%1", "password": "%2")"
                : R"( "username": "%1", "password": "%2", )"; // mod40
            socks_user_pass = socks_user_pass.arg(dataStore->inbound_auth->username, dataStore->inbound_auth->password);
        }
        // gen config
        // mod40 adapter choice: 0 Standard, 1 Alternative
        // gVisor+strict, 2 sing-box 1.14.11 new template.
        const int adapterMode = qBound(0, dataStore->vpn_adapter_mode, 2);
        auto configFn = adapterMode == 2 ? ":/neko/vpn/sing-box-vpn-new.json"
                                         : ":/neko/vpn/sing-box-vpn.json";
        if (adapterMode != 2 && QFile::exists("vpn/sing-box-vpn.json")) configFn = "vpn/sing-box-vpn.json";
        MW_show_log(QString("[VPN] adapter/engine: %1").arg(
            adapterMode == 2 ? "sing-box 1.14.11 (singbox_core.exe)"
            : adapterMode == 1 ? "Alternative sing-tun (gVisor + strict route)"
                               : "Standard sing-tun (System stack)"));
        auto config = ReadFileText(configFn)
                          .replace("%IPV6_ADDRESS%", dataStore->vpn_ipv6 ? (adapterMode == 2 ? R"(, "fdfe:dcba:9876::1/126")" : R"("inet6_address": "fdfe:dcba:9876::1/126",)") : "")
                          .replace("%MTU%", Int2String(dataStore->vpn_mtu))
                          .replace("%STACK%", adapterMode == 1 ? "gvisor" : Preset::SingBox::VpnImplementation.value(dataStore->vpn_implementation))
                          .replace("%PROCESS_NAME_RULE%", process_name_rule)
                          .replace("%CIDR_RULE%", cidr_rule)
                          .replace("%TUN_NAME%", genTunName())
                          .replace("%STRICT_ROUTE%", (adapterMode == 1 || dataStore->vpn_strict_route) ? "true" : "false")
                          .replace("%SOCKS_USER_PASS%", socks_user_pass)
                          .replace("%FINAL_OUT%", no_match_out)
                          .replace("%DNS_ADDRESS%", BOX_UNDERLYING_DNS)
                          .replace("%SNIFF%", EffectiveSniffingMode() != SniffingMode::DISABLE ? "true" : "false")
                          .replace("%SNIFF_OVERRIDE%", EffectiveSniffingMode() == SniffingMode::FOR_DESTINATION ? "true" : "false")
                          .replace("%PORT%", Int2String(dataStore->inbound_socks_port));
        // mod18: split-socks outbound for the chain rules above.
        // The bundled template carries %SPLIT_SOCKS_OUTBOUND%; a
        // user override without it gets the outbound injected as
        // the first outbounds entry instead, so the chain rules
        // never reference a missing outbound.
        QString splitOutboundsJson;
        if (splitChainSidecar) {
            for (const auto &o: SplitChainOutboundsSingBox(
                     dataStore->split_socks_port, LoadSplitExclusionEntries())) {
                splitOutboundsJson += QJsonObject2QString(o.toObject(), false) + ",";
            }
        }
        if (config.contains("%SPLIT_SOCKS_OUTBOUND%")) {
            config.replace("%SPLIT_SOCKS_OUTBOUND%", splitOutboundsJson);
        } else if (splitChainSidecar) {
            auto outboundJson = splitOutboundsJson;
            auto at = config.indexOf("\"outbounds\"");
            auto bracket = at >= 0 ? config.indexOf('[', at) : -1;
            if (bracket >= 0) config.insert(bracket + 1, outboundJson);
        }
        // hook.js
        auto source = qjs::ReadHookJS();
        if (!source.isEmpty()) {
            qjs::QJS js(source);
            auto js_result = js.EvalFunction("hook.hook_vpn_config", config);
            if (config != js_result) {
                MW_show_log("hook.js modified your VPN config.");
                config = js_result;
            }
        }
        // write config
        QFile file;
        file.setFileName(QFileInfo(configFn).fileName());
        file.open(QIODevice::ReadWrite | QIODevice::Truncate);
        file.write(config.toUtf8());
        file.close();
        return QFileInfo(file).absoluteFilePath();
    }

    QString WriteVPNLinuxScript(const QString &protectPath, const QString &configPath) {
#ifdef Q_OS_WIN
        return {};
#endif
        // gen script
        auto scriptFn = ":/neko/vpn/vpn-run-root.sh";
        if (QFile::exists("vpn/vpn-run-root.sh")) scriptFn = "vpn/vpn-run-root.sh";
        auto script = ReadFileText(scriptFn)
                          .replace("./nekobox_core", QApplication::applicationDirPath() + "/nekobox_core")
                          .replace("$PROTECT_LISTEN_PATH", protectPath)
                          .replace("$CONFIG_PATH", configPath)
                          .replace("$TABLE_FWMARK", "514");
        // hook.js
        auto source = qjs::ReadHookJS();
        if (!source.isEmpty()) {
            qjs::QJS js(source);
            auto js_result = js.EvalFunction("hook.hook_vpn_script", script);
            if (script != js_result) {
                MW_show_log("hook.js modified your VPN script.");
                script = js_result;
            }
        }
        // write script
        QFile file2;
        file2.setFileName(QFileInfo(scriptFn).fileName());
        file2.open(QIODevice::ReadWrite | QIODevice::Truncate);
        file2.write(script.toUtf8());
        file2.close();
        return QFileInfo(file2).absoluteFilePath();
    }

} // namespace NekoRay