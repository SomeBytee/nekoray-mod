// Test harness for the 2.28-mod6 additions: folder (Netch-style) app
// routing rules in generated V2Ray + sing-box configs, precedence
// exact exe path > longer folder > shorter folder > exe name
// (block > direct > proxy within a tier). Theme fix is verified by
// screenshot/probe, not here. Not part of the GUI build.
// Build: same command as test/mod5_harness.cpp with this file and
// -o /tmp/mod6_harness. Run in a scratch dir, QT_QPA_PLATFORM=offscreen.
#include <QApplication>
#include <QJsonArray>
#include <QJsonDocument>

#include "db/ConfigBuilder.hpp"
#include "db/Database.hpp"
#include "fmt/includes.h"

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

static QJsonArray rulesOf(const QJsonObject &cfg, bool singBox) {
    return singBox ? cfg["route"].toObject()["rules"].toArray()
                   : cfg["routing"].toObject()["rules"].toArray();
}

static int ruleIndexWhere(const QJsonArray &rules, const std::function<bool(const QJsonObject &)> &pred) {
    for (int i = 0; i < rules.size(); i++) {
        if (pred(rules[i].toObject())) return i;
    }
    return -1;
}

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    Q_INIT_RESOURCE(flags);
    MW_show_log = [](const QString &log) { qInfo() << "[log]" << log; };
    auto *ds = NekoRay::dataStore;
    ds->extraCore->Set("xray", "xray.exe");
    ds->ms_services_proxy = false;

    auto makeVless = [] {
        auto ent = NekoRay::ProfileManager::NewProxyEntity("vless");
        auto *bean = ent->TrojanVLESSBean();
        bean->name = "test vless";
        bean->serverAddress = "example.com";
        bean->serverPort = 443;
        bean->password = "11111111-2222-3333-4444-555555555555";
        bean->stream->security = "tls";
        bean->stream->sni = "example.com";
        return ent;
    };

    // Folder entry variants + precedence setup:
    //  proxy:  folder D:\Games\ (trailing slash), exe name chrome.exe
    //  direct: folder d:/games/sub (slashes, no trailing, no ext),
    //          exact exe path inside the proxy folder
    //  block:  folder folder:C:\Program Files\Steam, name malware.exe
    //  also:   plain path without extension -> folder; dotted folder
    //          with trailing slash -> folder; wildcard dropped.
    ds->app_proxy_process =
        "D:\\Games\\\n"
        "chrome.exe\n"
        "E:\\Lib.v2\\\n";
    ds->app_direct_process =
        "d:/games/sub\n"
        "D:\\Games\\tool.exe\n";
    ds->app_block_process =
        "folder:C:\\Program Files\\Steam\n"
        "malware.exe\n"
        "F:\\Bad*\\\n";

    // ---- V2Ray ----
    NekoRay::coreType = NekoRay::CoreType::V2RAY;
    {
        auto cfg = NekoRay::BuildConfig(makeVless(), false, false)->coreConfig;
        auto rules = rulesOf(cfg, false);
        auto attrsHas = [](const QJsonObject &r, const QString &sub, const QString &out) {
            return r["attrs"].toString().contains(sub) && r["outboundTag"].toString() == out;
        };
        auto iExact = ruleIndexWhere(rules, [&](const QJsonObject &r) {
            return attrsHas(r, "d:\\\\games\\\\tool.exe", "bypass");
        });
        auto iFolderSub = ruleIndexWhere(rules, [&](const QJsonObject &r) {
            return attrsHas(r, "startswith(\"d:\\\\games\\\\sub\\\\\")", "bypass");
        });
        auto iFolderGames = ruleIndexWhere(rules, [&](const QJsonObject &r) {
            return attrsHas(r, "startswith(\"d:\\\\games\\\\\")", "proxy");
        });
        auto iFolderSteam = ruleIndexWhere(rules, [&](const QJsonObject &r) {
            return attrsHas(r, "startswith(\"c:\\\\program files\\\\steam\\\\\")", "block");
        });
        auto iFolderDotted = ruleIndexWhere(rules, [&](const QJsonObject &r) {
            return attrsHas(r, "startswith(\"e:\\\\lib.v2\\\\\")", "proxy");
        });
        auto iNameChrome = ruleIndexWhere(rules, [&](const QJsonObject &r) {
            return attrsHas(r, "\"chrome.exe\"", "proxy");
        });
        auto iNameMalware = ruleIndexWhere(rules, [&](const QJsonObject &r) {
            return attrsHas(r, "\"malware.exe\"", "block");
        });
        CHECK(iExact >= 0, "v2ray exact exe path rule");
        CHECK(iFolderSub >= 0, "v2ray folder rule d:/games/sub normalized to d:\\games\\sub\\");
        CHECK(iFolderGames >= 0, "v2ray folder rule D:\\Games\\ -> d:\\games\\");
        CHECK(iFolderSteam >= 0, "v2ray folder: prefix rule");
        CHECK(iFolderDotted >= 0, "v2ray dotted folder with trailing slash");
        CHECK(iNameChrome >= 0 && iNameMalware >= 0, "v2ray exe name rules still work");
        CHECK(ruleIndexWhere(rules, [](const QJsonObject &r) {
                  return r["attrs"].toString().contains("bad");
              }) < 0,
              "v2ray wildcard folder entry dropped");
        // precedence: exact > longer folder (steam 24, sub 13, lib.v2 9,
        // games 9; equal length block/direct/proxy) > name
        CHECK(iExact < iFolderSteam, "v2ray exact path before folders");
        CHECK(iFolderSteam < iFolderSub, "v2ray longer folder before shorter folder");
        CHECK(iFolderSub < iFolderGames, "v2ray subfolder before parent folder");
        CHECK(iFolderGames < iNameMalware && iFolderGames < iNameChrome,
              "v2ray folders before exe names");
        CHECK(iNameMalware < iNameChrome, "v2ray name tier block before proxy");
        CHECK(rules[iFolderGames].toObject()["inboundTag"].toArray().contains("socks-in"),
              "v2ray folder rule constrained to user inbounds");
    }

    // ---- sing-box ----
    NekoRay::coreType = NekoRay::CoreType::SING_BOX;
    {
        auto cfg = NekoRay::BuildConfig(makeVless(), false, false)->coreConfig;
        auto rules = rulesOf(cfg, true);
        auto prefixIs = [](const QJsonObject &r, const QString &folder, const QString &out) {
            return r["process_path_prefix"].toArray().contains(folder) &&
                   r["outbound"].toString() == out;
        };
        auto iExact = ruleIndexWhere(rules, [](const QJsonObject &r) {
            return r["process_path"].toArray().contains("d:\\games\\tool.exe") &&
                   r["outbound"].toString() == "bypass";
        });
        auto iFolderSub = ruleIndexWhere(rules, [&](const QJsonObject &r) {
            return prefixIs(r, "d:\\games\\sub\\", "bypass");
        });
        auto iFolderGames = ruleIndexWhere(rules, [&](const QJsonObject &r) {
            return prefixIs(r, "d:\\games\\", "proxy");
        });
        auto iFolderSteam = ruleIndexWhere(rules, [&](const QJsonObject &r) {
            return prefixIs(r, "c:\\program files\\steam\\", "block");
        });
        auto iNameChrome = ruleIndexWhere(rules, [](const QJsonObject &r) {
            return r["process_name"].toArray().contains("chrome.exe") &&
                   r["outbound"].toString() == "proxy";
        });
        CHECK(iExact >= 0, "sing-box exact exe path rule");
        CHECK(iFolderSub >= 0 && iFolderGames >= 0 && iFolderSteam >= 0,
              "sing-box process_path_prefix folder rules normalized");
        CHECK(iNameChrome >= 0, "sing-box exe name rule still works");
        CHECK(iExact < iFolderSteam && iFolderSteam < iFolderSub &&
                  iFolderSub < iFolderGames && iFolderGames < iNameChrome,
              "sing-box precedence exact > longer folder > shorter > name");
        CHECK(rules[iFolderGames].toObject()["inbound"].toArray().contains("mixed-in"),
              "sing-box folder rule constrained to user inbounds");
    }

    // ---- mod5 settings compat: names/paths only, no folders ----
    ds->app_proxy_process = "Chrome.EXE\nC:\\Games\\Game.exe\n";
    ds->app_direct_process = "telegram\n";
    ds->app_block_process = "malware.exe\n";
    NekoRay::coreType = NekoRay::CoreType::V2RAY;
    {
        auto cfg = NekoRay::BuildConfig(makeVless(), false, false)->coreConfig;
        auto rules = rulesOf(cfg, false);
        CHECK(ruleIndexWhere(rules, [](const QJsonObject &r) {
                  return r["attrs"].toString().contains("startswith");
              }) < 0,
              "mod5 entries produce no folder rules");
        CHECK(ruleIndexWhere(rules, [](const QJsonObject &r) {
                  return r["attrs"].toString().contains("c:\\\\games\\\\game.exe");
              }) >= 0,
              "mod5 exe path entry unchanged");
    }

    qInfo() << "checks:" << checks << "failures:" << failures;
    return failures == 0 ? 0 : 1;
}
