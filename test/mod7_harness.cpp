// Test harness for the 2.28-mod7 app-routing entry management:
// checkable entries, disabled entries stored as "#disabled:" comment
// lines in the same settings strings (mod5/mod6 migration + downgrade
// safety), duplicate handling, multi-line add, remove, persistence
// roundtrip, and disabled entries excluded from generated V2Ray +
// sing-box configs. UI rendering is verified by Wine screenshot.
// Build: same command as test/mod5_harness.cpp with this file and
// -o /tmp/mod7_harness. Run in a scratch dir, QT_QPA_PLATFORM=offscreen.
#include <QApplication>
#include <QJsonArray>
#include <QJsonDocument>

#include "db/ConfigBuilder.hpp"
#include "db/Database.hpp"
#include "fmt/includes.h"
#include "main/AppRoutingEntries.hpp"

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

static bool anyRuleContains(const QJsonArray &rules, const QString &needle) {
    for (const auto &r: rules) {
        if (QJsonDocument(r.toObject()).toJson(QJsonDocument::Compact).contains(needle.toUtf8())) {
            return true;
        }
    }
    return false;
}

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    Q_INIT_RESOURCE(flags);
    MW_show_log = [](const QString &log) { qInfo() << "[log]" << log; };
    auto *ds = NekoRay::dataStore;
    ds->extraCore->Set("xray", "xray.exe");
    ds->ms_services_proxy = false;

    using namespace NekoRay;

    // ---- migration: mod5/mod6 stored list -> all enabled ----
    {
        auto entries = ParseAppRoutingEntries("chrome.exe\n# a comment\n\nD:\\Games\\\nC:\\Games\\game.exe\n");
        CHECK(entries.count() == 3, "migration keeps 3 entries, drops comment/blank");
        CHECK(entries[0].enabled && entries[1].enabled && entries[2].enabled,
              "migration entries all enabled");
        CHECK(entries[1].text == "D:\\Games\\", "migration preserves entry text/order");
        CHECK(SerializeAppRoutingEntries(entries) == "chrome.exe\nD:\\Games\\\nC:\\Games\\game.exe",
              "migration serialize is plain lines (mod6-readable)");
    }

    // ---- disabled marker parse + roundtrip ----
    {
        auto entries = ParseAppRoutingEntries("chrome.exe\n#disabled: D:\\Games\\\n#DISABLED: telegram.exe\n");
        CHECK(entries.count() == 3 && entries[0].enabled && !entries[1].enabled && !entries[2].enabled,
              "disabled marker parsed case-insensitively");
        auto stored = SerializeAppRoutingEntries(entries);
        CHECK(stored == "chrome.exe\n#disabled: D:\\Games\\\n#disabled: telegram.exe",
              "disabled serialize roundtrip");
        auto again = ParseAppRoutingEntries(stored);
        CHECK(again.count() == 3 && !again[1].enabled && again[1].text == "D:\\Games\\",
              "persistence roundtrip preserves disabled state");
    }

    // ---- duplicate collapse on parse; enabled copy wins ----
    {
        auto entries = ParseAppRoutingEntries("#disabled: Chrome.EXE\nchrome.exe\nd:/games\nD:\\Games\\\nfolder:D:\\GAMES\n");
        CHECK(entries.count() == 2, "duplicates collapse (case/slash/folder: variants)");
        CHECK(entries[0].enabled, "enabled duplicate wins over disabled");
        CHECK(entries[1].enabled, "folder duplicate variants collapse to one");
    }

    // ---- add: multi-line paste, duplicates, re-enable ----
    {
        QList<AppRoutingEntry> entries = ParseAppRoutingEntries("chrome.exe\n#disabled: D:\\Games\\\n");
        int skipped = -1;
        auto texts = SplitAppRoutingInput("firefox.exe\r\nChrome.EXE\n# note\n\ntelegram.exe\n");
        CHECK(texts.count() == 3, "multi-line input split drops comments/blanks");
        int added = AddAppRoutingEntries(entries, texts, &skipped);
        CHECK(added == 2 && skipped == 1, "add counts new vs duplicate");
        CHECK(entries.count() == 4, "add appends new entries");
        added = AddAppRoutingEntries(entries, {"d:/games"}, &skipped);
        CHECK(added == 1 && entries[1].enabled && entries.count() == 4,
              "adding a disabled entry re-enables it in place");
        added = AddAppRoutingEntries(entries, {"D:\\Games\\", "D:\\Games\\"}, &skipped);
        CHECK(added == 0 && skipped == 2, "batch duplicates all skipped");
    }

    // ---- remove selected (model equivalent of the UI action) ----
    {
        auto entries = ParseAppRoutingEntries("a.exe\nb.exe\nc.exe\nd.exe\n");
        // UI deletes selected rows; simulate removing b.exe + d.exe.
        entries.erase(std::remove_if(entries.begin(), entries.end(), [](const AppRoutingEntry &e) {
                          return e.text == "b.exe" || e.text == "d.exe";
                      }),
                      entries.end());
        CHECK(SerializeAppRoutingEntries(entries) == "a.exe\nc.exe", "remove selected entries");
    }

    // ---- classification for icons ----
    CHECK(ClassifyAppRoutingEntry("chrome.exe") == AppRoutingEntryKind::Name, "classify exe name");
    CHECK(ClassifyAppRoutingEntry("C:\\Games\\game.exe") == AppRoutingEntryKind::Path, "classify exe path");
    CHECK(ClassifyAppRoutingEntry("D:\\Games\\") == AppRoutingEntryKind::Folder, "classify folder trailing slash");
    CHECK(ClassifyAppRoutingEntry("folder:D:\\Games.v2") == AppRoutingEntryKind::Folder, "classify folder: prefix");
    CHECK(ClassifyAppRoutingEntry("D:\\Games") == AppRoutingEntryKind::Folder, "classify extensionless path as folder");

    // ---- config generation: disabled excluded, both cores ----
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
    ds->app_proxy_process = "chrome.exe\n#disabled: firefox.exe\n#disabled: D:\\Games\\\n";
    ds->app_direct_process = "#disabled: telegram.exe\n";
    ds->app_block_process = "malware.exe\n#disabled: C:\\Bad\\bad.exe\n";

    NekoRay::coreType = NekoRay::CoreType::V2RAY;
    {
        auto rules = rulesOf(NekoRay::BuildConfig(makeVless(), false, false)->coreConfig, false);
        CHECK(anyRuleContains(rules, "chrome.exe"), "v2ray enabled name rule present");
        CHECK(anyRuleContains(rules, "malware.exe"), "v2ray enabled block rule present");
        CHECK(!anyRuleContains(rules, "firefox"), "v2ray disabled name excluded");
        CHECK(!anyRuleContains(rules, "telegram"), "v2ray disabled direct excluded");
        CHECK(!anyRuleContains(rules, "bad.exe"), "v2ray disabled path excluded");
        CHECK(!anyRuleContains(rules, "startswith"), "v2ray disabled folder excluded");
    }
    NekoRay::coreType = NekoRay::CoreType::SING_BOX;
    {
        auto rules = rulesOf(NekoRay::BuildConfig(makeVless(), false, false)->coreConfig, true);
        CHECK(anyRuleContains(rules, "chrome.exe"), "sing-box enabled name rule present");
        CHECK(anyRuleContains(rules, "malware.exe"), "sing-box enabled block rule present");
        CHECK(!anyRuleContains(rules, "firefox"), "sing-box disabled name excluded");
        CHECK(!anyRuleContains(rules, "telegram"), "sing-box disabled direct excluded");
        CHECK(!anyRuleContains(rules, "bad.exe"), "sing-box disabled path excluded");
        CHECK(!anyRuleContains(rules, "process_path_prefix"), "sing-box disabled folder excluded");
    }

    // Re-enabling (uncommenting) brings the rule back.
    ds->app_proxy_process = "chrome.exe\nD:\\Games\\\n";
    ds->app_direct_process = "";
    ds->app_block_process = "";
    NekoRay::coreType = NekoRay::CoreType::SING_BOX;
    {
        auto rules = rulesOf(NekoRay::BuildConfig(makeVless(), false, false)->coreConfig, true);
        CHECK(anyRuleContains(rules, "process_path_prefix"), "re-enabled folder rule returns");
    }

    qInfo() << "checks:" << checks << "failures:" << failures;
    return failures == 0 ? 0 : 1;
}
