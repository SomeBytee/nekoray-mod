// mod44: Split panel back to mod42 size; per-row Domains…
// manager; 🌐 global domain groups capping their rules;
// mod43 global rules migrate to the Global group. Also:
// Program menu "Open program folder".
// Source checks run on both trees (argv[1], argv[2]); logic
// checks run the real main/SplitDomainRules.hpp.
// Build (from tree root):
//   g++ -std=c++17 -fPIC -I. test/mod44_harness.cpp \
//       $(pkg-config --cflags --libs Qt5Core) -o /tmp/mod44_harness
// Run: /tmp/mod44_harness . ../repo-stage
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include "main/SplitDomainRules.hpp"
static int failures = 0, checks = 0;
#define CHECK(c, m) do { checks++; if (!(c)) { failures++; \
    std::printf("FAIL %d %s\n", __LINE__, m); } } while (0)
static std::string Read(const std::string &p) {
    std::ifstream in(p); std::stringstream ss; ss << in.rdbuf(); return ss.str();
}
static bool Has(const std::string &s, const char *needle) {
    return s.find(needle) != std::string::npos;
}
static void CheckTree(const std::string &root) {
    std::string ui = Read(root + "/ui/dialog_app_mode.cpp"),
                uh = Read(root + "/ui/dialog_app_mode.h"),
                d = Read(root + "/main/SplitDomainRules.hpp"),
                ds = Read(root + "/main/NekoRay_DataStore.hpp"),
                nr = Read(root + "/main/NekoRay.cpp"),
                cb = Read(root + "/db/ConfigBuilder.cpp"),
                am = Read(root + "/ui/app_mode.cpp"),
                mw = Read(root + "/ui/mainwindow.cpp"),
                st = Read(root + "/main/SplitStats.hpp");
    CHECK(!ui.empty() && !d.empty() && !mw.empty(), "tree readable");
    // giant mod43 domain section gone from panel + header
    for (const char *s : {"domainList", "domainScopeCombo", "domainInput",
                          "domainHeader", "fillDomainRules", "saveDomainRules"})
        CHECK(!Has(ui, s) && !Has(uh, s), s);
    // per-row Domains button + manager + new group
    for (const char *s : {"Domains…", "Domains (%1)", "domainsBtn",
                          "New domain group…", "QInputDialog::getText",
                          "openDomainManager", "addSplitRow",
                          "global domain group", "migrateDomainStorage",
                          "SplitDomainGroupScope", "returnPressed",
                          "qMax(30", "appmode_domain_groups"})
        CHECK(Has(ui, s), s);
    CHECK(Has(uh, "openDomainManager") && Has(uh, "addSplitRow"), "header helpers");
    // groups saved to their own key, not appmode_apps
    CHECK(Has(ui, "SerializeSplitDomainGroups(groups)"), "groups serialized");
    // auto-apply key includes groups
    CHECK(ui.find("appmode_domain_groups") !=
              ui.rfind("appmode_domain_groups"), "groups used more than once");
    // storage + logic header
    for (const char *s : {"struct SplitDomainGroup", "ParseSplitDomainGroups",
                          "SerializeSplitDomainGroups", "MigrateSplitDomainRules",
                          "EffectiveSplitDomainRules", "@group:",
                          "SplitModeIntersection", "\"Global\""})
        CHECK(Has(d, s), s);
    CHECK(Has(ds, "appmode_domain_groups"), "datastore key");
    CHECK(Has(nr, "\"appmode_domain_groups\""), "datastore registration");
    // Effective used everywhere rules are consumed
    CHECK(Has(cb, "EffectiveSplitDomainRules") &&
          Has(cb, "appmode_domain_groups"), "ConfigBuilder effective");
    CHECK(!Has(cb, "ParseSplitDomainRules(dataStore"), "ConfigBuilder no raw parse");
    CHECK(Has(am, "EffectiveSplitDomainRules") &&
          Has(am, "appmode_domain_groups"), "app_mode effective");
    CHECK(!Has(am, "ParseSplitDomainRules(NekoRay::dataStore"), "app_mode no raw parse");
    // priority builders unchanged: per-app before global
    CHECK(st.find("Per-app first") < st.find("Global, per inbound"),
          "priority order");
    // Program menu: Open program folder near Install update from ZIP
    CHECK(Has(mw, "Open program folder"), "open program folder item");
    CHECK(Has(mw, "QDesktopServices::openUrl"), "openUrl");
    CHECK(Has(mw, "QUrl::fromLocalFile(QCoreApplication::applicationDirPath())"),
          "exe folder url");
    CHECK(mw.find("menu_install_update_zip") <
              mw.find("Open program folder"), "near install update zip");
}
int main(int argc, char **argv) {
    CheckTree(argc > 1 ? argv[1] : ".");
    CheckTree(argc > 2 ? argv[2] : "../repo-stage");
    using namespace NekoRay;
    // --- migration: mod43 empty-scope -> @group:Global ---
    {
        // leading tab = empty scope; must parse (mod43 trim bug)
        auto parsed = ParseSplitDomainRules(
            "\tfull\t*.example.com\n#disabled: \ttcp\tsleepy.com");
        CHECK(parsed.size() == 2 && parsed[0].scope.isEmpty() &&
              !parsed[1].enabled && parsed[1].scope.isEmpty(),
              "empty-scope lines parse, incl. disabled");
        auto rules = ParseSplitDomainRules(
            "\tfull\t*.example.com\nchrome.exe\tdirect\tbad.com");
        QList<SplitDomainGroup> groups;
        CHECK(MigrateSplitDomainRules(rules, groups), "migration changed");
        CHECK(rules[0].scope == "@group:Global", "empty scope -> @group:Global");
        CHECK(rules[1].scope == "chrome.exe", "per-app scope untouched");
        CHECK(groups.size() == 1 && groups[0].name == "Global" &&
              groups[0].enabled && groups[0].mode == SplitAppMode::Full,
              "enabled Full Global group created");
        CHECK(!MigrateSplitDomainRules(rules, groups), "migration idempotent");
        // disabling Global later is never undone by migration
        groups[0].enabled = false;
        auto more = ParseSplitDomainRules("\tfull\tother.com");
        CHECK(MigrateSplitDomainRules(more, groups), "late global migrated");
        CHECK(!groups[0].enabled, "disabled Global stays disabled");
    }
    // --- group storage roundtrip ---
    {
        auto groups = ParseSplitDomainGroups(
            "Work\ttcp\n#disabled: Old\tdirect\nwork\tfull");
        CHECK(groups.size() == 2, "duplicate group names collapse");
        CHECK(groups[0].mode == SplitAppMode::TcpOnly && groups[0].enabled,
              "group mode parsed");
        CHECK(!groups[1].enabled && groups[1].mode == SplitAppMode::Direct,
              "disabled group parsed");
        auto again = ParseSplitDomainGroups(SerializeSplitDomainGroups(groups));
        CHECK(again.size() == 2 && again[1].name == "Old" && !again[1].enabled,
              "group roundtrip");
    }
    // --- effective rules: cap intersection, drops, normalize ---
    {
        auto eff = EffectiveSplitDomainRules(
            "@group:G\tfull\tx.com\n"
            "@group:G\tudp\ty.com\n"
            "@group:D\tfull\tz.com\n"
            "@group:Off\tfull\toff.com\n"
            "@group:Ghost\tfull\tghost.com\n"
            "chrome.exe\tudp\tapp.com",
            "G\ttcp\nD\tdirect\n#disabled: Off\tfull");
        CHECK(eff.size() == 4, "disabled/orphan group rules dropped");
        CHECK(eff[0].scope.isEmpty() && eff[0].mode == SplitAppMode::TcpOnly,
              "tcp group caps full rule, scope normalized global");
        CHECK(eff[1].mode == SplitAppMode::Direct,
              "tcp group x udp rule = direct");
        CHECK(eff[2].scope.isEmpty() && eff[2].mode == SplitAppMode::Direct,
              "direct group: rule does not route");
        CHECK(eff[3].scope == "chrome.exe" &&
              eff[3].mode == SplitAppMode::UdpOnly, "per-app rule unchanged");
    }
    {
        // mod43 stored global rules work before panel migration
        auto eff = EffectiveSplitDomainRules("\tfull\told.com", "");
        CHECK(eff.size() == 1 && eff[0].scope.isEmpty() &&
              eff[0].mode == SplitAppMode::Full, "mod43 global still effective");
        // ...but not when the Global group exists disabled
        auto eff2 = EffectiveSplitDomainRules("\tfull\told.com",
                                              "#disabled: Global\tfull");
        CHECK(eff2.isEmpty(), "disabled Global drops migrated rules");
        // udp group caps full rule to udp
        auto eff3 = EffectiveSplitDomainRules("@group:U\tfull\tu.com", "U\tudp");
        CHECK(eff3.size() == 1 && eff3[0].mode == SplitAppMode::UdpOnly,
              "udp group caps full rule");
    }
    // --- capture follows effective rules ---
    {
        AppRoutingEntry directApp{"tool.exe", true, SplitAppMode::Direct};
        auto eff = EffectiveSplitDomainRules("@group:G\ttcp\tx.com", "G\tfull");
        CHECK(SplitEffectiveCaptureMode(directApp, eff) == SplitAppMode::TcpOnly,
              "routed group rule captures direct app tcp");
        AppRoutingEntry fullApp{"chrome.exe", true, SplitAppMode::Full};
        auto effDirect = EffectiveSplitDomainRules("@group:D\tfull\tx.com",
                                                   "D\tdirect");
        CHECK(SplitEffectiveCaptureMode(fullApp, effDirect) == SplitAppMode::Full,
              "direct group rule adds no capture");
    }
    std::printf("mod44 harness: %d/%d passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
