// mod49: global domain groups carry NO TCP/UDP/Direct — only
// enable + Domains…; domains inside carry the modes. Legacy
// mod44-48 group mode folds into its rules once (migration),
// groups re-save name-only. Plus Apply-path source checks:
// every completion path clears the applying flag, Discard is
// never greyed by the queue, watchdog stays.
// g++ -std=c++17 -fPIC -I. test/mod49_harness.cpp
//     $(pkg-config --cflags --libs Qt5Core) -o /tmp/mod49
// Run: /tmp/mod49 [repo-root]
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>

#include <QCoreApplication>

#include "main/SplitDomainRules.hpp"

using namespace NekoRay;

static int failures = 0, checks = 0;
#define CHECK(c, m)                                                        \
    do {                                                                   \
        checks++;                                                          \
        if (!(c)) {                                                        \
            failures++;                                                    \
            std::printf("FAIL %d %s\n", __LINE__, m);                      \
        }                                                                  \
    } while (0)

static std::string Read(const std::string &p) {
    std::ifstream in(p);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}
static bool Has(const std::string &s, const char *n) {
    return s.find(n) != std::string::npos;
}
static SplitAppMode ModeOf(const QList<SplitDomainRule> &rules,
                           const QString &pattern) {
    for (const auto &r : rules)
        if (r.pattern == pattern) return r.mode;
    return SplitAppMode::Full;
}
static bool HasPattern(const QList<SplitDomainRule> &rules,
                       const QString &pattern) {
    for (const auto &r : rules)
        if (r.pattern == pattern) return true;
    return false;
}

int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    const std::string root = argc > 1 ? argv[1] : ".";

    // ---- the reported wedge: Direct group + Direct domain ----
    {
        const QString groupsStored = "speedtest\tdirect";
        const QString rulesStored =
            "@group:speedtest\tdirect\t*.speedtest.net\n"
            "@group:speedtest\tfull\t*.youtube.com\n"
            "@group:speedtest\ttcp\t*.example.com";
        auto rules = ParseSplitDomainRules(rulesStored);
        auto groups = ParseSplitDomainGroups(groupsStored);
        CHECK(groups.size() == 1 && groups[0].enabled, "legacy group parses");
        CHECK(groups[0].legacyMode == SplitAppMode::Direct, "legacy mode read");
        CHECK(MigrateSplitDomainRules(rules, groups), "migration runs");
        CHECK(ModeOf(rules, "*.speedtest.net") == SplitAppMode::Direct,
              "direct domain stays direct");
        CHECK(ModeOf(rules, "*.youtube.com") == SplitAppMode::Direct,
              "full domain folded to direct by old group cap");
        CHECK(ModeOf(rules, "*.example.com") == SplitAppMode::Direct,
              "tcp domain folded to direct");
        CHECK(SerializeSplitDomainGroups(groups) == "speedtest",
              "group re-saves name-only");
        // Idempotent: second migration is a no-op (Apply of the
        // migrated state can never wedge on a phantom change).
        auto rules2 = ParseSplitDomainRules(SerializeSplitDomainRules(rules));
        auto groups2 = ParseSplitDomainGroups(SerializeSplitDomainGroups(groups));
        CHECK(!MigrateSplitDomainRules(rules2, groups2), "migration idempotent");
        CHECK(SerializeSplitDomainRules(rules2) == SerializeSplitDomainRules(rules),
              "rules stable after migration");
        // Effective rules: global scope, domains' own modes.
        auto eff = EffectiveSplitDomainRules(rulesStored, groupsStored);
        CHECK(eff.size() == 3, "effective keeps all three");
        for (const auto &r : eff) {
            CHECK(r.scope.isEmpty(), "effective scope global");
            CHECK(r.mode == SplitAppMode::Direct, "effective all direct");
        }
    }

    // ---- TCP-cap group folds by intersection ----
    {
        auto eff = EffectiveSplitDomainRules(
            "@group:g\tfull\t*.a.com\n"
            "@group:g\tudp\t*.b.com\n@group:g\tdirect\t*.c.com\n"
            "@group:g\ttcp\t*.d.com",
            "g\ttcp");
        CHECK(ModeOf(eff, "*.a.com") == SplitAppMode::TcpOnly, "tcp x full");
        CHECK(ModeOf(eff, "*.b.com") == SplitAppMode::Direct, "tcp x udp");
        CHECK(ModeOf(eff, "*.c.com") == SplitAppMode::Direct, "tcp x direct");
        CHECK(ModeOf(eff, "*.d.com") == SplitAppMode::TcpOnly, "tcp x tcp");
    }

    // ---- disabled legacy group: folded, dropped, revives direct ----
    {
        const QString rulesStored = "@group:g\tfull\t*.a.com";
        auto eff = EffectiveSplitDomainRules(rulesStored, "#disabled: g\tdirect");
        CHECK(eff.isEmpty(), "disabled group rules dropped");
        auto rules = ParseSplitDomainRules(rulesStored);
        auto groups = ParseSplitDomainGroups("#disabled: g\tdirect");
        CHECK(MigrateSplitDomainRules(rules, groups), "disabled migrates");
        CHECK(SerializeSplitDomainGroups(groups) == "#disabled: g",
              "disabled group name-only");
        auto eff2 = EffectiveSplitDomainRules(
            SerializeSplitDomainRules(rules), "g"); // re-enabled
        CHECK(ModeOf(eff2, "*.a.com") == SplitAppMode::Direct,
              "re-enabled group keeps folded direct domain");
    }

    // ---- empty / orphan / no-group / per-app untouched ----
    {
        CHECK(EffectiveSplitDomainRules("", "").isEmpty(), "empty all");
        CHECK(EffectiveSplitDomainRules("", "g").isEmpty(), "empty group");
        CHECK(EffectiveSplitDomainRules("@group:ghost\tfull\t*.a.com", "g")
                  .isEmpty(),
              "orphan group rule dropped");
        auto eff = EffectiveSplitDomainRules(
            "chrome.exe\tfull\t*.a.com\n@group:g\tdirect\t*.b.com", "g\tdirect");
        CHECK(ModeOf(eff, "*.a.com") == SplitAppMode::Full,
              "per-app rule untouched by group migration");
        CHECK(ModeOf(eff, "*.b.com") == SplitAppMode::Direct,
              "group rule folded");
        // Name-only group (mod49 native): domain modes as-is.
        auto eff2 = EffectiveSplitDomainRules(
            "@group:g\tfull\t*.a.com\n@group:g\tdirect\t*.b.com\n"
            "@group:g\tudp\t*.c.com",
            "g");
        CHECK(ModeOf(eff2, "*.a.com") == SplitAppMode::Full, "native full");
        CHECK(ModeOf(eff2, "*.b.com") == SplitAppMode::Direct, "native direct");
        CHECK(ModeOf(eff2, "*.c.com") == SplitAppMode::UdpOnly, "native udp");
        CHECK(!HasPattern(eff2, "*.missing.com"), "no phantom rules");
    }

    // ---- source checks: UI + Apply paths ----
    const std::string dialog = Read(root + "/ui/dialog_app_mode.cpp");
    const std::string appmode = Read(root + "/ui/app_mode.cpp");
    const std::string rules = Read(root + "/main/SplitDomainRules.hpp");
    const std::string version = Read(root + "/nekoray_version.txt");
    CHECK(Has(version, "2.28-mod49"), "version mod49");
    CHECK(!Has(dialog, "Group cap"), "no group-cap UI text");
    CHECK(Has(dialog, "if (!isGroup) { // mod49: groups have no protocol checkboxes"),
          "group row hides TCP/UDP/Direct");
    CHECK(Has(dialog, "discardBtn->setEnabled(hasPending); // mod49: always escapable"),
          "manager Discard never greyed by queue");
    CHECK(Has(dialog, "if (discardBtn) discardBtn->setEnabled(hasPending);"),
          "panel Discard never greyed by queue");
    CHECK(Has(dialog, "canonGroups"), "canonical group dirty check");
    CHECK(!Has(rules, "SplitModeIntersection(group->"),
          "no cap intersection in effective rules");
    // ui.reloaded clears applying BEFORE the Running check.
    const auto clearPos = appmode.find("ALWAYS complete the queue");
    const auto statePos = appmode.find("if (appModeState != AppModeState::Running) {",
                                       clearPos == std::string::npos ? 0 : clearPos);
    CHECK(clearPos != std::string::npos && statePos != std::string::npos &&
              clearPos < statePos,
          "reloaded clears applying before state check");
    CHECK(Has(appmode, "checkLiveApplyTimeout"), "watchdog remains");
    CHECK(Has(appmode, "no-op apply must still complete the queue"),
          "no-op apply completes");

    std::printf("mod49 harness: %d/%d passed\n", checks - failures, checks);
    return failures == 0 ? 0 : 1;
}
