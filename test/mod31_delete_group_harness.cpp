// mod31 harness: Delete group (tab right-click, below Edit group).
// Pure plan logic in main/TabMenu.hpp + real ProfileManager
// persistence in db/Database.cpp + source checks on the UI flow in
// ui/mainwindow.cpp (menu order, confirm text naming the group and
// its profile count, Cancel as default, stop/clear/select order).
// Build (Linux, Qt5 dev), from the repo root:
//   g++ -std=c++17 -fPIC -DNKR_NO_QUICKJS -I. \
//       test/mod31_delete_group_harness.cpp \
//       fmt/AbstractBean.cpp fmt/Bean2CoreObj_box.cpp \
//       fmt/Bean2CoreObj_ray.cpp fmt/Bean2External.cpp \
//       fmt/Bean2Link.cpp fmt/Link2Bean.cpp db/Database.cpp \
//       main/NekoRay.cpp main/NekoRay_Utils.cpp main/QJS.cpp \
//       main/ProfileTools.cpp main/MsServices.cpp \
//       main/GamesCompat.cpp 3rdparty/base64.cpp \
//       $(pkg-config --cflags --libs Qt5Widgets Qt5Network) \
//       -o /tmp/mod31_delete_group_harness
// Run in a scratch dir (creates profiles/ + groups/ there), passing
// the repo root for the source checks:
//   mkdir /tmp/mod31delrun && cd /tmp/mod31delrun && \
//     QT_QPA_PLATFORM=offscreen /tmp/mod31_delete_group_harness "$OLDPWD"
#include <QApplication>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <cstdio>

#include "db/Database.hpp"
#include "main/TabMenu.hpp"

static int failures = 0, checks = 0;
#define CHECK(c, m)                                                            \
    do {                                                                       \
        checks++;                                                              \
        if (!(c)) {                                                            \
            failures++;                                                        \
            std::printf("FAIL %d %s\n", __LINE__, m);                          \
        }                                                                      \
    } while (0)

using namespace NekoRay::tabmenu;

static QString Slurp(const QString &path) {
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return {};
    return QString::fromUtf8(f.readAll());
}

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    const QString srcDir = argc > 1 ? QString::fromLocal8Bit(argv[1]) : QStringLiteral(".");

    // ---- menu enable-state: subscription groups deletable too ----
    CHECK(MenuStateForUrl("").deleteEnabled, "local group delete enabled");
    CHECK(MenuStateForUrl("https://panel.example.com/sub/TOKEN").deleteEnabled,
          "subscription group delete enabled");
    CHECK(!CanDeleteGroup(0) && !CanDeleteGroup(1), "last group protected");
    CHECK(CanDeleteGroup(2) && CanDeleteGroup(5), "2+ groups deletable");

    // ---- plan: neighbour selection ----
    const QVector<int> tabs = {10, 20, 30};
    auto plan = PlanDeleteGroup(tabs, 20, {1, 2}, 20, -1919, -1919, -1919, -1919, false);
    CHECK(plan.canDelete && plan.selectGroupId == 30,
          "deleting shown middle tab selects right neighbour");
    plan = PlanDeleteGroup(tabs, 30, {1}, 30, -1919, -1919, -1919, -1919, false);
    CHECK(plan.canDelete && plan.selectGroupId == 20,
          "deleting shown last tab selects left neighbour");
    plan = PlanDeleteGroup(tabs, 10, {1}, 10, -1919, -1919, -1919, -1919, false);
    CHECK(plan.selectGroupId == 20, "deleting shown first tab selects right neighbour");
    plan = PlanDeleteGroup(tabs, 30, {1}, 10, -1919, -1919, -1919, -1919, false);
    CHECK(plan.canDelete && plan.selectGroupId == 10,
          "deleting another group keeps current tab");
    plan = PlanDeleteGroup(tabs, 20, {1}, 99, -1919, -1919, -1919, -1919, false);
    CHECK(plan.selectGroupId == 30, "stale current group falls to neighbour");
    // Tab order, not numeric order, decides the neighbour.
    plan = PlanDeleteGroup({30, 10, 20}, 10, {1}, 10, -1919, -1919, -1919, -1919, false);
    CHECK(plan.selectGroupId == 20, "neighbour follows tab order");

    // ---- plan: last group / unknown group delete nothing ----
    plan = PlanDeleteGroup({10}, 10, {1}, 10, 1, 1, 1, 1, true);
    CHECK(!plan.canDelete && !plan.stopRunning && !plan.stopSplit &&
              !plan.clearRemembered && !plan.clearSplitSelection &&
              plan.selectGroupId == 10,
          "last group: plan refuses and touches nothing");
    plan = PlanDeleteGroup(tabs, 99, {1}, 10, 1, 1, 1, 1, true);
    CHECK(!plan.canDelete && plan.selectGroupId == 10, "unknown group refused");

    // ---- plan: running / remembered / Split settlement ----
    plan = PlanDeleteGroup(tabs, 20, {5, 6}, 10, 6, 5, 6, 6, true);
    CHECK(plan.stopRunning && plan.clearRemembered && plan.clearSplitSelection &&
              plan.stopSplit,
          "running+remembered+split-selected+split-active all settled");
    plan = PlanDeleteGroup(tabs, 20, {5, 6}, 10, 7, 7, 7, 7, true);
    CHECK(!plan.stopRunning && !plan.clearRemembered && !plan.clearSplitSelection &&
              !plan.stopSplit,
          "everything in another group: nothing stopped or cleared");
    plan = PlanDeleteGroup(tabs, 20, {5, 6}, 10, -1919, -1919, 5, -1919, false);
    CHECK(plan.clearSplitSelection && !plan.stopSplit,
          "split selected in group but stopped: clear only, no stop");
    plan = PlanDeleteGroup(tabs, 20, {5, 6}, 10, -1919, -1919, 7, 5, true);
    CHECK(plan.stopSplit && !plan.clearSplitSelection,
          "split active in group, selection elsewhere: stop, keep selection");
    plan = PlanDeleteGroup(tabs, 20, {5, 6}, 10, -1919, -1919, 7, 5, false);
    CHECK(!plan.stopSplit, "split not active: no stop even if active id stale");
    plan = PlanDeleteGroup(tabs, 20, {}, 20, -1919, -1919, -1919, -1919, false);
    CHECK(plan.canDelete && plan.selectGroupId == 30 && !plan.stopRunning,
          "empty group deletable");

    // ---- real database: persisted profiles + group deletion ----
    MW_show_log = [](const QString &) {};
    QDir().mkpath("profiles"); // as the app creates at startup
    QDir().mkpath("groups");
    auto *pm = NekoRay::profileManager;
    auto *ds = NekoRay::dataStore;
    ds->started_id = -1919;
    auto addGroup = [&](const QString &name, const QString &url = {}) {
        auto g = NekoRay::ProfileManager::NewGroup();
        g->name = name;
        g->url = url;
        CHECK(pm->AddGroup(g), "add group");
        return g->id;
    };
    auto addProfile = [&](int gid, const QString &name) {
        auto ent = NekoRay::ProfileManager::NewProxyEntity("vless");
        ent->bean->name = name;
        CHECK(pm->AddProfile(ent, gid), "add profile");
        return ent->id;
    };
    const int gidA = addGroup("Alpha");
    const int gidB = addGroup("Beta Sub", "https://panel.example.com/sub/TOKEN");
    const int gidC = addGroup("Gamma");
    const int a1 = addProfile(gidA, "a1");
    const int b1 = addProfile(gidB, "b1");
    const int b2 = addProfile(gidB, "b2");
    const int c1 = addProfile(gidC, "c1");
    CHECK(QFile::exists(QString("groups/%1.json").arg(gidB)), "group file written");
    CHECK(QFile::exists(QString("profiles/%1.json").arg(b1)), "profile file written");

    // Running profile in the group: DB refuses, deletes nothing.
    ds->started_id = b1;
    CHECK(!pm->DeleteGroup(gidB), "DB refuses group with running profile");
    CHECK(pm->GetGroup(gidB) != nullptr && pm->GetProfile(b1) != nullptr &&
              pm->GetProfile(b2) != nullptr,
          "refused delete kept group and profiles");
    CHECK(QFile::exists(QString("groups/%1.json").arg(gidB)),
          "refused delete kept group file");
    ds->started_id = -1919; // caller stopped it first

    // Subscription group deletes like any other, fully persisted.
    CHECK(pm->DeleteGroup(gidB), "subscription group deleted");
    CHECK(pm->GetGroup(gidB) == nullptr && !pm->_groups.contains(gidB),
          "group gone from manager + order");
    CHECK(pm->GetProfile(b1) == nullptr && pm->GetProfile(b2) == nullptr &&
              !pm->_profiles.contains(b1) && !pm->_profiles.contains(b2),
          "profiles gone from manager + list");
    CHECK(!QFile::exists(QString("groups/%1.json").arg(gidB)) &&
              !QFile::exists(QString("profiles/%1.json").arg(b1)) &&
              !QFile::exists(QString("profiles/%1.json").arg(b2)),
          "group + profile files removed");
    CHECK(pm->GetProfile(a1) != nullptr && pm->GetProfile(c1) != nullptr,
          "other groups' profiles untouched");
    const auto pmJson = QJsonDocument::fromJson(Slurp("groups/pm.json").toUtf8()).object();
    QVector<int> savedGroups, savedProfiles;
    for (const auto &v: pmJson["groups"].toArray()) savedGroups += v.toInt();
    for (const auto &v: pmJson["profiles"].toArray()) savedProfiles += v.toInt();
    CHECK(savedGroups == QVector<int>({gidA, gidC}), "pm.json groups persisted");
    CHECK(savedProfiles.contains(a1) && savedProfiles.contains(c1) &&
              !savedProfiles.contains(b1) && !savedProfiles.contains(b2),
          "pm.json profiles persisted");

    // Reload from disk: deletion survives a restart.
    {
        NekoRay::ProfileManager reloaded;
        CHECK(reloaded.Load(), "reload pm.json");
        CHECK(reloaded.GetGroup(gidB) == nullptr &&
                  reloaded.GetProfile(b1) == nullptr &&
                  reloaded.GetGroup(gidA) != nullptr &&
                  reloaded.GetProfile(a1) != nullptr,
              "reloaded DB has no trace of deleted group/profiles");
    }

    // Down to the last group: protected, intact.
    CHECK(pm->DeleteGroup(gidC), "second-to-last group deleted");
    CHECK(!pm->DeleteGroup(gidA), "last group cannot be deleted");
    CHECK(pm->GetGroup(gidA) != nullptr && pm->GetProfile(a1) != nullptr &&
              QFile::exists(QString("groups/%1.json").arg(gidA)),
          "last group + profile intact");
    CHECK(!pm->DeleteGroup(424242), "unknown group delete refused");

    // ---- UI flow source checks ----
    const QString mw = Slurp(srcDir + "/ui/mainwindow.cpp");
    CHECK(!mw.isEmpty(), "mainwindow.cpp readable for source checks");
    const int editAt = mw.indexOf("tr(\"Edit group...\")");
    const int deleteAt = mw.indexOf("tr(\"Delete group\")", editAt);
    CHECK(editAt >= 0 && deleteAt > editAt, "Delete group below Edit group in tab menu");
    CHECK(mw.contains("CanDeleteGroup(") && mw.contains("The only group cannot be deleted"),
          "menu greys Delete for the only group");
    const int fnAt = mw.indexOf("void MainWindow::deleteGroupById(int gid)");
    CHECK(fnAt >= 0, "deleteGroupById exists");
    const QString fn = fnAt >= 0 ? mw.mid(fnAt, mw.indexOf("\n}\n", fnAt) - fnAt) : QString();
    CHECK(fn.contains("Delete group \\\"%1\\\" and its %2 profile(s)?") &&
              fn.contains(".arg(group->name)") && fn.contains(".arg(profileCount)"),
          "confirm names group + profile count");
    CHECK(fn.contains("setDefaultButton(QMessageBox::Cancel)") &&
              fn.contains("confirm.exec() != QMessageBox::Yes"),
          "confirm cancel-safe (Cancel default, non-Yes aborts)");
    const int confirmAt = fn.indexOf("confirm.exec()");
    CHECK(confirmAt >= 0 && fn.indexOf("neko_stop()") > confirmAt &&
              fn.indexOf("stopAppMode()") > confirmAt &&
              fn.indexOf("DeleteGroup(gid)") > confirmAt,
          "nothing stopped/deleted before confirmation");
    CHECK(fn.indexOf("neko_stop()") < fn.indexOf("stopAppMode()") &&
              fn.indexOf("stopAppMode()") < fn.indexOf("DeleteGroup(gid)"),
          "order: stop running, stop Split, then delete");
    CHECK(!fn.contains("stopAppModeSync("),
          "no exit-only sync Split stop (permanent instance stays up)");
    CHECK(fn.contains("remember_id = -1919") &&
              fn.contains("appmode_profile_id = -1919") &&
              fn.contains("appmode_profile_name = \"\""),
          "remembered + Split selection cleared");
    CHECK(fn.contains("current_group = plan.selectGroupId") &&
              fn.indexOf("current_group = plan.selectGroupId") <
                  fn.indexOf("refresh_groups(); // tabs"),
          "neighbour preset before tab rebuild");
    CHECK(fn.contains("was not deleted"),
          "failed running-profile stop aborts deletion");

    std::printf("mod31-delete-group %d/%d\n", checks - failures, checks);
    return failures ? 1 : 0;
}
