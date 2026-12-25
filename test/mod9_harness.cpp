// Test harness for 2.28-mod9: group-tab right-click menu logic
// (main/TabMenu.hpp) — tab->group resolution, subscription URL
// validation (http/https only), menu enable-state — plus a real
// QTabBar/QMenu offscreen check that tabAt/tabData resolve the
// right-clicked tab and disabled actions stay disabled.
// Build: same command as test/mod5_harness.cpp with this file and
// -o /tmp/mod9_harness. Run in a scratch dir, QT_QPA_PLATFORM=offscreen.
#include <QApplication>
#include <QDebug>
#include <QMenu>
#include <QTabBar>

#include "main/TabMenu.hpp"

static int failures = 0;
static int checks = 0;

#define CHECK(cond, msg)                                                                 \
    do {                                                                                 \
        checks++;                                                                        \
        if (!(cond)) {                                                                   \
            failures++;                                                                  \
            qWarning() << "FAIL:" << msg << "(line" << __LINE__ << ")";                  \
        } else {                                                                         \
            qInfo() << "ok:" << msg;                                                     \
        }                                                                                \
    } while (0)

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    using namespace NekoRay::tabmenu;

    // ---- tab index -> group id resolution ----
    QVector<int> gids = {10, 20, 30};
    CHECK(GidForTabIndex(gids, 0) == 10 && GidForTabIndex(gids, 2) == 30,
          "tab index resolves to that tab's gid");
    CHECK(GidForTabIndex(gids, -1) == -1 && GidForTabIndex(gids, 3) == -1 &&
              GidForTabIndex({}, 0) == -1,
          "out-of-range tab index -> -1 (empty tab-bar area)");

    // ---- URL validation: only http/https with host openable ----
    auto https = CheckSubscriptionUrl("https://panel.example.com/sub/TOKEN123");
    CHECK(https.hasUrl && https.openable && https.host == "panel.example.com" &&
              https.url.toString() == "https://panel.example.com/sub/TOKEN123",
          "https subscription URL openable, exact URL kept, host for log");
    auto http = CheckSubscriptionUrl("  http://example.com:8080/sub  ");
    CHECK(http.openable && http.host == "example.com",
          "http URL with port + surrounding spaces openable");
    CHECK(CheckSubscriptionUrl("HTTPS://EXAMPLE.COM/sub").openable,
          "scheme/host case-insensitive");
    auto empty = CheckSubscriptionUrl("   ");
    CHECK(!empty.hasUrl && !empty.openable, "blank URL = local group");
    auto noScheme = CheckSubscriptionUrl("panel.example.com/sub/TOKEN");
    CHECK(noScheme.hasUrl && !noScheme.openable,
          "URL without scheme refused (not guessed)");
    CHECK(!CheckSubscriptionUrl("file:///C:/secret.txt").openable,
          "file: scheme refused");
    CHECK(!CheckSubscriptionUrl("javascript:alert(1)").openable,
          "javascript: scheme refused");
    CHECK(!CheckSubscriptionUrl("ftp://example.com/sub").openable,
          "ftp: scheme refused");
    CHECK(!CheckSubscriptionUrl("https:///sub").openable,
          "https without host refused");
    CHECK(!CheckSubscriptionUrl("vless://uuid@example.com:443").openable,
          "proxy link stored as URL refused");

    // ---- menu enable-state ----
    auto local = MenuStateForUrl("");
    CHECK(local.showOpen && !local.openEnabled && !local.updateEnabled &&
              local.editEnabled,
          "local group: Open/Update greyed, Edit enabled");
    auto sub = MenuStateForUrl("https://panel.example.com/sub/TOKEN");
    CHECK(sub.openEnabled && sub.updateEnabled && sub.editEnabled,
          "subscription group: all three enabled");
    auto weird = MenuStateForUrl("panel.example.com/sub");
    CHECK(weird.openEnabled && weird.updateEnabled,
          "non-http URL: Open stays enabled so click can explain refusal");

    // ---- real QTabBar: tabAt/tabData pick the clicked tab ----
    QTabBar bar;
    bar.setMovable(true);
    bar.addTab("Local");
    bar.addTab("Khodam");
    bar.addTab("Other");
    bar.setTabData(0, 10);
    bar.setTabData(1, 20);
    bar.setTabData(2, 30);
    bar.resize(600, 40);
    bar.show();
    app.processEvents();
    QVector<int> barGids;
    for (int i = 0; i < bar.count(); i++) barGids += bar.tabData(i).toInt();
    int clicked = bar.tabAt(bar.tabRect(1).center());
    CHECK(clicked == 1 && GidForTabIndex(barGids, clicked) == 20,
          "tabAt(right-clicked tab) resolves its gid, not selected");
    CHECK(bar.currentIndex() == 0,
          "resolving a tab does not switch the selected tab");
    CHECK(bar.tabAt(QPoint(bar.width() - 2, bar.height() / 2)) == -1 ||
              bar.tabRect(2).contains(QPoint(bar.width() - 2, bar.height() / 2)),
          "tabAt outside tabs is -1 or a real tab, never garbage");

    // ---- real QMenu: disabled actions really disabled ----
    QMenu menu;
    menu.setToolTipsVisible(true);
    auto *openAction = menu.addAction("Open subscription link in browser");
    openAction->setEnabled(local.openEnabled);
    openAction->setToolTip("This group has no subscription URL");
    auto *editAction = menu.addAction("Edit group...");
    editAction->setEnabled(local.editEnabled);
    CHECK(!openAction->isEnabled() && editAction->isEnabled() &&
              openAction->toolTip().contains("no subscription"),
          "menu actions carry the computed enable-state + tooltip");

    qInfo() << QString("mod9 harness: %1/%2 checks passed")
                   .arg(checks - failures)
                   .arg(checks);
    return failures == 0 ? 0 : 1;
}
