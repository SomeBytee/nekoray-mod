// Test harness for mod24: Split port allocation robustness +
// mod23 BUG marking.
//
// Bug (real Windows, mod23): Split failed "could not allocate
// local ports" with 6 entries. mod23 required 65 CONSECUTIVE
// free ports from an ephemeral MkPort() base; the Windows
// ephemeral range is fragmented by in-use sockets and
// excluded/reserved ranges (Hyper-V/WSL/Docker), so 50 tries
// all failed. Fix: span = enabled+1+8, deterministic bind-
// tested scan below the ephemeral range, avoid main ports,
// retries, exact failure log. Status bar Split line is always
// visible (UI, not harness-covered).
//
// Build (Linux, Qt5 dev), from the repo root:
//   g++ -std=c++17 -fPIC -I. test/mod24_harness.cpp \
//       $(pkg-config --cflags --libs Qt5Core) -o /tmp/mod24_harness
#include <QCoreApplication>
#include <QSet>

#include "main/AppUpdate.hpp"
#include "main/SplitStats.hpp"

using namespace NekoRay;

static int failures = 0;
static int checks = 0;
#define CHECK(cond, msg)                                                  \
    do {                                                                  \
        checks++;                                                         \
        if (!(cond)) {                                                    \
            failures++;                                                   \
            qWarning() << "FAIL:" << msg << "(line" << __LINE__ << ")";   \
        } else {                                                          \
            qInfo() << "ok:" << msg;                                      \
        }                                                                 \
    } while (0)

int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    QList<AppRoutingEntry> apps;
    for (int i = 0; i < 6; i++) apps << AppRoutingEntry{QStringLiteral("app%1.exe").arg(i), true};
    apps << AppRoutingEntry{QStringLiteral("off.exe"), false};
    CHECK(splitstats::SplitPortSpan(apps) == 15, "span 6 entries = 15 (was 65)");
    CHECK(splitstats::SplitPortSpan({}) == 9, "span 0 entries = 9");

    const int span = 15;
    const QList<int> avoid{25000, 26000, 20171}; // main SOCKS/HTTP/core
    auto find = [&](const QSet<int> &occupied) {
        return splitstats::FindSplitBasePort(
            span, avoid, [&](int port) { return !occupied.contains(port); });
    };

    // Nothing occupied: first aligned block, no avoid inside.
    {
        const int base = find({});
        CHECK(base == 21000, "empty: base 21000");
        CHECK(!splitstats::SplitRangeContainsAvoid(base, span, avoid),
              "empty: avoid not inside");
    }
    // Main ports + first blocks occupied/reserved (Windows
    // excluded ranges): scan moves past them.
    {
        QSet<int> occ;
        for (int p = 21000; p < 24000; p++) occ << p; // reserved block
        occ << 25000 << 26000;
        const int base = find(occ);
        CHECK(base >= 24000 && base + span - 1 < 25000,
              "reserved block skipped, stops before main SOCKS 25000");
    }
    // Fragmented: every aligned block has one occupied port,
    // but an unaligned run exists -> phase 2 finds it.
    {
        QSet<int> occ;
        for (int base = 21000; base < 45000; base += span) occ << base + 7;
        for (int base = 10240; base < 21000; base += span) occ << base + 7;
        for (int p = 45000; p <= 49151; p++) occ << p;
        // Free a 20-port unaligned window inside 21000-45000.
        for (int p = 30010; p < 30030; p++) occ.remove(p);
        const int base = find(occ);
        CHECK(base >= 30003 && base + span <= 30030,
              "fragmented: unaligned run found");
    }
    // Everything scanned occupied -> 0 (caller logs + retries).
    {
        QSet<int> occ;
        for (int p = 10240; p <= 49151; p++) occ << p;
        CHECK(find(occ) == 0, "all occupied: 0");
    }
    // Avoid port inside every early block still yields a range
    // without it (daemon/main collision impossible).
    {
        const int base = splitstats::FindSplitBasePort(
            span, {21007}, [](int) { return true; });
        CHECK(base > 21007 || base + span <= 21007, "avoid excluded from range");
    }
    // mod23 marked BUG in Downgrade picker; neighbours not.
    CHECK(appupdate::IsBugVersion("2.28-mod23"), "mod23 BUG");
    CHECK(appupdate::IsBugVersion("2.28-mod16"), "mod16 BUG");
    CHECK(!appupdate::IsBugVersion("2.28-mod22") &&
              !appupdate::IsBugVersion("2.28-mod24") &&
              !appupdate::IsBugVersion("2.28-mod18"),
          "mod22/24/18 not BUG");

    qInfo() << checks - failures << "/" << checks << "passed";
    return failures == 0 ? 0 : 1;
}
