// mod27 harness: background update availability + glow palette.
//   g++ -std=c++17 -fPIC -I. test/mod27_harness.cpp \
//       $(pkg-config --cflags --libs Qt5Core) -o /tmp/mod27_harness
#include <QCoreApplication>
#include <cstdio>
#include "main/AppUpdate.hpp"
using namespace NekoRay::appupdate;
static int failures = 0, checks = 0;
#define CHECK(c, m) do { checks++; if (!(c)) { failures++; \
    std::printf("FAIL %d %s\n", __LINE__, m); } } while (0)
int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    // availability: numeric mod compare
    CHECK(IsUpdateAvailable("2.28-mod27", "2.28-mod26"), "newer mod");
    CHECK(IsUpdateAvailable("2.28-mod100", "2.28-mod99"), "mod100>99 numeric");
    CHECK(!IsUpdateAvailable("2.28-mod27", "2.28-mod27"), "same no glow");
    CHECK(!IsUpdateAvailable("2.28-mod26", "2.28-mod27"), "older no glow");
    CHECK(!IsUpdateAvailable("", "2.28-mod27"), "empty tag no glow");
    CHECK(!IsUpdateAvailable("  ", "2.28-mod27"), "blank tag no glow");
    CHECK(IsUpdateAvailable("v2.28-mod28", "2.28-mod27"), "v prefix");
    CHECK(!IsUpdateAvailable("2.28", "2.28-mod27"), "plain older");
    // timing: startup delay + 6h, fade gentle
    CHECK(UpdateCheckStartupDelayMs >= 1000 && UpdateCheckStartupDelayMs <= 60000, "startup delay sane");
    CHECK(UpdateCheckIntervalMs == 6 * 60 * 60 * 1000, "6h interval");
    CHECK(UpdateGlowFadeMs >= 2000 && UpdateGlowFadeMs <= 3500, "fade 2-3.5s no flash");
    // palette curated soft: 6 colours, no neon (max channel < 255
    // or min channel > 30), all distinct
    auto pal = UpdateGlowPalette();
    CHECK(pal.size() == 6, "palette 6");
    for (auto c : pal) {
        CHECK(c.r >= 0 && c.r <= 255 && c.g >= 0 && c.g <= 255 && c.b >= 0 && c.b <= 255, "rgb range");
        int mx = qMax(c.r, qMax(c.g, c.b)), mn = qMin(c.r, qMin(c.g, c.b));
        CHECK(mx < 255 && mn > 30, "soft not neon");
    }
    // blend endpoints + midpoint between
    auto a = pal[0], b = pal[1];
    auto e0 = BlendGlow(a, b, 0), e1 = BlendGlow(a, b, 1);
    CHECK(e0.r == a.r && e0.g == a.g && e0.b == a.b, "blend t0");
    CHECK(e1.r == b.r && e1.g == b.g && e1.b == b.b, "blend t1");
    auto mid = BlendGlow(a, b, 0.5);
    CHECK(mid.r == (a.r + b.r) / 2 || mid.r == (a.r + b.r + 1) / 2, "blend mid");
    CHECK(BlendGlow(a, b, -1).r == a.r && BlendGlow(a, b, 2).r == b.r, "blend clamp");
    // colour-at: order respected, wraps, empty order safe
    QVector<int> order = {2, 0, 5, 1, 4, 3};
    auto c0 = UpdateGlowColorAt(0, order);
    CHECK(c0.r == pal[2].r && c0.g == pal[2].g, "starts at order[0]");
    auto cWrap = UpdateGlowColorAt(qint64(UpdateGlowFadeMs) * 6, order);
    CHECK(cWrap.r == pal[2].r, "wraps after full cycle");
    auto cEmpty = UpdateGlowColorAt(12345, {});
    CHECK(cEmpty.r == 45 && cEmpty.g == 212, "empty order fallback");
    // continuity: 50ms steps never jump hard (no flashing)
    int maxJump = 0; auto prev = UpdateGlowColorAt(0, order);
    for (qint64 t = 50; t < UpdateGlowFadeMs * 6; t += 50) {
        auto c = UpdateGlowColorAt(t, order);
        maxJump = qMax(maxJump, qAbs(c.r - prev.r) + qAbs(c.g - prev.g) + qAbs(c.b - prev.b));
        prev = c;
    }
    CHECK(maxJump <= 30, "smooth 50ms steps");
    // css
    CHECK(GlowCss({45, 212, 191}, 0.5) == "rgba(45,212,191,0.500)", "css format");
    CHECK(GlowCss({0, 0, 0}, 2).endsWith(",1.000)"), "css alpha clamp");
    std::printf("mod27 harness: %d/%d passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
