// Test harness for mod20 "Downgrade version": release-list
// parsing (pagination Link header, drafts skipped, rate-limit
// object), current/perfect/BUG marking, row formatting, and
// asset/checksum selection for a chosen older release.
// Build (Linux, Qt5 dev), from the repo root:
//   g++ -std=c++17 -fPIC -I. test/mod20_harness.cpp \
//       $(pkg-config --cflags --libs Qt5Core) -o /tmp/mod20_harness
#include <QCoreApplication>
#include <cstdio>

#include "main/AppUpdate.hpp"

using namespace NekoRay::appupdate;

static int failures = 0;
static int checks = 0;
#define CHECK(cond, msg)                                              \
    do {                                                              \
        checks++;                                                     \
        if (!(cond)) {                                                \
            failures++;                                               \
            std::printf("FAIL %s:%d %s\n", __FILE__, __LINE__, msg);  \
        }                                                             \
    } while (0)

static QByteArray ReleaseListFixture() {
    return QByteArray(R"JSON([
      {"tag_name":"2.28-mod20","name":"Nekoray 2.28-mod20","body":"notes20",
       "html_url":"https://github.com/SomeBytee/nekoray-mod/releases/tag/2.28-mod20",
       "published_at":"2026-12-26T11:00:00Z","draft":false,"prerelease":false,
       "assets":[
         {"name":"nekoray-2.28-mod20-windows64.zip","size":128104064,
          "browser_download_url":"https://github.com/SomeBytee/nekoray-mod/releases/download/2.28-mod20/nekoray-2.28-mod20-windows64.zip"},
         {"name":"SHA256SUMS.txt","size":200,
          "browser_download_url":"https://github.com/SomeBytee/nekoray-mod/releases/download/2.28-mod20/SHA256SUMS.txt"}]},
      {"tag_name":"2.28-mod19","published_at":"2026-12-26T10:45:00Z",
       "assets":[{"name":"nekoray-2.28-mod19-windows64.zip","size":126575587,
          "browser_download_url":"https://github.com/SomeBytee/nekoray-mod/releases/download/2.28-mod19/nekoray-2.28-mod19-windows64.zip"}]},
      {"tag_name":"2.28-mod18","published_at":"2026-12-26T09:58:00Z",
       "assets":[{"name":"nekoray-2.28-mod18-windows64.zip","size":126579454,
          "browser_download_url":"https://github.com/SomeBytee/nekoray-mod/releases/download/2.28-mod18/nekoray-2.28-mod18-windows64.zip"},
         {"name":"SHA256SUMS.txt","size":200,
          "browser_download_url":"https://github.com/SomeBytee/nekoray-mod/releases/download/2.28-mod18/SHA256SUMS.txt"}]},
      {"tag_name":"2.28-mod17","published_at":"2026-12-26T09:08:00Z","assets":[]},
      {"tag_name":"2.28-mod16","published_at":"2026-12-26T08:03:59Z",
       "assets":[{"name":"nekoray-2.28-mod16-windows64.zip","size":128777274,
          "browser_download_url":"https://github.com/SomeBytee/nekoray-mod/releases/download/2.28-mod16/nekoray-2.28-mod16-windows64.zip"}]},
      {"tag_name":"2.28-mod10","published_at":"2026-12-25T21:00:00Z",
       "assets":[{"name":"nekoray-2.28-mod10-windows64.zip","size":127824317,
          "browser_download_url":"https://github.com/SomeBytee/nekoray-mod/releases/download/2.28-mod10/nekoray-2.28-mod10-windows64.zip"}]},
      {"tag_name":"2.28-mod9","published_at":"2026-12-25T19:32:00Z",
       "assets":[{"name":"nekoray-2.28-mod9-windows64.zip","size":126444013,
          "browser_download_url":"https://github.com/SomeBytee/nekoray-mod/releases/download/2.28-mod9/nekoray-2.28-mod9-windows64.zip"}]},
      {"tag_name":"2.28-mod21-draft","draft":true,"assets":[]},
      {"name":"no tag","assets":[]},
      {"tag_name":"2.28-mod8","prerelease":true,"published_at":"2026-12-25T19:00:00Z",
       "assets":[{"name":"evil.zip","size":999,
          "browser_download_url":"https://evil.example.com/evil.zip"}]}
    ])JSON");
}

int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    const QString current = QStringLiteral("2.28-mod20");

    // URL shape
    CHECK(RepoApiReleasesUrl(1).contains("/releases?per_page=100&page=1"), "releases url p1");
    CHECK(RepoApiReleasesUrl(3).endsWith("page=3"), "releases url p3");
    CHECK(RepoApiReleasesUrl(0).endsWith("page=1"), "releases url clamp");

    // List parsing: order preserved, draft + tagless skipped
    QString err;
    auto list = ParseReleaseListJson(ReleaseListFixture(), &err);
    CHECK(err.isEmpty(), "list no error");
    CHECK(list.size() == 8, "list size 8 (draft/tagless skipped)");
    CHECK(list[0].tag == "2.28-mod20" && list[2].tag == "2.28-mod18", "list order");
    CHECK(list[0].publishedAt.startsWith("2026-12-26"), "published_at parsed");
    CHECK(list[7].prerelease, "prerelease parsed");

    // Marking
    CHECK(IsCurrentVersion("2.28-mod20", current), "current marking");
    CHECK(!IsCurrentVersion("2.28-mod19", current), "not current");
    CHECK(IsPerfectBuild("2.28-mod18"), "perfect mod18");
    CHECK(!IsPerfectBuild("2.28-mod19"), "not perfect mod19");
    for (int n = 10; n <= 16; n++)
        CHECK(IsBugVersion(QStringLiteral("2.28-mod%1").arg(n)), "bug 10-16");
    CHECK(!IsBugVersion("2.28-mod9") && !IsBugVersion("2.28-mod17") &&
              !IsBugVersion("2.28-mod18") && !IsBugVersion("2.28"),
          "not bug outside 10-16");
    CHECK(ModNumberOf("2.28") == -1 && ModNumberOf("v2.28-mod7") == 7, "mod number");

    // Row formatting: tag, markers, date, size / no-ZIP
    auto rowCurrent = FormatReleaseRow(list[0], current);
    CHECK(rowCurrent.contains("2.28-mod20") && rowCurrent.contains("current version") &&
              rowCurrent.contains("2026-12-26") && rowCurrent.contains("MB"),
          "row current");
    auto rowPerfect = FormatReleaseRow(list[2], current);
    CHECK(rowPerfect.contains("PERFECT BUILD") && !rowPerfect.contains("BUG"),
          "row perfect");
    auto rowBug = FormatReleaseRow(list[4], current);
    CHECK(rowBug.contains("BUG") && rowBug.contains("do not download"), "row bug");
    auto rowNoZip = FormatReleaseRow(list[3], current);
    CHECK(rowNoZip.contains("no ZIP asset"), "row no zip");
    // evil-host asset filtered out at parse time
    CHECK(SelectZipAsset(list[7]).name.isEmpty(), "evil asset filtered");
    CHECK(FormatReleaseRow(list[7], current).contains("pre-release"), "row prerelease");

    // Selection for a chosen older release: exact ZIP + sums
    auto asset18 = SelectZipAsset(list[2]);
    CHECK(asset18.name == "nekoray-2.28-mod18-windows64.zip" && asset18.size == 126579454,
          "select mod18 zip");
    CHECK(SelectChecksumAsset(list[2]).name == "SHA256SUMS.txt", "select mod18 sums");
    CHECK(SelectChecksumAsset(list[1]).name.isEmpty(), "mod19 fixture no sums");
    CHECK(CompareVersions("2.28-mod18", current) < 0, "downgrade direction");
    CHECK(CompareVersions("2.28-mod21", current) > 0, "newer direction");

    // Pagination Link header
    const QString link =
        "<https://api.github.com/repos/SomeBytee/nekoray-mod/releases?per_page=100&page=2>; rel=\"next\", "
        "<https://api.github.com/repos/SomeBytee/nekoray-mod/releases?per_page=100&page=4>; rel=\"last\"";
    CHECK(NextPageUrl(link).endsWith("page=2"), "next page url");
    CHECK(NextPageUrl("<https://api.github.com/x?page=1>; rel=\"prev\"").isEmpty(),
          "no next page");
    CHECK(NextPageUrl("<https://evil.example.com/x>; rel=\"next\"").isEmpty(),
          "evil next rejected");
    CHECK(NextPageUrl("").isEmpty(), "empty link header");

    // Errors: rate-limit object, garbage, empty array
    QString err2;
    auto none = ParseReleaseListJson(
        QByteArray(R"({"message":"API rate limit exceeded for 1.2.3.4"})"), &err2);
    CHECK(none.isEmpty() && err2.contains("rate limit"), "rate limit error");
    QString err3;
    CHECK(ParseReleaseListJson(QByteArray("not json"), &err3).isEmpty() &&
              !err3.isEmpty(),
          "garbage error");
    QString err4;
    CHECK(ParseReleaseListJson(QByteArray("[]"), &err4).isEmpty() && err4.isEmpty(),
          "empty array ok");

    // Single-release parse still works (Update app path)
    auto single = ParseReleaseJson(
        QByteArray(R"({"tag_name":"2.28-mod20","published_at":"2026-12-26T11:00:00Z","assets":[]})"));
    CHECK(single.ok && single.tag == "2.28-mod20", "single parse");

    std::printf("mod20 harness: %d/%d checks passed\n", checks - failures, checks);
    return failures == 0 ? 0 : 1;
}
