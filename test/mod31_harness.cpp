// mod31 harness: update channel (stable vs pre-release) +
// downloaded-ZIP cleanup. Pure logic in main/AppUpdate.hpp.
//   g++ -std=c++17 -fPIC -I. test/mod31_harness.cpp $(pkg-config --cflags --libs Qt5Widgets Qt5Network) -o /tmp/mod31_harness
#include <QApplication>
#include <QDir>
#include <QFile>
#include <QSettings>
#include <QTemporaryDir>
#include <cstdio>
#include "main/AppUpdate.hpp"
using namespace NekoRay::appupdate;
static int failures = 0, checks = 0;
#define CHECK(c, m) do { checks++; if (!(c)) { failures++; std::printf("FAIL %d %s\n", __LINE__, m); } } while (0)

static ReleaseInfo Rel(const QString &tag, bool prerelease = false, bool draft = false) {
    ReleaseInfo r; r.tag = tag; r.prerelease = prerelease; r.draft = draft; r.ok = true; return r;
}
static bool Touch(const QString &path) {
    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile f(path); return f.open(QIODevice::WriteOnly) && f.write("x") == 1;
}

int main(int argc, char **argv) {
    QApplication app(argc, argv);

    // ---- channel parse / name / default ----
    CHECK(ParseUpdateChannel("stable") == UpdateChannel::Stable, "parse stable");
    CHECK(ParseUpdateChannel("prerelease") == UpdateChannel::Prerelease, "parse prerelease");
    CHECK(ParseUpdateChannel(" Pre-Release ") == UpdateChannel::Prerelease, "parse pre-release");
    CHECK(ParseUpdateChannel("") == UpdateChannel::Stable, "default stable");
    CHECK(ParseUpdateChannel("junk") == UpdateChannel::Stable, "junk defaults stable");
    CHECK(UpdateChannelName(UpdateChannel::Stable) == "stable", "name stable");
    CHECK(UpdateChannelName(UpdateChannel::Prerelease) == "prerelease", "name prerelease");

    // ---- persist in update.ini alongside the mod30 route ----
    QTemporaryDir tmp;
    CHECK(tmp.isValid(), "temp dir");
    const QString ini = tmp.path() + "/config/update.ini";
    QDir().mkpath(tmp.path() + "/config");
    CHECK(LoadUpdateChannel(ini) == UpdateChannel::Stable, "missing ini defaults stable");
    { QSettings s(ini, QSettings::IniFormat); s.setValue("route", "direct"); s.sync(); }
    SaveUpdateChannel(ini, UpdateChannel::Prerelease);
    CHECK(LoadUpdateChannel(ini) == UpdateChannel::Prerelease, "channel persisted");
    { QSettings s(ini, QSettings::IniFormat);
      CHECK(s.value("route").toString() == "direct", "route kept alongside channel");
      CHECK(s.value("channel").toString() == "prerelease", "channel key in ini"); }
    SaveUpdateChannel(ini, UpdateChannel::Stable);
    CHECK(LoadUpdateChannel(ini) == UpdateChannel::Stable, "channel back to stable");

    // ---- endpoint selection ----
    CHECK(UpdateChannelUrl(UpdateChannel::Stable) ==
              "https://api.github.com/repos/SomeBytee/nekoray-mod/releases/latest",
          "stable endpoint releases/latest");
    CHECK(UpdateChannelUrl(UpdateChannel::Prerelease) == RepoApiReleasesUrl(1) &&
              UpdateChannelUrl(UpdateChannel::Prerelease).contains("/releases?per_page=100"),
          "prerelease endpoint releases list");

    // ---- newest-prerelease pick + glow/manual gate ----
    // GitHub order is newest-first, but pick must be by version,
    // not position: list deliberately shuffled, draft mod33 and
    // BUG mod28 present.
    QVector<ReleaseInfo> list = {Rel("2.28-mod29"), Rel("2.28-mod33", true, true),
                                 Rel("2.28-mod32", true), Rel("2.28-mod30"),
                                 Rel("2.28-mod28", true)};
    auto pre = PickReleaseForChannel(list, UpdateChannel::Prerelease);
    CHECK(pre.ok && pre.tag == "2.28-mod32" && pre.prerelease,
          "prerelease picks highest non-draft mod32");
    auto stable = PickReleaseForChannel(list, UpdateChannel::Stable);
    CHECK(stable.ok && stable.tag == "2.28-mod30" && !stable.prerelease,
          "stable picks newest full release mod30");
    // The headline case: on mod30, prerelease channel offers
    // mod32, stable does not; glow uses this same gate.
    CHECK(IsUpdateAvailableForChannel(pre, UpdateChannel::Prerelease, "2.28-mod30"),
          "prerelease offers mod32 over mod30");
    CHECK(!IsUpdateAvailableForChannel(stable, UpdateChannel::Stable, "2.28-mod30"),
          "stable does not offer over mod30");
    CHECK(!IsUpdateAvailableForChannel(pre, UpdateChannel::Stable, "2.28-mod30"),
          "stable gate refuses a pre-release outright");
    CHECK(IsUpdateAvailableForChannel(stable, UpdateChannel::Stable, "2.28-mod29"),
          "stable offers mod30 over mod29");
    CHECK(!IsUpdateAvailableForChannel(pre, UpdateChannel::Prerelease, "2.28-mod32"),
          "no offer when already on newest prerelease");
    CHECK(!IsUpdateAvailableForChannel(stable, UpdateChannel::Stable, "2.28-mod32"),
          "stable never offers downgrade to mod30 from mod32");
    // Newer stable beats older pre-release on prerelease channel.
    QVector<ReleaseInfo> list2 = {Rel("2.28-mod32", true), Rel("2.28-mod33")};
    CHECK(PickReleaseForChannel(list2, UpdateChannel::Prerelease).tag == "2.28-mod33",
          "prerelease channel still gets newer stable");
    // Known BUG versions are offered on neither channel.
    QVector<ReleaseInfo> bugOnly = {Rel("2.28-mod28", true), Rel("2.28-mod25")};
    CHECK(PickReleaseForChannel(bugOnly, UpdateChannel::Prerelease).tag == "2.28-mod25",
          "BUG mod28 skipped on prerelease channel");
    CHECK(!PickReleaseForChannel({Rel("2.28-mod23", true)},
                                 UpdateChannel::Prerelease).ok,
          "only-BUG list picks nothing");
    CHECK(!PickReleaseForChannel({}, UpdateChannel::Prerelease).ok, "empty list picks nothing");

    // ---- channel response parsing (what manual + glow fetch) ----
    const QByteArray listJson =
        "[{\"tag_name\":\"2.28-mod32\",\"prerelease\":true,\"draft\":false,\"assets\":[]},"
        "{\"tag_name\":\"2.28-mod30\",\"prerelease\":false,\"draft\":false,\"assets\":[]}]";
    auto fromList = ParseChannelResponse(listJson, UpdateChannel::Prerelease);
    CHECK(fromList.ok && fromList.tag == "2.28-mod32", "list response picks mod32");
    const QByteArray latestJson =
        "{\"tag_name\":\"2.28-mod30\",\"prerelease\":false,\"draft\":false,\"assets\":[]}";
    auto fromLatest = ParseChannelResponse(latestJson, UpdateChannel::Stable);
    CHECK(fromLatest.ok && fromLatest.tag == "2.28-mod30", "latest response mod30");
    // Defensive: if releases/latest ever returned a pre-release,
    // the stable gate still refuses it.
    const QByteArray latestPreJson =
        "{\"tag_name\":\"2.28-mod32\",\"prerelease\":true,\"draft\":false,\"assets\":[]}";
    auto fromLatestPre = ParseChannelResponse(latestPreJson, UpdateChannel::Stable);
    CHECK(fromLatestPre.ok &&
              !IsUpdateAvailableForChannel(fromLatestPre, UpdateChannel::Stable,
                                           "2.28-mod30"),
          "stable refuses prerelease from latest endpoint");
    auto rateLimited = ParseChannelResponse(
        "{\"message\":\"API rate limit exceeded\"}", UpdateChannel::Prerelease);
    CHECK(!rateLimited.ok && rateLimited.error.contains("rate limit"),
          "rate-limit list response errors");
    CHECK(CompareVersions("2.28-mod31", "2.28-mod30") > 0 &&
              CompareVersions("2.28-mod9", "2.28-mod10") < 0,
          "numeric mod compare");

    // ---- ZIP name pattern (sweep provenance) ----
    CHECK(IsAppDownloadedZipName("nekoray-2.28-mod31-windows64.zip"), "zip name ok");
    CHECK(IsAppDownloadedZipName("nekoray-2.28-mod31-windows64.zip.part"), "part name ok");
    CHECK(IsAppDownloadedZipName("NEKORAY-2.28-MOD31-WINDOWS64.ZIP"), "zip name case");
    CHECK(!IsAppDownloadedZipName("nekoray-2.28-mod31-source.zip"), "source zip rejected");
    CHECK(!IsAppDownloadedZipName("my-nekoray-2.28-mod31-windows64.zip"), "prefixed rejected");
    CHECK(!IsAppDownloadedZipName("nekoray-2.28-mod31-windows64.zip.bak"), "bak rejected");
    CHECK(!IsAppDownloadedZipName("config.zip"), "user zip rejected");

    // ---- delete decision: downloaded vs user-chosen ----
    const QString appDir = tmp.path() + "/nekoray";
    const QString stagingZip = appDir + "/.update/nekoray-2.28-mod31-windows64.zip";
    CHECK(ShouldDeleteDownloadedZip(stagingZip, appDir, true),
          "app-downloaded staging zip deletable");
    CHECK(ShouldDeleteDownloadedZip(appDir + "/.update/bundle.zip", appDir, true),
          "app-downloaded fallback-name zip deletable");
    CHECK(!ShouldDeleteDownloadedZip(stagingZip, appDir, false),
          "user-chosen zip in .update NOT deleted");
    CHECK(!ShouldDeleteDownloadedZip(tmp.path() + "/Downloads/nekoray-2.28-mod31-windows64.zip",
                                     appDir, false),
          "user zip in Downloads NOT deleted");
    CHECK(!ShouldDeleteDownloadedZip(appDir + "/nekoray-2.28-mod31-windows64.zip",
                                     appDir, true),
          "program-folder-root zip NOT deleted (may be user's)");
    CHECK(!ShouldDeleteDownloadedZip(appDir + "/.update/notes.txt", appDir, true),
          "non-zip staging file not deleted by zip decision");
    CHECK(IsAppStagingZipPath(stagingZip, appDir), "staging path recognised");
    CHECK(!IsAppStagingZipPath(appDir + "/nekoray-2.28-mod31-windows64.zip", appDir),
          "root path is not staging");

    // ---- sweep old leftovers: .update pattern only ----
    CHECK(Touch(appDir + "/.update/nekoray-2.28-mod29-windows64.zip"), "seed old zip");
    CHECK(Touch(appDir + "/.update/nekoray-2.28-mod30-windows64.zip.part"), "seed part");
    CHECK(Touch(appDir + "/.update/keep.txt"), "seed keep txt");
    CHECK(Touch(appDir + "/.update/nekoray-2.28-mod30-source.zip"), "seed source zip");
    CHECK(Touch(appDir + "/nekoray-2.28-mod30-windows64.zip"), "seed root zip");
    CHECK(Touch(appDir + "/config/nekoray-2.28-mod30-windows64.zip"), "seed config zip");
    auto removed = CleanupOldDownloadedZips(appDir);
    CHECK(removed.size() == 2, "sweep removes old zip + part only");
    CHECK(!QFile::exists(appDir + "/.update/nekoray-2.28-mod29-windows64.zip"), "old zip gone");
    CHECK(!QFile::exists(appDir + "/.update/nekoray-2.28-mod30-windows64.zip.part"), "part gone");
    CHECK(QFile::exists(appDir + "/.update/keep.txt"), "keep.txt kept");
    CHECK(QFile::exists(appDir + "/.update/nekoray-2.28-mod30-source.zip"), "source kept");
    CHECK(QFile::exists(appDir + "/nekoray-2.28-mod30-windows64.zip"), "root zip kept");
    CHECK(QFile::exists(appDir + "/config/nekoray-2.28-mod30-windows64.zip"), "config kept");
    CHECK(CleanupOldDownloadedZips(appDir).isEmpty(), "second sweep no-op");
    // preservePath is honoured.
    CHECK(Touch(appDir + "/.update/nekoray-2.28-mod31-windows64.zip"), "seed preserve");
    CHECK(CleanupOldDownloadedZips(appDir, stagingZip).isEmpty() &&
              QFile::exists(stagingZip),
          "preservePath kept");

    // ---- apply bat: delete only after successful install ----
    const QString winApp = "C:/Users/x/nekoray";
    const QString winZip = winApp + "/.update/nekoray-2.28-mod31-windows64.zip";
    auto bat = BuildUpdaterBat(winApp, winApp + "/.update/staging/nekoray",
                               winApp + "/.update/update.log", winZip);
    CHECK(bat.contains("if %RC% LSS 8 if exist") &&
              bat.contains("nekoray-2.28-mod31-windows64.zip") &&
              bat.contains("del /F /Q"),
          "bat deletes downloaded zip on success only");
    CHECK(bat.contains(".update\\nekoray-*-windows64.zip") &&
              bat.contains(".update\\nekoray-*-windows64.zip.part"),
          "bat sweeps old staging zips/parts on success");
    CHECK(bat.contains("rmdir /S /Q") && bat.contains(".update\\staging"),
          "bat cleans staging on success");
    CHECK(bat.indexOf("del /F /Q") < bat.indexOf("start \"\""),
          "zip deleted before relaunch");
    CHECK(!bat.contains("/PURGE") && !bat.contains("/MIR"), "bat still never purges");
    // Install-from-ZIP: no downloaded zip -> no ZIP deletion at all.
    auto batUser = BuildUpdaterBat(winApp, winApp + "/.update/staging/nekoray",
                                   winApp + "/.update/update.log");
    CHECK(!batUser.contains("del /F /Q"), "user-zip bat deletes no zip");
    CHECK(!batUser.contains("windows64.zip"), "user-zip bat never names a zip");
    CHECK(batUser.contains("rmdir /S /Q"), "user-zip bat still cleans staging copy");

    std::printf("mod31 %d/%d\n", checks - failures, checks);
    return failures ? 1 : 0;
}
