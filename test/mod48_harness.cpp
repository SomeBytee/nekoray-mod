// mod48: update-cache management helpers (list/total/remove
// one/clear all, known release ZIP names + .sha256 sidecars
// only) tested against a temp dir, plus Downgrade picker
// wiring source checks.
// g++ -std=c++17 -fPIC -I. test/mod48_harness.cpp
//     $(pkg-config --cflags --libs Qt5Core Qt5Network) -o /tmp/mod48
// Run: /tmp/mod48 [repo-root]
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QTemporaryDir>

#include "main/AppUpdate.hpp"

using namespace NekoRay::appupdate;

static int failures = 0, checks = 0;
#define CHECK(c, m)                                                        \
    do {                                                                   \
        checks++;                                                          \
        if (!(c)) {                                                        \
            failures++;                                                    \
            std::printf("FAIL %d %s\n", __LINE__, m);                      \
        }                                                                  \
    } while (0)

static bool WriteFile(const QString &path, int size) {
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) return false;
    return f.write(QByteArray(size, 'x')) == size;
}
static std::string Read(const std::string &p) {
    std::ifstream in(p);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}
static bool Has(const std::string &s, const char *n) {
    return s.find(n) != std::string::npos;
}

int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    const std::string root = argc > 1 ? argv[1] : ".";

    // ---- known-name gate: exact release ZIP / sidecar only ----
    CHECK(IsKnownCacheZipName("nekoray-2.28-mod42-windows64.zip"), "zip name");
    CHECK(IsKnownCacheZipName("nekoray-2.28-windows64.zip"), "plain zip name");
    CHECK(IsKnownCacheSidecarName("nekoray-2.28-mod42-windows64.zip.sha256"),
          "sidecar name");
    CHECK(!IsKnownCacheZipName("nekoray-2.28-mod42-windows64.zip.part"),
          "part rejected");
    CHECK(!IsKnownCacheZipName("other.zip"), "other zip rejected");
    CHECK(!IsKnownCacheZipName("../nekoray-2.28-mod42-windows64.zip"),
          "traversal rejected");
    CHECK(!IsKnownCacheZipName("sub/nekoray-2.28-mod42-windows64.zip"),
          "subdir path rejected");
    CHECK(!IsKnownCacheFileName("SHA256SUMS.txt"), "sums rejected");
    CHECK(!IsKnownCacheFileName("keep.txt"), "keep rejected");
    CHECK(!IsKnownCacheFileName(""), "empty rejected");

    // ---- size formatting ----
    CHECK(FormatUpdateCacheSize(0) == "0 B", "fmt 0");
    CHECK(FormatUpdateCacheSize(512) == "512 B", "fmt B");
    CHECK(FormatUpdateCacheSize(1536) == "1.5 KB", "fmt KB");
    CHECK(FormatUpdateCacheSize(1048576) == "1.0 MB", "fmt MB");
    CHECK(FormatUpdateCacheSize(qint64(120) * 1048576) == "120.0 MB", "fmt MB2");
    CHECK(FormatUpdateCacheSize(qint64(1610612736)) == "1.5 GB", "fmt GB");

    QTemporaryDir tmp;
    CHECK(tmp.isValid(), "temp dir");
    const QString appDir = tmp.path() + "/app";
    const QString cache = UpdateCacheDir(appDir);
    CHECK(cache.endsWith("/config/update-cache"), "cache dir path");
    QDir().mkpath(cache + "/sub");
    const QString zip9 = "nekoray-2.28-mod9-windows64.zip";
    const QString zip42 = "nekoray-2.28-mod42-windows64.zip";
    const QString dirZip11 = "nekoray-2.28-mod11-windows64.zip";
    QDir().mkpath(cache + "/" + dirZip11); // directory wearing a cache name
    CHECK(WriteFile(cache + "/" + zip42, 1000), "write zip42");
    CHECK(WriteFile(cache + "/" + zip42 + ".sha256", 65), "write side42");
    CHECK(WriteFile(cache + "/" + zip9, 500), "write zip9");
    CHECK(WriteFile(cache + "/" + zip9 + ".sha256", 10), "write side9");
    CHECK(WriteFile(cache + "/nekoray-2.28-mod10-windows64.zip.sha256", 65),
          "write orphan sidecar");
    CHECK(WriteFile(cache + "/" + dirZip11 + ".sha256", 7), "write side11");
    CHECK(WriteFile(cache + "/" + dirZip11 + "/inner.txt", 3), "write inner");
    // never-touch neighbours
    CHECK(WriteFile(cache + "/keep.txt", 111), "write keep");
    CHECK(WriteFile(cache + "/other.zip", 222), "write other");
    CHECK(WriteFile(cache + "/nekoray-2.28-mod13-windows64.zip.part", 333),
          "write part");
    CHECK(WriteFile(cache + "/SHA256SUMS.txt", 44), "write sums");
    CHECK(WriteFile(cache + "/sub/nekoray-2.28-mod14-windows64.zip", 555),
          "write sub zip");
    const QString outside = tmp.path() + "/outside.bin";
    CHECK(WriteFile(outside, 999), "write outside");
    const QString linkName = "nekoray-2.28-mod12-windows64.zip";
    const bool linked = QFile::link(outside, cache + "/" + linkName);
    if (linked)
        CHECK(QFileInfo(cache + "/" + linkName).isSymLink(), "symlink made");

    // ---- list + total: known files only, oldest version first ----
    const auto entries = ListUpdateCacheEntries(appDir);
    CHECK(entries.size() == 4, "entry count (9,10 orphan,11 sidecar,42)");
    if (entries.size() == 4) {
        CHECK(entries[0].name == zip9 && entries[0].hasZip &&
                  entries[0].zipSize == 500 && entries[0].sidecarSize == 10 &&
                  entries[0].totalSize() == 510,
              "entry mod9");
        CHECK(!entries[1].hasZip && entries[1].totalSize() == 65,
              "entry mod10 orphan sidecar");
        CHECK(!entries[2].hasZip && entries[2].totalSize() == 7,
              "entry mod11 sidecar only (zip is a directory)");
        CHECK(entries[3].name == zip42 && entries[3].hasZip &&
                  entries[3].totalSize() == 1065,
              "entry mod42");
        CHECK(entries[3].path == cache + "/" + zip42, "entry path");
    }
    CHECK(UpdateCacheTotalSize(appDir) == 1647, "total size");

    // ---- remove-one refusals delete nothing ----
    for (const char *bad : {"../nekoray-2.28-mod42-windows64.zip", "keep.txt",
                            "nekoray-2.28-mod13-windows64.zip.part", "",
                            "sub/nekoray-2.28-mod14-windows64.zip"}) {
        const auto r = RemoveCachedZip(appDir, bad);
        CHECK(!r.ok() && r.removedNames.isEmpty(), "bad name refused");
    }
    CHECK(QFile::exists(cache + "/" + zip42), "zip42 survived refusals");
    CHECK(QFile::exists(cache + "/keep.txt"), "keep survived refusals");

    // directory wearing the ZIP name: refused, sidecar kept
    {
        const auto r = RemoveCachedZip(appDir, dirZip11);
        CHECK(!r.ok() && r.failedNames.contains(dirZip11), "dir zip refused");
        CHECK(QFileInfo(cache + "/" + dirZip11).isDir(), "dir zip kept");
        CHECK(QFile::exists(cache + "/" + dirZip11 + "/inner.txt"),
              "dir contents kept");
        CHECK(QFile::exists(cache + "/" + dirZip11 + ".sha256"),
              "sidecar kept when zip removal fails");
    }

    // ---- remove one cached version: ZIP + sidecar ----
    {
        const auto r = RemoveCachedZip(appDir, zip9);
        CHECK(r.ok() && r.removedNames.size() == 2 && r.removedBytes == 510,
              "remove mod9 result");
        CHECK(!QFile::exists(cache + "/" + zip9), "zip9 gone");
        CHECK(!QFile::exists(cache + "/" + zip9 + ".sha256"), "side9 gone");
        CHECK(UpdateCacheTotalSize(appDir) == 1137, "total after remove one");
        CHECK(ListUpdateCacheEntries(appDir).size() == 3, "list after remove");
    }
    // idempotent: already gone / never cached is a no-op success
    {
        const auto r = RemoveCachedZip(appDir, zip9);
        CHECK(r.ok() && r.removedNames.isEmpty(), "remove again no-op");
        const auto r2 = RemoveCachedZip(appDir, "nekoray-2.28-mod99-windows64.zip");
        CHECK(r2.ok() && r2.removedNames.isEmpty(), "remove uncached no-op");
    }

    // ---- clear all: known ZIPs+sidecars only ----
    {
        const auto r = ClearUpdateCache(appDir);
        CHECK(r.removedNames.size() == 4 && r.removedBytes == 1137,
              "clear removed zip42+side42+orphan+side11");
        if (linked)
            CHECK(r.failedNames.contains(linkName), "symlink reported failed");
        else
            CHECK(r.ok(), "clear ok");
        CHECK(!QFile::exists(cache + "/" + zip42), "zip42 cleared");
        CHECK(!QFile::exists(cache + "/" + zip42 + ".sha256"), "side42 cleared");
        CHECK(!QFile::exists(cache + "/nekoray-2.28-mod10-windows64.zip.sha256"),
              "orphan sidecar cleared");
        // everything else untouched
        CHECK(QFile::exists(cache + "/keep.txt"), "keep kept");
        CHECK(QFile::exists(cache + "/other.zip"), "other kept");
        CHECK(QFile::exists(cache + "/nekoray-2.28-mod13-windows64.zip.part"),
              "part kept");
        CHECK(QFile::exists(cache + "/SHA256SUMS.txt"), "sums kept");
        CHECK(QFile::exists(cache + "/sub/nekoray-2.28-mod14-windows64.zip"),
              "sub zip kept");
        CHECK(QFile::exists(cache + "/" + dirZip11 + "/inner.txt"),
              "dir zip contents kept");
        CHECK(QFile::exists(outside), "symlink target kept");
        if (linked)
            CHECK(QFileInfo(cache + "/" + linkName).isSymLink(), "symlink kept");
        CHECK(ListUpdateCacheEntries(appDir).isEmpty(), "list empty after clear");
        CHECK(UpdateCacheTotalSize(appDir) == 0, "total 0 after clear");
        const auto r2 = ClearUpdateCache(appDir);
        CHECK(r2.removedNames.isEmpty(), "clear again removes nothing");
    }

    // ---- missing cache dir: empty / no-op ----
    const QString appDir2 = tmp.path() + "/nope";
    CHECK(ListUpdateCacheEntries(appDir2).isEmpty(), "missing dir list empty");
    CHECK(UpdateCacheTotalSize(appDir2) == 0, "missing dir total 0");
    CHECK(ClearUpdateCache(appDir2).ok(), "missing dir clear ok");
    CHECK(RemoveCachedZip(appDir2, zip42).ok(), "missing dir remove ok");

    // ---- round-trip with the mod41 store path ----
    const QString appDir3 = tmp.path() + "/app3";
    const QString srcZip = tmp.path() + "/nekoray-2.28-mod47-windows64.zip";
    CHECK(WriteFile(srcZip, 2048), "write src zip");
    CHECK(!StoreZipInCache(appDir3, srcZip, QString(64, 'a')).isEmpty(),
          "store in cache");
    CHECK(IsZipCached(appDir3, "nekoray-2.28-mod47-windows64.zip", 2048),
          "stored zip cached");
    CHECK(UpdateCacheTotalSize(appDir3) == 2048 + 65, "stored total");
    {
        const auto r =
            RemoveCachedZip(appDir3, "nekoray-2.28-mod47-windows64.zip");
        CHECK(r.ok() && r.removedNames.size() == 2, "remove stored");
        CHECK(QFile::exists(srcZip), "source zip untouched");
        CHECK(UpdateCacheTotalSize(appDir3) == 0, "stored total cleared");
    }

    // ---- Downgrade picker wiring (source checks) ----
    const std::string ui = Read(root + "/ui/app_update.cpp");
    const std::string hdr = Read(root + "/main/AppUpdate.hpp");
    CHECK(!ui.empty() && !hdr.empty(), "sources readable");
    for (const char *n : {"Delete cached version", "Clear cache",
                          "Update cache: %1", "Update cache: empty",
                          "btnDeleteCached->setEnabled(selCached)",
                          "btnClearCache->setEnabled(!entries.isEmpty())",
                          "ListUpdateCacheEntries(appDir)",
                          "RemoveCachedZip(appDir, asset.name)",
                          "ClearUpdateCache(appDir)",
                          "FormatUpdateCacheSize(totalBytes)",
                          "refreshCacheUi(); // markers"})
        CHECK(Has(ui, n), n);
    for (const char *n : {"IsKnownCacheZipName", "IsKnownCacheSidecarName",
                          "ListUpdateCacheEntries", "UpdateCacheTotalSize",
                          "FormatUpdateCacheSize", "RemoveCachedZip",
                          "ClearUpdateCache", "config/update-cache"})
        CHECK(Has(hdr, n), n);

    std::printf("mod48 harness: %d/%d passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
