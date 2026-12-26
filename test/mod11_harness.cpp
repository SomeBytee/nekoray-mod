// Test harness for 2.28-mod11:
//  - Group.manually_column_width defaults ON for new groups;
//    stored value wins on load; pre-field JSON (no key) loads ON.
//  - App Mode missing-files list (all missing named).
//  - Update bundle completeness gate list.
// Build: tests/build-harness.sh mod11.
#include <QApplication>
#include <QDebug>
#include <QDir>
#include <QFile>
#include <QTemporaryDir>

#include "db/Group.hpp"
#include "main/AppMode.hpp"
#include "main/AppUpdate.hpp"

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

static void Touch(const QString &path) {
    QFile f(path);
    f.open(QIODevice::WriteOnly);
    f.write("x");
    f.close();
}

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);

    // 1) New group default ON (Add Group dialog checkbox reads this).
    {
        NekoRay::Group g;
        CHECK(g.manually_column_width == true, "new group manually_column_width default ON");
    }
    // 2) Stored false wins on load (existing groups unchanged).
    {
        NekoRay::Group g;
        g.FromJsonBytes(R"({"id":3,"name":"old","manually_column_width":false,"column_width":[10,20]})");
        CHECK(g.manually_column_width == false, "stored false preserved on load");
        CHECK(g.column_width == QList<int>({10, 20}), "stored column widths preserved");
    }
    // 3) Stored true + widths roundtrip.
    {
        NekoRay::Group g;
        g.manually_column_width = true;
        g.column_width = {111, 222, 333, 44, 55};
        auto bytes = g.ToJsonBytes();
        NekoRay::Group g2;
        g2.FromJsonBytes(bytes);
        CHECK(g2.manually_column_width && g2.column_width == g.column_width,
              "true + widths survive save/load roundtrip");
    }
    // 4) Pre-field JSON (no key): loads ON (documented behavior).
    {
        NekoRay::Group g;
        g.FromJsonBytes(R"({"id":1,"name":"legacy"})");
        CHECK(g.manually_column_width == true, "legacy group without key loads ON");
    }
    // 5) Unchecking in dialog persists (false written + reloaded).
    {
        NekoRay::Group g;
        g.manually_column_width = false;
        NekoRay::Group g2;
        g2.FromJsonBytes(g.ToJsonBytes());
        CHECK(g2.manually_column_width == false, "explicit uncheck persists");
    }

    // 6) App Mode missing files: empty dir lists all three.
    {
        QTemporaryDir dir;
        auto missing = NekoRay::appmode::MissingAppModeFiles(dir.path());
        CHECK(missing == QStringList({"appcore.exe", "WinDivert.dll", "WinDivert64.sys"}),
              "appmode empty dir lists all 3 missing");
        Touch(dir.path() + "/appcore.exe");
        missing = NekoRay::appmode::MissingAppModeFiles(dir.path());
        CHECK(missing == QStringList({"WinDivert.dll", "WinDivert64.sys"}),
              "appmode partial dir lists remaining 2");
        Touch(dir.path() + "/WinDivert.dll");
        Touch(dir.path() + "/WinDivert64.sys");
        CHECK(NekoRay::appmode::MissingAppModeFiles(dir.path()).isEmpty(),
              "appmode complete dir lists none");
    }
    // 7) Update bundle gate: incomplete CI ZIP shape (nekoray.exe only).
    {
        QTemporaryDir dir;
        Touch(dir.path() + "/nekoray.exe");
        auto missing = NekoRay::appupdate::MissingBundleFiles(dir.path());
        CHECK(missing == QStringList({"appcore.exe", "WinDivert.dll", "WinDivert64.sys"}),
              "bundle gate catches incomplete ZIP (exe only)");
        Touch(dir.path() + "/appcore.exe");
        Touch(dir.path() + "/WinDivert.dll");
        CHECK(NekoRay::appupdate::MissingBundleFiles(dir.path()) ==
                  QStringList({"WinDivert64.sys"}),
              "bundle gate lists last missing driver");
        Touch(dir.path() + "/WinDivert64.sys");
        CHECK(NekoRay::appupdate::MissingBundleFiles(dir.path()).isEmpty(),
              "bundle gate passes complete bundle");
        CHECK(NekoRay::appupdate::MissingBundleFiles(dir.path() + "/nope").size() == 4,
              "bundle gate nonexistent dir lists all 4");
    }

    // 8) Embedded engine: resources present, extraction + hash verify,
    //    existing files untouched, second run extracts nothing.
    {
        for (const auto &name: NekoRay::appmode::EmbeddedAppModeFiles()) {
            CHECK(QFile::exists(":/appmode/" + name + ".b64"),
                  qPrintable("embedded resource present: " + name));
        }
        QTemporaryDir dir;
        QString err;
        auto extracted = NekoRay::appmode::EnsureAppModeFiles(dir.path(), &err);
        CHECK(err.isEmpty(), "ensure no error on empty dir");
        CHECK(extracted.size() == 4, "ensure extracts all 4 engine files");
        CHECK(NekoRay::appmode::MissingAppModeFiles(dir.path()).isEmpty(),
              "no missing files after extraction");
        for (const auto &name: NekoRay::appmode::EmbeddedAppModeFiles()) {
            QFile f(dir.path() + "/" + name);
            f.open(QIODevice::ReadOnly);
            auto sha = QString::fromLatin1(
                QCryptographicHash::hash(f.readAll(), QCryptographicHash::Sha256).toHex());
            CHECK(sha == NekoRay::appmode::EmbeddedAppModeSha256(name),
                  qPrintable("extracted hash matches pinned: " + name));
        }
        // Idempotent when current; stale engine replaced (mod12).
        extracted = NekoRay::appmode::EnsureAppModeFiles(dir.path(), &err);
        CHECK(extracted.isEmpty(), "ensure extracts nothing when current");
        Touch(dir.path() + "/appcore.exe"); // stale "x"
        extracted = NekoRay::appmode::EnsureAppModeFiles(dir.path(), &err);
        CHECK(extracted == QStringList({"appcore.exe"}), "stale appcore.exe replaced");
        // Partial: delete driver, only it re-extracts.
        QFile::remove(dir.path() + "/WinDivert64.sys");
        extracted = NekoRay::appmode::EnsureAppModeFiles(dir.path(), &err);
        CHECK(extracted == QStringList({"WinDivert64.sys"}),
              "ensure re-extracts only missing driver");
    }

    qInfo() << "mod11 harness:" << (checks - failures) << "/" << checks << "passed";
    return failures == 0 ? 0 : 1;
}
