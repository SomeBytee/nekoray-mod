// Test harness for 2.28-mod13: embedded App Mode engine refresh.
// A stale appcore.exe (mod12 build) next to nekoray.exe must be
// replaced by the pinned embedded build; a current one is kept.
// Build: tests/build-harness.sh mod13.
#include <QApplication>
#include <QDebug>
#include <QFile>
#include <QTemporaryDir>

#include "main/AppMode.hpp"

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

static QString ShaOf(const QString &path) {
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return QString();
    return QString::fromLatin1(
        QCryptographicHash::hash(f.readAll(), QCryptographicHash::Sha256).toHex());
}

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    QTemporaryDir dir;
    QString err;
    auto extracted = NekoRay::appmode::EnsureAppModeFiles(dir.path(), &err);
    CHECK(err.isEmpty() && extracted.size() == 4, "ensure extracts all 4 engine files");
    CHECK(ShaOf(dir.path() + "/appcore.exe") ==
              NekoRay::appmode::EmbeddedAppModeSha256("appcore.exe"),
          "extracted appcore matches pinned hash");
    extracted = NekoRay::appmode::EnsureAppModeFiles(dir.path(), &err);
    CHECK(extracted.isEmpty(), "current engine kept (idempotent)");
    // Simulate stale mod11 appcore.
    {
        QFile f(dir.path() + "/appcore.exe");
        f.open(QIODevice::WriteOnly);
        f.write("stale-mod12-appcore");
        f.close();
    }
    extracted = NekoRay::appmode::EnsureAppModeFiles(dir.path(), &err);
    CHECK(extracted == QStringList({"appcore.exe"}), "stale appcore replaced");
    CHECK(ShaOf(dir.path() + "/appcore.exe") ==
              NekoRay::appmode::EmbeddedAppModeSha256("appcore.exe"),
          "replaced appcore matches pinned hash");
    qInfo() << "mod13 harness:" << (checks - failures) << "/" << checks << "passed";
    return failures == 0 ? 0 : 1;
}
