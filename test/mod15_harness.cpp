// Test harness for 2.28-mod15 pure logic:
//  - AppMode LogLineBatcher (partial lines, cap/drop, flush block)
//  - download progress formatting + speed meter (MB/total/remaining/
//    speed/ETA, unknown total)
//  - Install-update-from-ZIP helpers (ZIP magic, version from file
//    name, staged bundle root finding, essential-file gate,
//    staged version detection)
// Build: tests/build-harness.sh mod15.
#include <QApplication>
#include <QDebug>
#include <QDir>
#include <QFile>
#include <QTemporaryDir>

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

using namespace NekoRay::appmode;
using namespace NekoRay::appupdate;

static void Touch(const QString &path) {
    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile f(path);
    f.open(QIODevice::WriteOnly);
    f.write("x");
    f.close();
}

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);

    // ---- LogLineBatcher ----
    {
        LogLineBatcher b;
        b.AddChunk("[AppMode] ", "ready\npartial li");
        CHECK(b.pending.size() == 1 && b.pending[0] == "[AppMode] ready",
              "complete line queued with prefix");
        CHECK(b.partial == "partial li", "partial line held");
        b.AddChunk("[AppMode] ", "ne\nnext\n");
        CHECK(b.pending.size() == 3 && b.pending[1] == "[AppMode] partial line",
              "partial line completed by next chunk");
        b.AddChunk("[AppMode] ", "\n  \n");
        CHECK(b.pending.size() == 3, "blank lines dropped");
        auto block = b.TakeBlock();
        CHECK(block == "[AppMode] ready\n[AppMode] partial line\n[AppMode] next",
              "take block joins lines");
        CHECK(b.TakeBlock().isEmpty(), "second take is empty");
    }
    {
        LogLineBatcher b;
        for (int i = 0; i < LogLineBatcher::kMaxPendingLines + 50; i++)
            b.AddLine("[X] ", QString("line %1").arg(i));
        CHECK(b.pending.size() == LogLineBatcher::kMaxPendingLines, "pending capped");
        CHECK(b.dropped == 50, "dropped counted");
        auto block = b.TakeBlock();
        CHECK(block.startsWith("[AppMode] (50 log line(s) dropped"), "drop note in block");
        CHECK(block.contains("line 50") && !block.contains("line 49\n"),
              "oldest lines dropped, newest kept");
        CHECK(b.dropped == 0, "drop counter reset after flush");
    }
    {
        LogLineBatcher b;
        b.AddChunk("[X] ", QString(5000, 'a') + "\n");
        CHECK(b.pending.size() == 1 &&
                  b.pending[0].size() == 4 + LogLineBatcher::kMaxLineChars + 3,
              "very long line truncated");
        b.AddChunk("[X] ", "tail without newline");
        b.FlushPartial("[X] ");
        CHECK(b.pending.size() == 2 && b.pending[1] == "[X] tail without newline",
              "flush partial on teardown");
    }

    // ---- Download progress ----
    {
        const qint64 mb = 1048576;
        auto text = FormatDownloadProgress(12 * mb + mb / 2, 45 * mb, 2.5 * mb);
        CHECK(text.contains("12.5 MB of 45.0 MB (27%)"), "progress MB + percent");
        CHECK(text.contains("32.5 MB left"), "progress remaining MB");
        CHECK(text.contains("2.50 MB/s"), "progress speed MB/s");
        CHECK(text.contains("about 13 s left"), "progress ETA");
        auto unknown = FormatDownloadProgress(3 * mb, 0, 1.0 * mb);
        CHECK(unknown.contains("3.0 MB downloaded (total size unknown)"),
              "unknown total wording");
        CHECK(unknown.contains("1.00 MB/s") && !unknown.contains("left"),
              "unknown total: speed, no ETA");
        auto noSpeed = FormatDownloadProgress(0, 45 * mb, 0);
        CHECK(noSpeed == "0.0 MB of 45.0 MB (0%) — 45.0 MB left",
              "no speed sample yet: single line");
        CHECK(FormatEta(5) == "5 s" && FormatEta(65) == "1 min 5 s" &&
                  FormatEta(3725) == "1 h 2 min",
              "ETA formatting");
    }
    {
        DownloadSpeedMeter meter;
        const qint64 mb = 1048576;
        meter.AddSample(0, 0);
        CHECK(meter.SpeedBps() == 0, "meter: no speed from first sample");
        meter.AddSample(mb / 2, 100); // too soon (<200 ms)
        CHECK(meter.SpeedBps() == 0, "meter: sub-200ms sample ignored");
        meter.AddSample(2 * mb, 1000); // 2 MB in 1 s
        CHECK(qAbs(meter.SpeedBps() - 2.0 * mb) < 1, "meter: first real speed");
        meter.AddSample(3 * mb, 2000); // 1 MB/s instant, EMA smooths
        CHECK(meter.SpeedBps() > 1.0 * mb && meter.SpeedBps() < 2.0 * mb,
              "meter: EMA between instant and previous");
    }

    // ---- ZIP install helpers ----
    CHECK(IsZipMagic(QByteArray("PK\x03\x04rest")), "zip magic local file");
    CHECK(IsZipMagic(QByteArray("PK\x05\x06")), "zip magic empty archive");
    CHECK(!IsZipMagic(QByteArray("MZ\x90\x00")), "exe is not zip");
    CHECK(!IsZipMagic(QByteArray("PK")), "short head is not zip");
    CHECK(VersionFromFileName("nekoray-2.28-mod15-windows64.zip") == "2.28-mod15",
          "version from release zip name");
    CHECK(VersionFromFileName("README-2.28-mod14.md") == "2.28-mod14",
          "version from readme name");
    CHECK(VersionFromFileName("nekoray.zip").isEmpty(), "no version in plain name");
    CHECK(VersionFromFileName("C:/dl/nekoray-2.28-mod9-windows64.zip") == "2.28-mod9",
          "version from full path");
    {
        QTemporaryDir dir;
        // release layout: staging/nekoray/nekoray.exe
        Touch(dir.path() + "/staging/nekoray/nekoray.exe");
        CHECK(FindStagedSourceDir(dir.path() + "/staging") == dir.path() + "/staging/nekoray",
              "staged root: release layout");
        CHECK(EssentialMissingBundleFiles(dir.path() + "/staging/nekoray").isEmpty(),
              "engine files absent from ZIP are not essential (embedded)");
        // flat layout
        Touch(dir.path() + "/flat/nekoray.exe");
        CHECK(FindStagedSourceDir(dir.path() + "/flat") == dir.path() + "/flat",
              "staged root: flat layout");
        // wrapping folder of any name
        Touch(dir.path() + "/wrap/nekoray-2.28-mod15-windows64/nekoray.exe");
        CHECK(FindStagedSourceDir(dir.path() + "/wrap") ==
                  dir.path() + "/wrap/nekoray-2.28-mod15-windows64",
              "staged root: wrapping folder");
        // no exe anywhere
        Touch(dir.path() + "/junk/readme.txt");
        CHECK(FindStagedSourceDir(dir.path() + "/junk").isEmpty(),
              "staged root: no nekoray.exe -> empty");
        CHECK(EssentialMissingBundleFiles(dir.path() + "/junk") ==
                  QStringList{"nekoray.exe"},
              "essential gate reports missing nekoray.exe");
        // staged version detection
        Touch(dir.path() + "/staging/nekoray/README-2.28-mod15.md");
        CHECK(DetectStagedVersion(dir.path() + "/staging/nekoray") == "2.28-mod15",
              "staged version from README name");
        CHECK(DetectStagedVersion(dir.path() + "/flat").isEmpty(),
              "staged version undetectable -> empty");
    }

    qInfo() << "mod15 harness:" << (checks - failures) << "/" << checks << "passed";
    return failures == 0 ? 0 : 1;
}
