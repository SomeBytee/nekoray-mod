// mod61: mod55 ground + Domains label + faster Apply only.
// Incremental engine-log tail, cached ProxiFyre payload
// hash, in-process DnsFlushResolverCache prepend (ipconfig
// fallback, mod55 wording, single call site), and proof
// the mod56-mod60 fake-IP/SNI/QUIC changes are absent.
// Host build (MinGW Qt headers + host Qt libs):
// g++ -std=c++17 -fPIC -I. -I<qt>/include -I<qt>/include/QtCore
// -I<qt>/include/QtNetwork test/mod61_harness.cpp
// <host>/libQt5Core.so.5 <host>/libQt5Network.so.5 -pthread
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QTemporaryDir>
#include "main/AppMode.hpp"
using namespace NekoRay;
static int failures = 0, checks = 0;
#define CHECK(c, m) do { checks++; if (!(c)) { failures++; std::printf("FAIL %d %s\n", __LINE__, m); } } while (0)
static std::string Read(const std::string &p) { std::ifstream in(p); std::stringstream ss; ss << in.rdbuf(); return ss.str(); }
static bool Has(const std::string &s, const char *n) { return s.find(n) != std::string::npos; }
static int Count(const std::string &s, const char *n) {
    int c = 0; std::string::size_type i = 0;
    while ((i = s.find(n, i)) != std::string::npos) { c++; i += std::string(n).size(); }
    return c;
}

int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    const std::string root = argc > 1 ? argv[1] : ".";

    // ---- incremental engine log tail ----
    QTemporaryDir tmp;
    CHECK(tmp.isValid(), "temp dir");
    QDir().mkpath(tmp.path() + "/logs");
    QFile log(tmp.path() + "/logs/engine.log");
    CHECK(log.open(QIODevice::WriteOnly), "engine log create");
    log.write("old line ProxiFyre Service is running\n");
    log.close();
    appmode::EngineLogTail tail;
    tail.Snapshot(tmp.path());
    CHECK(!tail.Poll(tmp.path(), "ProxiFyre Service is running", true),
          "stale ready line ignored");
    CHECK(log.open(QIODevice::Append), "engine log append");
    log.write("starting ProxiFyre Service is run");
    log.close();
    CHECK(!tail.Poll(tmp.path(), "ProxiFyre Service is running", false),
          "partial needle not yet");
    CHECK(log.open(QIODevice::Append), "engine log append 2");
    log.write("ning now\n");
    log.close();
    CHECK(tail.Poll(tmp.path(), "ProxiFyre Service is running", false),
          "split needle found incrementally");
    CHECK(!tail.Poll(tmp.path(), "ProxiFyre Service is running", false),
          "appended bytes not re-read");
    // rotation: file shrinks, new needle still found
    CHECK(log.open(QIODevice::WriteOnly | QIODevice::Truncate),
          "engine log rotate");
    log.write("ProxiFyre Service is running\n");
    log.close();
    CHECK(tail.Poll(tmp.path(), "ProxiFyre Service is running", false),
          "rotated log needle found");
    // new log file appearing after snapshot (refresh list)
    appmode::EngineLogTail tail2;
    tail2.Snapshot(tmp.path());
    QFile log2(tmp.path() + "/logs/engine2.log");
    CHECK(log2.open(QIODevice::WriteOnly), "second log create");
    log2.write("ProxiFyre Service is running\n");
    log2.close();
    CHECK(tail2.Poll(tmp.path(), "ProxiFyre Service is running", true),
          "new log file found on refresh");

    // ---- cached engine hash (behavior) ----
    QDir().mkpath(tmp.path() + "/proxifyre");
    QFile engine(tmp.path() + "/proxifyre/ProxiFyre.exe");
    CHECK(engine.open(QIODevice::WriteOnly), "engine file create");
    engine.write("not the official engine");
    engine.close();
    const auto bad1 = appmode::VerifyProxiFyreFiles(tmp.path());
    const auto bad2 = appmode::VerifyProxiFyreFiles(tmp.path());
    CHECK(bad1.contains("ProxiFyre.exe") && bad1 == bad2,
          "hash verify stable (cached)");
    // changed file (size + mtime) is re-hashed, still bad
    CHECK(engine.open(QIODevice::WriteOnly | QIODevice::Truncate),
          "engine file rewrite");
    engine.write("still not the official engine, different size");
    engine.close();
    const auto bad3 = appmode::VerifyProxiFyreFiles(tmp.path());
    CHECK(bad3.contains("ProxiFyre.exe"),
          "changed engine file re-hashed");

    // ---- source checks ----
    const std::string appModeHpp = Read(root + "/main/AppMode.hpp");
    CHECK(Has(appModeHpp, "struct EngineLogTail") &&
              Has(appModeHpp, "absoluteFilePath()") &&
              Has(appModeHpp, "lastModified()") &&
              Has(appModeHpp, "hashCache"),
          "EngineLogTail + path/size/mtime hash cache");
    const std::string uiMode = Read(root + "/ui/app_mode.cpp");
    CHECK(Has(uiMode, "EngineLogTail engineLogTail") &&
              Has(uiMode, "engineLogTail.Poll(") &&
              !Has(uiMode, "NewEngineLogContains") &&
              !Has(uiMode, "SnapshotEngineLogs"),
          "incremental polling wired, old re-read gone");
    CHECK(Has(uiMode, "engine-payload-verify (hash cached)"),
          "cached-hash apply timing");
    // flush: prepend only, fallback, mod55 wording, one call
    const auto flushPos = uiMode.find("DnsFlushResolverCache");
    const auto ipconfigPos = uiMode.find("ipconfig.exe");
    CHECK(flushPos != std::string::npos &&
              ipconfigPos != std::string::npos &&
              flushPos < ipconfigPos,
          "DnsFlushResolverCache prepended, ipconfig fallback");
    CHECK(Count(uiMode, "FlushWindowsDnsCache(ui)") == 1 &&
              Count(uiMode, "DnsFlushResolverCache") == 2,
          "single flush call site, no extra flush");
    CHECK(Has(uiMode, "DNS queries use the DNS Proxy while"),
          "mod55 DNS Proxy log wording kept");
    const auto ensurePos = uiMode.find("void EnsureAdapterDns");
    const auto releasePos = uiMode.find("void ReleaseAdapterDns");
    CHECK(ensurePos != std::string::npos &&
              releasePos != std::string::npos &&
              uiMode.substr(ensurePos, releasePos - ensurePos)
                      .find("Flush") == std::string::npos,
          "no post-switch flush in EnsureAdapterDns");
    // Domains label full width
    const std::string dialog = Read(root + "/ui/dialog_app_mode.cpp");
    CHECK(Has(dialog, "tr(\"Domains\")") &&
              Has(dialog, "domCheck->setFixedWidth(92)") &&
              !Has(dialog, "tr(\"Dom\")"),
          "Domains checkbox label width 92");
    // no fake-IP / SNI / QUIC experiment code (mod55 ground)
    CHECK(!QFileInfo::exists(QString::fromStdString(
              root + "/main/SplitFakeIp.hpp")),
          "no SplitFakeIp.hpp");
    for (const char *f : {"/main/AppMode.hpp", "/ui/app_mode.cpp",
                          "/main/SplitAdapterDns.hpp",
                          "/main/SplitAdapterDns.cpp",
                          "/main/SplitRelay.hpp"}) {
        const std::string body = Read(root + f);
        CHECK(!Has(body, "FakeIp") && !Has(body, "fake-ip") &&
                  !Has(body, "sni-rescue") &&
                  !Has(body, "198.18."),
              "no fake-IP/SNI-rescue code");
    }
    // adapter snapshot stays PowerShell (no Win32 snapshot)
    const std::string adapterCpp =
        Read(root + "/main/SplitAdapterDns.cpp");
    CHECK(Has(adapterCpp, "powershell.exe") &&
              !Has(adapterCpp, "GetAdaptersAddresses"),
          "PowerShell adapter snapshot remains");
    CHECK(Has(Read(root + "/nekoray_version.txt"), "2.28-mod61"),
          "version mod61");
    const std::string readme = Read(root + "/README.md");
    CHECK(Has(readme, "mod61 PRE-RELEASE") &&
              Has(readme, "mod60 is") && Has(readme, "BUG") &&
              Has(readme, "mod53") && Has(readme, "PERFECT BUILD") &&
              Has(readme, "PowerShell adapter"),
          "README mod61 pre-release, mod60 BUG, perfect mod53");
    const std::string admin = Read(root + "/release_admin.txt");
    CHECK(Has(admin, "bug 2.28-mod60") &&
              Has(admin, "delete 2.28-mod59") &&
              Has(admin, "promote 2.28-mod53") &&
              Has(admin, "prerelease 2.28-mod61"),
          "admin bug60/delete59/promote53/prerelease61");

    std::printf("mod61 harness: %d/%d passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
