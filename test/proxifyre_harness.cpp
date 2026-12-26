// Test harness for mod16: ProxiFyre app-config.json generation
// (entry mapping, options, excludes, DNS toggle), Windows Packet
// Filter driver version parsing, and the embedded payload
// extraction (res/proxifyre.qrc compiled in, like the GUI).
// Pure helpers only (main/AppMode.hpp); the Windows-side
// engine/driver code in main/ProxiFyreWin.hpp needs a real
// Windows machine.
// Build like the other harnesses, e.g.:
//   rcc -name proxifyre res/proxifyre.qrc -o /tmp/proxifyre_qrc.cpp
//   g++ -std=c++17 -fPIC -I. test/proxifyre_harness.cpp \
//       /tmp/proxifyre_qrc.cpp \
//       $(pkg-config --cflags --libs Qt5Widgets) -o proxifyre_harness
#include <QApplication>
#include <QDebug>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>
#include <QCryptographicHash>

#include "main/AppMode.hpp"

using namespace NekoRay::appmode;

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

static QStringList AppNamesOf(const QJsonObject &cfg) {
    QStringList out;
    for (const auto &v: cfg.value("proxies").toArray().first().toObject()
                            .value("appNames").toArray())
        out << v.toString();
    return out;
}

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);

    // ---- entry mapping ----
    CHECK(ProxiFyreAppNameForEntry({"chrome.exe", true}) == "chrome.exe",
          "bare exe name stays name-form");
    CHECK(ProxiFyreAppNameForEntry({"Discord", true}) == "Discord",
          "bare stem stays as entered");
    CHECK(ProxiFyreAppNameForEntry({R"(C:\Program Files\Discord\Discord.exe)", true}) ==
              R"(C:\Program Files\Discord\Discord.exe)",
          "full exe path stays substring-form");
    CHECK(ProxiFyreAppNameForEntry({"C:/Games/Steam/steam.exe", true}) ==
              R"(C:\Games\Steam\steam.exe)",
          "forward slashes normalized to backslashes");
    CHECK(ProxiFyreAppNameForEntry({R"(D:\Games\)", true}) == R"(D:\Games\**)",
          "folder -> anchored ** pattern");
    CHECK(ProxiFyreAppNameForEntry({R"(D:\Games)", true}) == R"(D:\Games\**)",
          "folder without trailing slash (no dot) -> ** pattern");
    CHECK(ProxiFyreAppNameForEntry({"folder:D:/Games/", true}) == R"(D:\Games\**)",
          "folder: prefix + forward slashes");
    CHECK(ProxiFyreAppNameForEntry({R"(C:\)", true}) == R"(C:\**)",
          "root drive -> C:\\** (not C:**)");
    CHECK(ProxiFyreAppNameForEntry({"C:", true}) == "C:",
          "bare C: with no slash is a name entry, untouched");
    CHECK(ProxiFyreAppNameForEntry({R"(folder:C:)", true}) == R"(C:\**)",
          "explicit folder drive-only -> C:\\**");
    CHECK(ProxiFyreAppNameForEntry({R"(\\server\share\tools\)", true}) ==
              R"(\\server\share\tools\**)",
          "UNC folder -> ** pattern");
    CHECK(ProxiFyreAppNameForEntry({R"(Games\)", true}) == R"(Games\)",
          "relative folder keeps substring form (pattern would not anchor)");
    CHECK(ProxiFyreAppNameForEntry({"folder:Games", true}) == R"(Games\)",
          "explicit relative folder -> substring form");
    CHECK(ProxiFyreAppNameForEntry({"chrome.exe", false}).isEmpty(),
          "disabled entry skipped");
    CHECK(ProxiFyreAppNameForEntry({"  ", true}).isEmpty(), "blank entry skipped");
    CHECK(ProxiFyreAppNameForEntry({R"("D:\My Games\")", true}) == R"(D:\My Games\**)",
          "quoted folder unquoted then mapped");

    // ---- config generation, defaults ----
    QList<NekoRay::AppRoutingEntry> apps = {
        {"chrome.exe", true},
        {R"(D:\Games\)", true},
        {"firefox.exe", false},
        {"CHROME.EXE", true}, // duplicate of first, case-insensitive
    };
    auto cfg = BuildProxiFyreConfigJson(20801, apps, ProxiFyreOptions{}, "C:/Nekoray");
    CHECK(cfg.value("logLevel").toString() == "Info", "logLevel Info");
    CHECK(cfg.value("bypassLan").toBool() == true, "bypassLan default on");
    auto proxies = cfg.value("proxies").toArray();
    CHECK(proxies.size() == 1, "exactly one proxy rule");
    auto rule = proxies.first().toObject();
    CHECK(rule.value("id").toString() == "nekoray-split", "rule id");
    CHECK(rule.value("socks5ProxyEndpoint").toString() == "127.0.0.1:20801",
          "endpoint is private SOCKS");
    CHECK(rule.value("includeChildren").toBool() == true,
          "includeChildren default on");
    CHECK((rule.value("supportedProtocols").toArray() ==
           QJsonArray{QStringLiteral("TCP"), QStringLiteral("UDP")}),
          "TCP+UDP");
    CHECK((rule.value("supportedAddressFamilies").toArray() ==
           QJsonArray{QStringLiteral("IPv4"), QStringLiteral("IPv6")}),
          "IPv4+IPv6");
    CHECK(AppNamesOf(cfg) == QStringList({"chrome.exe", R"(D:\Games\**)"}),
          "appNames mapped, disabled+duplicate dropped");
    auto dns = cfg.value("dns").toObject();
    CHECK(dns.value("mode").toString() == "Proxy" &&
              dns.value("proxyId").toString() == "nekoray-split",
          "dns Proxy via rule by default");
    CHECK(dns.value("serverOverride").toString() == "1.1.1.1",
          "dns serverOverride 1.1.1.1 (no system-resolver leak)");

    // ---- options off ----
    ProxiFyreOptions off;
    off.includeChildren = false;
    off.dnsProxy = false;
    off.bypassLan = false;
    auto cfgOff = BuildProxiFyreConfigJson(1080, apps, off, "C:/Nekoray");
    CHECK(cfgOff.value("bypassLan").toBool() == false, "bypassLan off honored");
    CHECK(cfgOff.value("proxies").toArray().first().toObject()
                  .value("includeChildren").toBool() == false,
          "includeChildren off honored");
    CHECK(!cfgOff.contains("dns"), "dns key omitted when toggle off (Direct)");

    // ---- excludes ----
    QStringList excludes;
    for (const auto &v: cfg.value("excludes").toArray()) excludes << v.toString();
    for (const auto &must: {"nekoray.exe", "nekoray_core.exe", "nekobox_core.exe",
                            "xray.exe", "ProxiFyre.exe"}) {
        CHECK(excludes.contains(must), qPrintable(QString("excludes contains %1").arg(must)));
    }
    bool allExeNames = true;
    for (const auto &e: excludes) {
        // Name-form excludes are substring matches: a bare stem
        // would over-exclude, a path would under-exclude.
        if (!e.endsWith(".exe") || e.contains('\\') || e.contains('/')) allExeNames = false;
    }
    CHECK(allExeNames, "every exclude is a full exe name, no stems/paths");
    CHECK(excludes.removeDuplicates() == 0, "excludes deduplicated");

    // ---- payload file list ----
    CHECK(RequiredProxiFyreFiles().contains("ProxiFyre.exe") &&
              RequiredProxiFyreFiles().contains("socksify.dll"),
          "required payload includes exe+dll");
    CHECK(MissingProxiFyreFiles("/nonexistent-proxifyre-dir").size() ==
              RequiredProxiFyreFiles().size(),
          "missing payload lists every file");
    // The driver MSI is NOT bundled (no redistribution rights):
    // it must never be a start blocker. VC redist is likewise
    // download-on-install, only an Install-driver prerequisite.
    CHECK(!RequiredProxiFyreFiles().contains(DriverMsiFileName()) &&
              !RequiredProxiFyreFiles().join('/').contains(".msi"),
          "driver MSI not in required payload (downloaded, not bundled)");
    CHECK(!RequiredProxiFyreFiles().contains(VcRedistFileName()),
          "VC redist not a start blocker");

    // ---- pinned installer hashes / driver download ----
    CHECK(DriverMsiSha256().length() == 64 && VcRedistSha256().length() == 64,
          "pinned hashes are sha256 hex");
    CHECK(DriverMsiSha256() ==
              "9c388c0b7f189f7fa98720bae2caecf7d64f30910838b80b438ecf8956b8502c",
          "driver MSI pinned sha256 exact");
    CHECK(DriverMsiDownloadUrl() ==
              "https://github.com/wiresock/ndisapi/releases/download/"
              "v3.6.2/Windows.Packet.Filter.3.6.2.1.x64.msi",
          "driver MSI official GitHub download URL");
    CHECK(DriverMsiDownloadUrl().endsWith(DriverMsiFileName()),
          "download URL file name matches cache file name");
    CHECK(DriverMsiSizeBytes() == 819200, "driver MSI pinned size ~0.8 MB");
    // VC redist: download-on-install too (mod16, not bundled).
    CHECK(VcRedistSha256() ==
              "cc0ff0eb1dc3f5188ae6300faef32bf5beeba4bdd6e8e445a9184072096b713b",
          "VC redist pinned sha256 exact");
    CHECK(VcRedistDownloadUrl() ==
              "https://download.visualstudio.microsoft.com/download/pr/"
              "ced55bd0-7b56-4221-832d-ba87f2f40e8c/"
              "cc0ff0eb1dc3f5188ae6300faef32bf5beeba4bdd6e8e445a9184072096b713b/"
              "VC_redist.x64.exe",
          "VC redist official Microsoft content-addressed URL");
    CHECK(VcRedistDownloadUrl().contains(VcRedistSha256()) &&
              VcRedistDownloadUrl().endsWith(VcRedistFileName()),
          "VC URL carries pinned hash + file name");
    CHECK(VcRedistSizeBytes() == 25635768, "VC redist pinned size");

    // ---- embedded payload (mod16) ----
    {
        auto embedded = EmbeddedProxiFyreFiles();
        for (const auto &must: RequiredProxiFyreFiles())
            CHECK(embedded.contains(must), qPrintable(QString("embedded payload has %1").arg(must)));
        CHECK(embedded.contains("LICENSE-ProxiFyre-AGPL-3.0.txt") &&
                  embedded.contains("NOTICE-ProxiFyre.txt"),
              "AGPL LICENSE + NOTICE in embedded payload");
        CHECK(!embedded.contains(DriverMsiFileName()) &&
                  !embedded.contains(VcRedistFileName()) &&
                  !embedded.join('/').contains(".msi"),
              "driver MSI + VC redist NOT embedded (download-on-install)");
        bool hashesOk = true;
        for (const auto &name: embedded)
            if (EmbeddedProxiFyreSha256(name).length() != 64) hashesOk = false;
        CHECK(hashesOk, "every embedded file has a pinned sha256");
        CHECK(EmbeddedProxiFyreSha256("nope.exe").isEmpty(), "unknown embedded file: no hash");

        QTemporaryDir dir;
        QString err;
        auto extracted = EnsureProxiFyreFiles(dir.path(), &err);
        CHECK(err.isEmpty(), "extraction: no error");
        CHECK(extracted.size() == embedded.size(), "extraction: all files extracted first time");
        CHECK(MissingProxiFyreFiles(dir.path() + "/proxifyre").isEmpty(),
              "extraction: payload complete in proxifyre/");
        bool onDiskOk = true;
        for (const auto &name: embedded) {
            QFile f(dir.path() + "/proxifyre/" + name);
            if (!f.open(QIODevice::ReadOnly) ||
                QString::fromLatin1(QCryptographicHash::hash(f.readAll(), QCryptographicHash::Sha256).toHex()) !=
                    EmbeddedProxiFyreSha256(name))
                onDiskOk = false;
        }
        CHECK(onDiskOk, "extraction: on-disk hashes match pins");
        extracted = EnsureProxiFyreFiles(dir.path(), &err);
        CHECK(extracted.isEmpty() && err.isEmpty(), "extraction: second run is a no-op");
        // Stale/corrupt file is replaced, others untouched.
        QFile stale(dir.path() + "/proxifyre/ProxiFyre.exe");
        stale.open(QIODevice::WriteOnly | QIODevice::Truncate);
        stale.write("stale");
        stale.close();
        extracted = EnsureProxiFyreFiles(dir.path(), &err);
        CHECK(extracted == QStringList{"ProxiFyre.exe"}, "extraction: stale file replaced only");
        QFile fixed(dir.path() + "/proxifyre/ProxiFyre.exe");
        fixed.open(QIODevice::ReadOnly);
        CHECK(QString::fromLatin1(QCryptographicHash::hash(fixed.readAll(), QCryptographicHash::Sha256).toHex()) ==
                  EmbeddedProxiFyreSha256("ProxiFyre.exe"),
              "extraction: replaced file matches pin");
        // User files in proxifyre/ are never touched.
        QFile user(dir.path() + "/proxifyre/app-config.json");
        user.open(QIODevice::WriteOnly);
        user.write("{}");
        user.close();
        EnsureProxiFyreFiles(dir.path(), &err);
        CHECK(QFile::exists(dir.path() + "/proxifyre/app-config.json"),
              "extraction: app-config.json left alone");
    }

    // ---- firewall rule batch (Install/Uninstall driver) ----
    const QString exe = R"(C:\Nekoray\proxifyre\ProxiFyre.exe)";
    const QString addScript = BuildFirewallBatchScript(exe, true);
    CHECK(addScript.contains(
              "netsh advfirewall firewall add rule "
              "name=\"Nekoray Split Connection (ProxiFyre TCP)\" dir=in "
              "action=allow protocol=TCP profile=any enable=yes "
              "program=\"C:\\Nekoray\\proxifyre\\ProxiFyre.exe\""),
          "firewall add TCP rule exact");
    CHECK(addScript.contains(
              "netsh advfirewall firewall add rule "
              "name=\"Nekoray Split Connection (ProxiFyre UDP)\" dir=in "
              "action=allow protocol=UDP profile=any enable=yes "
              "program=\"C:\\Nekoray\\proxifyre\\ProxiFyre.exe\""),
          "firewall add UDP rule exact");
    CHECK(addScript.indexOf("delete rule") <
              addScript.indexOf("add rule"),
          "firewall add deletes same-name rules first");
    CHECK(addScript.contains("\r\n") && !addScript.contains("\n\n"),
          "firewall batch is CRLF");
    const QString delScript = BuildFirewallBatchScript(exe, false);
    CHECK(delScript.contains(
              "delete rule name=\"Nekoray Split Connection (ProxiFyre TCP)\"") &&
              delScript.contains(
                  "delete rule name=\"Nekoray Split Connection (ProxiFyre UDP)\"") &&
              !delScript.contains("add rule"),
          "firewall delete script removes both rules, adds none");
    CHECK(FirewallRuleNameTcp() != FirewallRuleNameUdp(),
          "firewall rule names distinct");

    // ---- driver version parse / compatibility ----
    CHECK(ParseDriverVersion("3.6.2.1").valid &&
              ParseDriverVersion("3.6.2.1").toString() == "3.6.2.1",
          "parse dotted version");
    CHECK(ParseDriverVersion("3, 6, 2, 1").toString() == "3.6.2.1",
          "parse comma version");
    CHECK(ParseDriverVersion("3.6").toString() == "3.6.0.0",
          "missing parts are zero");
    CHECK(!ParseDriverVersion("").valid, "empty invalid");
    CHECK(!ParseDriverVersion("abc").valid, "garbage invalid");
    CHECK(!ParseDriverVersion("3.6.2.1.9").valid, "five parts invalid");
    CHECK(!ParseDriverVersion("3.-1.0.0").valid, "negative invalid");
    CHECK(DriverVersionFromFileVersion((3u << 16) | 6u, (2u << 16) | 1u).toString() ==
              "3.6.2.1",
          "file-version dwords decode");
    CHECK(IsDriverVersionCompatible(ParseDriverVersion("3.6.1.0")),
          "3.6.1.0 compatible (lower bound)");
    CHECK(IsDriverVersionCompatible(ParseDriverVersion("3.6.2.1")),
          "downloaded 3.6.2.1 compatible");
    CHECK(IsDriverVersionCompatible(ParseDriverVersion("3.9.9.9")),
          "3.9.x compatible");
    CHECK(!IsDriverVersionCompatible(ParseDriverVersion("3.6.0.9")),
          "below 3.6.1.0 incompatible");
    CHECK(!IsDriverVersionCompatible(ParseDriverVersion("4.0.0.0")),
          "4.0.0.0 incompatible (upper bound)");
    CHECK(!IsDriverVersionCompatible(DriverVersion()), "invalid incompatible");
    CHECK(CompareDriverVersion(ParseDriverVersion("3.6.2.1"),
                               ParseDriverVersion("3.6.2.1")) == 0,
          "compare equal");
    CHECK(CompareDriverVersion(ParseDriverVersion("3.6.2.0"),
                               ParseDriverVersion("3.6.2.1")) < 0,
          "compare less");

    // ---- .NET Framework gate ----
    CHECK(IsNetFramework472OrLater(461808), "4.7.2 release accepted");
    CHECK(IsNetFramework472OrLater(528040), "4.8 release accepted");
    CHECK(!IsNetFramework472OrLater(461807), "pre-4.7.2 rejected");
    CHECK(!IsNetFramework472OrLater(0), "absent rejected");

    // Round-trip: generated JSON parses back.
    auto doc = QJsonDocument::fromJson(QJsonDocument(cfg).toJson());
    CHECK(doc.isObject() && doc.object() == cfg, "config JSON round-trips");

    qInfo() << "proxifyre harness:" << (checks - failures) << "/" << checks << "passed";
    return failures == 0 ? 0 : 1;
}
