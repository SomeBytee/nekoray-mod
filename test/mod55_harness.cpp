// mod55: continuous log system + stronger adapter DNS.
// Redaction (no passwords/tokens/UUIDs/keys ever), daily +
// size rotation with keep-N, crash markers, settings/Split
// snapshots, connection-line formatting, diagnostics ZIP,
// adapter DNS snapshot/apply/restore exactness, DNS packet
// helpers. Host build (MinGW Qt headers + host Qt libs):
// g++ -std=c++17 -fPIC -I. -I<qt>/include -I<qt>/include/QtCore
// -I<qt>/include/QtNetwork test/mod55_harness.cpp
// <host>/libQt5Core.so.5 <host>/libQt5Network.so.5
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>
#include "main/AppLog.hpp"
#include "main/SplitAdapterDns.hpp"
using namespace NekoRay;
static int failures = 0, checks = 0;
#define CHECK(c, m) do { checks++; if (!(c)) { failures++; std::printf("FAIL %d %s\n", __LINE__, m); } } while (0)
static std::string Read(const std::string &p) { std::ifstream in(p); std::stringstream ss; ss << in.rdbuf(); return ss.str(); }
static bool Has(const std::string &s, const char *n) { return s.find(n) != std::string::npos; }
static bool HasQ(const QString &s, const char *n) { return s.contains(QString::fromUtf8(n)); }

int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    const std::string root = argc > 1 ? argv[1] : ".";
    using namespace applog;

    // ---- redaction: secrets never survive ----
    const QString dirty =
        "password=hunter2 token: abc123secret "
        "uuid 123e4567-e89b-12d3-a456-426614174000 "
        "vmess://eyJhbGciOiJub25lIn0= "
        "vless://123e4567-e89b-12d3-a456-426614174000@example.com:443?security=reality "
        "https://user:passw0rd@example.com/x?token=zzzsecret "
        "Authorization: Bearer abc.def.ghi "
        "-token deadbeefcafe "
        "\"privateKey\": \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\" "
        "core_token=supersecrettoken";
    const QString clean = Redact(dirty);
    for (const char *secret : {"hunter2", "abc123secret",
                               "123e4567-e89b-12d3-a456-426614174000",
                               "eyJhbGciOiJub25lIn0", "passw0rd", "zzzsecret",
                               "abc.def.ghi", "deadbeefcafe",
                               "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                               "supersecrettoken"})
        CHECK(!HasQ(clean, secret), "secret redacted");
    CHECK(HasQ(clean, "<redacted>"), "redaction marker present");
    CHECK(HasQ(clean, "example.com"), "host kept for diagnostics");
    const QString normal = Redact("chrome.exe D:\\Games\\ twitch.tv "
                                  "185.154.155.160 Split RUNNING");
    CHECK(normal.contains("chrome.exe") && normal.contains("twitch.tv") &&
              normal.contains("185.154.155.160"),
          "normal log line untouched");

    // ---- settings snapshot redaction (structural) ----
    QJsonObject raw;
    raw["version"] = "2.28-mod55";
    QJsonObject inbound;
    inbound["socks_port"] = 2080;
    inbound["password"] = "inboundsecret";
    inbound["username"] = "someuser";
    raw["inbound"] = inbound;
    raw["core_token"] = "toksecret";
    raw["subscription_url"] = "https://example.com/sub?token=abc";
    QJsonObject nested;
    nested["uuid"] = "123e4567-e89b-12d3-a456-426614174000";
    nested["server"] = "example.com";
    raw["nested"] = nested;
    const QString snap = SnapshotJsonString(raw);
    CHECK(!HasQ(snap, "inboundsecret") && !HasQ(snap, "toksecret") &&
              !HasQ(snap, "123e4567") && !HasQ(snap, "token=abc"),
          "snapshot secrets redacted");
    CHECK(HasQ(snap, "2080") && HasQ(snap, "example.com"),
          "snapshot keeps diagnostics");
    CHECK(IsSecretKey("core_token") && IsSecretKey("inbound_auth") &&
              IsSecretKey("privateKey") && !IsSecretKey("remote_dns"),
          "secret key detection");
    const auto custom = RedactedCustomJson(
        "{\"outbounds\":[{\"password\":\"customsecret\"}]}");
    CHECK(!QJsonDocument(custom.toObject()).toJson().contains("customsecret"),
          "custom JSON redacted");
    CHECK(RedactedCustomJson("not json").toString().contains("omitted"),
          "unparsable custom JSON omitted");

    // ---- Split snapshot: rows/order/mode/Dom/groups/effective ----
    const QString split = SplitSnapshotText(
        "#tcp-only: C:\\Chrome\\chrome.exe\n#direct: tool.exe\n"
        "#disabled: game.exe",
        "C:\\Chrome\\chrome.exe\tfull\t*.twitch.tv\n"
        "@group:Video\tdirect\t*.example.com\n"
        "@catchall\tfull\t*.catchall.example",
        "Video",
        "C:\\Chrome\\chrome.exe\t1\t0\t\n@group:Video\t1\t-1\t\n"
        "tool.exe\t0\t1\t",
        true, "udp", "MyConfig", "VMess", true, true, false);
    CHECK(HasQ(split, "MyConfig") && HasQ(split, "VMess") &&
              HasQ(split, "no credentials"), "split snapshot config name/protocol");
    CHECK(HasQ(split, "#1 [app path] C:\\Chrome\\chrome.exe") &&
              HasQ(split, "TCP-only") && HasQ(split, "Dom=on"),
          "row 1 priority/mode/Dom");
    CHECK(HasQ(split, "tool.exe") && HasQ(split, "Direct") &&
              HasQ(split, "Dom=off"), "direct row Dom off");
    CHECK(HasQ(split, "game.exe") && HasQ(split, "enabled=no"),
          "disabled row shown");
    CHECK(HasQ(split, "global domain group") && HasQ(split, "@group:Video"),
          "group row shown");
    CHECK(HasQ(split, "Everything else catch-all") &&
              HasQ(split, "enabled=yes") && HasQ(split, "UDP-only"),
          "Everything catch-all shown");
    CHECK(HasQ(split, "*.twitch.tv") && HasQ(split, "effective domain/IP rules"),
          "domain + effective rules");
    CHECK(HasQ(split, "DNS decision: conventional DNS tunneled"),
          "DNS tunnel decision when routed");
    const QString splitDirect = SplitSnapshotText(
        "#direct: tool.exe", "", "", "", false, "full", "Cfg", "Trojan",
        false, false, false);
    CHECK(HasQ(splitDirect, "adapter/system DNS untouched"),
          "DNS adapter decision when all direct");

    // ---- connection line formatting + decisions ----
    QJsonObject item;
    item["ID"] = 7;
    item["Tag"] = "split-entry-0";
    item["Dest"] = "tcp:www.twitch.tv:443";
    item["RDest"] = "tcp:151.101.1.1:443";
    item["Start"] = 1767225600;
    const auto effective = EffectiveSplitDomainRulesForApps(
        "C:\\Chrome\\chrome.exe\tfull\t*.twitch.tv", "", "",
        ParseAppRoutingEntries("C:\\Chrome\\chrome.exe"));
    const QString matched = MatchDomainRule(effective, "tcp:www.twitch.tv:443");
    CHECK(HasQ(matched, "*.twitch.tv"), "domain rule matched");
    const QString line = FormatConnectionLine(
        "split-private-core", item, "C:\\Chrome\\chrome.exe", matched);
    CHECK(HasQ(line, "app/rule=C:\\Chrome\\chrome.exe") &&
              HasQ(line, "proto=TCP") && HasQ(line, "decision=routed") &&
              HasQ(line, "rule-matched=*.twitch.tv") &&
              HasQ(line, "dns=tunnel"), "connection line routed");
    CHECK(ConnectionDecision("bypass") == "direct" &&
              ConnectionDecision("block") == "blocked" &&
              ConnectionDecision("dns-out") == "dns-tunnel" &&
              ConnectionDecision("proxy") == "routed",
          "connection decisions");
    CHECK(ConnectionProtocol("udp:8.8.8.8:53") == "UDP" &&
              ConnectionDestHost("tcp:[::1]:443") == "::1",
          "protocol/host parsing");

    // ---- logger: files, flush, rotation, keep-N, markers ----
    QTemporaryDir tmp;
    CHECK(tmp.isValid(), "temp dir");
    const QString programDir = tmp.path();
    SetLimitsForTest(600, 5); // tiny cap: rotation exercised
    const QString logsDir = Init(programDir, "2.28-mod55-test", true);
    CHECK(logsDir == programDir + "/logs", "logs beside exe");
    CHECK(QFile::exists(logsDir + "/session-running.marker"),
          "session marker written");
    CHECK(!PreviousUnclean(), "first session clean");
    Event("[event] Split START requested password=hunter2");
    Core("[ProxiFyre] engine line token=abc123secret");
    Connection("conn dest=tcp:example.com:443 decision=routed");
    for (int i = 0; i < 30; i++)
        Event(QString("filler line %1 xxxxxxxxxxxxxxxxxxxxxxxxxxxx").arg(i));
    const QString today =
        QDateTime::currentDateTime().toString("yyyy-MM-dd");
    const std::string appLog =
        Read((logsDir + "/app-" + today + ".log").toStdString());
    bool sessionLogged = Has(appLog, "SESSION START");
    for (const auto &name : QDir(logsDir).entryList({"app-*.log"}, QDir::Files))
        if (Has(Read((logsDir + "/" + name).toStdString()), "SESSION START"))
            sessionLogged = true;
    CHECK(sessionLogged, "session start logged");
    CHECK(!Has(appLog, "hunter2"), "app log redacted on disk");
    QDir dir(logsDir);
    const auto appFiles = dir.entryList({"app-*.log"}, QDir::Files);
    CHECK(appFiles.size() >= 2, "size rotation created extra file");
    CHECK(appFiles.size() <= 5, "keep-N pruning bound");
    const std::string coreLog =
        Read((logsDir + "/core-" + today + ".log").toStdString());
    CHECK(Has(coreLog, "[ProxiFyre] engine line") &&
              !Has(coreLog, "abc123secret"), "core log captured + redacted");
    const std::string connLog =
        Read((logsDir + "/connections-" + today + ".log").toStdString());
    CHECK(Has(connLog, "decision=routed"), "connection log captured");

    // Clean exit removes marker; next start is clean.
    Shutdown();
    CHECK(!QFile::exists(logsDir + "/session-running.marker"),
          "clean exit removes marker");
    CHECK(QFile::exists(logsDir + "/last-clean-exit.txt"),
          "clean exit file written");
    Init(programDir, "2.28-mod55-test", true);
    CHECK(!PreviousUnclean(), "clean restart not flagged");
    // Simulate crash: forget state, marker stays.
    ResetForTest();
    Init(programDir, "2.28-mod55-test", true);
    CHECK(PreviousUnclean(), "unclean previous session detected");
    const std::string appLog2 =
        Read((logsDir + "/app-" + today + ".log").toStdString());
    // (may have rotated; check any app file)
    bool uncleanLogged = Has(appLog2, "DID NOT EXIT CLEANLY");
    for (const auto &name : dir.entryList({"app-*.log"}, QDir::Files))
        if (Has(Read((logsDir + "/" + name).toStdString()),
                "DID NOT EXIT CLEANLY"))
            uncleanLogged = true;
    CHECK(uncleanLogged, "unclean shutdown logged");

    // ---- diagnostics ZIP ----
    WriteSnapshotFile("settings-snapshot.json", snap);
    QString zipError;
    const QString zip = ExportDiagnostics(snap, split, QString(), &zipError);
    CHECK(!zip.isEmpty() && QFile::exists(zip), "diagnostics zip written");
    CHECK(zip.startsWith(programDir + "/nekoray-diagnostics-"),
          "diagnostics zip in program folder");
    const std::string zipBytes = Read(zip.toStdString());
    CHECK(zipBytes.size() > 4 && zipBytes[0] == 'P' && zipBytes[1] == 'K',
          "zip magic");
    CHECK(Has(zipBytes, "settings-snapshot.json") &&
              Has(zipBytes, "split-snapshot.txt") &&
              Has(zipBytes, "logs/app-"),
          "zip entries present");
    CHECK(!Has(zipBytes, "hunter2") && !Has(zipBytes, "abc123secret") &&
              !Has(zipBytes, "inboundsecret"),
          "zip contains no secrets");
    Shutdown();
    SetLimitsForTest(10 * 1024 * 1024, 14);

    // ---- adapter DNS snapshot / apply / restore exactness ----
    using namespace splitdns;
    const QString psJson =
        "[{\"alias\":\"Ethernet\",\"guid\":\"{1111}\","
        "\"v4Static\":\"185.154.155.160, 1.1.1.1\",\"v4Dhcp\":\"192.168.1.1\","
        "\"v6Static\":\"\",\"v6Dhcp\":\"fe80::1\"},"
        "{\"alias\":\"Wi-Fi\",\"guid\":\"{2222}\","
        "\"v4Static\":\"\",\"v4Dhcp\":\"192.168.0.1\","
        "\"v6Static\":\"2606:4700:4700::1111\",\"v6Dhcp\":\"\"}]";
    const auto snapshot = ParseSnapshotJson(psJson);
    CHECK(snapshot.size() == 2, "adapter snapshot parsed");
    CHECK(snapshot[0].v4Static &&
              snapshot[0].v4Servers ==
                  QStringList({"185.154.155.160", "1.1.1.1"}),
          "static IPv4 list exact (custom AdGuard first)");
    CHECK(!snapshot[0].v6Static && snapshot[0].v6Servers ==
                                         QStringList({"fe80::1"}),
          "DHCP IPv6 mode kept");
    CHECK(!snapshot[1].v4Static && snapshot[1].v6Static,
          "mixed static/DHCP per family");
    const auto roundTrip = ParseSnapshotJson(SnapshotToJson(snapshot));
    CHECK(SnapshotRestoredEqual(snapshot, roundTrip),
          "snapshot JSON round-trip exact");
    const QString apply = BuildApplyScript(snapshot, "C:\\log.txt", true);
    CHECK(HasQ(apply, "ipv4 set dnsservers name=\"Ethernet\" "
                       "source=static address=127.0.0.1"),
          "apply points IPv4 at local listener");
    CHECK(HasQ(apply, "ipv6 set dnsservers name=\"Wi-Fi\" "
                       "source=static address=::1"),
          "apply points IPv6 at local listener");
    CHECK(HasQ(apply, "ipconfig /flushdns"), "apply flushes DNS cache");
    const QString restore = BuildRestoreScript(snapshot, "C:\\log.txt");
    CHECK(HasQ(restore, "address=185.154.155.160") &&
              HasQ(restore, "add dnsservers name=\"Ethernet\" "
                             "address=1.1.1.1 index=2"),
          "restore exact static list + order");
    CHECK(HasQ(restore, "ipv6 set dnsservers name=\"Ethernet\" source=dhcp"),
          "restore DHCP mode where original was DHCP");
    CHECK(HasQ(restore, "ipv4 set dnsservers name=\"Wi-Fi\" source=dhcp") &&
              HasQ(restore, "address=2606:4700:4700::1111"),
          "restore per-family modes");
    // Verification logic: local state + restored state.
    QList<AdapterDns> local = snapshot;
    for (auto &a : local) {
        a.v4Static = true;
        a.v4Servers = QStringList{"127.0.0.1"};
        a.v6Static = true;
        a.v6Servers = QStringList{"::1"};
    }
    CHECK(SnapshotPointsAtLocal(local, true), "local state verified");
    CHECK(!SnapshotPointsAtLocal(snapshot, true),
          "original state is not local");
    CHECK(SnapshotRestoredEqual(snapshot, snapshot),
          "restored-equal identity");
    QList<AdapterDns> wrong = snapshot;
    wrong[0].v4Servers = QStringList{"1.1.1.1", "185.154.155.160"}; // order swapped
    CHECK(!SnapshotRestoredEqual(snapshot, wrong),
          "restore order matters (exact)");
    QList<AdapterDns> dhcpChanged = snapshot;
    dhcpChanged[1].v4Servers = QStringList{"192.168.0.254"}; // DHCP lease changed
    CHECK(SnapshotRestoredEqual(snapshot, dhcpChanged),
          "DHCP lease change still exact mode");
    CHECK(HasQ(DescribeSnapshot(snapshot), "185.154.155.160"),
          "snapshot description for log");

    // ---- DNS packet helpers ----
    const QByteArray query = BuildDnsQuery(0x1234, "www.twitch.tv", 28);
    quint16 qtype = 0;
    CHECK(DnsQueryName(query, &qtype) == "www.twitch.tv" && qtype == 28 &&
              DnsTypeName(qtype) == "AAAA",
          "DNS query name/type parsed");
    const QByteArray servfail = BuildServfail(query);
    CHECK(servfail.size() == query.size() &&
              quint8(servfail[0]) == 0x12 && quint8(servfail[1]) == 0x34 &&
              (quint8(servfail[3]) & 0x0F) == 2,
          "SERVFAIL keeps id, rcode 2");

    // ---- source checks ----
    const std::string mainwindow = Read(root + "/ui/mainwindow.cpp");
    CHECK(Has(mainwindow, "Open logs folder") &&
              Has(mainwindow, "Export diagnostics ZIP"),
          "Program menu log buttons");
    CHECK(Has(mainwindow, "logSettingsSnapshot(\"program start\")"),
          "start snapshot wired");
    const std::string appMode = Read(root + "/ui/app_mode.cpp");
    CHECK(Has(appMode, "[apply-timing]") &&
              Has(appMode, "CachedBootstrapPin") &&
              Has(appMode, "ResolveSystemDnsBounded") &&
              !Has(appMode, "Validate profile config builds"),
          "fast Apply: timing + pin cache + no double build");
    CHECK(Has(appMode, "EnsureAdapterDns") &&
              Has(appMode, "ReleaseAdapterDns") &&
              Has(appMode, "set_enable_nekoray_connections(true)"),
          "adapter DNS + connection tracking wired");
    const std::string dialog = Read(root + "/ui/dialog_app_mode.cpp");
    CHECK(Has(dialog, "Open logs folder") &&
              Has(dialog, "pendingChanges().join"),
          "panel buttons + pending log");
    const std::string ext = Read(root + "/sys/ExternalProcess.cpp");
    CHECK(!Has(ext, "env.join"), "environment never logged");
    CHECK(Has(Read(root + "/nekoray_version.txt"), "2.28-mod55"),
          "version mod55");
    const std::string readme = Read(root + "/README.md");
    CHECK(Has(readme, "mod55 PRE-RELEASE"), "README mod55 pre-release");
    CHECK(Has(readme, "Latest/stable/perfect"), "README Latest/stable/perfect mod53");
    CHECK(Has(readme, "mod53") && Has(readme, "PERFECT"),
          "README perfect mod53 only");

    std::printf("mod55 harness: %d/%d passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
