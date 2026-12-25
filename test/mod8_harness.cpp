// Test harness for 2.28-mod8:
// 1) cold-start test policy (WG/AWG/DNSTT/Slipstream/OpenVPN URL
//    test timeout/attempts, warmup budget) + external socks_port
//    plumbing through BuildConfig for a WireGuard profile.
// 2) app self-update helpers: version compare (2.28-modN numeric),
//    GitHub release JSON parsing, asset + checksum selection,
//    SHA256SUMS parsing, URL allowlist, updater .bat generation.
// Build: same command as test/mod5_harness.cpp with this file and
// -o /tmp/mod8_harness. Run in a scratch dir, QT_QPA_PLATFORM=offscreen.
#include <QApplication>
#include <QJsonArray>
#include <QJsonDocument>

#include "db/ConfigBuilder.hpp"
#include "db/Database.hpp"
#include "fmt/includes.h"
#include "main/AppUpdate.hpp"
#include "main/TestPolicy.hpp"

static int failures = 0;
static int checks = 0;

#define CHECK(cond, msg)                                                                 \
    do {                                                                                 \
        checks++;                                                                        \
        if (!(cond)) {                                                                   \
            failures++;                                                                  \
            qWarning() << "FAIL:" << msg << " (line" << __LINE__ << ")";                 \
        } else {                                                                         \
            qInfo() << "ok:" << msg;                                                     \
        }                                                                                \
    } while (0)

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    Q_INIT_RESOURCE(flags);
    MW_show_log = [](const QString &log) { qInfo() << "[log]" << log; };
    auto *ds = NekoRay::dataStore;
    ds->extraCore->Set("wireguard", "wgcore.exe");
    ds->extraCore->Set("amneziawg", "wgcore.exe");
    ds->ms_services_proxy = false;

    using namespace NekoRay::appupdate;
    using namespace NekoRay::testpolicy;

    // ---- cold-start policy ----
    CHECK(IsSlowColdStartType("wireguard") && IsSlowColdStartType("amneziawg") &&
              IsSlowColdStartType("dnstt") && IsSlowColdStartType("slipstream") &&
              IsSlowColdStartType("openvpn"),
          "WG/AWG/DNSTT/Slipstream/OpenVPN are slow cold-start types");
    CHECK(!IsSlowColdStartType("vless") && !IsSlowColdStartType("hysteria2"),
          "vless/hysteria2 are not slow cold-start types");
    CHECK(IsSlowColdStartProgram("C:/nekoray/wgcore.exe") &&
              IsSlowColdStartProgram("ovpncore.exe") &&
              !IsSlowColdStartProgram("xray.exe"),
          "slow cold-start detection by external program (chains)");
    CHECK(UrlTestTimeoutMs("wireguard", true) == 6000 &&
              UrlTestAttempts("amneziawg", true) == 3,
          "WG/AWG URL test: 6 s per attempt, 3 attempts");
    CHECK(UrlTestTimeoutMs("hysteria2", true) == 4000 &&
              UrlTestAttempts("hysteria2", true) == 2,
          "other external: 4 s, 2 attempts");
    CHECK(UrlTestTimeoutMs("vless", false) == 3000 &&
              UrlTestAttempts("vless", false) == 1,
          "internal profiles unchanged: 3 s, 1 attempt");
    CHECK(WarmupBudgetMs("wireguard") == 25000 && WarmupBudgetMs("vless") == 8000,
          "bandwidth warmup budget 25 s WG / 8 s other");

    // ---- BuildConfig plumbing: ext socks_port is exposed ----
    {
        auto ent = NekoRay::profileManager->NewProxyEntity("amneziawg");
        auto *bean = ent->WireGuardBean();
        bean->name = "AWG test";
        bean->serverAddress = "203.0.113.10";
        bean->serverPort = 51820;
        // valid base64 32-byte keys (all zero / all one)
        bean->privateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        bean->peerPublicKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        bean->addresses = "10.8.0.2/32";
        bean->allowedIPs = "0.0.0.0/0";
        bean->dns = "1.1.1.1";
        bean->jc = 4;
        auto result = NekoRay::BuildConfig(ent, true, false);
        CHECK(result->error.isEmpty(), "AWG test config builds without error");
        CHECK(result->exts.size() == 1, "AWG test config has one external core");
        if (!result->exts.empty()) {
            auto ext = result->exts.front().first;
            CHECK(ext.socks_port > 0 && ext.mapping_port > 0 &&
                      ext.socks_port != ext.mapping_port,
                  "external socks/mapping ports exposed for readiness wait");
            CHECK(ext.program.contains("wgcore"),
                  "AWG external program is wgcore");
            auto cfg = QString::fromUtf8(
                QJsonDocument(result->coreConfig).toJson(QJsonDocument::Compact));
            CHECK(cfg.contains(QString::number(ext.mapping_port)),
                  "mapping inbound port present in test core config");
        }
    }

    // ---- version compare ----
    CHECK(CompareVersions("2.28-mod8", "2.28-mod7") > 0, "mod8 > mod7");
    CHECK(CompareVersions("2.28-mod10", "2.28-mod9") > 0,
          "mod10 > mod9 (numeric, not string)");
    CHECK(CompareVersions("v2.28-mod8", "2.28-mod8") == 0, "v prefix equal");
    CHECK(CompareVersions("2.28", "2.28-mod1") < 0, "plain 2.28 < 2.28-mod1");
    CHECK(CompareVersions("2.28-mod8", "2.28-mod8") == 0, "equal versions");
    CHECK(CompareVersions("2.29-mod1", "2.28-mod99") > 0, "2.29 > 2.28-mod99");

    // ---- release JSON parsing + asset selection ----
    const char *fixture = R"({
      "tag_name": "2.28-mod8",
      "name": "Nekoray 2.28-mod8",
      "body": "notes here",
      "html_url": "https://github.com/SomeBytee/nekoray-mod/releases/tag/2.28-mod8",
      "assets": [
        {"name": "nekoray-2.28-mod8-source.zip", "size": 1600000,
         "browser_download_url": "https://github.com/SomeBytee/nekoray-mod/releases/download/2.28-mod8/nekoray-2.28-mod8-source.zip"},
        {"name": "nekoray-2.28-mod8-windows64.zip", "size": 126411105,
         "browser_download_url": "https://github.com/SomeBytee/nekoray-mod/releases/download/2.28-mod8/nekoray-2.28-mod8-windows64.zip"},
        {"name": "SHA256SUMS.txt", "size": 98,
         "browser_download_url": "https://github.com/SomeBytee/nekoray-mod/releases/download/2.28-mod8/SHA256SUMS.txt"},
        {"name": "evil.zip", "size": 999999999,
         "browser_download_url": "https://example.com/evil.zip"}
      ]
    })";
    auto info = ParseReleaseJson(fixture);
    CHECK(info.ok && info.tag == "2.28-mod8", "release fixture parses");
    CHECK(info.assets.size() == 3, "non-GitHub asset URL filtered out");
    auto zip = SelectZipAsset(info);
    CHECK(zip.name == "nekoray-2.28-mod8-windows64.zip" && zip.size == 126411105,
          "exact windows64 asset selected over source zip");
    CHECK(SelectChecksumAsset(info).name == "SHA256SUMS.txt",
          "checksum asset selected");

    // fallback: no exact name -> windows64 suffix, then largest zip
    const char *fixture2 = R"({
      "tag_name": "2.28-mod9", "assets": [
        {"name": "small.zip", "size": 10,
         "browser_download_url": "https://github.com/a/b/releases/download/x/small.zip"},
        {"name": "bundle-windows64.zip", "size": 50,
         "browser_download_url": "https://github.com/a/b/releases/download/x/bundle-windows64.zip"}
      ]})";
    auto info2 = ParseReleaseJson(fixture2);
    CHECK(SelectZipAsset(info2).name == "bundle-windows64.zip",
          "fallback selects *windows64.zip");
    CHECK(SelectChecksumAsset(info2).name.isEmpty(),
          "no checksum asset -> empty");

    auto rateLimited = ParseReleaseJson(
        R"({"message":"API rate limit exceeded for 1.2.3.4."})");
    CHECK(!rateLimited.ok && rateLimited.error.contains("rate limit"),
          "rate-limit response becomes a clear error");
    CHECK(!ParseReleaseJson("not json").ok, "garbage response rejected");

    // ---- URL allowlist ----
    CHECK(IsAllowedUpdateUrl(QUrl("https://api.github.com/repos/x/y/releases/latest")),
          "api.github.com allowed");
    CHECK(IsAllowedUpdateUrl(QUrl("https://objects.githubusercontent.com/x")),
          "githubusercontent redirect allowed");
    CHECK(!IsAllowedUpdateUrl(QUrl("http://github.com/x")), "http rejected");
    CHECK(!IsAllowedUpdateUrl(QUrl("https://example.com/x")), "other host rejected");
    CHECK(!IsAllowedUpdateUrl(QUrl("https://github.com.evil.com/x")),
          "lookalike host rejected");

    // ---- SHA256SUMS parsing ----
    QString sums =
        "12d37889125445fd843736fa7d4a552dfce80cc0e63f5211b7ce4216f6bf85db  "
        "nekoray-2.28-mod7-windows64.zip\n"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA *other.zip\n";
    CHECK(Sha256FromSums(sums, "nekoray-2.28-mod7-windows64.zip") ==
              "12d37889125445fd843736fa7d4a552dfce80cc0e63f5211b7ce4216f6bf85db",
          "sha256sums: hash found for zip");
    CHECK(Sha256FromSums(sums, "other.zip") ==
              QString(64, 'a'),
          "sha256sums: binary-marker line, lowercased");
    CHECK(Sha256FromSums(sums, "missing.zip").isEmpty(),
          "sha256sums: missing entry -> empty");

    // ---- updater script ----
    auto bat = BuildUpdaterBat("C:/Users/x/nekoray",
                               "C:/Users/x/nekoray/.update/staging/nekoray",
                               "C:/Users/x/nekoray/.update/update.log");
    CHECK(bat.contains("tasklist") && bat.contains("nekoray.exe"),
          "updater waits for nekoray.exe exit");
    CHECK(bat.contains("robocopy") && bat.contains("/XD") &&
              bat.contains("config"),
          "updater copies with config excluded");
    CHECK(!bat.contains("/PURGE") && !bat.contains("/MIR"),
          "updater never purges user files");
    CHECK(bat.contains("nekoray.exe.bak"), "updater backs up old exe");
    CHECK(bat.contains("start \"\"") && bat.contains("nekoray.exe"),
          "updater relaunches nekoray");
    CHECK(bat.contains("C:\\Users\\x\\nekoray"),
          "updater paths converted to backslashes and quoted");

    qInfo() << QString("mod8 harness: %1/%2 checks passed")
                   .arg(checks - failures)
                   .arg(checks);
    return failures == 0 ? 0 : 1;
}
