// Test harness for the 2.28-mod5 additions (not part of the GUI build).
// Build (Linux, Qt5 dev + yaml-cpp), from the repo root:
//   rcc -name flags res/flags.qrc -o /tmp/flags_qrc.cpp
//   moc sub/GroupUpdater.hpp -o /tmp/moc_GroupUpdater.cpp
//   moc main/HTTPRequestHelper.hpp -o /tmp/moc_HTTPRequestHelper.cpp
//   g++ -std=c++17 -fPIC -DNKR_NO_QUICKJS -I. -I../deps-built/include test/mod5_harness.cpp \
//       fmt/AbstractBean.cpp fmt/Bean2CoreObj_box.cpp fmt/Bean2CoreObj_ray.cpp \
//       fmt/Bean2External.cpp fmt/Bean2Link.cpp fmt/Link2Bean.cpp \
//       db/Database.cpp db/ConfigBuilder.cpp db/ProfileFilter.cpp sub/GroupUpdater.cpp \
//       sys/ExternalProcess.cpp main/HTTPRequestHelper.cpp \
//       main/NekoRay.cpp main/NekoRay_Utils.cpp main/QJS.cpp \
//       main/ProfileTools.cpp main/MsServices.cpp 3rdparty/base64.cpp /tmp/flags_qrc.cpp \
//       /tmp/moc_GroupUpdater.cpp /tmp/moc_HTTPRequestHelper.cpp \
//       ../build-yaml-host/libyaml-cpp.a \
//       $(pkg-config --cflags --libs Qt5Widgets Qt5Network) -o /tmp/mod5_harness
// Run in a scratch dir (creates profiles/groups): 
//   mkdir /tmp/mod5run && cd /tmp/mod5run && QT_QPA_PLATFORM=offscreen /tmp/mod5_harness
#include <QApplication>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QTcpServer>
#include <QTcpSocket>

#include "db/ConfigBuilder.hpp"
#include "db/Database.hpp"
#include "fmt/includes.h"
#include "main/MsServices.hpp"
#include "main/ProfileTools.hpp"
#include "sub/GroupUpdater.hpp"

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

static QJsonArray rulesOf(const QJsonObject &cfg, bool singBox) {
    return singBox ? cfg["route"].toObject()["rules"].toArray()
                   : cfg["routing"].toObject()["rules"].toArray();
}

static int ruleIndexWhere(const QJsonArray &rules, const std::function<bool(const QJsonObject &)> &pred) {
    for (int i = 0; i < rules.size(); i++) {
        if (pred(rules[i].toObject())) return i;
    }
    return -1;
}

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    Q_INIT_RESOURCE(flags);
    MW_show_log = [](const QString &log) { qInfo() << "[log]" << log; };
    auto *ds = NekoRay::dataStore;
    ds->extraCore->Set("xray", "xray.exe");

    // ---- defaults / old profile compat ----
    CHECK(ds->ms_services_proxy, "default Microsoft services option checked");
    CHECK(!ds->ms_applied, "default MS not applied");
    {
        // mod4 profile JSON containing real_ping must still load (field ignored)
        auto ent = NekoRay::ProfileManager::NewProxyEntity("vless");
        auto obj = ent->ToJson();
        obj["real_ping"] = 45;
        auto ent2 = NekoRay::ProfileManager::NewProxyEntity("vless");
        ent2->FromJson(obj);
        CHECK(ent2->latency == ent->latency, "old profile with real_ping loads");
        CHECK(!ent2->ToJson().contains("real_ping"), "real_ping not re-saved (reverted)");
        ent2->latency = 123;
        ent2->speed_report = "85.2 Mbps";
        auto disp = ent2->DisplayTestResult();
        CHECK(disp.contains("HTTP 123 ms") && !disp.contains("Ping"), "test result has no Ping");
    }

    auto makeVless = [] {
        auto ent = NekoRay::ProfileManager::NewProxyEntity("vless");
        auto *bean = ent->TrojanVLESSBean();
        bean->name = "test vless";
        bean->serverAddress = "example.com";
        bean->serverPort = 443;
        bean->password = "11111111-2222-3333-4444-555555555555";
        bean->stream->security = "tls";
        bean->stream->sni = "example.com";
        return ent;
    };

    // ---- app routing + MS domain rules, V2Ray ----
    ds->app_proxy_process = "Chrome.EXE\n# comment\nC:\\Games\\Game.exe\n";
    ds->app_direct_process = "telegram\n";
    ds->app_block_process = "bad*.exe\nmalware.exe\n";
    ds->ms_services_proxy = true;
    ds->routing->proxy_domain = "domain:proxy.example";
    ds->routing->direct_domain = "domain:direct.example";
    NekoRay::coreType = NekoRay::CoreType::V2RAY;
    {
        auto cfg = NekoRay::BuildConfig(makeVless(), false, false)->coreConfig;
        auto rules = rulesOf(cfg, false);
        auto iBlock = ruleIndexWhere(rules, [](const QJsonObject &r) {
            return r["attrs"].toString().contains("process_name") &&
                   r["attrs"].toString().contains("malware.exe") &&
                   r["outboundTag"].toString() == "block";
        });
        auto iDirect = ruleIndexWhere(rules, [](const QJsonObject &r) {
            return r["attrs"].toString().contains("telegram.exe") &&
                   r["outboundTag"].toString() == "bypass";
        });
        auto iProxyName = ruleIndexWhere(rules, [](const QJsonObject &r) {
            return r["attrs"].toString().contains("\"chrome.exe\"") &&
                   r["outboundTag"].toString() == "proxy";
        });
        auto iProxyPath = ruleIndexWhere(rules, [](const QJsonObject &r) {
            return r["attrs"].toString().contains("process_path") &&
                   r["attrs"].toString().contains("c:\\\\games\\\\game.exe");
        });
        auto iMs = ruleIndexWhere(rules, [](const QJsonObject &r) {
            return r["domain"].toArray().contains("domain:mp.microsoft.com") &&
                   r["outboundTag"].toString() == "proxy";
        });
        auto iUserDomain = ruleIndexWhere(rules, [](const QJsonObject &r) {
            return r["domain"].toArray().contains("domain:proxy.example");
        });
        CHECK(iBlock >= 0, "v2ray app block rule (wildcard entry dropped)");
        CHECK(iDirect >= 0, "v2ray app direct rule (telegram -> telegram.exe)");
        CHECK(iProxyName >= 0, "v2ray app proxy rule lowercased chrome.exe");
        CHECK(iProxyPath >= 0, "v2ray app proxy path rule");
        CHECK(iMs >= 0, "v2ray Microsoft domain rule -> proxy");
        CHECK(iBlock < iDirect && iDirect < iProxyName, "v2ray app rule order block<direct<proxy");
        CHECK(iProxyName < iUserDomain && iMs < iUserDomain, "v2ray app/MS rules before user domain rules");
        // inbound constraint
        CHECK(rules[iProxyName].toObject()["inboundTag"].toArray().contains("socks-in"),
              "v2ray app rule constrained to user inbounds");
        // MS domains in remote DNS list
        bool msDns = false;
        for (auto v: cfg["dns"].toObject()["servers"].toArray()) {
            if (v.toObject()["domains"].toArray().contains("domain:windowsupdate.com")) msDns = true;
        }
        CHECK(msDns, "v2ray Microsoft domains in remote DNS");
    }
    // MS off -> no MS rule; app rules remain
    ds->ms_services_proxy = false;
    {
        auto cfg = NekoRay::BuildConfig(makeVless(), false, false)->coreConfig;
        auto rules = rulesOf(cfg, false);
        CHECK(ruleIndexWhere(rules, [](const QJsonObject &r) {
                  return r["domain"].toArray().contains("domain:mp.microsoft.com");
              }) < 0,
              "v2ray no Microsoft rule when option off");
    }
    ds->ms_services_proxy = true;

    // ---- app routing + MS rules, sing-box ----
    NekoRay::coreType = NekoRay::CoreType::SING_BOX;
    {
        auto cfg = NekoRay::BuildConfig(makeVless(), false, false)->coreConfig;
        auto rules = rulesOf(cfg, true);
        auto iProxy = ruleIndexWhere(rules, [](const QJsonObject &r) {
            return r["process_name"].toArray().contains("chrome.exe") &&
                   r["outbound"].toString() == "proxy";
        });
        auto iPath = ruleIndexWhere(rules, [](const QJsonObject &r) {
            return r["process_path"].toArray().contains("c:\\games\\game.exe");
        });
        auto iDirect = ruleIndexWhere(rules, [](const QJsonObject &r) {
            return r["process_name"].toArray().contains("telegram.exe") &&
                   r["outbound"].toString() == "bypass";
        });
        auto iBlock = ruleIndexWhere(rules, [](const QJsonObject &r) {
            return r["process_name"].toArray().contains("malware.exe") &&
                   r["outbound"].toString() == "block";
        });
        auto iMs = ruleIndexWhere(rules, [](const QJsonObject &r) {
            return r["domain_suffix"].toArray().contains("mp.microsoft.com") &&
                   r["outbound"].toString() == "proxy";
        });
        auto iUser = ruleIndexWhere(rules, [](const QJsonObject &r) {
            return r["domain_suffix"].toArray().contains("proxy.example");
        });
        CHECK(iProxy >= 0 && iPath >= 0 && iDirect >= 0 && iBlock >= 0,
              "sing-box app rules name/path/direct/block");
        CHECK(iMs >= 0, "sing-box Microsoft domain_suffix rule -> proxy");
        CHECK(iBlock < iDirect && iDirect < iProxy && iMs < iUser,
              "sing-box app/MS rules before user domain rules");
        CHECK(rules[iProxy].toObject()["inbound"].toArray().contains("mixed-in"),
              "sing-box app rule constrained to user inbounds");
    }
    NekoRay::coreType = NekoRay::CoreType::V2RAY;
    ds->app_proxy_process = ds->app_direct_process = ds->app_block_process = "";
    ds->routing->proxy_domain = ds->routing->direct_domain = "";

    // ---- MsServices script building / parsing ----
    {
        auto script = NekoRay::ms::BuildApplyScript(
            2081, {"Microsoft.WindowsStore_8wekyb3d8bbwe", "Microsoft.StorePurchaseApp_8wekyb3d8bbwe"},
            "C:\\cfg\\ms-services.log");
        CHECK(script.contains("CheckNetIsolation.exe LoopbackExempt -a -n=Microsoft.WindowsStore_8wekyb3d8bbwe"),
              "apply script loopback add Store");
        CHECK(script.contains("netsh winhttp set proxy proxy-server=\"127.0.0.1:2081\""),
              "apply script winhttp set proxy");
        CHECK(script.contains("netsh winhttp set advproxy"), "apply script advproxy");
        CHECK(script.contains("NEKORAY_MS_DONE"), "apply script done marker");

        auto restore = NekoRay::ms::BuildRestoreScript(
            "", "", {"Microsoft.WindowsStore_8wekyb3d8bbwe"}, "C:\\cfg\\ms-services.log");
        CHECK(restore.contains("LoopbackExempt -d -n=Microsoft.WindowsStore_8wekyb3d8bbwe"),
              "restore script loopback delete only ours");
        CHECK(restore.contains("netsh winhttp reset proxy"), "restore script reset when previously direct");
        CHECK(!restore.contains("LoopbackExempt -c"), "restore never clears all exemptions");

        auto restore2 = NekoRay::ms::BuildRestoreScript("10.0.0.1:8080", "<local>;*.corp",
                                                        {}, "C:\\cfg\\ms-services.log");
        CHECK(restore2.contains("proxy-server=\"10.0.0.1:8080\""), "restore script previous proxy");
        CHECK(restore2.contains("bypass-list=\"<local>;*.corp\""), "restore script previous bypass");

        QString proxy, bypass;
        CHECK(NekoRay::ms::ParseWinHttpShow(
                  "Current WinHTTP proxy settings:\r\n\r\n    Proxy Server(s) :  127.0.0.1:2081\r\n"
                  "    Bypass List     :  <local>;localhost\r\n", &proxy, &bypass) &&
                  proxy == "127.0.0.1:2081" && bypass == "<local>;localhost",
              "parse winhttp show proxy");
        CHECK(!NekoRay::ms::ParseWinHttpShow(
                  "Current WinHTTP proxy settings:\r\n\r\n    Direct access (no proxy server).\r\n",
                  &proxy, &bypass) && proxy.isEmpty(),
              "parse winhttp direct access");

        auto fams = NekoRay::ms::ParseLoopbackList(
            "List Loopback Exempted AppContainers \r\n"
            "[1] -----------------------------------------------------------------\r\n"
            "Name: microsoft.windowsstore_8wekyb3d8bbwe\r\nSID: S-1-15-2-1\r\n\r\n"
            "[2] -----------------------------------------------------------------\r\n"
            "Name: Microsoft.StorePurchaseApp_8wekyb3d8bbwe\r\nSID: S-1-15-2-2\r\n");
        CHECK(fams.size() == 2 && fams[0].contains("windowsstore", Qt::CaseInsensitive),
              "parse loopback exempt list");
        CHECK(NekoRay::ms::FallbackPackageFamilies().contains("Microsoft.WindowsStore_8wekyb3d8bbwe"),
              "fallback families include Store");
    }

    // ---- subscription full-replace ----
    {
        QDir().mkpath("profiles");
        QDir().mkpath("groups");
        auto *pm = NekoRay::profileManager;
        auto group = NekoRay::ProfileManager::NewGroup();
        group->name = "Khodam";
        pm->AddGroup(group);
        int gid = group->id;

        auto addOld = [&](const QString &name, const QString &host) {
            auto ent = NekoRay::ProfileManager::NewProxyEntity("vless");
            auto *bean = ent->TrojanVLESSBean();
            bean->name = name;
            bean->serverAddress = host;
            bean->serverPort = 443;
            bean->password = "11111111-2222-3333-4444-555555555555";
            bean->stream->security = "tls";
            bean->stream->sni = host;
            pm->AddProfile(ent, gid);
            return ent;
        };
        auto oldA = addOld("Alpha", "a.example.com");
        auto oldB = addOld("Beta", "b.example.com");
        auto oldC = addOld("Gamma", "c.example.com");
        group->url = "http://127.0.0.1/sub";
        group->manually_column_width = true;
        group->column_width = {10, 20, 30};
        group->Save();
        ds->started_id = oldB->id;  // Beta running
        ds->remember_id = oldB->id;

        QStringList uiMessages;
        MW_dialog_message_sync = [&](const QString &sender, const QString &info) {
            uiMessages << sender + ":" + info;
            if (info == "stop-running") ds->started_id = -1919;
            if (info.startsWith("start-profile,")) ds->started_id = info.split(",")[1].toInt();
        };
        MW_dialog_message = [](const QString &, const QString &) {};

        // Panel order: Beta, Alpha, Beta(duplicate), Delta. Gamma gone.
        auto link = [](const QString &name, const QString &host) {
            return QString("vless://11111111-2222-3333-4444-555555555555@%1:443"
                           "?security=tls&sni=%1&type=tcp#%2")
                .arg(host, name);
        };
        QString body = link("Beta", "b.example.com") + "\n" + link("Alpha", "a.example.com") + "\n" +
                       link("Beta", "b.example.com") + "\n" + link("Delta", "d.example.com") + "\n";

        QTcpServer server;
        QString servedBody = body;
        QObject::connect(&server, &QTcpServer::newConnection, [&] {
            auto *sock = server.nextPendingConnection();
            QObject::connect(sock, &QTcpSocket::readyRead, [sock, &servedBody] {
                sock->readAll();
                auto payload = servedBody.toUtf8();
                sock->write("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " +
                            QByteArray::number(payload.size()) + "\r\nConnection: close\r\n\r\n" + payload);
                sock->disconnectFromHost();
            });
        });
        CHECK(server.listen(QHostAddress::LocalHost, 0), "sub test server listen");
        auto url = QString("http://127.0.0.1:%1/sub").arg(server.serverPort());
        group->url = url;
        group->Save();

        NekoRay::sub::groupUpdater->Update(url, gid, false);

        auto profiles = group->ProfilesWithOrder();
        QStringList names;
        for (const auto &ent: profiles) names << ent->bean->name;
        CHECK(names == QStringList({"Beta", "Alpha", "Beta", "Delta"}),
              "full-replace panel order incl duplicate: " + names.join(","));
        CHECK(pm->GetProfile(oldA->id) == nullptr && pm->GetProfile(oldB->id) == nullptr &&
                  pm->GetProfile(oldC->id) == nullptr,
              "all old profiles removed even unchanged");
        CHECK(group->order.size() == 4 && group->order[0] == profiles[0]->id,
              "group order = panel order");
        CHECK(group->manually_column_width && group->column_width == QList<int>({10, 20, 30}),
              "group settings preserved");
        CHECK(uiMessages.contains("SubUpdater:stop-running"), "running profile stopped for replace");
        CHECK(ds->started_id == profiles[0]->id, "running Beta rematched to first new Beta and restarted");
        CHECK(ds->remember_id == profiles[0]->id || ds->remember_id == oldB->id,
              "remember id follows rematch (via start)");

        // Unchanged subscription again: still full replace, order kept,
        // ids change again.
        auto idsBefore = group->order;
        NekoRay::sub::groupUpdater->Update(url, gid, false);
        profiles = group->ProfilesWithOrder();
        names.clear();
        for (const auto &ent: profiles) names << ent->bean->name;
        CHECK(names == QStringList({"Beta", "Alpha", "Beta", "Delta"}),
              "unchanged subscription still re-listed in panel order");
        CHECK(group->order != idsBefore, "unchanged subscription gets fresh ids (complete removal)");
        CHECK(ds->started_id == profiles[0]->id, "running rematched again");

        // Broken/empty panel response must not wipe the group.
        servedBody = "this is not a subscription";
        auto countBefore = group->Profiles().size();
        NekoRay::sub::groupUpdater->Update(url, gid, false);
        CHECK(group->Profiles().size() == countBefore, "empty panel response keeps existing profiles");
    }

    qInfo() << "checks:" << checks << "failures:" << failures;
    return failures == 0 ? 0 : 1;
}
