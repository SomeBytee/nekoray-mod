#include "SplitAdapterDns.hpp"

#include "main/AppLog.hpp"
#include "main/NekoRay.hpp"

#include <QDir>
#include <QFile>
#include <QHostAddress>
#include <QProcess>
#include <QTcpServer>
#include <QTcpSocket>
#include <QThread>
#include <QUdpSocket>

#include <atomic>
#include <thread>
#include <vector>

#ifdef Q_OS_WIN
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#undef SW_HIDE
#undef SW_NORMAL
#undef SW_SHOWMINIMIZED

#include "3rdparty/WinCommander.hpp"
#include "sys/windows/guihelper.h"
#endif

namespace NekoRay::splitdns {

    namespace {
        void LogBoth(const QString &message) {
            applog::Event(message);
            if (MW_show_log) MW_show_log(message);
        }

        bool ReadExact(QTcpSocket &socket, QByteArray &out, int size,
                       int timeoutMs) {
            out.clear();
            while (out.size() < size) {
                if (socket.bytesAvailable() == 0 &&
                    !socket.waitForReadyRead(timeoutMs))
                    return false;
                const auto chunk = socket.read(size - out.size());
                if (chunk.isEmpty()) return false;
                out += chunk;
            }
            return true;
        }
    } // namespace

    QByteArray ForwardDnsQuery(int socksPort, const QByteArray &query,
                               int timeoutMs) {
        if (socksPort <= 0 || query.size() < 12) return QByteArray();
        QTcpSocket socket;
        socket.connectToHost(QHostAddress::LocalHost, quint16(socksPort));
        if (!socket.waitForConnected(timeoutMs)) return QByteArray();
        // SOCKS5 no-auth CONNECT 1.1.1.1:53. The private
        // core's port-53 rule sends this dns-out through
        // the pinned Split config (resolver 1.1.1.1).
        const QByteArray greeting("\x05\x01\x00", 3);
        if (socket.write(greeting) != greeting.size() ||
            !socket.waitForBytesWritten(timeoutMs))
            return QByteArray();
        QByteArray reply;
        if (!ReadExact(socket, reply, 2, timeoutMs) ||
            quint8(reply[0]) != 0x05 || quint8(reply[1]) != 0x00)
            return QByteArray();
        QByteArray request;
        request.append(char(0x05)).append(char(0x01)).append(char(0x00));
        request.append(char(0x01)); // IPv4
        request.append(char(1)).append(char(1)).append(char(1)).append(char(1));
        request.append(char(0)).append(char(53));
        if (socket.write(request) != request.size() ||
            !socket.waitForBytesWritten(timeoutMs))
            return QByteArray();
        if (!ReadExact(socket, reply, 4, timeoutMs) ||
            quint8(reply[1]) != 0x00)
            return QByteArray();
        int addrLen = 0;
        if (quint8(reply[3]) == 0x01) addrLen = 4;
        else if (quint8(reply[3]) == 0x04) addrLen = 16;
        else if (quint8(reply[3]) == 0x03) {
            QByteArray lenByte;
            if (!ReadExact(socket, lenByte, 1, timeoutMs))
                return QByteArray();
            addrLen = quint8(lenByte[0]);
        } else {
            return QByteArray();
        }
        QByteArray rest;
        if (!ReadExact(socket, rest, addrLen + 2, timeoutMs))
            return QByteArray();
        QByteArray framed;
        framed.append(char(query.size() >> 8))
            .append(char(query.size() & 0xFF));
        framed += query;
        if (socket.write(framed) != framed.size() ||
            !socket.waitForBytesWritten(timeoutMs))
            return QByteArray();
        QByteArray lenBytes;
        if (!ReadExact(socket, lenBytes, 2, timeoutMs))
            return QByteArray();
        const int responseSize =
            (quint8(lenBytes[0]) << 8) | quint8(lenBytes[1]);
        if (responseSize < 12 || responseSize > 65535)
            return QByteArray();
        QByteArray response;
        if (!ReadExact(socket, response, responseSize, timeoutMs))
            return QByteArray();
        return response;
    }

    bool SelfTest(int socksPort, QString *detailOut) {
        const auto query = BuildDnsQuery(0x4E4B, QStringLiteral("example.com"));
        const auto response = ForwardDnsQuery(socksPort, query, 3500);
        const bool ok = response.size() >= 12 &&
                        quint8(response[0]) == 0x4E &&
                        quint8(response[1]) == 0x4B &&
                        (quint8(response[2]) & 0x80) != 0;
        if (detailOut)
            *detailOut = ok ? QStringLiteral("example.com A answered via dns-out")
                            : QStringLiteral("no answer via private core dns-out");
        return ok;
    }

    struct LocalDnsListener::Impl {
        std::atomic<bool> stop{false};
        std::atomic<int> inFlight{0};
        std::atomic<int> socksPort{0};
        std::vector<std::thread> threads;
        std::shared_ptr<QUdpSocket> udp4;
        std::shared_ptr<QUdpSocket> udp6;
        QTcpServer *tcp4 = nullptr;
        QTcpServer *tcp6 = nullptr;
    };

    LocalDnsListener::LocalDnsListener() : impl_(std::make_shared<Impl>()) {}
    LocalDnsListener::~LocalDnsListener() { stop(); }

    bool LocalDnsListener::start(int socksPort, QString *errorOut,
                                 bool *v6OkOut) {
        if (running_.load()) return true;
        socksPort_.store(socksPort);
        impl_->socksPort.store(socksPort);
        impl_->stop.store(false);
        auto fail = [&](const QString &message) {
            if (errorOut) *errorOut = message;
            stop();
            return false;
        };
        impl_->udp4 = std::make_shared<QUdpSocket>();
        if (!impl_->udp4->bind(QHostAddress::LocalHost, 53))
            return fail(QStringLiteral("cannot bind 127.0.0.1:53 UDP (%1); "
                                       "another DNS service may be running")
                            .arg(impl_->udp4->errorString()));
        impl_->tcp4 = new QTcpServer;
        if (!impl_->tcp4->listen(QHostAddress::LocalHost, 53))
            return fail(QStringLiteral("cannot bind 127.0.0.1:53 TCP (%1)")
                            .arg(impl_->tcp4->errorString()));
        bool v6Ok = true;
        impl_->udp6 = std::make_shared<QUdpSocket>();
        impl_->tcp6 = new QTcpServer;
        if (!impl_->udp6->bind(QHostAddress::LocalHostIPv6, 53) ||
            !impl_->tcp6->listen(QHostAddress::LocalHostIPv6, 53)) {
            v6Ok = false;
            impl_->udp6.reset();
            delete impl_->tcp6;
            impl_->tcp6 = nullptr;
        }
        if (v6OkOut) *v6OkOut = v6Ok;
        running_.store(true);

        auto impl = impl_;
        auto handleQuery = [impl](const QByteArray &query,
                                  const QString &client) -> QByteArray {
            quint16 qtype = 0;
            const QString name = DnsQueryName(query, &qtype);
            applog::Connection(
                QStringLiteral("dns-listener query name=%1 type=%2 client=%3 "
                               "decision=tunnel via private core dns-out "
                               "(adapter DNS -> local listener; Direct apps' "
                               "DNS also tunnels, traffic stays direct)")
                    .arg(name.isEmpty() ? QStringLiteral("(unparsable)") : name,
                         DnsTypeName(qtype), client));
            if (impl->inFlight.fetch_add(1) >= 64) {
                impl->inFlight.fetch_sub(1);
                return BuildServfail(query);
            }
            QByteArray response = ForwardDnsQuery(impl->socksPort.load(), query);
            impl->inFlight.fetch_sub(1);
            if (response.isEmpty()) {
                applog::Connection(
                    QStringLiteral("dns-listener FAILED name=%1 type=%2 "
                                   "(SERVFAIL returned; private core/config "
                                   "did not answer)")
                        .arg(name, DnsTypeName(qtype)));
                return BuildServfail(query);
            }
            return response;
        };

        auto udpLoop = [this, handleQuery](std::shared_ptr<QUdpSocket> socket) {
            while (!impl_->stop.load()) {
                if (!socket->waitForReadyRead(250)) continue;
                while (socket->hasPendingDatagrams()) {
                    QByteArray query;
                    query.resize(int(socket->pendingDatagramSize()));
                    QHostAddress sender;
                    quint16 senderPort = 0;
                    const qint64 read = socket->readDatagram(
                        query.data(), query.size(), &sender, &senderPort);
                    if (read <= 0) continue;
                    query.resize(int(read));
                    const QString client =
                        sender.toString() + ':' + QString::number(senderPort);
                    std::thread([socket, query, sender, senderPort, client,
                                 handleQuery] {
                        const QByteArray response = handleQuery(query, client);
                        if (!response.isEmpty())
                            socket->writeDatagram(response, sender, senderPort);
                    }).detach();
                }
            }
        };
        auto tcpLoop = [this, handleQuery](QTcpServer *server) {
            while (!impl_->stop.load()) {
                if (!server->waitForNewConnection(250)) continue;
                QTcpSocket *client = server->nextPendingConnection();
                if (client == nullptr) continue;
                std::thread([client, handleQuery] {
                    QByteArray lenBytes;
                    if (ReadExact(*client, lenBytes, 2, 5000)) {
                        const int size =
                            (quint8(lenBytes[0]) << 8) | quint8(lenBytes[1]);
                        QByteArray query;
                        if (size >= 12 && size <= 65535 &&
                            ReadExact(*client, query, size, 5000)) {
                            const QByteArray response = handleQuery(
                                query, client->peerAddress().toString());
                            QByteArray framed;
                            framed.append(char(response.size() >> 8))
                                .append(char(response.size() & 0xFF));
                            framed += response;
                            client->write(framed);
                            client->waitForBytesWritten(5000);
                        }
                    }
                    client->disconnectFromHost();
                    delete client;
                }).detach();
            }
        };
        impl_->threads.emplace_back(udpLoop, impl_->udp4);
        impl_->threads.emplace_back(tcpLoop, impl_->tcp4);
        if (impl_->udp6) impl_->threads.emplace_back(udpLoop, impl_->udp6);
        if (impl_->tcp6) impl_->threads.emplace_back(tcpLoop, impl_->tcp6);
        return true;
    }

    void LocalDnsListener::stop() {
        impl_->stop.store(true);
        for (auto &thread : impl_->threads)
            if (thread.joinable()) thread.join();
        impl_->threads.clear();
        // Detached per-query threads capture the shared Impl
        // (never `this`); wait bounded for them to finish
        // before deleting sockets they may write to.
        for (int i = 0; i < 200 && impl_->inFlight.load() > 0; i++)
            QThread::msleep(25);
        impl_->udp4.reset();
        impl_->udp6.reset();
        delete impl_->tcp4;
        delete impl_->tcp6;
        impl_->tcp4 = impl_->tcp6 = nullptr;
        running_.store(false);
    }

#ifdef Q_OS_WIN
    namespace {
        QString RunCapture(const QString &program, const QStringList &args,
                           int timeoutMs = 30000) {
            QProcess proc;
            proc.setProcessChannelMode(QProcess::MergedChannels);
            proc.start(program, args);
            if (!proc.waitForStarted(5000)) return QString();
            if (!proc.waitForFinished(timeoutMs)) {
                proc.kill();
                proc.waitForFinished(2000);
                return QString();
            }
            return QString::fromLocal8Bit(proc.readAll());
        }

        QList<AdapterDns> SnapshotAdapters() {
            // Registry NameServer = static DNS (exact),
            // DhcpNameServer = DHCP-assigned. Only Up
            // adapters with a gateway or DNS servers;
            // loopback and nekoray-tun excluded.
            const QString script = QStringLiteral(
                "$ErrorActionPreference='SilentlyContinue';"
                "$result=@();"
                "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and "
                "$_.Name -ne 'nekoray-tun' -and "
                "$_.InterfaceDescription -notmatch 'Loopback' } | "
                "ForEach-Object {"
                "$guid=$_.InterfaceGuid.ToString();"
                "$cfg=Get-NetIPConfiguration -InterfaceAlias $_.Name;"
                "$v4=Get-ItemProperty -Path \"HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\$guid\";"
                "$v6=Get-ItemProperty -Path \"HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters\\Interfaces\\$guid\";"
                "if ($cfg.IPv4DefaultGateway -or $cfg.IPv6DefaultGateway -or "
                "$v4.NameServer -or $v4.DhcpNameServer -or $v6.NameServer -or "
                "$v6.DhcpNameServer) {"
                "$result += [PSCustomObject]@{alias=$_.Name;guid=$guid;"
                "v4Static=[string]$v4.NameServer;v4Dhcp=[string]$v4.DhcpNameServer;"
                "v6Static=[string]$v6.NameServer;v6Dhcp=[string]$v6.DhcpNameServer}"
                "}};"
                "$result | ConvertTo-Json -Compress");
            const QString out = RunCapture(
                QStringLiteral("powershell.exe"),
                {QStringLiteral("-NoProfile"), QStringLiteral("-NonInteractive"),
                 QStringLiteral("-Command"), script});
            const int start = out.indexOf(QRegularExpression(QStringLiteral("[\\[\\{]")));
            if (start < 0) return {};
            return ParseSnapshotJson(out.mid(start).trimmed());
        }

        QString LogPath() {
            return QDir::toNativeSeparators(QDir::currentPath() +
                                            "/split-adapter-dns.log");
        }

        QString RunScriptElevated(const QString &scriptName,
                                  const QString &script, QString *error) {
            const QString logPath = LogPath();
            const QString scriptPath = QDir::currentPath() + "/" + scriptName;
            QFile::remove(logPath);
            QFile file(scriptPath);
            if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                if (error) *error = "cannot write " + scriptPath;
                return QString();
            }
            file.write(script.toLocal8Bit());
            file.close();
            if (Windows_IsInAdmin()) {
                QProcess proc;
                proc.setProcessChannelMode(QProcess::MergedChannels);
                proc.start("cmd.exe",
                           {"/c", QDir::toNativeSeparators(scriptPath)});
                if (!proc.waitForStarted(5000) ||
                    !proc.waitForFinished(120000)) {
                    if (error) *error = "elevated script did not finish";
                    return QString();
                }
            } else {
                LogBoth(QStringLiteral(
                    "[Split] DNS: administrator approval (UAC) is needed to "
                    "point adapter DNS at the local Split DNS listener "
                    "(restored exactly on Stop)..."));
                WinCommander::runProcessElevated(
                    "cmd.exe", {"/c", QDir::toNativeSeparators(scriptPath)}, "",
                    WinCommander::SW_HIDE, true);
            }
            QFile log(logPath);
            if (!log.open(QIODevice::ReadOnly)) {
                if (error)
                    *error = "administrator approval was declined or the "
                             "script did not run";
                return QString();
            }
            const QString content = QString::fromLocal8Bit(log.readAll());
            applog::Core("[adapter-dns script] " + content.trimmed());
            if (!content.contains("NEKORAY_SPLITDNS_DONE")) {
                if (error) *error = "script did not complete; see " + logPath;
                return QString();
            }
            return content;
        }

        QString MarkerPath() {
            const QString dir = applog::LogsDir();
            return dir.isEmpty() ? QString()
                                 : dir + "/adapter-dns-applied.marker";
        }

        void PersistSnapshot(const QList<AdapterDns> &snapshot) {
            dataStore->split_adapter_dns_snapshot = SnapshotToJson(snapshot);
            dataStore->split_adapter_dns_applied = true;
            dataStore->Save();
            applog::WriteSnapshotFile("adapter-dns-snapshot.json",
                                      SnapshotToJson(snapshot));
            const QString marker = MarkerPath();
            if (!marker.isEmpty()) {
                QFile file(marker);
                if (file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                    file.write("adapter DNS pointed at local Split DNS "
                               "listener; snapshot in DataStore + "
                               "adapter-dns-snapshot.json\n");
                    file.flush();
                    file.close();
                }
            }
        }

        void ClearPersisted() {
            dataStore->split_adapter_dns_applied = false;
            dataStore->split_adapter_dns_snapshot = "";
            dataStore->Save();
            const QString marker = MarkerPath();
            if (!marker.isEmpty()) QFile::remove(marker);
        }
    } // namespace

    bool AdapterDnsApplied() {
        return dataStore->split_adapter_dns_applied;
    }

    bool ApplyAdapterDns(bool setV6, QString *errorOut) {
        auto fail = [&](const QString &message) {
            if (errorOut) *errorOut = message;
            LogBoth("[Split] DNS WARNING: adapter DNS NOT switched (" +
                    message +
                    "); ProxiFyre DNS Proxy remains as fallback, adapter/"
                    "AdGuard may still see conventional DNS queries.");
            return false;
        };
        if (AdapterDnsApplied()) {
            // Leftover from a crashed session: restore the
            // original first so the new snapshot is exact,
            // never a snapshot of our own 127.0.0.1.
            QString restoreError;
            if (!RestoreAdapterDns(&restoreError))
                return fail("previous adapter DNS state could not be "
                            "restored first: " +
                            restoreError);
        }
        const auto snapshot = SnapshotAdapters();
        if (snapshot.isEmpty())
            return fail("no active adapter with gateway/DNS found");
        LogBoth("[Split] DNS adapter snapshot BEFORE switch: " +
                DescribeSnapshot(snapshot));
        PersistSnapshot(snapshot); // crash marker BEFORE change
        QString error;
        const QString content = RunScriptElevated(
            "split-adapter-dns-apply.bat",
            BuildApplyScript(snapshot, LogPath(), setV6), &error);
        if (content.isEmpty()) {
            // Nothing (or only part) changed: try to put
            // back whatever the script may have touched.
            QString restoreError;
            RestoreAdapterDns(&restoreError);
            return fail(error);
        }
        const auto now = SnapshotAdapters();
        LogBoth("[Split] DNS adapter state DURING Split: " +
                DescribeSnapshot(now));
        if (!SnapshotPointsAtLocal(now, setV6)) {
            QString restoreError;
            RestoreAdapterDns(&restoreError);
            return fail("verification failed: adapters do not all point "
                        "at 127.0.0.1" +
                        QString(setV6 ? "/::1" : "") +
                        " (restored original)");
        }
        LogBoth(QStringLiteral(
            "[Split] DNS adapter switched to local listener 127.0.0.1%1: "
            "Dnscache queries cannot escape to adapter/AdGuard while "
            "Split runs. Direct programs' DNS also tunnels; their "
            "traffic stays direct. Original DNS restored exactly on Stop.")
                    .arg(setV6 ? " / ::1" : ""));
        return true;
    }

    bool RestoreAdapterDns(QString *errorOut) {
        if (!AdapterDnsApplied()) return true;
        const auto snapshot =
            ParseSnapshotJson(dataStore->split_adapter_dns_snapshot);
        if (snapshot.isEmpty()) {
            if (errorOut)
                *errorOut = "saved adapter DNS snapshot is empty/unparsable";
            LogBoth("[Split] DNS WARNING: cannot restore adapter DNS, "
                    "saved snapshot empty. Check adapter DNS manually "
                    "(it may still point at 127.0.0.1).");
            return false;
        }
        LogBoth("[Split] DNS restoring adapter DNS to original: " +
                DescribeSnapshot(snapshot));
        QString error;
        const QString content = RunScriptElevated(
            "split-adapter-dns-restore.bat",
            BuildRestoreScript(snapshot, LogPath()), &error);
        if (content.isEmpty()) {
            if (errorOut) *errorOut = error;
            LogBoth("[Split] DNS WARNING: adapter DNS restore did not "
                    "run (" +
                    error +
                    "). Original was: " + DescribeSnapshot(snapshot) +
                    ". Snapshot kept; restore retried on next start. "
                    "Until then adapter DNS may point at 127.0.0.1 "
                    "with no listener.");
            return false;
        }
        const auto now = SnapshotAdapters();
        LogBoth("[Split] DNS adapter state AFTER restore: " +
                DescribeSnapshot(now));
        if (!SnapshotRestoredEqual(snapshot, now)) {
            if (errorOut)
                *errorOut = "restore verification mismatch";
            LogBoth("[Split] DNS WARNING: adapter DNS restore "
                    "verification mismatch. Expected: " +
                    DescribeSnapshot(snapshot) +
                    " | Now: " + DescribeSnapshot(now) +
                    ". Snapshot kept for next-start retry.");
            return false;
        }
        ClearPersisted();
        LogBoth("[Split] DNS adapter DNS restored exactly and verified.");
        return true;
    }

    void RecoverOnStartup() {
        if (!AdapterDnsApplied()) return;
        LogBoth("[Split] DNS: previous session left adapter DNS "
                "pointing at the local Split listener (crash/kill?); "
                "restoring original adapter DNS now.");
        QString error;
        RestoreAdapterDns(&error);
    }
#else
    bool AdapterDnsApplied() { return false; }
    bool ApplyAdapterDns(bool, QString *errorOut) {
        if (errorOut) *errorOut = "adapter DNS switch is Windows-only";
        return false;
    }
    bool RestoreAdapterDns(QString *) { return true; }
    void RecoverOnStartup() {}
#endif

} // namespace NekoRay::splitdns
