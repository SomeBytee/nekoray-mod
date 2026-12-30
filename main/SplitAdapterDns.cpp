#include "SplitAdapterDns.hpp"

// Windows headers first: iphlpapi.h (mod56) must be parsed
// before NekoRay_Utils.hpp defines its GetQuery macro.
#ifdef Q_OS_WIN
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#undef SW_HIDE
#undef SW_NORMAL
#undef SW_SHOWMINIMIZED
#endif

#include "main/AppLog.hpp"
#include "main/NekoRay.hpp"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QHostAddress>
#include <QProcess>
#include <QTcpServer>
#include <QTcpSocket>
#include <QThread>
#include <QUdpSocket>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

#ifdef Q_OS_WIN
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
        // mod60: A and AAAA, answers must be public (never
        // poisoned/private/fake) before adapter DNS moves.
        QStringList parts;
        for (quint16 qtype : {quint16(1), quint16(28)}) {
            const auto query = BuildDnsQuery(0x4E4B, QStringLiteral("example.com"), qtype);
            const auto response = ForwardDnsQuery(socksPort, query, 3500);
            int removed = 0; QStringList kept;
            const auto filtered = FilterPublicDnsAnswers(response, &removed, &kept);
            const bool ok = response.size() >= 12 &&
                            quint8(response[0]) == 0x4E &&
                            quint8(response[1]) == 0x4B &&
                            (quint8(response[2]) & 0x80) != 0 &&
                            !filtered.isEmpty();
            parts << QStringLiteral("%1 %2%3")
                         .arg(DnsTypeName(qtype), ok ? "ok" : "FAILED",
                              kept.isEmpty() ? QString()
                                             : " [" + kept.join(",") + "]");
            if (!ok) {
                if (detailOut) *detailOut = parts.join("; ") +
                    " (no public answer via private core dns-out)";
                return false;
            }
        }
        if (detailOut) *detailOut = "example.com " + parts.join("; ") + " via dns-out";
        return true;
    }


    namespace {
        bool DnsResponseUsable(const QByteArray &query,
                               const QByteArray &response) {
            return response.size() >= 12 && query.size() >= 2 &&
                   response[0] == query[0] && response[1] == query[1] &&
                   (quint8(response[2]) & 0x80) != 0;
        }
        QByteArray ForwardDnsTcp(const QHostAddress &server,
                                 const QByteArray &query, int timeoutMs) {
            QTcpSocket socket;
            socket.connectToHost(server, 53);
            if (!socket.waitForConnected(timeoutMs))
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
            const int size =
                (quint8(lenBytes[0]) << 8) | quint8(lenBytes[1]);
            if (size < 12 || size > 65535) return QByteArray();
            QByteArray response;
            if (!ReadExact(socket, response, size, timeoutMs))
                return QByteArray();
            return DnsResponseUsable(query, response) ? response
                                                      : QByteArray();
        }
    } // namespace

    // mod56: real answer from the ORIGINAL adapter
    // resolver, untouched. Direct socket from this process
    // (excluded from engine capture), so the query reaches
    // e.g. AdGuard 185.154.155.160 exactly as it would
    // without Split. UDP first, TCP on truncation/failure.
    QByteArray ForwardDnsQueryOriginal(const QStringList &servers,
                                       const QByteArray &query,
                                       int timeoutMs) {
        if (query.size() < 12) return QByteArray();
        int tried = 0;
        for (const auto &serverText : servers) {
            if (tried >= 3) break;
            const QHostAddress server(serverText.trimmed());
            if (server.isNull() || server.isLoopback()) continue;
            tried++;
            const int perServer = qMax(400, timeoutMs / 2);
            QUdpSocket socket;
            socket.connectToHost(server, 53);
            if (socket.state() == QAbstractSocket::ConnectedState &&
                socket.write(query) == query.size() &&
                socket.waitForReadyRead(perServer)) {
                QByteArray response;
                response.resize(int(socket.pendingDatagramSize()));
                const qint64 read = socket.readDatagram(
                    response.data(), response.size());
                if (read > 0) {
                    response.resize(int(read));
                    if (DnsResponseUsable(query, response)) {
                        if ((quint8(response[2]) & 0x02) == 0)
                            return response; // not truncated
                        const QByteArray tcp = ForwardDnsTcp(
                            server, query, perServer);
                        if (!tcp.isEmpty()) return tcp;
                        return response;
                    }
                }
            }
            const QByteArray tcp =
                ForwardDnsTcp(server, query, perServer);
            if (!tcp.isEmpty()) return tcp;
        }
        return QByteArray();
    }

#ifdef Q_OS_WIN
    namespace {
        // mod56 attribution: source port -> owning PID ->
        // exe path (+ ancestors for includeChildren). The
        // client socket stays open waiting for our answer,
        // so the extended table row is still there.
        DWORD PidForUdpPortUncached(quint16 port, bool v6) {
            ULONG size = 0;
            const ULONG family = v6 ? AF_INET6 : AF_INET;
            GetExtendedUdpTable(nullptr, &size, TRUE, family,
                                UDP_TABLE_OWNER_PID, 0);
            if (size == 0) return 0;
            std::vector<char> buf(size);
            if (GetExtendedUdpTable(buf.data(), &size, TRUE, family,
                                    UDP_TABLE_OWNER_PID, 0) != NO_ERROR)
                return 0;
            if (v6) {
                const auto *table =
                    reinterpret_cast<const MIB_UDP6TABLE_OWNER_PID *>(
                        buf.data());
                for (DWORD i = 0; i < table->dwNumEntries; i++) {
                    const auto &row = table->table[i];
                    if (ntohs(u_short(row.dwLocalPort)) == port)
                        return row.dwOwningPid;
                }
            } else {
                const auto *table =
                    reinterpret_cast<const MIB_UDPTABLE_OWNER_PID *>(
                        buf.data());
                for (DWORD i = 0; i < table->dwNumEntries; i++) {
                    const auto &row = table->table[i];
                    if (ntohs(u_short(row.dwLocalPort)) == port)
                        return row.dwOwningPid;
                }
            }
            return 0;
        }
        DWORD PidForTcpPort(quint16 clientPort, bool v6) {
            ULONG size = 0;
            const ULONG family = v6 ? AF_INET6 : AF_INET;
            GetExtendedTcpTable(nullptr, &size, TRUE, family,
                                TCP_TABLE_OWNER_PID_ALL, 0);
            if (size == 0) return 0;
            std::vector<char> buf(size);
            if (GetExtendedTcpTable(buf.data(), &size, TRUE, family,
                                    TCP_TABLE_OWNER_PID_ALL,
                                    0) != NO_ERROR)
                return 0;
            if (v6) {
                const auto *table =
                    reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID *>(
                        buf.data());
                for (DWORD i = 0; i < table->dwNumEntries; i++) {
                    const auto &row = table->table[i];
                    if (ntohs(u_short(row.dwLocalPort)) == clientPort &&
                        ntohs(u_short(row.dwRemotePort)) == 53)
                        return row.dwOwningPid;
                }
            } else {
                const auto *table =
                    reinterpret_cast<const MIB_TCPTABLE_OWNER_PID *>(
                        buf.data());
                for (DWORD i = 0; i < table->dwNumEntries; i++) {
                    const auto &row = table->table[i];
                    if (ntohs(u_short(row.dwLocalPort)) == clientPort &&
                        ntohs(u_short(row.dwRemotePort)) == 53)
                        return row.dwOwningPid;
                }
            }
            return 0;
        }
        // mod60 burst cache: browser start fires hundreds of
        // queries; scanning the extended UDP table per query
        // starved the listener. Snapshot port->pid for
        // 200 ms and reuse (client socket stays open while
        // waiting for our answer, so rows persist).
        DWORD PidForUdpPort(quint16 port, bool v6) {
            static std::mutex mutex;
            static std::unordered_map<quint32, DWORD> cache;
            static qint64 cachedAt = 0;
            {
                std::lock_guard<std::mutex> lock(mutex);
                const qint64 now = QDateTime::currentMSecsSinceEpoch();
                if (now - cachedAt <= 200) {
                    const auto it = cache.find((v6 ? 0x10000u : 0u) | port);
                    if (it != cache.end()) return it->second;
                } else {
                    cache.clear(); cachedAt = now;
                }
            }
            const DWORD pid = PidForUdpPortUncached(port, v6);
            std::lock_guard<std::mutex> lock(mutex);
            cache[(v6 ? 0x10000u : 0u) | port] = pid;
            return pid;
        }
        QString ExePathForPid(DWORD pid) {
            if (pid == 0) return QString();
            HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,
                                      FALSE, pid);
            if (proc == nullptr) return QString();
            wchar_t buffer[32768];
            DWORD used = DWORD(sizeof(buffer) / sizeof(buffer[0]));
            QString path;
            if (QueryFullProcessImageNameW(proc, 0, buffer, &used))
                path = QString::fromWCharArray(buffer, int(used));
            CloseHandle(proc);
            return path;
        }
        DWORD ParentPidFor(DWORD pid) {
            // Parent map cached 2 s: Toolhelp snapshot per
            // query would be wasteful under DNS bursts.
            static std::mutex mutex;
            static std::unordered_map<DWORD, DWORD> parents;
            static qint64 cachedAt = 0;
            std::lock_guard<std::mutex> lock(mutex);
            const qint64 now =
                QDateTime::currentMSecsSinceEpoch();
            if (now - cachedAt > 2000) {
                parents.clear();
                HANDLE snap = CreateToolhelp32Snapshot(
                    TH32CS_SNAPPROCESS, 0);
                if (snap != INVALID_HANDLE_VALUE) {
                    PROCESSENTRY32W entry;
                    entry.dwSize = sizeof(entry);
                    if (Process32FirstW(snap, &entry)) {
                        do {
                            parents[entry.th32ProcessID] =
                                entry.th32ParentProcessID;
                        } while (Process32NextW(snap, &entry));
                    }
                    CloseHandle(snap);
                }
                cachedAt = now;
            }
            const auto it = parents.find(pid);
            return it == parents.end() ? 0 : it->second;
        }
        bool IsOwnExeName(const QString &fileName) {
            static const QStringList own = {
                QStringLiteral("nekoray.exe"),
                QStringLiteral("nekoray_core.exe"),
                QStringLiteral("nekobox_core.exe"),
                QStringLiteral("appcore.exe"),
                QStringLiteral("hysteria.exe"),
                QStringLiteral("hysteria2.exe"),
                QStringLiteral("xray.exe"),
                QStringLiteral("xray-legacy.exe"),
                QStringLiteral("sshcore.exe"),
                QStringLiteral("wgcore.exe"),
                QStringLiteral("dnstt-client.exe"),
                QStringLiteral("slipstream-client.exe"),
                QStringLiteral("ovpncore.exe"),
                QStringLiteral("naive.exe"),
                QStringLiteral("updater.exe"),
                QStringLiteral("launcher.exe"),
                QStringLiteral("proxifyre.exe"),
            };
            for (const auto &name : own)
                if (fileName.compare(name, Qt::CaseInsensitive) == 0)
                    return true;
            return false;
        }
        DnsAttribution AttributeQuery(quint16 clientPort, bool isTcp,
                                      bool v6, bool includeChildren) {
            DnsAttribution who;
            const DWORD pid = isTcp ? PidForTcpPort(clientPort, v6)
                                    : PidForUdpPort(clientPort, v6);
            who.pid = int(pid);
            if (pid == 0) return who; // Unknown
            if (pid == 4 || pid == GetCurrentProcessId()) {
                who.kind = DnsAttribution::Kind::Own;
                return who;
            }
            const QString path = ExePathForPid(pid);
            if (path.isEmpty()) return who; // Unknown (protected)
            const QString fileName =
                path.section('\\', -1).section('/', -1);
            if (IsOwnExeName(fileName)) {
                who.kind = DnsAttribution::Kind::Own;
                who.candidatePaths << path;
                return who;
            }
            if (fileName.compare(QStringLiteral("svchost.exe"),
                                 Qt::CaseInsensitive) == 0 ||
                fileName.compare(QStringLiteral("dns.exe"),
                                 Qt::CaseInsensitive) == 0) {
                // Dnscache service: real owner unknowable.
                who.kind = DnsAttribution::Kind::Dnscache;
                return who;
            }
            who.kind = DnsAttribution::Kind::App;
            who.candidatePaths << path;
            if (includeChildren) {
                DWORD current = pid;
                for (int depth = 0; depth < 8; depth++) {
                    const DWORD parent = ParentPidFor(current);
                    if (parent == 0 || parent == 4 ||
                        parent == current)
                        break;
                    const QString parentPath = ExePathForPid(parent);
                    if (!parentPath.isEmpty() &&
                        !who.candidatePaths.contains(parentPath))
                        who.candidatePaths << parentPath;
                    current = parent;
                }
            }
            return who;
        }
    } // namespace
#else
    namespace {
        DnsAttribution AttributeQuery(quint16, bool, bool, bool) {
            return DnsAttribution(); // Unknown off Windows
        }
    } // namespace
#endif

    struct LocalDnsListener::Impl {
        std::atomic<bool> stop{false};
        std::atomic<int> inFlight{0};
        std::atomic<int> socksPort{0};
        std::vector<std::thread> threads;
        std::shared_ptr<QUdpSocket> udp4;
        std::shared_ptr<QUdpSocket> udp6;
        QTcpServer *tcp4 = nullptr;
        QTcpServer *tcp6 = nullptr;
        // mod56 fake-IP policy, replaced on live Apply.
        std::mutex policyMutex;
        FakeIpPolicy policy;
        // mod60 concurrency: queue for a forward slot
        // instead of SERVFAIL at 64 in flight (browser
        // burst). 512 concurrent forwards, wait up to 8 s.
        std::mutex slotMutex;
        std::condition_variable slotCv;
        std::mutex udpWriteMutex;
        bool AcquireSlot() {
            std::unique_lock<std::mutex> lock(slotMutex);
            if (!slotCv.wait_for(lock, std::chrono::seconds(8),
                                 [&] { return stop.load() || inFlight.load() < 512; }))
                return false;
            if (stop.load()) return false;
            inFlight.fetch_add(1);
            return true;
        }
        void ReleaseSlot() {
            inFlight.fetch_sub(1);
            std::lock_guard<std::mutex> lock(slotMutex);
            slotCv.notify_all();
        }
    };

    void LocalDnsListener::setSocksPort(int port) {
        socksPort_.store(port);
        if (impl_) impl_->socksPort.store(port); // mod60 bug fix
    }
    void LocalDnsListener::setPolicy(const FakeIpPolicy &policy) {
        std::lock_guard<std::mutex> lock(impl_->policyMutex);
        impl_->policy = policy;
    }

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
        // mod60: IPv6 UDP and TCP bind independently; a TCP
        // failure must not lose UDP ::1:53 (the main path),
        // which left IPv6 adapter DNS leaking/poisoned.
        impl_->udp6 = std::make_shared<QUdpSocket>();
        const bool v6Ok = impl_->udp6->bind(QHostAddress::LocalHostIPv6, 53);
        if (!v6Ok) impl_->udp6.reset();
        impl_->tcp6 = new QTcpServer;
        if (!impl_->tcp6->listen(QHostAddress::LocalHostIPv6, 53)) {
            delete impl_->tcp6;
            impl_->tcp6 = nullptr;
        }
        if (v6OkOut) *v6OkOut = v6Ok;
        running_.store(true);

        auto impl = impl_;
        auto handleQuery = [impl](const QByteArray &query,
                                  const QString &client,
                                  quint16 clientPort, bool isTcp,
                                  bool v6) -> QByteArray {
            quint16 qtype = 0;
            const QString name = DnsQueryName(query, &qtype);
            FakeIpPolicy policy;
            {
                std::lock_guard<std::mutex> lock(impl->policyMutex);
                policy = impl->policy;
            }
            const DnsAttribution who = AttributeQuery(
                clientPort, isTcp, v6, policy.includeChildren);
            auto logQuery = [&](const QString &decision,
                                const QString &detail) {
                applog::Connection(
                    QStringLiteral("dns-listener query name=%1 type=%2 "
                                   "client=%3 attribution=%4 "
                                   "decision=%5 %6")
                        .arg(name.isEmpty()
                                 ? QStringLiteral("(unparsable)")
                                 : name,
                             DnsTypeName(qtype), client,
                             who.Describe(), decision, detail));
            };
            auto forwardTunnel = [&]() -> QByteArray {
                if (!impl->AcquireSlot()) return BuildServfail(query);
                QByteArray response =
                    ForwardDnsQuery(impl->socksPort.load(), query);
                // mod60 public-answer guard: routed apps get
                // real public IPs only. Private/poisoned/
                // fake answers are stripped; all-private is
                // retried once, then SERVFAIL (never handed
                // to Brave, which blocks private answers).
                if (!response.isEmpty() && (qtype == 1 || qtype == 28) &&
                    splitfakeip::IsFakeableHostname(name.toStdString())) {
                    for (int attempt = 0; attempt < 2; attempt++) {
                        int removed = 0; QStringList kept;
                        const QByteArray filtered =
                            FilterPublicDnsAnswers(response, &removed, &kept);
                        if (!filtered.isEmpty()) {
                            if (removed > 0)
                                logQuery(QStringLiteral("real-tunnel-dns-out"),
                                         QStringLiteral("(stripped %1 private/poisoned answer(s); kept %2)")
                                             .arg(removed).arg(kept.join(",")));
                            response = filtered;
                            break;
                        }
                        applog::Connection(QStringLiteral(
                            "dns-listener POISONED answer name=%1 type=%2 "
                            "(only private/fake addresses via dns-out; %3)")
                            .arg(name, DnsTypeName(qtype),
                                 attempt == 0 ? "retrying" : "SERVFAIL"));
                        if (attempt == 0)
                            response = ForwardDnsQuery(impl->socksPort.load(), query);
                        else
                            response.clear();
                    }
                }
                impl->ReleaseSlot();
                if (response.isEmpty()) {
                    applog::Connection(
                        QStringLiteral("dns-listener FAILED name=%1 "
                                       "type=%2 (SERVFAIL returned; "
                                       "private core/config did not "
                                       "answer)")
                            .arg(name, DnsTypeName(qtype)));
                    return BuildServfail(query);
                }
                return response;
            };
            auto forwardOriginal = [&]() -> QByteArray {
                if (policy.originalServers.isEmpty()) {
                    logQuery(QStringLiteral("real-tunnel-dns-out"),
                             QStringLiteral("(no original adapter "
                                            "resolver known; tunnel "
                                            "fallback)"));
                    return forwardTunnel();
                }
                if (!impl->AcquireSlot()) return BuildServfail(query);
                QByteArray response = ForwardDnsQueryOriginal(
                    policy.originalServers, query);
                impl->ReleaseSlot();
                if (response.isEmpty()) {
                    logQuery(QStringLiteral("real-tunnel-dns-out"),
                             QStringLiteral("(original adapter "
                                            "resolver %1 did not "
                                            "answer; tunnel fallback)")
                                 .arg(policy.originalServers.join(
                                     QStringLiteral(", "))));
                    return forwardTunnel();
                }
                return response;
            };
            // Reverse PTR for a mapped fake address.
            if (qtype == 12 && policy.map) {
                const QString host =
                    FakeHostForReverseQuery(name, *policy.map);
                if (!host.isEmpty()) {
                    logQuery(QStringLiteral("fake-ip"),
                             QStringLiteral("ptr=%1").arg(host));
                    return BuildFakePtrResponse(query, host);
                }
            }
            if (DnsQueryClass(query) != 1) {
                logQuery(QStringLiteral("real-original-adapter"),
                         QStringLiteral("(non-IN class)"));
                return forwardOriginal();
            }
            const DnsDecision decision =
                DecideDns(policy, who, name);
            if (decision == DnsDecision::Fake) {
                if (qtype == 1 || qtype == 28) {
                    const uint32_t index =
                        policy.map ? policy.map->Allocate(
                                         name.toStdString())
                                   : 0;
                    if (index == 0) {
                        logQuery(
                            QStringLiteral("real-tunnel-dns-out"),
                            QStringLiteral("(fake pool exhausted/"
                                           "unavailable; tunnel "
                                           "fallback)"));
                        return forwardTunnel();
                    }
                    const QString fake =
                        qtype == 1
                            ? QString::fromStdString(
                                  splitfakeip::FakeIpv4String(index))
                            : QString::fromStdString(
                                  splitfakeip::FakeIpv6String(index));
                    logQuery(QStringLiteral("fake-ip"),
                             QStringLiteral("fake=%1 ttl=%2 (relay "
                                            "rewrites dest to %3, "
                                            "core dials by hostname "
                                            "through Split config)")
                                 .arg(fake,
                                      QString::number(
                                          splitfakeip::kFakeTtlSeconds),
                                      name));
                    return BuildFakeDnsResponse(query, qtype, index);
                }
                if (qtype == 64 || qtype == 65) {
                    logQuery(QStringLiteral("fake-ip"),
                             QStringLiteral("nodata (HTTPS/SVCB "
                                            "hints suppressed for "
                                            "fake name)"));
                    return BuildNodataResponse(query);
                }
                logQuery(QStringLiteral("real-tunnel-dns-out"),
                         QStringLiteral("(fake decision, non-A/AAAA "
                                        "type forwarded via dns-out)"));
                return forwardTunnel();
            }
            if (decision == DnsDecision::RealOriginal) {
                logQuery(QStringLiteral("real-original-adapter"),
                         QStringLiteral("resolver=%1 (untouched)")
                             .arg(policy.originalServers.isEmpty()
                                      ? QStringLiteral("(unknown)")
                                      : policy.originalServers.join(
                                            QStringLiteral(", "))));
                return forwardOriginal();
            }
            if (qtype == 64 || qtype == 65) {
                // mod60: HTTPS/SVCB hints/ECH must not carry
                // private/poisoned addresses to routed
                // browsers; NODATA forces A/AAAA + TCP SNI.
                logQuery(QStringLiteral("real-tunnel-dns-out"),
                         QStringLiteral("nodata (HTTPS/SVCB hints suppressed)"));
                return BuildNodataResponse(query);
            }
            logQuery(QStringLiteral("real-tunnel-dns-out"),
                     QStringLiteral("(routed/unattributable; dns-out via "
                                    "pinned Split config, resolver 1.1.1.1, "
                                    "public answers only)"));
            return forwardTunnel();
        };

        auto udpLoop = [this, handleQuery](std::shared_ptr<QUdpSocket> socket,
                                           bool v6) {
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
                    auto implCopy = impl_;
                    std::thread([socket, query, sender, senderPort, client,
                                 v6, handleQuery, implCopy] {
                        const QByteArray response = handleQuery(
                            query, client, senderPort, false, v6);
                        if (!response.isEmpty()) {
                            // QUdpSocket is not thread-safe.
                            std::lock_guard<std::mutex> lock(implCopy->udpWriteMutex);
                            socket->writeDatagram(response, sender, senderPort);
                        }
                    }).detach();
                }
            }
        };
        auto tcpLoop = [this, handleQuery](QTcpServer *server, bool v6) {
            while (!impl_->stop.load()) {
                if (!server->waitForNewConnection(250)) continue;
                QTcpSocket *client = server->nextPendingConnection();
                if (client == nullptr) continue;
                std::thread([client, v6, handleQuery] {
                    const quint16 clientPort = client->peerPort();
                    const QString clientText =
                        client->peerAddress().toString() + ':' +
                        QString::number(clientPort);
                    // Answer queries until the client closes
                    // (Dnscache may pipeline/reuse).
                    for (;;) {
                        QByteArray lenBytes;
                        if (!ReadExact(*client, lenBytes, 2, 5000))
                            break;
                        const int size =
                            (quint8(lenBytes[0]) << 8) | quint8(lenBytes[1]);
                        QByteArray query;
                        if (size < 12 || size > 65535 ||
                            !ReadExact(*client, query, size, 5000))
                            break;
                        const QByteArray response = handleQuery(
                            query, clientText, clientPort, true, v6);
                        QByteArray framed;
                        framed.append(char(response.size() >> 8))
                            .append(char(response.size() & 0xFF));
                        framed += response;
                        client->write(framed);
                        if (!client->waitForBytesWritten(5000)) break;
                    }
                    client->disconnectFromHost();
                    delete client;
                }).detach();
            }
        };
        impl_->threads.emplace_back(udpLoop, impl_->udp4, false);
        impl_->threads.emplace_back(tcpLoop, impl_->tcp4, false);
        if (impl_->udp6)
            impl_->threads.emplace_back(udpLoop, impl_->udp6, true);
        if (impl_->tcp6)
            impl_->threads.emplace_back(tcpLoop, impl_->tcp6, true);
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
        // mod56 fast Apply: Win32 adapter snapshot, no
        // PowerShell process. GetAdaptersAddresses gives
        // alias/GUID/status/gateway/DNS servers; the
        // registry NameServer/DhcpNameServer values give
        // the exact static-vs-DHCP mode per family (same
        // source mod55 read through PowerShell).
        QString RegistryDnsValue(const QString &familyKey,
                                 const QString &guid,
                                 const wchar_t *valueName) {
            const QString key =
                QStringLiteral("SYSTEM\\CurrentControlSet\\Services\\") +
                familyKey +
                QStringLiteral("\\Parameters\\Interfaces\\") + guid;
            wchar_t buffer[4096];
            DWORD size = sizeof(buffer);
            const LSTATUS status = RegGetValueW(
                HKEY_LOCAL_MACHINE,
                reinterpret_cast<LPCWSTR>(key.utf16()), valueName,
                RRF_RT_REG_SZ, nullptr, buffer, &size);
            if (status != ERROR_SUCCESS) return QString();
            return QString::fromWCharArray(buffer);
        }
        QString SockaddrToString(const SOCKADDR *addr) {
            if (addr == nullptr) return QString();
            if (addr->sa_family == AF_INET) {
                const auto *in =
                    reinterpret_cast<const sockaddr_in *>(addr);
                return QHostAddress(ntohl(in->sin_addr.s_addr))
                    .toString();
            }
            if (addr->sa_family == AF_INET6) {
                const auto *in6 =
                    reinterpret_cast<const sockaddr_in6 *>(addr);
                Q_IPV6ADDR bytes;
                memcpy(bytes.c, in6->sin6_addr.s6_addr, 16);
                return QHostAddress(bytes).toString();
            }
            return QString();
        }
        QList<AdapterDns> SnapshotAdapters() {
            QList<AdapterDns> out;
            ULONG size = 15000;
            std::vector<char> buf;
            ULONG result = ERROR_BUFFER_OVERFLOW;
            for (int attempt = 0; attempt < 3 &&
                                  result == ERROR_BUFFER_OVERFLOW;
                 attempt++) {
                buf.assign(size, 0);
                result = GetAdaptersAddresses(
                    AF_UNSPEC,
                    GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST |
                        GAA_FLAG_SKIP_MULTICAST,
                    nullptr,
                    reinterpret_cast<IP_ADAPTER_ADDRESSES *>(buf.data()),
                    &size);
            }
            if (result != NO_ERROR) return out;
            auto *adapter =
                reinterpret_cast<IP_ADAPTER_ADDRESSES *>(buf.data());
            for (; adapter != nullptr; adapter = adapter->Next) {
                if (adapter->OperStatus != IfOperStatusUp) continue;
                if (adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
                    continue;
                AdapterDns a;
                a.alias = QString::fromWCharArray(adapter->FriendlyName);
                a.guid = QString::fromLatin1(adapter->AdapterName);
                const QString description =
                    QString::fromWCharArray(adapter->Description);
                if (a.alias.isEmpty() ||
                    a.alias.compare(QStringLiteral("nekoray-tun"),
                                    Qt::CaseInsensitive) == 0 ||
                    description.contains(QStringLiteral("Loopback"),
                                         Qt::CaseInsensitive))
                    continue;
                for (auto *uni = adapter->FirstUnicastAddress;
                     uni != nullptr; uni = uni->Next) {
                    const auto fam = uni->Address.lpSockaddr
                                         ? uni->Address.lpSockaddr->sa_family : 0;
                    if (fam == AF_INET) a.v4Bound = true;
                    if (fam == AF_INET6) a.v6Bound = true;
                }
                QStringList adapterV4, adapterV6;
                for (auto *dns = adapter->FirstDnsServerAddress;
                     dns != nullptr; dns = dns->Next) {
                    const QString server =
                        SockaddrToString(dns->Address.lpSockaddr);
                    if (server.isEmpty()) continue;
                    if (server.contains(':')) adapterV6 << server;
                    else adapterV4 << server;
                }
                const QString v4Static = RegistryDnsValue(
                    QStringLiteral("Tcpip"), a.guid, L"NameServer");
                const QString v4Dhcp = RegistryDnsValue(
                    QStringLiteral("Tcpip"), a.guid,
                    L"DhcpNameServer");
                const QString v6Static = RegistryDnsValue(
                    QStringLiteral("Tcpip6"), a.guid, L"NameServer");
                const QString v6Dhcp = RegistryDnsValue(
                    QStringLiteral("Tcpip6"), a.guid,
                    L"DhcpNameServer");
                a.v4Static = !SplitServers(v4Static).isEmpty();
                a.v4Servers = a.v4Static
                                  ? SplitServers(v4Static)
                                  : !SplitServers(v4Dhcp).isEmpty()
                                        ? SplitServers(v4Dhcp)
                                        : adapterV4;
                a.v6Static = !SplitServers(v6Static).isEmpty();
                a.v6Servers = a.v6Static
                                  ? SplitServers(v6Static)
                                  : !SplitServers(v6Dhcp).isEmpty()
                                        ? SplitServers(v6Dhcp)
                                        : adapterV6;
                const bool hasGateway =
                    adapter->FirstGatewayAddress != nullptr;
                if (!hasGateway && a.v4Servers.isEmpty() &&
                    a.v6Servers.isEmpty())
                    continue;
                out << a;
            }
            return out;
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

    QList<AdapterDns> CurrentAdapterSnapshot() {
        return SnapshotAdapters();
    }
    QStringList CurrentOriginalDnsServers() {
        // While applied, the persisted snapshot holds the
        // original; otherwise the current adapter state is
        // the original. Never return our own listener.
        if (AdapterDnsApplied()) {
            const auto snapshot = ParseSnapshotJson(
                dataStore->split_adapter_dns_snapshot);
            if (!snapshot.isEmpty())
                return OriginalServersFromSnapshot(snapshot);
        }
        return OriginalServersFromSnapshot(SnapshotAdapters());
    }
    bool FlushResolverCache() {
        // DnsFlushResolverCache (dnsapi.dll), in-process:
        // no ipconfig.exe spawn on the Apply/Stop path.
        using FlushFn = BOOL(WINAPI *)();
        static FlushFn flush = []() -> FlushFn {
            HMODULE dll = LoadLibraryW(L"dnsapi.dll");
            if (dll == nullptr) return nullptr;
            return reinterpret_cast<FlushFn>(
                GetProcAddress(dll, "DnsFlushResolverCache"));
        }();
        return flush != nullptr && flush() != FALSE;
    }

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
        QList<AdapterDns> now;
        bool verified = false;
        for (int attempt = 0; attempt < 4 && !verified; attempt++) {
            if (attempt > 0) QThread::msleep(400);
            now = SnapshotAdapters();
            verified = SnapshotPointsAtLocal(now, setV6);
            LogBoth(QStringLiteral("[Split] DNS adapter verify attempt %1/4: %2 -- %3")
                        .arg(attempt + 1)
                        .arg(verified ? "OK all bound families at local listener"
                                      : "NOT switched yet (leak or lag)")
                        .arg(DescribeSnapshot(now)));
        }
        if (!verified) {
            QString restoreError;
            RestoreAdapterDns(&restoreError);
            return fail("verification failed after retries: adapters do not "
                        "all point at 127.0.0.1" +
                        QString(setV6 ? "/::1" : " (IPv6 listener down but IPv6 DNS present = leak)") +
                        " (restored original; Split+SNI keep working, "
                        "engine DNS Proxy fallback)");
        }
        LogBoth(QStringLiteral(
            "[Split] DNS adapter switched to local listener 127.0.0.1%1: "
            "routed apps get REAL public answers via dns-out through "
            "the pinned Split config (private/poisoned/fake stripped, "
            "SNI rescue retained), Direct/unlisted apps keep the "
            "original adapter resolver untouched. Engine DNS Proxy "
            "stays OFF while adapter DNS is switched (never both). "
            "Original DNS restored exactly on Stop.")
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
        QList<AdapterDns> now;
        bool restoredOk = false;
        for (int attempt = 0; attempt < 4 && !restoredOk; attempt++) {
            if (attempt > 0) QThread::msleep(400);
            now = SnapshotAdapters();
            restoredOk = SnapshotRestoredEqual(snapshot, now);
            LogBoth(QStringLiteral("[Split] DNS restore verify attempt %1/4: %2 -- %3")
                        .arg(attempt + 1).arg(restoredOk ? "OK exact" : "mismatch/lag")
                        .arg(DescribeSnapshot(now)));
        }
        if (!restoredOk) {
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
    QList<AdapterDns> CurrentAdapterSnapshot() { return {}; }
    QStringList CurrentOriginalDnsServers() { return {}; }
    bool FlushResolverCache() { return false; }
    bool AdapterDnsApplied() { return false; }
    bool ApplyAdapterDns(bool, QString *errorOut) {
        if (errorOut) *errorOut = "adapter DNS switch is Windows-only";
        return false;
    }
    bool RestoreAdapterDns(QString *) { return true; }
    void RecoverOnStartup() {}
#endif

} // namespace NekoRay::splitdns
