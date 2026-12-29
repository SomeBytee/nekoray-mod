#pragma once

// mod45: live Split editing relay.
//
// Header-only TCP+UDP loopback relay with a fixed span of slots.
// Slot i listens (TCP and UDP) on 127.0.0.1:(basePort + i) and
// forwards to 127.0.0.1:target[i], initially targetBase + i
// (slot 0 == basePort -> targetBase). The target of any slot can
// be retargeted atomically at runtime with SetTarget() /
// SetAllTargets() while the relay keeps running:
//
//   * Existing TCP connections keep the target they connected to
//     (the upstream socket is dialed once, at accept time), so
//     live edits never drop or reroute established flows.
//   * New TCP connections use the target current at accept time.
//   * UDP is checked per datagram: if a client's slot target has
//     changed since its session upstream was dialed, the upstream
//     is redialed to the new target, so the next datagram already
//     follows a live edit. Replies return via the slot listener.
//
// This is the mechanism that lets Split rules be edited live:
// ProxiFyre keeps pointing at the stable relay ports while the
// private core instances behind them are swapped by retargeting
// slots, with no stop/start and no dropped connections.
//
// mod56: SOCKS5 fake-IP dest rewrite. When a fake-IP map
// is set (main/SplitFakeIp.hpp), a TCP CONNECT / UDP
// datagram whose destination is a mapped fake IP
// (198.18.0.0/15 or 2001:db8::/32) is rewritten to the
// original hostname before reaching the private core, so
// the core dials by name through the pinned Split config.
// UDP replies are rewritten back to the fake dest the app
// sent to. Non-SOCKS / unmapped traffic passes byte-exact
// (blind fallback), existing connections are unaffected.
//
// Plain std + raw sockets only (Winsock on Windows, POSIX
// elsewhere), one poll thread, no Qt. All sockets are
// non-blocking; the poll loop also reaps idle UDP sessions.
// Stop() is idempotent, joins the thread and closes every
// socket; the relay object can be Started again afterwards.

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include "main/SplitFakeIp.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <cerrno>
#endif

namespace NekoRay::splitrelay {

class SplitRelay {
  public:
    SplitRelay() = default;
    ~SplitRelay() { Stop(); }
    SplitRelay(const SplitRelay &) = delete;
    SplitRelay &operator=(const SplitRelay &) = delete;

    // Listen on basePort .. basePort+span-1 (TCP+UDP, loopback),
    // slot i initially forwarding to targetBase+i. On failure
    // returns false, fills *err (if given) and leaves nothing
    // bound. Calling Start() while running restarts cleanly.
    bool Start(int basePort, int span, int targetBase, std::string *err) {
        Stop();
        auto fail = [&](const std::string &msg) {
            if (err) *err = msg;
            closeListeners();
            return false;
        };
        if (span < 1 || span > 256) return fail("span out of range");
        if (basePort < 1 || basePort + span - 1 > 65535) return fail("basePort out of range");
        if (targetBase < 1 || targetBase + span - 1 > 65535) return fail("targetBase out of range");
        if (!ensureWsa()) return fail("WSAStartup failed");

        basePort_ = basePort;
        span_ = span;
        targets_.clear();
        for (int i = 0; i < span; i++)
            targets_.push_back(std::make_unique<std::atomic<int>>(targetBase + i));

        for (int i = 0; i < span; i++) {
            const int port = basePort + i;
            Sock tcp = makeListener(SOCK_STREAM, port);
            if (tcp == kInvalid) return fail("tcp bind/listen failed on port " + std::to_string(port) + ": " + lastError());
            Sock udp = makeListener(SOCK_DGRAM, port);
            if (udp == kInvalid) {
                closeSock(tcp);
                return fail("udp bind failed on port " + std::to_string(port) + ": " + lastError());
            }
            tcpListeners_.push_back(tcp);
            udpListeners_.push_back(udp);
        }

        running_.store(true);
        thread_ = std::thread([this] { loop(); });
        if (err) err->clear();
        return true;
    }

    // Atomically retarget one slot. Existing TCP connections are
    // unaffected; new TCP connections and subsequent UDP
    // datagrams use the new port. Out-of-range slot/port ignored.
    void SetTarget(int slot, int port) {
        if (slot < 0 || slot >= span_ || port < 1 || port > 65535) return;
        if (slot < (int)targets_.size()) targets_[slot]->store(port);
    }

    // Atomically retarget every slot: slot i -> targetBase+i.
    void SetAllTargets(int targetBase) {
        for (int i = 0; i < span_ && i < (int)targets_.size(); i++) {
            const int port = targetBase + i;
            if (port >= 1 && port <= 65535) targets_[i]->store(port);
        }
    }

    // Current target port of a slot, or -1 if out of range.
    int targetPort(int slot) const {
        if (slot < 0 || slot >= (int)targets_.size()) return -1;
        return targets_[slot]->load();
    }

    // Stop the poll thread and close listeners, live TCP pairs
    // and UDP sessions. Idempotent; safe when never started.
    void Stop() {
        running_.store(false);
        if (thread_.joinable()) thread_.join();
        // Thread is gone (or never ran): it owned pairs/sessions
        // and closed them on exit; listeners are closed here.
        closeListeners();
        active_.store(0);
    }

    // mod46: live connections whose upstream target lies in
    // [base, base+span). A generation may only be torn down
    // when this is 0 AND no slot points at it any more.
    long activeForTargetRange(int base, int span) const {
        std::lock_guard<std::mutex> lock(countsMutex_);
        long n = 0;
        for (const auto &[port, c] : targetCounts_)
            if (port >= base && port < base + span) n += c;
        return n;
    }
    // mod56: fake-IP map for SOCKS dest rewriting (shared
    // with the DNS listener; persists across Apply, cleared
    // on Stop after adapter restore + cache flush).
    void SetFakeIpMap(
        std::shared_ptr<splitfakeip::FakeIpMap> map) {
        std::lock_guard<std::mutex> lock(fakeMapMutex_);
        fakeMap_ = std::move(map);
    }
    int basePort() const { return basePort_; }
    int span() const { return span_; }
    bool running() const { return running_.load(); }
    // Live TCP pairs + UDP sessions currently relayed.
    long activeConnections() const { return active_.load(); }

  private:
#ifdef _WIN32
    using Sock = SOCKET;
    static constexpr Sock kInvalid = INVALID_SOCKET;
#else
    using Sock = int;
    static constexpr Sock kInvalid = -1;
#endif

    struct TcpPair {
        Sock client = kInvalid;
        Sock upstream = kInvalid;
        bool connecting = false;
        bool clientEof = false;
        bool upstreamEof = false;
        bool upstreamWriteShut = false;
        bool clientWriteShut = false;
        int target = 0; // upstream port dialed at accept (mod46)
        std::string c2u; // client -> upstream, pre-SOCKS-parse
        std::string c2uReady; // parsed, ready to send upstream
        std::string u2c; // upstream -> client pending
        // mod56 SOCKS handshake state for fake-IP rewrite.
        enum class SocksState { Greeting, Request, Blind };
        SocksState socksState = SocksState::Greeting;
    };

    struct UdpSession {
        Sock upstream = kInvalid;
        // POSIX only: connected socket bound to the slot port
        // (SO_REUSEPORT) used to send replies back to the client
        // with the slot port as source, and to receive that
        // client's later datagrams directly. Windows replies via
        // sendto() on the listener and leaves this kInvalid.
        Sock downstream = kInvalid;
        int slot = 0;
        int target = 0; // port upstream is connected to
        sockaddr_in client{};
        std::chrono::steady_clock::time_point lastSeen;
        // mod56: last fake dest rewritten in this session
        // (ATYP+addr bytes + hostname), for reply rewriting.
        std::string fakeAddr;
        std::string fakeHost;
    };

    static bool ensureWsa() {
#ifdef _WIN32
        static std::atomic<bool> done{false};
        if (done.load()) return true;
        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return false;
        done.store(true);
#endif
        return true;
    }

    static std::string lastError() {
#ifdef _WIN32
        return "winsock error " + std::to_string(WSAGetLastError());
#else
        return std::strerror(errno);
#endif
    }

    static void closeSock(Sock s) {
        if (s == kInvalid) return;
#ifdef _WIN32
        closesocket(s);
#else
        ::close(s);
#endif
    }

    static bool setNonBlocking(Sock s) {
#ifdef _WIN32
        u_long on = 1;
        return ioctlsocket(s, FIONBIO, &on) == 0;
#else
        const int flags = fcntl(s, F_GETFL, 0);
        return flags >= 0 && fcntl(s, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
    }

    static sockaddr_in loopbackAddr(int port) {
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons((uint16_t)port);
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        return a;
    }

    static Sock makeListener(int type, int port) {
        Sock s = ::socket(AF_INET, type, 0);
        if (s == kInvalid) return kInvalid;
#ifdef _WIN32
        BOOL excl = TRUE;
        setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&excl, sizeof(excl));
#else
        int on = 1;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
#ifdef SO_REUSEPORT
        // UDP session downstream sockets bind the same slot port.
        if (type == SOCK_DGRAM) setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));
#endif
#endif
        sockaddr_in a = loopbackAddr(port);
        if (::bind(s, (sockaddr *)&a, sizeof(a)) != 0) {
            closeSock(s);
            return kInvalid;
        }
        if (type == SOCK_STREAM && ::listen(s, 128) != 0) {
            closeSock(s);
            return kInvalid;
        }
        if (!setNonBlocking(s)) {
            closeSock(s);
            return kInvalid;
        }
        return s;
    }

    void closeListeners() {
        for (Sock s : tcpListeners_) closeSock(s);
        for (Sock s : udpListeners_) closeSock(s);
        tcpListeners_.clear();
        udpListeners_.clear();
    }

    // Dial 127.0.0.1:port non-blocking. Returns kInvalid on
    // immediate failure; *connecting set when completion must be
    // awaited via POLLOUT + SO_ERROR.
    static Sock dialTcp(int port, bool *connecting) {
        *connecting = false;
        Sock s = ::socket(AF_INET, SOCK_STREAM, 0);
        if (s == kInvalid) return kInvalid;
        setNonBlocking(s);
        int on = 1;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&on, sizeof(on));
        sockaddr_in a = loopbackAddr(port);
        if (::connect(s, (sockaddr *)&a, sizeof(a)) == 0) return s;
#ifdef _WIN32
        if (WSAGetLastError() == WSAEWOULDBLOCK) {
            *connecting = true;
            return s;
        }
#else
        if (errno == EINPROGRESS) {
            *connecting = true;
            return s;
        }
#endif
        closeSock(s);
        return kInvalid;
    }

    static Sock dialUdp(int port) {
        Sock s = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (s == kInvalid) return kInvalid;
        setNonBlocking(s);
        sockaddr_in a = loopbackAddr(port);
        if (::connect(s, (sockaddr *)&a, sizeof(a)) != 0) {
            closeSock(s);
            return kInvalid;
        }
        return s;
    }

    // POSIX: per-session socket bound to the slot port and
    // connected to the client, for replies (source == slot port)
    // and for that client's subsequent datagrams. kInvalid on
    // Windows / failure, where replies fall back to sendto().
    static Sock makeDownstream(int slotPort, const sockaddr_in &client) {
#ifdef _WIN32
        (void)slotPort;
        (void)client;
        return kInvalid;
#else
        Sock s = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (s == kInvalid) return kInvalid;
        int on = 1;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
#ifdef SO_REUSEPORT
        setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));
#endif
        sockaddr_in a = loopbackAddr(slotPort);
        if (::bind(s, (sockaddr *)&a, sizeof(a)) != 0 ||
            ::connect(s, (sockaddr *)&client, sizeof(client)) != 0) {
            closeSock(s);
            return kInvalid;
        }
        setNonBlocking(s);
        return s;
#endif
    }

    static bool wouldBlock() {
#ifdef _WIN32
        const int e = WSAGetLastError();
        return e == WSAEWOULDBLOCK;
#else
        return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
#endif
    }

    // Flush as much of buf as the socket takes. False on hard error.
    static bool flushBuf(Sock s, std::string &buf) {
        while (!buf.empty()) {
#ifdef _WIN32
            const int n = ::send(s, buf.data(), (int)buf.size(), 0);
#else
            const ssize_t n = ::send(s, buf.data(), buf.size(), MSG_NOSIGNAL);
#endif
            if (n > 0) {
                buf.erase(0, (size_t)n);
                continue;
            }
            if (n < 0 && wouldBlock()) return true;
            return false;
        }
        return true;
    }

    void loop() {
        std::unordered_map<uint64_t, TcpPair> pairs;
        std::unordered_map<std::string, UdpSession> sessions;
        uint64_t nextId = 1;
        constexpr size_t kBufCap = 1u << 20; // pause reads beyond this

        auto publishActive = [&] {
            active_.store((long)(pairs.size() + sessions.size()));
            std::unordered_map<int, long> counts;
            for (const auto &[id, p] : pairs) counts[p.target]++;
            for (const auto &[key, s] : sessions) counts[s.target]++;
            std::lock_guard<std::mutex> lock(countsMutex_);
            targetCounts_ = std::move(counts);
        };

        // mod56: move client bytes through the SOCKS5
        // handshake parser into c2uReady, rewriting a fake
        // dest to its hostname. Anything unrecognized falls
        // back to blind forwarding, byte-exact.
        auto processSocks = [this](TcpPair &pair) {
            std::shared_ptr<splitfakeip::FakeIpMap> map;
            {
                std::lock_guard<std::mutex> lock(fakeMapMutex_);
                map = fakeMap_;
            }
            if (!map || pair.socksState == TcpPair::SocksState::Blind) {
                pair.c2uReady += pair.c2u;
                pair.c2u.clear();
                pair.socksState = TcpPair::SocksState::Blind;
                return;
            }
            if (pair.socksState == TcpPair::SocksState::Greeting) {
                if (pair.c2u.size() < 2) {
                    if (!pair.c2u.empty() &&
                        uint8_t(pair.c2u[0]) != 0x05) {
                        pair.c2uReady += pair.c2u;
                        pair.c2u.clear();
                        pair.socksState = TcpPair::SocksState::Blind;
                    }
                    return; // wait for the full greeting
                }
                const size_t greetingLen = 2 + uint8_t(pair.c2u[1]);
                if (uint8_t(pair.c2u[0]) != 0x05 ||
                    greetingLen > 258) {
                    pair.c2uReady += pair.c2u;
                    pair.c2u.clear();
                    pair.socksState = TcpPair::SocksState::Blind;
                    return;
                }
                if (pair.c2u.size() < greetingLen) return;
                bool noAuth = false;
                for (size_t i = 2; i < greetingLen; i++)
                    if (pair.c2u[i] == 0) noAuth = true;
                pair.c2uReady.append(pair.c2u, 0, greetingLen);
                pair.c2u.erase(0, greetingLen);
                // Auth sub-negotiation would sit between
                // greeting and request; the private core
                // selects no-auth when offered, so only then
                // can the next bytes be the request.
                pair.socksState = noAuth
                                      ? TcpPair::SocksState::Request
                                      : TcpPair::SocksState::Blind;
                if (pair.socksState == TcpPair::SocksState::Blind) {
                    pair.c2uReady += pair.c2u;
                    pair.c2u.clear();
                    return;
                }
            }
            if (pair.socksState == TcpPair::SocksState::Request) {
                size_t headerLen = 0;
                int atyp = 0;
                std::string dest;
                uint16_t port = 0;
                const auto parsed = splitfakeip::ParseSocksRequest(
                    pair.c2u, headerLen, atyp, dest, port);
                if (parsed == splitfakeip::SocksParse::NeedMore &&
                    pair.c2u.size() <= 4096 && !pair.clientEof)
                    return; // wait for the full request header
                std::string rewritten;
                if (parsed == splitfakeip::SocksParse::Done &&
                    splitfakeip::RewriteSocksRequest(pair.c2u, *map,
                                                     rewritten)) {
                    pair.c2uReady += rewritten;
                } else {
                    pair.c2uReady += pair.c2u;
                }
                pair.c2u.clear();
                pair.socksState = TcpPair::SocksState::Blind;
            }
        };
        // mod56: forward one client UDP datagram upstream,
        // rewriting a mapped fake dest to its hostname and
        // remembering it for the reply rewrite.
        auto sendUdpClient = [this](UdpSession &session,
                                    const char *buf, size_t n) {
            std::shared_ptr<splitfakeip::FakeIpMap> map;
            {
                std::lock_guard<std::mutex> lock(fakeMapMutex_);
                map = fakeMap_;
            }
            std::string datagram(buf, n);
            std::string rewritten, host, fakeAddr;
            if (map && splitfakeip::RewriteSocksUdpDatagram(
                           datagram, *map, rewritten, &host,
                           &fakeAddr)) {
                session.fakeAddr = fakeAddr;
                session.fakeHost = host;
                datagram = rewritten;
            } else if (datagram.size() >= 4 && datagram[0] == 0 &&
                       datagram[1] == 0 && datagram[2] == 0 &&
                       (uint8_t(datagram[3]) == 1 ||
                        uint8_t(datagram[3]) == 3 ||
                        uint8_t(datagram[3]) == 4)) {
                // Plain SOCKS UDP to a real dest: replies
                // must not be rewritten to an old fake.
                session.fakeAddr.clear();
                session.fakeHost.clear();
            }
#ifdef _WIN32
            ::send(session.upstream, datagram.data(),
                   (int)datagram.size(), 0);
#else
            ::send(session.upstream, datagram.data(),
                   datagram.size(), MSG_NOSIGNAL);
#endif
        };

        struct Entry {
            enum Kind { TcpListen, UdpListen, PairClient, PairUpstream, UdpUpstream, UdpDownstream } kind;
            int slot = -1;
            uint64_t id = 0;     // pair id
            std::string key;     // udp session key
        };

        while (running_.load()) {
            std::vector<pollfd> pfds;
            std::vector<Entry> entries;
            pfds.reserve(tcpListeners_.size() + udpListeners_.size() + pairs.size() * 2 + sessions.size());
            entries.reserve(pfds.capacity());

            for (int i = 0; i < (int)tcpListeners_.size(); i++) {
                pfds.push_back({tcpListeners_[i], POLLIN, 0});
                entries.push_back({Entry::TcpListen, i, 0, {}});
            }
            for (int i = 0; i < (int)udpListeners_.size(); i++) {
                pfds.push_back({udpListeners_[i], POLLIN, 0});
                entries.push_back({Entry::UdpListen, i, 0, {}});
            }
            for (auto &[id, p] : pairs) {
                short cev = 0, uev = 0;
                if (!p.clientEof && p.c2u.size() < kBufCap) cev |= POLLIN;
                if (!p.u2c.empty()) cev |= POLLOUT;
                if (p.connecting) {
                    uev |= POLLOUT;
                } else {
                    if (!p.upstreamEof && p.u2c.size() < kBufCap) uev |= POLLIN;
                    if (!p.c2u.empty() || !p.c2uReady.empty()) uev |= POLLOUT;
                }
                pfds.push_back({p.client, cev, 0});
                entries.push_back({Entry::PairClient, -1, id, {}});
                pfds.push_back({p.upstream, uev, 0});
                entries.push_back({Entry::PairUpstream, -1, id, {}});
            }
            for (auto &[key, s] : sessions) {
                pfds.push_back({s.upstream, POLLIN, 0});
                entries.push_back({Entry::UdpUpstream, s.slot, 0, key});
                if (s.downstream != kInvalid) {
                    pfds.push_back({s.downstream, POLLIN, 0});
                    entries.push_back({Entry::UdpDownstream, s.slot, 0, key});
                }
            }

#ifdef _WIN32
            const int ready = WSAPoll(pfds.data(), (ULONG)pfds.size(), 50);
#else
            const int ready = ::poll(pfds.data(), pfds.size(), 50);
#endif
            if (ready < 0) {
#ifndef _WIN32
                if (errno == EINTR) continue;
#endif
                break;
            }

            std::vector<uint64_t> deadPairs;
            std::vector<std::string> deadSessions;

            if (ready > 0) {
                for (size_t k = 0; k < pfds.size(); k++) {
                    const short rev = pfds[k].revents;
                    if (rev == 0) continue;
                    const Entry &e = entries[k];

                    if (e.kind == Entry::TcpListen && (rev & POLLIN)) {
                        // Drain all pending accepts; each dials the
                        // slot target current right now, then keeps
                        // it for the life of the connection.
                        for (;;) {
                            Sock c = ::accept(tcpListeners_[e.slot], nullptr, nullptr);
                            if (c == kInvalid) break;
                            setNonBlocking(c);
                            int on = 1;
                            setsockopt(c, IPPROTO_TCP, TCP_NODELAY, (const char *)&on, sizeof(on));
                            bool connecting = false;
                            Sock up = dialTcp(targetPort(e.slot), &connecting);
                            if (up == kInvalid) {
                                closeSock(c);
                                continue;
                            }
                            TcpPair p;
                            p.target = targetPort(e.slot);
                            p.client = c;
                            p.upstream = up;
                            p.connecting = connecting;
                            pairs.emplace(nextId++, std::move(p));
                        }
                    } else if (e.kind == Entry::UdpListen && (rev & POLLIN)) {
                        char buf[65536];
                        for (;;) {
                            sockaddr_in from{};
#ifdef _WIN32
                            int flen = sizeof(from);
#else
                            socklen_t flen = sizeof(from);
#endif
                            const auto n = ::recvfrom(udpListeners_[e.slot], buf, sizeof(buf), 0,
                                                      (sockaddr *)&from, &flen);
                            if (n < 0) break;
                            std::string key;
                            key.append((const char *)&e.slot, sizeof(e.slot));
                            key.append((const char *)&from.sin_addr.s_addr, sizeof(from.sin_addr.s_addr));
                            key.append((const char *)&from.sin_port, sizeof(from.sin_port));
                            const int want = targetPort(e.slot);
                            auto it = sessions.find(key);
                            if (it == sessions.end()) {
                                Sock up = dialUdp(want);
                                if (up == kInvalid) continue;
                                UdpSession s;
                                s.upstream = up;
                                s.downstream = makeDownstream(basePort_ + e.slot, from);
                                s.slot = e.slot;
                                s.target = want;
                                s.client = from;
                                it = sessions.emplace(key, s).first;
                            } else if (it->second.target != want) {
                                // Slot retargeted live: redial the
                                // upstream, keep the client side.
                                Sock up = dialUdp(want);
                                if (up == kInvalid) continue;
                                closeSock(it->second.upstream);
                                it->second.upstream = up;
                                it->second.target = want;
                            }
                            it->second.lastSeen = std::chrono::steady_clock::now();
                            sendUdpClient(it->second, buf, (size_t)n);
                        }
                    } else if (e.kind == Entry::UdpUpstream && (rev & (POLLIN | POLLERR | POLLHUP))) {
                        auto it = sessions.find(e.key);
                        if (it == sessions.end()) continue;
                        char buf[65536];
                        for (;;) {
                            const auto n = ::recv(it->second.upstream, buf, sizeof(buf), 0);
                            if (n < 0) {
                                if (!wouldBlock()) deadSessions.push_back(e.key);
                                break;
                            }
                            it->second.lastSeen = std::chrono::steady_clock::now();
                            // mod56: reply source back to the
                            // fake dest the app sent to.
                            std::string reply(buf, (size_t)n);
                            if (!it->second.fakeAddr.empty()) {
                                std::string rewritten;
                                if (splitfakeip::RewriteSocksUdpReply(
                                        reply, it->second.fakeAddr,
                                        it->second.fakeHost,
                                        rewritten))
                                    reply = rewritten;
                            }
                            if (it->second.downstream != kInvalid) {
#ifdef _WIN32
                                ::send(it->second.downstream, reply.data(), (int)reply.size(), 0);
#else
                                ::send(it->second.downstream, reply.data(), reply.size(), MSG_NOSIGNAL);
#endif
                            } else if (it->second.slot >= 0 && it->second.slot < (int)udpListeners_.size()) {
#ifdef _WIN32
                                ::sendto(udpListeners_[it->second.slot], reply.data(), (int)reply.size(), 0,
                                         (sockaddr *)&it->second.client, sizeof(it->second.client));
#else
                                ::sendto(udpListeners_[it->second.slot], reply.data(), reply.size(), MSG_NOSIGNAL,
                                         (sockaddr *)&it->second.client, sizeof(it->second.client));
#endif
                            }
                        }
                    } else if (e.kind == Entry::UdpDownstream && (rev & (POLLIN | POLLERR | POLLHUP))) {
                        // Later datagrams from a known client can
                        // land on its downstream socket; forward
                        // them upstream, honoring live retargets.
                        auto it = sessions.find(e.key);
                        if (it == sessions.end() || it->second.downstream == kInvalid) continue;
                        char buf[65536];
                        for (;;) {
                            const auto n = ::recv(it->second.downstream, buf, sizeof(buf), 0);
                            if (n < 0) {
                                if (!wouldBlock()) deadSessions.push_back(e.key);
                                break;
                            }
                            const int want = targetPort(it->second.slot);
                            if (it->second.target != want) {
                                Sock up = dialUdp(want);
                                if (up == kInvalid) continue;
                                closeSock(it->second.upstream);
                                it->second.upstream = up;
                                it->second.target = want;
                            }
                            it->second.lastSeen = std::chrono::steady_clock::now();
                            sendUdpClient(it->second, buf, (size_t)n);
                        }
                    } else if (e.kind == Entry::PairClient || e.kind == Entry::PairUpstream) {
                        auto it = pairs.find(e.id);
                        if (it == pairs.end()) continue;
                        TcpPair &p = it->second;
                        bool dead = false;

                        if (e.kind == Entry::PairUpstream && p.connecting) {
                            if (rev & (POLLOUT | POLLERR | POLLHUP)) {
                                int soErr = 0;
#ifdef _WIN32
                                int len = sizeof(soErr);
#else
                                socklen_t len = sizeof(soErr);
#endif
                                getsockopt(p.upstream, SOL_SOCKET, SO_ERROR, (char *)&soErr, &len);
                                if (soErr != 0) dead = true;
                                else p.connecting = false;
                            }
                        } else {
                            const bool isClient = e.kind == Entry::PairClient;
                            Sock src = isClient ? p.client : p.upstream;
                            std::string &inBuf = isClient ? p.c2u : p.u2c;
                            bool &eof = isClient ? p.clientEof : p.upstreamEof;
                            if ((rev & (POLLIN | POLLHUP | POLLERR)) && !eof) {
                                char buf[65536];
                                for (;;) {
                                    const auto n = ::recv(src, buf, sizeof(buf), 0);
                                    if (n > 0) {
                                        inBuf.append(buf, (size_t)n);
                                        if (inBuf.size() >= kBufCap) break;
                                        continue;
                                    }
                                    if (n == 0) eof = true;
                                    else if (!wouldBlock()) eof = true;
                                    break;
                                }
                            }
                            if (rev & POLLOUT) {
                                // mod56: client->upstream goes
                                // through processSocks + the
                                // opportunistic flush below,
                                // never raw (fake-IP rewrite).
                                if (isClient && !flushBuf(src, p.u2c))
                                    dead = true;
                            }
                        }
                        if (dead) deadPairs.push_back(e.id);
                    }
                }
            }

            // Opportunistic flush + half-close propagation + reap.
            for (auto &[id, p] : pairs) {
                bool dead = false;
                processSocks(p); // mod56 fake-IP rewrite / blind
                if (!p.connecting) {
                    if (!p.c2uReady.empty() && !flushBuf(p.upstream, p.c2uReady)) dead = true;
                    if (!dead && !p.u2c.empty() && !flushBuf(p.client, p.u2c)) dead = true;
                    if (!dead && p.clientEof && p.c2u.empty() && p.c2uReady.empty() && !p.upstreamWriteShut) {
                        ::shutdown(p.upstream, 
#ifdef _WIN32
                                   SD_SEND
#else
                                   SHUT_WR
#endif
                        );
                        p.upstreamWriteShut = true;
                    }
                    if (!dead && p.upstreamEof && p.u2c.empty() && !p.clientWriteShut) {
                        ::shutdown(p.client,
#ifdef _WIN32
                                   SD_SEND
#else
                                   SHUT_WR
#endif
                        );
                        p.clientWriteShut = true;
                    }
                    if (p.clientEof && p.upstreamEof && p.c2u.empty() && p.c2uReady.empty() && p.u2c.empty()) dead = true;
                }
                if (dead) deadPairs.push_back(id);
            }
            for (uint64_t id : deadPairs) {
                auto it = pairs.find(id);
                if (it == pairs.end()) continue;
                closeSock(it->second.client);
                closeSock(it->second.upstream);
                pairs.erase(it);
            }

            const auto now = std::chrono::steady_clock::now();
            for (auto &[key, s] : sessions) {
                if (now - s.lastSeen > std::chrono::seconds(120)) deadSessions.push_back(key);
            }
            for (const std::string &key : deadSessions) {
                auto it = sessions.find(key);
                if (it == sessions.end()) continue;
                closeSock(it->second.upstream);
                closeSock(it->second.downstream);
                sessions.erase(it);
            }

            publishActive();
        }

        for (auto &[id, p] : pairs) {
            closeSock(p.client);
            closeSock(p.upstream);
        }
        for (auto &[key, s] : sessions) {
            closeSock(s.upstream);
            closeSock(s.downstream);
        }
        active_.store(0);
    }

    int basePort_ = 0;
    int span_ = 0;
    std::vector<std::unique_ptr<std::atomic<int>>> targets_;
    std::vector<Sock> tcpListeners_;
    std::vector<Sock> udpListeners_;
    std::thread thread_;
    std::atomic<bool> running_{false};
    std::atomic<long> active_{0};
    mutable std::mutex countsMutex_;
    std::unordered_map<int, long> targetCounts_; // mod46
    std::mutex fakeMapMutex_;
    std::shared_ptr<splitfakeip::FakeIpMap> fakeMap_; // mod56
};

} // namespace NekoRay::splitrelay
