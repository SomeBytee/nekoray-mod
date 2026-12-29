// mod45 harness: proves main/SplitRelay.hpp live-retarget behavior.
//
//   * Start() brings up every slot (TCP+UDP) forwarding slot i to
//     targetBase+i (slot 0 == basePort).
//   * SetTarget() is atomic for new flows: an existing TCP
//     connection keeps its old target, a new connection uses the
//     new one.
//   * SetAllTargets() retargets every slot (slot i -> base+i).
//   * UDP datagrams are forwarded and replies come back, and a
//     live SetTarget() applies to the next datagram.
//   * Stop() is clean + idempotent, the ports refuse afterwards,
//     and the same object can Start() again.
//
// Echo targets identify themselves: target k replies "<k><data>"
// on both TCP and UDP, so the harness sees exactly which target
// served each flow. Build (Linux):
//   g++ -std=c++17 -O2 -pthread -I. test/mod45_relay_harness.cpp -o /tmp/mod45_relay_harness

#include "main/SplitRelay.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
using Sock = SOCKET;
static constexpr Sock kInvalid = INVALID_SOCKET;
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <poll.h>
#include <map>
#include <unistd.h>
using Sock = int;
static constexpr Sock kInvalid = -1;
#endif

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, name)                                                  \
    do {                                                                   \
        if (cond) {                                                        \
            std::printf("PASS %s\n", name);                                \
            g_pass++;                                                      \
        } else {                                                           \
            std::printf("FAIL %s (line %d)\n", name, __LINE__);            \
            g_fail++;                                                      \
        }                                                                  \
    } while (0)

static void closeSock(Sock s) {
    if (s == kInvalid) return;
#ifdef _WIN32
    closesocket(s);
#else
    ::close(s);
#endif
}

static sockaddr_in loopback(int port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return a;
}

static void setTimeout(Sock s, int ms) {
#ifdef _WIN32
    DWORD t = (DWORD)ms;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&t, sizeof(t));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&t, sizeof(t));
#else
    timeval tv{ms / 1000, (ms % 1000) * 1000};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

// Is port free for both TCP and UDP right now?
static bool portFree(int port) {
    Sock t = ::socket(AF_INET, SOCK_STREAM, 0);
    Sock u = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (t == kInvalid || u == kInvalid) {
        closeSock(t);
        closeSock(u);
        return false;
    }
    sockaddr_in a = loopback(port);
    const bool ok = ::bind(t, (sockaddr *)&a, sizeof(a)) == 0 &&
                    ::bind(u, (sockaddr *)&a, sizeof(a)) == 0;
    closeSock(t);
    closeSock(u);
    return ok;
}

static int findBlock(int n, int hint) {
    for (int base = hint; base + n - 1 < 65000; base += n) {
        bool ok = true;
        for (int i = 0; i < n && ok; i++) ok = portFree(base + i);
        if (ok) return base;
    }
    return -1;
}

// One echo target: TCP listener + UDP socket on the same port,
// both replying "<id><data>".
struct EchoTarget {
    int port = 0;
    char id = '?';
    Sock tcp = kInvalid;
    Sock udp = kInvalid;
    std::atomic<bool> run{false};
    std::thread tcpThread, udpThread;
    std::vector<std::thread> connThreads;

    bool start(int p, char ident) {
        port = p;
        id = ident;
        tcp = ::socket(AF_INET, SOCK_STREAM, 0);
        udp = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (tcp == kInvalid || udp == kInvalid) return false;
        int on = 1;
        setsockopt(tcp, SOL_SOCKET, SO_REUSEADDR, (const char *)&on, sizeof(on));
#ifndef _WIN32
        setsockopt(udp, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
#ifdef SO_REUSEPORT
        setsockopt(udp, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));
#endif
#endif
        sockaddr_in a = loopback(port);
        if (::bind(tcp, (sockaddr *)&a, sizeof(a)) != 0) return false;
        if (::bind(udp, (sockaddr *)&a, sizeof(a)) != 0) return false;
        if (::listen(tcp, 16) != 0) return false;
        setTimeout(tcp, 200);
        setTimeout(udp, 200);
        run.store(true);
        tcpThread = std::thread([this] {
            while (run.load()) {
                Sock c = ::accept(tcp, nullptr, nullptr);
                if (c == kInvalid) continue;
                setTimeout(c, 5000);
                connThreads.emplace_back([this, c] {
                    char buf[4096];
                    for (;;) {
                        const auto n = ::recv(c, buf, sizeof(buf), 0);
                        if (n <= 0) break;
                        std::string out;
                        out.push_back(id);
                        out.append(buf, (size_t)n);
                        size_t sent = 0;
                        while (sent < out.size()) {
                            const auto m = ::send(c, out.data() + sent, out.size() - sent, 0);
                            if (m <= 0) break;
                            sent += (size_t)m;
                        }
                    }
                    closeSock(c);
                });
            }
        });
        udpThread = std::thread([this] {
#ifdef _WIN32
            char buf[4096];
            while (run.load()) {
                sockaddr_in from{};
                int flen = sizeof(from);
                const auto n = ::recvfrom(udp, buf, sizeof(buf), 0, (sockaddr *)&from, &flen);
                if (n < 0) continue;
                std::string out;
                out.push_back(id);
                out.append(buf, (size_t)n);
                ::sendto(udp, out.data(), out.size(), 0, (sockaddr *)&from, flen);
            }
#else
            // Reply via a per-client connected socket bound to
            // this port (SO_REUSEPORT): connected send() only,
            // and later datagrams from that client may land on
            // the reply socket, so poll it too.
            std::map<std::string, Sock> replySocks;
            char buf[4096];
            while (run.load()) {
                std::vector<pollfd> pfds{{udp, POLLIN, 0}};
                std::vector<Sock> owners{kInvalid};
                for (auto &[k, rs] : replySocks) {
                    pfds.push_back({rs, POLLIN, 0});
                    owners.push_back(rs);
                }
                if (::poll(pfds.data(), pfds.size(), 200) <= 0) continue;
                for (size_t i = 0; i < pfds.size(); i++) {
                    if (!(pfds[i].revents & POLLIN)) continue;
                    if (owners[i] == kInvalid) {
                        sockaddr_in from{};
                        socklen_t flen = sizeof(from);
                        const auto n = ::recvfrom(udp, buf, sizeof(buf), 0, (sockaddr *)&from, &flen);
                        if (n < 0) continue;
                        std::string key((const char *)&from.sin_addr.s_addr, 4);
                        key.append((const char *)&from.sin_port, 2);
                        auto it = replySocks.find(key);
                        if (it == replySocks.end()) {
                            Sock rs = ::socket(AF_INET, SOCK_DGRAM, 0);
                            int on = 1;
                            setsockopt(rs, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
#ifdef SO_REUSEPORT
                            setsockopt(rs, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));
#endif
                            sockaddr_in a = loopback(port);
                            if (::bind(rs, (sockaddr *)&a, sizeof(a)) != 0 ||
                                ::connect(rs, (sockaddr *)&from, sizeof(from)) != 0) {
                                closeSock(rs);
                                continue;
                            }
                            setTimeout(rs, 200);
                            it = replySocks.emplace(key, rs).first;
                        }
                        std::string out;
                        out.push_back(id);
                        out.append(buf, (size_t)n);
                        ::send(it->second, out.data(), out.size(), 0);
                    } else {
                        const auto n = ::recv(owners[i], buf, sizeof(buf), 0);
                        if (n < 0) continue;
                        std::string out;
                        out.push_back(id);
                        out.append(buf, (size_t)n);
                        ::send(owners[i], out.data(), out.size(), 0);
                    }
                }
            }
            for (auto &[k, rs] : replySocks) closeSock(rs);
#endif
        });
        return true;
    }

    void stop() {
        run.store(false);
        if (tcpThread.joinable()) tcpThread.join();
        if (udpThread.joinable()) udpThread.join();
        closeSock(tcp);
        closeSock(udp);
        for (auto &t : connThreads)
            if (t.joinable()) t.join();
    }
};

static Sock tcpConnect(int port) {
    Sock s = ::socket(AF_INET, SOCK_STREAM, 0);
    if (s == kInvalid) return kInvalid;
    setTimeout(s, 3000);
    sockaddr_in a = loopback(port);
    if (::connect(s, (sockaddr *)&a, sizeof(a)) != 0) {
        closeSock(s);
        return kInvalid;
    }
    return s;
}

// Send msg, read exactly expect.size() bytes, compare.
static bool tcpRoundTrip(Sock s, const std::string &msg, const std::string &expect) {
    if (s == kInvalid) return false;
    if (::send(s, msg.data(), msg.size(), 0) != (decltype(::send(s, msg.data(), msg.size(), 0)))msg.size())
        return false;
    std::string got;
    char buf[4096];
    while (got.size() < expect.size()) {
        const auto n = ::recv(s, buf, sizeof(buf), 0);
        if (n <= 0) return false;
        got.append(buf, (size_t)n);
    }
    return got == expect;
}

static Sock udpConnect(int port) {
    Sock s = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (s == kInvalid) return kInvalid;
    setTimeout(s, 3000);
    sockaddr_in a = loopback(port);
    if (::connect(s, (sockaddr *)&a, sizeof(a)) != 0) {
        closeSock(s);
        return kInvalid;
    }
    return s;
}

static bool udpRoundTrip(Sock s, const std::string &msg, const std::string &expect) {
    if (s == kInvalid) return false;
    if (::send(s, msg.data(), msg.size(), 0) < 0) return false;
    char buf[4096];
    const auto n = ::recv(s, buf, sizeof(buf), 0);
    if (n < 0) return false;
    return std::string(buf, (size_t)n) == expect;
}

int main() {
#ifdef _WIN32
    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    // 4 contiguous echo targets T..T+3 ('0'..'3'), relay span 3.
    const int T = findBlock(4, 24300);
    const int R = findBlock(3, 24700);
    if (T < 0 || R < 0) {
        std::printf("FAIL could not find free port blocks\n");
        return 1;
    }
    std::printf("targets %d..%d relay %d..%d\n", T, T + 3, R, R + 2);

    EchoTarget targets[4];
    bool targetsOk = true;
    for (int i = 0; i < 4; i++) targetsOk = targets[i].start(T + i, (char)('0' + i)) && targetsOk;
    CHECK(targetsOk, "echo targets start");

    using NekoRay::splitrelay::SplitRelay;
    SplitRelay relay;
    std::string err;
    CHECK(relay.Start(R, 3, T, &err), "relay Start span=3");
    if (!err.empty()) std::printf("  err: %s\n", err.c_str());
    CHECK(relay.basePort() == R, "basePort() == slot0 port");
    CHECK(relay.targetPort(0) == T && relay.targetPort(1) == T + 1 && relay.targetPort(2) == T + 2,
          "initial targets targetBase+i");

    // Every slot forwards to its own target.
    for (int slot = 0; slot < 3; slot++) {
        Sock c = tcpConnect(R + slot);
        const std::string expect = std::string(1, (char)('0' + slot)) + "ping";
        char name[64];
        std::snprintf(name, sizeof(name), "slot%d tcp -> target%d", slot, slot);
        CHECK(tcpRoundTrip(c, "ping", expect), name);
        closeSock(c);
    }

    // UDP forward + reply through slot 1.
    Sock udp1 = udpConnect(R + 1);
    CHECK(udpRoundTrip(udp1, "hello", "1hello"), "slot1 udp forward+reply");
    closeSock(udp1);

    // Existing TCP keeps old target across SetTarget; new uses new.
    Sock existing = tcpConnect(R);
    CHECK(tcpRoundTrip(existing, "one", "0one"), "existing tcp before retarget -> target0");
    relay.SetTarget(0, T + 3);
    CHECK(relay.targetPort(0) == T + 3, "SetTarget stored atomically");
    CHECK(tcpRoundTrip(existing, "two", "0two"), "existing tcp keeps old target after SetTarget");
    Sock fresh = tcpConnect(R);
    CHECK(tcpRoundTrip(fresh, "three", "3three"), "new tcp uses new target after SetTarget");
    closeSock(fresh);
    CHECK(relay.activeConnections() >= 1, "activeConnections counts live tcp");

    // SetAllTargets: slot i -> (T+1)+i.
    relay.SetAllTargets(T + 1);
    CHECK(relay.targetPort(0) == T + 1 && relay.targetPort(1) == T + 2 && relay.targetPort(2) == T + 3,
          "SetAllTargets stored for all slots");
    for (int slot = 0; slot < 3; slot++) {
        Sock c = tcpConnect(R + slot);
        const std::string expect = std::string(1, (char)('1' + slot)) + "all";
        char name[64];
        std::snprintf(name, sizeof(name), "after SetAllTargets slot%d -> target%d", slot, slot + 1);
        CHECK(tcpRoundTrip(c, "all", expect), name);
        closeSock(c);
    }
    CHECK(tcpRoundTrip(existing, "still", "0still"),
          "existing tcp still on original target after SetAllTargets");
    closeSock(existing);

    // UDP follows a live retarget on the next datagram (same
    // client socket, slot 0 currently -> target1).
    Sock udp0 = udpConnect(R);
    CHECK(udpRoundTrip(udp0, "u1", "1u1"), "slot0 udp -> target1");
    relay.SetTarget(0, T);
    CHECK(udpRoundTrip(udp0, "u2", "0u2"), "slot0 udp follows live SetTarget -> target0");
    closeSock(udp0);

    // Bad slot/port are ignored, relay unharmed.
    relay.SetTarget(99, T);
    relay.SetTarget(0, 0);
    CHECK(relay.targetPort(0) == T, "out-of-range SetTarget ignored");

    // Stop clean: ports refuse, second Stop is a no-op.
    relay.Stop();
    relay.Stop();
    CHECK(relay.activeConnections() == 0, "activeConnections 0 after Stop");
    Sock refused = tcpConnect(R);
    CHECK(refused == kInvalid, "connect refused after Stop");
    closeSock(refused);

    // Same object restarts and forwards again.
    err.clear();
    CHECK(relay.Start(R, 3, T, &err), "relay restart after Stop");
    Sock c = tcpConnect(R + 2);
    CHECK(tcpRoundTrip(c, "again", "2again"), "slot2 tcp after restart -> target2");
    closeSock(c);
    relay.Stop();

    // Start failure reports an error and binds nothing: occupy R.
    Sock blocker = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a = loopback(R);
    const bool blocked = ::bind(blocker, (sockaddr *)&a, sizeof(a)) == 0 && ::listen(blocker, 1) == 0;
    err.clear();
    const bool started = relay.Start(R, 3, T, &err);
    CHECK(blocked && !started && !err.empty(), "Start on occupied port fails with err");
    closeSock(blocker);
    relay.Stop();

    for (auto &t : targets) t.stop();
    std::printf("%s: %d passed, %d failed\n", g_fail == 0 ? "ALL PASS" : "FAILURES", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
