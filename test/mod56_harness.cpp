// mod56: Proxifier-style fake-IP Split DNS + fast Apply.
// Fake map, DNS decision matrix (attributable routed /
// Direct / unlisted / Dnscache / Everything / bootstrap),
// fake/NODATA/PTR response synthesis, SOCKS5 TCP+UDP dest
// rewrite (unit + live relay), incremental engine-log
// tail, cached engine hash, original-resolver list.
// Host build:
// g++ -std=c++17 -fPIC -I. -I<qt>/include -I<qt>/include/QtCore
// -I<qt>/include/QtNetwork test/mod56_harness.cpp
// <host>/libQt5Core.so.5 <host>/libQt5Network.so.5 -pthread
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <cerrno>
#include <thread>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QTemporaryDir>
#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#include "main/AppMode.hpp"
#include "main/SplitAdapterDns.hpp"
#include "main/SplitRelay.hpp"
using namespace NekoRay;
static int failures = 0, checks = 0;
#define CHECK(c, m) do { checks++; if (!(c)) { failures++; std::printf("FAIL %d %s\n", __LINE__, m); } } while (0)
static std::string Read(const std::string &p) { std::ifstream in(p); std::stringstream ss; ss << in.rdbuf(); return ss.str(); }
static bool Has(const std::string &s, const char *n) { return s.find(n) != std::string::npos; }

static splitdns::DnsAttribution AppWho(const QString &path) {
    splitdns::DnsAttribution who;
    who.kind = splitdns::DnsAttribution::Kind::App;
    who.candidatePaths << path;
    who.pid = 4242;
    return who;
}

int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    const std::string root = argc > 1 ? argv[1] : ".";
    using namespace splitdns;
    using namespace splitfakeip;

    // ---- fake map ----
    FakeIpMap map;
    const uint32_t i1 = map.Allocate("www.twitch.tv");
    const uint32_t i2 = map.Allocate("static-cdn.jtvnw.net");
    CHECK(i1 == 1 && i2 == 2, "sequential fake indexes");
    CHECK(map.Allocate("WWW.Twitch.TV.") == i1,
          "same host case/dot same fake");
    CHECK(FakeIpv4String(i1) == "198.18.0.1", "fake A in 198.18.0.0/15");
    CHECK(FakeIpv6String(i1) == "2001:db8::1", "fake AAAA in 2001:db8::/32");
    CHECK(map.HostForFakeBytes(1, FakeIpv4Bytes(i2).data(), 4) ==
              "static-cdn.jtvnw.net",
          "reverse fake4 -> host");
    CHECK(map.HostForFakeBytes(4, FakeIpv6Bytes(i1).data(), 16) ==
              "www.twitch.tv",
          "reverse fake6 -> host");
    CHECK(FakeIndexFromBytes(1, "\x08\x08\x08\x08", 4) == 0,
          "real IP not fake");
    CHECK(map.Allocate("localhost") == 0 &&
              map.Allocate("router.lan") == 0 &&
              map.Allocate("1.2.3.4") == 0,
          "localhost/LAN/IP never faked");
    CHECK(IsFakeIpString("198.19.3.4") && IsFakeIpString("2001:db8::9") &&
              !IsFakeIpString("185.154.155.160"),
          "fake range textual check");

    // ---- DNS response synthesis ----
    const QByteArray queryA = BuildDnsQuery(0xBEEF, "www.twitch.tv", 1);
    const QByteArray fakeA = BuildFakeDnsResponse(queryA, 1, i1);
    CHECK(fakeA.size() == DnsQuestionEnd(queryA) + 16, "fake A size");
    CHECK(quint8(fakeA[0]) == 0xBE && quint8(fakeA[1]) == 0xEF &&
              (quint8(fakeA[2]) & 0x80) && (quint8(fakeA[3]) & 0x0F) == 0,
          "fake A id/QR/rcode");
    CHECK(((quint8(fakeA[6]) << 8) | quint8(fakeA[7])) == 1,
          "fake A ancount 1");
    const int ansOff = DnsQuestionEnd(queryA);
    CHECK(quint8(fakeA[ansOff]) == 0xC0 && quint8(fakeA[ansOff + 1]) == 0x0C,
          "fake A name pointer");
    const quint32 ttl = (quint32(quint8(fakeA[ansOff + 6])) << 24) |
                        (quint32(quint8(fakeA[ansOff + 7])) << 16) |
                        (quint32(quint8(fakeA[ansOff + 8])) << 8) |
                        quint8(fakeA[ansOff + 9]);
    CHECK(ttl == 60, "fake TTL 60");
    CHECK(quint8(fakeA[ansOff + 12]) == 198 &&
              quint8(fakeA[ansOff + 13]) == 18 &&
              quint8(fakeA[ansOff + 15]) == 1,
          "fake A rdata 198.18.0.1");
    const QByteArray queryAAAA = BuildDnsQuery(7, "www.twitch.tv", 28);
    const QByteArray fakeAAAA = BuildFakeDnsResponse(queryAAAA, 28, i1);
    CHECK(fakeAAAA.size() == DnsQuestionEnd(queryAAAA) + 28 &&
              quint8(fakeAAAA[ansOff + 12]) == 0x20 &&
              quint8(fakeAAAA[ansOff + 15]) == 0xb8,
          "fake AAAA rdata 2001:db8::");
    const QByteArray nodata =
        BuildNodataResponse(BuildDnsQuery(9, "www.twitch.tv", 65));
    CHECK(((quint8(nodata[6]) << 8) | quint8(nodata[7])) == 0 &&
              (quint8(nodata[3]) & 0x0F) == 0,
          "HTTPS NODATA noerror/0 answers");
    CHECK(DnsTypeName(64) == "SVCB" && DnsTypeName(65) == "HTTPS",
          "SVCB/HTTPS type names");
    const QString ptrHost =
        FakeHostForReverseQuery("1.0.18.198.in-addr.arpa", map);
    CHECK(ptrHost == "www.twitch.tv", "reverse PTR lookup");
    const QByteArray ptr = BuildFakePtrResponse(
        BuildDnsQuery(3, "1.0.18.198.in-addr.arpa", 12), ptrHost);
    CHECK(ptr.contains("twitch"), "PTR answer carries hostname");

    // ---- decision matrix ----
    FakeIpPolicy policy;
    policy.apps = ParseAppRoutingEntries(
        "C:\\Chrome\\chrome.exe\n#direct: tool.exe\n#disabled: game.exe");
    policy.apps << AppRoutingEntry{SplitCatchAllScope(), false,
                                   SplitAppMode::Full};
    policy.domainRules = EffectiveSplitDomainRulesForApps(
        "C:\\Chrome\\chrome.exe\tdirect\t*.direct.example\n"
        "tool.exe\tfull\t*.routed.example",
        "", "", policy.apps);
    policy.bootstrapHosts = QStringList{"server.example.com"};
    policy.originalServers = QStringList{"185.154.155.160"};
    policy.map = std::make_shared<FakeIpMap>();
    const auto chrome = AppWho("C:\\Chrome\\chrome.exe");
    const auto tool = AppWho("C:\\Tools\\tool.exe");
    const auto other = AppWho("C:\\Other\\other.exe");
    CHECK(DecideDns(policy, chrome, "www.twitch.tv") == DnsDecision::Fake,
          "attributable routed app fakes");
    CHECK(DecideDns(policy, chrome, "x.direct.example") ==
              DnsDecision::RealOriginal,
          "direct domain inside routed app stays original");
    CHECK(DecideDns(policy, tool, "www.twitch.tv") ==
              DnsDecision::RealOriginal,
          "attributable Direct app original untouched");
    CHECK(DecideDns(policy, tool, "x.routed.example") == DnsDecision::Fake,
          "routed domain inside Direct app fakes");
    CHECK(DecideDns(policy, other, "www.twitch.tv") ==
              DnsDecision::RealOriginal,
          "unlisted app original (Everything off)");
    DnsAttribution dnscache;
    dnscache.kind = DnsAttribution::Kind::Dnscache;
    CHECK(DecideDns(policy, dnscache, "www.twitch.tv") ==
              DnsDecision::RealTunnel,
          "Dnscache unattributable = mod55 tunnel (Everything off)");
    DnsAttribution unknown;
    CHECK(DecideDns(policy, unknown, "www.twitch.tv") ==
              DnsDecision::RealTunnel,
          "unknown attribution = tunnel (Everything off)");
    CHECK(DecideDns(policy, chrome, "server.example.com") ==
              DnsDecision::RealOriginal,
          "bootstrap/pin hostname never faked");
    CHECK(DecideDns(policy, chrome, "router.lan") ==
              DnsDecision::RealOriginal,
          "LAN name never faked");
    DnsAttribution own;
    own.kind = DnsAttribution::Kind::Own;
    CHECK(DecideDns(policy, own, "www.twitch.tv") ==
              DnsDecision::RealOriginal,
          "own process original");
    // Everything routed on
    FakeIpPolicy everything = policy;
    everything.apps.last().enabled = true;
    CHECK(DecideDns(everything, other, "www.twitch.tv") ==
              DnsDecision::Fake,
          "unlisted fakes when Everything routed on");
    CHECK(DecideDns(everything, dnscache, "www.twitch.tv") ==
              DnsDecision::Fake,
          "Dnscache fakes when Everything routed on");
    CHECK(DecideDns(everything, tool, "www.twitch.tv") ==
              DnsDecision::RealOriginal,
          "listed Direct still original under Everything");
    const auto game = AppWho("C:\\Games\\game.exe");
    CHECK(DecideDns(everything, game, "www.twitch.tv") ==
              DnsDecision::Fake,
          "disabled listed falls through to Everything");
    CHECK(DecideDns(policy, game, "www.twitch.tv") ==
              DnsDecision::RealOriginal,
          "disabled listed original (Everything off)");
    FakeIpPolicy directGuard = everything;
    directGuard.domainRules = EffectiveSplitDomainRulesForApps(
        "@group:G\tdirect\t*.bank.example", "G", "", everything.apps);
    CHECK(DecideDns(directGuard, dnscache, "www.bank.example") ==
              DnsDecision::RealTunnel,
          "direct-only domain not faked unattributably");
    // folder + ancestor candidates
    FakeIpPolicy folderPolicy;
    folderPolicy.apps =
        ParseAppRoutingEntries("folder:C:\\Games");
    folderPolicy.map = policy.map;
    CHECK(DecideDns(folderPolicy, AppWho("C:\\Games\\sub\\game.exe"),
                    "www.twitch.tv") == DnsDecision::Fake,
          "folder entry attributable");
    DnsAttribution child = AppWho("C:\\Chrome\\helper.exe");
    child.candidatePaths << "C:\\Chrome\\chrome.exe";
    CHECK(DecideDns(policy, child, "www.twitch.tv") == DnsDecision::Fake,
          "child process via ancestor (includeChildren)");

    // ---- SOCKS rewrite units ----
    std::string req;
    req.push_back(5); req.push_back(1); req.push_back(0); req.push_back(1);
    req += FakeIpv4Bytes(i1);
    req.push_back(char(443 >> 8)); req.push_back(char(443 & 0xff));
    req += "PIPELINED";
    std::string out, host;
    CHECK(RewriteSocksRequest(req, map, out, &host) &&
              host == "www.twitch.tv",
          "SOCKS TCP fake4 rewritten");
    CHECK(out.size() > 5 && uint8_t(out[3]) == 3 &&
              out.substr(5, host.size()) == host &&
              out.find("PIPELINED") != std::string::npos,
          "rewritten dest is hostname, payload kept");
    std::string req6;
    req6.push_back(5); req6.push_back(1); req6.push_back(0); req6.push_back(4);
    req6 += FakeIpv6Bytes(i2);
    req6.push_back(0); req6.push_back(53);
    CHECK(RewriteSocksRequest(req6, map, out, &host) &&
              host == "static-cdn.jtvnw.net",
          "SOCKS TCP fake6 rewritten");
    std::string realReq;
    realReq.push_back(5); realReq.push_back(1); realReq.push_back(0);
    realReq.push_back(1);
    realReq += std::string("\x08\x08\x08\x08", 4);
    realReq.push_back(0); realReq.push_back(53);
    CHECK(!RewriteSocksRequest(realReq, map, out),
          "real dest untouched");
    size_t headerLen = 0; int atyp = 0; std::string dest; uint16_t port = 0;
    CHECK(ParseSocksRequest(req.substr(0, 6), headerLen, atyp, dest,
                            port) == SocksParse::NeedMore,
          "partial request NeedMore");
    CHECK(ParseSocksRequest("GET / HTTP", headerLen, atyp, dest,
                            port) == SocksParse::NotSocks,
          "non-SOCKS detected (blind fallback)");
    std::string udp;
    udp.append(2, char(0)); udp.push_back(0); udp.push_back(1);
    udp += FakeIpv4Bytes(i1);
    udp.push_back(0); udp.push_back(53);
    udp += "DNSPAYLOAD";
    std::string fakeAddr;
    CHECK(RewriteSocksUdpDatagram(udp, map, out, &host, &fakeAddr) &&
              uint8_t(out[3]) == 3 &&
              out.find("DNSPAYLOAD") != std::string::npos,
          "SOCKS UDP fake rewritten");
    std::string reply;
    reply.append(2, char(0)); reply.push_back(0); reply.push_back(3);
    reply.push_back(char(host.size())); reply += host;
    reply.push_back(0); reply.push_back(53); reply += "ANSWER";
    std::string replyOut;
    CHECK(RewriteSocksUdpReply(reply, fakeAddr, host, replyOut) &&
              uint8_t(replyOut[3]) == 1 &&
              replyOut.substr(4, 4) == FakeIpv4Bytes(i1) &&
              replyOut.find("ANSWER") != std::string::npos,
          "UDP reply source back to fake");
    std::string frag = udp;
    frag[2] = 1;
    CHECK(!RewriteSocksUdpDatagram(frag, map, out),
          "fragmented UDP untouched");
    map.Clear();
    CHECK(map.Size() == 0 && !RewriteSocksRequest(req, map, out),
          "cleared map rewrites nothing (post-Stop)");

    // ---- original server list ----
    QList<AdapterDns> snapshot;
    AdapterDns a;
    a.alias = "Ethernet";
    a.v4Static = true;
    a.v4Servers = QStringList{"185.154.155.160", "127.0.0.1"};
    a.v6Servers = QStringList{"2606:4700:4700::1111"};
    snapshot << a;
    const QStringList servers = OriginalServersFromSnapshot(snapshot);
    CHECK(servers == QStringList({"185.154.155.160",
                                  "2606:4700:4700::1111"}),
          "original servers, listener excluded");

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

#ifndef _WIN32
    // ---- live relay: TCP + UDP fake rewrite ----
    auto relayMap = std::make_shared<FakeIpMap>();
    const uint32_t ri = relayMap->Allocate("www.twitch.tv");
    const int base = 26000 + (getpid() % 2000);
    // upstream TCP+UDP server on base+100 (slot 0 target)
    const int upstreamPort = base + 100;
    int tcpSrv = socket(AF_INET, SOCK_STREAM, 0);
    int udpSrv = socket(AF_INET, SOCK_DGRAM, 0);
    int on = 1;
    setsockopt(tcpSrv, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(upstreamPort);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(tcpSrv, (sockaddr *)&addr, sizeof(addr)) == 0 &&
              listen(tcpSrv, 4) == 0,
          "upstream tcp bind");
    CHECK(bind(udpSrv, (sockaddr *)&addr, sizeof(addr)) == 0,
          "upstream udp bind");
    std::string upstreamRequest, upstreamUdp;
    std::thread server([&] {
        timeval tv{5, 0};
        setsockopt(tcpSrv, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        int c = accept(tcpSrv, nullptr, nullptr);
        if (c >= 0) {
            char buf[512];
            ssize_t n = recv(c, buf, sizeof(buf), 0); // greeting
            const char greetReply[2] = {5, 0};
            send(c, greetReply, 2, 0);
            n = recv(c, buf, sizeof(buf), 0); // request
            if (n > 0) upstreamRequest.assign(buf, size_t(n));
            const char replyBytes[10] = {5, 0, 0, 1, 127, 0, 0, 1, 0, 0};
            send(c, replyBytes, 10, 0);
            close(c);
        }
        timeval utv{2, 0};
        setsockopt(udpSrv, SOL_SOCKET, SO_RCVTIMEO, &utv, sizeof(utv));
        char buf[512];
        sockaddr_in from{};
        socklen_t flen = sizeof(from);
        ssize_t n = recvfrom(udpSrv, buf, sizeof(buf), 0,
                             (sockaddr *)&from, &flen);
        if (n > 0) {
            upstreamUdp.assign(buf, size_t(n));
            std::string rep;
            rep.append(2, char(0)); rep.push_back(0); rep.push_back(3);
            const std::string h = "www.twitch.tv";
            rep.push_back(char(h.size())); rep += h;
            rep.push_back(0); rep.push_back(53); rep += "ANSWER";
            sendto(udpSrv, rep.data(), rep.size(), 0,
                   (sockaddr *)&from, flen);
        }
    });
    splitrelay::SplitRelay relay;
    relay.SetFakeIpMap(relayMap);
    std::string relayErr;
    CHECK(relay.Start(base, 2, upstreamPort, &relayErr), "relay start");
    // TCP client through relay slot 0
    int client = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in relayAddr{};
    relayAddr.sin_family = AF_INET;
    relayAddr.sin_port = htons(base);
    relayAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    timeval tv{5, 0};
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    CHECK(connect(client, (sockaddr *)&relayAddr,
                  sizeof(relayAddr)) == 0,
          "relay tcp connect");
    const char greeting[3] = {5, 1, 0};
    send(client, greeting, 3, 0);
    char rbuf[512];
    ssize_t rn = recv(client, rbuf, sizeof(rbuf), 0);
    CHECK(rn == 2 && rbuf[0] == 5 && rbuf[1] == 0, "greeting reply");
    std::string connectReq;
    connectReq.push_back(5); connectReq.push_back(1);
    connectReq.push_back(0); connectReq.push_back(1);
    connectReq += FakeIpv4Bytes(ri);
    connectReq.push_back(char(443 >> 8));
    connectReq.push_back(char(443 & 0xff));
    send(client, connectReq.data(), connectReq.size(), 0);
    rn = recv(client, rbuf, sizeof(rbuf), 0);
    CHECK(rn >= 2 && rbuf[1] == 0, "connect reply ok");
    close(client);
    // UDP client through relay slot 0
    int udpClient = socket(AF_INET, SOCK_DGRAM, 0);
    setsockopt(udpClient, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    std::string datagram;
    datagram.append(2, char(0)); datagram.push_back(0);
    datagram.push_back(1);
    datagram += FakeIpv4Bytes(ri);
    datagram.push_back(0); datagram.push_back(53);
    datagram += "QUERY";
    const ssize_t sent = sendto(udpClient, datagram.data(),
                                datagram.size(), 0,
                                (sockaddr *)&relayAddr,
                                sizeof(relayAddr));
    bool udpLive = sent == ssize_t(datagram.size());
    if (!udpLive)
        std::printf("SKIP live UDP relay (sendto blocked in this "
                    "sandbox, errno=%d); UDP rewrite units above "
                    "cover the logic\n", errno);
    rn = udpLive ? recv(udpClient, rbuf, sizeof(rbuf), 0) : -1;
    if (udpLive)
        CHECK(rn > 10 && uint8_t(rbuf[3]) == 1 &&
                  std::string(rbuf + 4, 4) == FakeIpv4Bytes(ri),
              "udp reply source is fake IP");
    close(udpClient);
    relay.Stop();
    server.join();
    close(tcpSrv);
    close(udpSrv);
    CHECK(upstreamRequest.size() > 5 &&
              uint8_t(upstreamRequest[3]) == 3 &&
              upstreamRequest.find("www.twitch.tv") !=
                  std::string::npos,
          "upstream core received hostname dest (TCP)");
    if (udpLive)
        CHECK(upstreamUdp.size() > 5 && uint8_t(upstreamUdp[3]) == 3 &&
                  upstreamUdp.find("www.twitch.tv") != std::string::npos,
              "upstream core received hostname dest (UDP)");
#endif

    // ---- source checks ----
    const std::string appMode = Read(root + "/ui/app_mode.cpp");
    CHECK(Has(appMode, "MakeFakeIpPolicy") &&
              Has(appMode, "SetFakeIpMap") &&
              Has(appMode, "fake-ip policy update (apply)"),
          "fake policy wired + Apply refresh");
    CHECK(Has(appMode, "fakeIpMap->Clear()") &&
              Has(appMode, "after adapter"),
          "map cleared after restore+flush");
    CHECK(Has(appMode, "EngineLogTail") &&
              Has(appMode, "engine-payload-verify (hash cached)") &&
              Has(appMode, "adapter-dns win32-snapshot"),
          "fast Apply: log tail + cached hash + win32 snapshot");
    const std::string adapterCpp =
        Read(root + "/main/SplitAdapterDns.cpp");
    CHECK(Has(adapterCpp, "GetAdaptersAddresses") &&
              Has(adapterCpp, "DnsFlushResolverCache") &&
              Has(adapterCpp, "GetExtendedUdpTable") &&
              !Has(adapterCpp, "powershell.exe"),
          "Win32 snapshot/flush/attribution, no PowerShell");
    CHECK(Has(Read(root + "/main/SplitRelay.hpp"),
              "RewriteSocksUdpReply"),
          "relay reply rewrite");
    CHECK(Has(Read(root + "/nekoray_version.txt"), "2.28-mod56"),
          "version mod56");
    const std::string readme = Read(root + "/README.md");
    CHECK(Has(readme, "mod56 PRE-RELEASE") &&
              Has(readme, "fake-IP"),
          "README mod56 pre-release fake-IP");
    CHECK(Has(readme, "mod53") && Has(readme, "PERFECT BUILD"),
          "README perfect mod53");

    std::printf("mod56 harness: %d/%d passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
