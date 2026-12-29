#pragma once

// mod56: Proxifier-style fake-IP for Split DNS.
//
// The local DNS listener (main/SplitAdapterDns.*) answers
// A/AAAA queries from an attributable routed app (and, when
// Everything routed is on, unattributable Dnscache queries)
// with a fake address instead of a real one:
//
//   A    -> 198.18.0.0/15   (benchmarking range, RFC 2544)
//   AAAA -> 2001:db8::/32   (documentation range, RFC 3849)
//   TTL 60, HTTPS/SVCB -> NODATA (no ECH/ALPN hints that
//   would carry real addresses past the fake answer).
//
// The app then connects to the fake IP; ProxiFyre captures
// it and dials the Split relay with SOCKS5 dest = fake IP.
// The relay (main/SplitRelay.hpp) rewrites that dest back
// to the original hostname before forwarding to the private
// core, so the core dials BY HOSTNAME through the pinned
// Split config and the proxy server resolves it there --
// the adapter resolver's answer (custom DNS/AdGuard
// 185.154.155.160, poisoned/filtered for e.g. Twitch CDN
// avatar domains) never decides anything. This is exactly
// Proxifier's "Resolve hostnames through proxy" fake-IP
// behavior, which fixed Twitch icons where real-answer
// tunneling (mod54/55) did not.
//
// One index per hostname (case-insensitive, trailing dot
// ignored) drives both families: fake4 = 198.18.0.0+index,
// fake6 = 2001:db8::+index. The map lives for one Split
// session: it persists across live Apply (existing fake
// connections keep resolving to their hostname) and is
// cleared on Stop only after the adapter DNS has been
// restored and the Windows resolver cache flushed.
//
// Plain std only (no Qt): shared by the Qt DNS listener and
// the std-only relay. Thread-safe.

#include <cstdio>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>

namespace NekoRay::splitfakeip {

    inline constexpr int kFakeTtlSeconds = 60;
    // 198.18.0.0/15 holds 131072 addresses; index 0 is the
    // network address and the top index the broadcast-ish
    // 198.19.255.255, so usable indexes are 1..131070.
    inline constexpr uint32_t kMaxFakeIndex = 131070;

    inline std::string NormalizeFakeHost(std::string host) {
        while (!host.empty() && host.back() == '.') host.pop_back();
        for (auto &c : host)
            if (c >= 'A' && c <= 'Z') c = char(c - 'A' + 'a');
        return host;
    }

    // A hostname worth faking: DNS labels only, not an IP
    // literal, not localhost / LAN suffixes (those must keep
    // resolving on the original adapter resolver).
    inline bool IsFakeableHostname(const std::string &rawHost) {
        const std::string host = NormalizeFakeHost(rawHost);
        if (host.empty() || host.size() > 253) return false;
        if (host.find('.') == std::string::npos) return false;
        bool allNumericDots = true;
        for (char c : host) {
            const bool ok = (c >= 'a' && c <= 'z') ||
                            (c >= '0' && c <= '9') || c == '-' ||
                            c == '.' || c == '_';
            if (!ok) return false;
            if (!((c >= '0' && c <= '9') || c == '.'))
                allNumericDots = false;
        }
        if (allNumericDots) return false; // IPv4 literal
        static const char *kLocalSuffixes[] = {
            ".localhost", ".local", ".lan", ".home",
            ".internal", ".intranet", ".arpa",
        };
        if (host == "localhost") return false;
        for (const char *suffix : kLocalSuffixes) {
            const std::string s(suffix);
            if (host.size() > s.size() &&
                host.compare(host.size() - s.size(), s.size(), s) == 0)
                return false;
        }
        return true;
    }

    inline std::string FakeIpv4String(uint32_t index) {
        const uint32_t ip = 0xC6120000u + index; // 198.18.0.0
        return std::to_string((ip >> 24) & 0xff) + "." +
               std::to_string((ip >> 16) & 0xff) + "." +
               std::to_string((ip >> 8) & 0xff) + "." +
               std::to_string(ip & 0xff);
    }
    inline std::string FakeIpv6String(uint32_t index) {
        char buf[48];
        std::snprintf(buf, sizeof(buf), "2001:db8::%x", index);
        return buf;
    }
    // 4 raw bytes / 16 raw bytes of the fake address.
    inline std::string FakeIpv4Bytes(uint32_t index) {
        const uint32_t ip = 0xC6120000u + index;
        std::string out;
        out.push_back(char((ip >> 24) & 0xff));
        out.push_back(char((ip >> 16) & 0xff));
        out.push_back(char((ip >> 8) & 0xff));
        out.push_back(char(ip & 0xff));
        return out;
    }
    inline std::string FakeIpv6Bytes(uint32_t index) {
        std::string out(16, char(0));
        out[0] = char(0x20);
        out[1] = char(0x01);
        out[2] = char(0x0d);
        out[3] = char(0xb8);
        out[12] = char((index >> 24) & 0xff);
        out[13] = char((index >> 16) & 0xff);
        out[14] = char((index >> 8) & 0xff);
        out[15] = char(index & 0xff);
        return out;
    }
    // Index encoded in raw address bytes, 0 = not in a fake
    // range. atyp 1 = IPv4 (4 bytes), 4 = IPv6 (16 bytes).
    inline uint32_t FakeIndexFromBytes(int atyp, const char *data,
                                       size_t len) {
        if (atyp == 1 && len >= 4) {
            const uint32_t ip =
                (uint32_t(uint8_t(data[0])) << 24) |
                (uint32_t(uint8_t(data[1])) << 16) |
                (uint32_t(uint8_t(data[2])) << 8) |
                uint32_t(uint8_t(data[3]));
            if ((ip & 0xFFFE0000u) != 0xC6120000u) return 0;
            const uint32_t index = ip - 0xC6120000u;
            return index <= kMaxFakeIndex ? index : 0;
        }
        if (atyp == 4 && len >= 16) {
            if (uint8_t(data[0]) != 0x20 || uint8_t(data[1]) != 0x01 ||
                uint8_t(data[2]) != 0x0d || uint8_t(data[3]) != 0xb8)
                return 0;
            for (int i = 4; i < 12; i++)
                if (data[i] != 0) return 0;
            const uint32_t index =
                (uint32_t(uint8_t(data[12])) << 24) |
                (uint32_t(uint8_t(data[13])) << 16) |
                (uint32_t(uint8_t(data[14])) << 8) |
                uint32_t(uint8_t(data[15]));
            return index <= kMaxFakeIndex ? index : 0;
        }
        return 0;
    }
    inline bool IsFakeIpString(const std::string &ip) {
        // Cheap textual range check for logs/decisions.
        if (ip.rfind("198.18.", 0) == 0 || ip.rfind("198.19.", 0) == 0)
            return true;
        std::string lower = ip;
        for (auto &c : lower)
            if (c >= 'A' && c <= 'Z') c = char(c - 'A' + 'a');
        return lower.rfind("2001:db8:", 0) == 0 ||
               lower.rfind("2001:0db8:", 0) == 0;
    }

    class FakeIpMap {
    public:
        // Index for host, allocating on first use. Same host
        // (any case / trailing dot) always returns the same
        // index while the map lives. 0 = not fakeable or
        // pool exhausted (caller falls back to a real answer).
        uint32_t Allocate(const std::string &rawHost) {
            if (!IsFakeableHostname(rawHost)) return 0;
            const std::string host = NormalizeFakeHost(rawHost);
            std::lock_guard<std::mutex> lock(mutex_);
            const auto it = byHost_.find(host);
            if (it != byHost_.end()) return it->second;
            if (next_ > kMaxFakeIndex) return 0;
            const uint32_t index = next_++;
            byHost_[host] = index;
            byIndex_[index] = host;
            return index;
        }
        // Hostname for a fake index / raw fake address bytes,
        // "" when unknown (never allocated, or map cleared).
        std::string HostForIndex(uint32_t index) const {
            if (index == 0) return std::string();
            std::lock_guard<std::mutex> lock(mutex_);
            const auto it = byIndex_.find(index);
            return it == byIndex_.end() ? std::string() : it->second;
        }
        std::string HostForFakeBytes(int atyp, const char *data,
                                     size_t len) const {
            return HostForIndex(FakeIndexFromBytes(atyp, data, len));
        }
        uint32_t IndexForHost(const std::string &rawHost) const {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto it = byHost_.find(NormalizeFakeHost(rawHost));
            return it == byHost_.end() ? 0 : it->second;
        }
        void Clear() {
            std::lock_guard<std::mutex> lock(mutex_);
            byHost_.clear();
            byIndex_.clear();
            next_ = 1;
        }
        size_t Size() const {
            std::lock_guard<std::mutex> lock(mutex_);
            return byHost_.size();
        }

    private:
        mutable std::mutex mutex_;
        std::unordered_map<std::string, uint32_t> byHost_;
        std::unordered_map<uint32_t, std::string> byIndex_;
        uint32_t next_ = 1;
    };

    // ---- SOCKS5 dest rewriting (relay) ----

    enum class SocksParse { NeedMore, NotSocks, Done };

    // Parse a SOCKS5 request header at the start of buf:
    // VER CMD RSV ATYP DST.ADDR DST.PORT. On Done,
    // headerLen = header size (payload may follow in buf),
    // atyp/host/port describe the destination (host = domain
    // text for atyp 3, raw bytes for atyp 1/4).
    inline SocksParse ParseSocksRequest(const std::string &buf,
                                        size_t &headerLen, int &atyp,
                                        std::string &host,
                                        uint16_t &port) {
        headerLen = 0;
        atyp = 0;
        host.clear();
        port = 0;
        if (buf.size() < 4) {
            // A first byte that cannot start a request is
            // definitively not SOCKS; otherwise wait.
            if (!buf.empty() && uint8_t(buf[0]) != 0x05)
                return SocksParse::NotSocks;
            return SocksParse::NeedMore;
        }
        if (uint8_t(buf[0]) != 0x05 || buf[2] != 0)
            return SocksParse::NotSocks;
        atyp = uint8_t(buf[3]);
        size_t addrLen = 0;
        if (atyp == 1) addrLen = 4;
        else if (atyp == 4) addrLen = 16;
        else if (atyp == 3) {
            if (buf.size() < 5) return SocksParse::NeedMore;
            addrLen = uint8_t(buf[4]);
            if (addrLen == 0) return SocksParse::NotSocks;
        } else {
            return SocksParse::NotSocks;
        }
        const size_t addrOff = atyp == 3 ? 5 : 4;
        headerLen = addrOff + addrLen + 2;
        if (buf.size() < headerLen) return SocksParse::NeedMore;
        host = buf.substr(addrOff, addrLen);
        port = uint16_t((uint8_t(buf[addrOff + addrLen]) << 8) |
                        uint8_t(buf[addrOff + addrLen + 1]));
        return SocksParse::Done;
    }

    // Rewrite a SOCKS5 request whose dest is a mapped fake
    // IP to dest = original hostname (ATYP domain). Payload
    // bytes after the header are preserved. Returns false
    // (out untouched) when the dest is not a mapped fake.
    inline bool RewriteSocksRequest(const std::string &buf,
                                    const FakeIpMap &map,
                                    std::string &out,
                                    std::string *hostOut = nullptr) {
        size_t headerLen = 0;
        int atyp = 0;
        std::string dest;
        uint16_t port = 0;
        if (ParseSocksRequest(buf, headerLen, atyp, dest, port) !=
            SocksParse::Done)
            return false;
        if (atyp != 1 && atyp != 4) return false;
        const std::string host =
            map.HostForFakeBytes(atyp, dest.data(), dest.size());
        if (host.empty() || host.size() > 255) return false;
        out.clear();
        out.push_back(buf[0]); // VER
        out.push_back(buf[1]); // CMD
        out.push_back(char(0)); // RSV
        out.push_back(char(3)); // ATYP domain
        out.push_back(char(host.size()));
        out += host;
        out.push_back(char(port >> 8));
        out.push_back(char(port & 0xff));
        out += buf.substr(headerLen); // pipelined payload
        if (hostOut) *hostOut = host;
        return true;
    }

    // Rewrite a SOCKS5 UDP datagram (RSV FRAG ATYP DST PORT
    // DATA) whose dest is a mapped fake IP to the hostname.
    // Fragmented datagrams (FRAG != 0) pass untouched.
    // fakeAddrOut (optional) receives ATYP+addr bytes of the
    // fake dest, for rewriting the reply header back.
    inline bool RewriteSocksUdpDatagram(const std::string &datagram,
                                        const FakeIpMap &map,
                                        std::string &out,
                                        std::string *hostOut = nullptr,
                                        std::string *fakeAddrOut = nullptr) {
        if (datagram.size() < 4) return false;
        if (datagram[0] != 0 || datagram[1] != 0 || datagram[2] != 0)
            return false; // RSV/FRAG: fragmented or not SOCKS UDP
        const int atyp = uint8_t(datagram[3]);
        if (atyp != 1 && atyp != 4) return false;
        const size_t addrLen = atyp == 1 ? 4 : 16;
        if (datagram.size() < 4 + addrLen + 2) return false;
        const std::string host = map.HostForFakeBytes(
            atyp, datagram.data() + 4, addrLen);
        if (host.empty() || host.size() > 255) return false;
        out.clear();
        out.append(2, char(0)); // RSV
        out.push_back(char(0)); // FRAG
        out.push_back(char(3)); // ATYP domain
        out.push_back(char(host.size()));
        out += host;
        out += datagram.substr(4 + addrLen); // port + payload
        if (hostOut) *hostOut = host;
        if (fakeAddrOut) {
            fakeAddrOut->clear();
            fakeAddrOut->push_back(char(atyp));
            fakeAddrOut->append(datagram, 4, addrLen);
        }
        return true;
    }

    // Rewrite a SOCKS5 UDP reply header back to the fake
    // dest the app sent to. The private core answers with
    // the hostname (rewritten request) or a real resolved
    // IP; the engine/app expects the reply source to be the
    // fake IP. fakeAddr = ATYP+addr bytes remembered from
    // the request; expectedHost = hostname it mapped to
    // (empty = rewrite any reply dest in this session).
    inline bool RewriteSocksUdpReply(const std::string &datagram,
                                     const std::string &fakeAddr,
                                     const std::string &expectedHost,
                                     std::string &out) {
        if (fakeAddr.size() < 2 || datagram.size() < 4) return false;
        if (datagram[0] != 0 || datagram[1] != 0 || datagram[2] != 0)
            return false;
        const int atyp = uint8_t(datagram[3]);
        size_t addrLen = 0;
        if (atyp == 1) addrLen = 4;
        else if (atyp == 4) addrLen = 16;
        else if (atyp == 3) {
            if (datagram.size() < 5) return false;
            addrLen = uint8_t(datagram[4]);
        } else {
            return false;
        }
        const size_t addrOff = atyp == 3 ? 5 : 4;
        if (datagram.size() < addrOff + addrLen + 2) return false;
        if (atyp == 3 && !expectedHost.empty()) {
            const std::string host =
                NormalizeFakeHost(datagram.substr(addrOff, addrLen));
            if (host != NormalizeFakeHost(expectedHost)) return false;
        }
        out.clear();
        out.append(2, char(0));
        out.push_back(char(0));
        out += fakeAddr; // ATYP + fake addr
        out += datagram.substr(addrOff + addrLen); // port + payload
        return true;
    }

} // namespace NekoRay::splitfakeip
