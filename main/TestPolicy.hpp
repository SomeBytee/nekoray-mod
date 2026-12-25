#pragma once

// mod8: cold-start test policy for external-core profiles.
//
// WireGuard/AmneziaWG (and DNSTT/Slipstream/OpenVPN) only establish
// their tunnel on the first packet: endpoint resolution, junk
// packets (AmneziaWG), handshake (retransmit timer is 5 s), then
// in-tunnel DNS, then TCP. A single 3 s URL test from cold start
// therefore fails even for a perfectly working profile, while the
// same test succeeds once the profile is running (handshake already
// done). The fix: wait for the external SOCKS port, give slow
// cold-start types a longer per-attempt timeout, and retry the URL
// test while the external process stays alive so the handshake from
// the first attempt carries into the next. The bandwidth test warms
// the tunnel up with lightweight requests before measuring.

#include <QString>

namespace NekoRay::testpolicy {

    // Types whose tunnel/session is established lazily on first
    // traffic and can take seconds from cold start.
    inline bool IsSlowColdStartType(const QString &type) {
        return type == "wireguard" || type == "amneziawg" || type == "dnstt" ||
               type == "slipstream" || type == "openvpn" || type == "chain";
    }

    // Same check by external core program name, so a chain that
    // contains a WireGuard/DNSTT/... hop also gets cold-start
    // treatment (profile type is just "chain" there).
    inline bool IsSlowColdStartProgram(const QString &program) {
        auto p = program.toLower();
        return p.contains("wgcore") || p.contains("dnstt") ||
               p.contains("slipstream") || p.contains("ovpncore");
    }

    // Per-attempt URL-test timeout (ms).
    inline int UrlTestTimeoutMs(const QString &type, bool hasExternal) {
        if (IsSlowColdStartType(type)) return 6000;
        if (hasExternal) return 4000;
        return 3000; // internal profiles: unchanged behaviour
    }

    // URL-test attempts. Retrying is what makes cold-start types
    // pass: attempt 1 triggers the handshake, attempt 2 measures.
    inline int UrlTestAttempts(const QString &type, bool hasExternal) {
        if (IsSlowColdStartType(type)) return 3;
        if (hasExternal) return 2;
        return 1;
    }

    // Bandwidth-test warmup budget before measuring (ms).
    inline int WarmupBudgetMs(const QString &type) {
        return IsSlowColdStartType(type) ? 25000 : 8000;
    }

} // namespace NekoRay::testpolicy
