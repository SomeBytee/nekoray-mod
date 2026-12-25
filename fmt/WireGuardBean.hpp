#pragma once

#include "fmt/AbstractBean.hpp"

namespace NekoRay::fmt {
    // WireGuard / AmneziaWG, run through the bundled wgcore external core
    // (userspace wireguard-go / amneziawg-go + netstack, SOCKS5 inbound).
    // No TUN driver and no administrator rights are needed.
    class WireGuardBean : public AbstractBean {
    public:
        bool amnezia = false;

        QString privateKey = "";
        QString peerPublicKey = "";
        QString presharedKey = "";
        // interface addresses, comma separated, e.g. "10.0.0.2/32, fd00::2/128"
        QString addresses = "";
        // DNS servers inside the tunnel, comma separated
        QString dns = "";
        QString allowedIPs = "0.0.0.0/0, ::/0";
        int mtu = 0; // 0 = default (1280 in wgcore netstack)
        int persistentKeepalive = 0;
        // Clash "reserved" bytes, e.g. "1,2,3" (optional)
        QString reserved = "";

        // AmneziaWG obfuscation parameters (0 / empty = not set)
        int jc = 0;
        int jmin = 0;
        int jmax = 0;
        int s1 = 0;
        int s2 = 0;
        int s3 = 0;
        int s4 = 0;
        QString h1 = "";
        QString h2 = "";
        QString h3 = "";
        QString h4 = "";
        QString i1 = "";
        QString i2 = "";
        QString i3 = "";
        QString i4 = "";
        QString i5 = "";
        // AmneziaWG 3.x
        QString headerProtectionKey = "";
        QString contentPaddingAddition = "";
        bool randomTrailers = false;
        bool disableCookies = false;
        QString rekeyAfterTime = "";
        QString rekeyTimeout = "";
        QString rejectAfterTime = "";
        QString keepaliveTimeout = "";
        QString maxHandshakeAttempts = "";

        explicit WireGuardBean(bool amnezia_ = false) : AbstractBean(0), amnezia(amnezia_) {
            _add(new configItem("amnezia", &amnezia, itemType::boolean));
            _add(new configItem("privateKey", &privateKey, itemType::string));
            _add(new configItem("peerPublicKey", &peerPublicKey, itemType::string));
            _add(new configItem("presharedKey", &presharedKey, itemType::string));
            _add(new configItem("addresses", &addresses, itemType::string));
            _add(new configItem("dns", &dns, itemType::string));
            _add(new configItem("allowedIPs", &allowedIPs, itemType::string));
            _add(new configItem("mtu", &mtu, itemType::integer));
            _add(new configItem("persistentKeepalive", &persistentKeepalive, itemType::integer));
            _add(new configItem("reserved", &reserved, itemType::string));
            _add(new configItem("jc", &jc, itemType::integer));
            _add(new configItem("jmin", &jmin, itemType::integer));
            _add(new configItem("jmax", &jmax, itemType::integer));
            _add(new configItem("s1", &s1, itemType::integer));
            _add(new configItem("s2", &s2, itemType::integer));
            _add(new configItem("s3", &s3, itemType::integer));
            _add(new configItem("s4", &s4, itemType::integer));
            _add(new configItem("h1", &h1, itemType::string));
            _add(new configItem("h2", &h2, itemType::string));
            _add(new configItem("h3", &h3, itemType::string));
            _add(new configItem("h4", &h4, itemType::string));
            _add(new configItem("i1", &i1, itemType::string));
            _add(new configItem("i2", &i2, itemType::string));
            _add(new configItem("i3", &i3, itemType::string));
            _add(new configItem("i4", &i4, itemType::string));
            _add(new configItem("i5", &i5, itemType::string));
            _add(new configItem("headerProtectionKey", &headerProtectionKey, itemType::string));
            _add(new configItem("contentPaddingAddition", &contentPaddingAddition, itemType::string));
            _add(new configItem("randomTrailers", &randomTrailers, itemType::boolean));
            _add(new configItem("disableCookies", &disableCookies, itemType::boolean));
            _add(new configItem("rekeyAfterTime", &rekeyAfterTime, itemType::string));
            _add(new configItem("rekeyTimeout", &rekeyTimeout, itemType::string));
            _add(new configItem("rejectAfterTime", &rejectAfterTime, itemType::string));
            _add(new configItem("keepaliveTimeout", &keepaliveTimeout, itemType::string));
            _add(new configItem("maxHandshakeAttempts", &maxHandshakeAttempts, itemType::string));
        };

        QString DisplayCoreType() override { return amnezia ? "AmneziaWG" : "WireGuard"; };

        QString DisplayType() override { return amnezia ? "AmneziaWG" : "WireGuard"; };

        int NeedExternal(bool isFirstProfile) override;

        ExternalBuildResult BuildExternal(int mapping_port, int socks_port, int external_stat) override;

        bool TryParseLink(const QString &link);

        // Parse a wg-quick / AmneziaWG .conf text ([Interface] + [Peer]).
        // Sets amnezia=true automatically when obfuscation params are present.
        bool TryParseConfig(const QString &text);

        // Render back to .conf text (used for export / debugging).
        QString ToConfig();

        QString ToShareLink() override;
    };
} // namespace NekoRay::fmt
