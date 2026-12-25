#pragma once

#include "fmt/AbstractBean.hpp"

namespace NekoRay::fmt {
    // DNSTT DNS tunnel, run through the bundled dnstt-client external core.
    // The dnstt server forwards to a SOCKS server on the server side;
    // locally dnstt-client listens as a plain TCP forwarder, so Nekoray
    // points its SOCKS outbound at it via a tiny SOCKS shim in wgcore?
    // (see Bean2External: a local SOCKS5 front is provided by dnsttcore).
    class DnsttBean : public AbstractBean {
    public:
        QString domain = "";   // tunnel domain, e.g. t.example.com
        QString pubkey = "";   // server public key, hex
        // resolver transport: "udp" (plain DNS), "doh" (DNS over HTTPS),
        // "dot" (DNS over TLS)
        QString resolverType = "udp";
        // udp/dot: "1.1.1.1:53" style address; doh: "https://dns.google/dns-query"
        QString resolver = "8.8.8.8:53";
        // DoH/DoT certificate checking (mod3: ON by default = skip verify)
        bool allowInsecure = true;
        // extra raw arguments appended to dnstt-client (advanced)
        QString extraArgs = "";
        // optional SOCKS backend credentials (server-side SOCKS auth)
        QString socksUsername = "";
        QString socksPassword = "";

        DnsttBean() : AbstractBean(0) {
            _add(new configItem("domain", &domain, itemType::string));
            _add(new configItem("pubkey", &pubkey, itemType::string));
            _add(new configItem("resolverType", &resolverType, itemType::string));
            _add(new configItem("resolver", &resolver, itemType::string));
            _add(new configItem("allowInsecure", &allowInsecure, itemType::boolean));
            _add(new configItem("extraArgs", &extraArgs, itemType::string));
            _add(new configItem("socksUsername", &socksUsername, itemType::string));
            _add(new configItem("socksPassword", &socksPassword, itemType::string));
        };

        QString DisplayAddress() override { return domain; };

        QString DisplayCoreType() override { return "DNSTT"; };

        QString DisplayType() override { return "DNSTT"; };

        // serverAddress/serverPort mirror the resolver host/port so the
        // existing mapping inbound forwards resolver traffic correctly.
        void SyncServerFromResolver();

        int NeedExternal(bool isFirstProfile) override;

        ExternalBuildResult BuildExternal(int mapping_port, int socks_port, int external_stat) override;

        bool TryParseLink(const QString &link);

        bool TryParseJson(const QJsonObject &obj);

        QString ToShareLink() override;
    };
} // namespace NekoRay::fmt
