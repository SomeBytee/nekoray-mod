#pragma once

#include "fmt/AbstractBean.hpp"

namespace NekoRay::fmt {
    // Slipstream DNS tunnel, run through the bundled slipstream-client
    // external core (SOCKS5 front provided the same way as DNSTT if the
    // client itself only forwards TCP).
    class SlipstreamBean : public AbstractBean {
    public:
        QString domain = "";   // tunnel domain
        QString resolver = "8.8.8.8:53"; // DNS resolver(s) "host:port[,host:port]"
        QString congestionControl = ""; // "" = client default
        bool allowInsecure = true;
        QString extraArgs = "";
        QString certPin = ""; // optional server cert pin (PEM path/text); empty = accept self-signed
        bool authoritative = false; // resolver is the authoritative server itself
        int keepAliveMs = 0; // 0 = client default
        QString socksUsername = "";
        QString socksPassword = "";

        SlipstreamBean() : AbstractBean(0) {
            _add(new configItem("domain", &domain, itemType::string));
            _add(new configItem("resolver", &resolver, itemType::string));
            _add(new configItem("congestionControl", &congestionControl, itemType::string));
            _add(new configItem("allowInsecure", &allowInsecure, itemType::boolean));
            _add(new configItem("extraArgs", &extraArgs, itemType::string));
            _add(new configItem("certPin", &certPin, itemType::string));
            _add(new configItem("authoritative", &authoritative, itemType::boolean));
            _add(new configItem("keepAliveMs", &keepAliveMs, itemType::integer));
            _add(new configItem("socksUsername", &socksUsername, itemType::string));
            _add(new configItem("socksPassword", &socksPassword, itemType::string));
        };

        QString DisplayAddress() override { return domain; };

        QString DisplayCoreType() override { return "Slipstream"; };

        QString DisplayType() override { return "Slipstream"; };

        void SyncServerFromResolver();

        int NeedExternal(bool isFirstProfile) override;

        ExternalBuildResult BuildExternal(int mapping_port, int socks_port, int external_stat) override;

        bool TryParseLink(const QString &link);

        bool TryParseJson(const QJsonObject &obj);

        QString ToShareLink() override;
    };
} // namespace NekoRay::fmt
