#pragma once

#include "fmt/AbstractBean.hpp"

namespace NekoRay::fmt {
    // OpenVPN profile: the full .ovpn config text is stored in the bean
    // and written to a temp file for the bundled OpenVPN core at start.
    class OpenVpnBean : public AbstractBean {
    public:
        QString configText = ""; // full .ovpn content
        QString username = "";
        QString password = "";
        // mod3: ON by default. When on, server-certificate name checks
        // (remote-cert-tls / verify-x509-name) are relaxed at runtime;
        // the CA in the config still has to match. See README.
        bool allowInsecure = true;
        QString proto = "udp"; // derived from config (udp/tcp)

        OpenVpnBean() : AbstractBean(0) {
            _add(new configItem("configText", &configText, itemType::string));
            _add(new configItem("username", &username, itemType::string));
            _add(new configItem("password", &password, itemType::string));
            _add(new configItem("allowInsecure", &allowInsecure, itemType::boolean));
            _add(new configItem("proto", &proto, itemType::string));
        };

        QString DisplayCoreType() override { return "OpenVPN"; };

        QString DisplayType() override { return "OpenVPN"; };

        int NeedExternal(bool isFirstProfile) override;

        ExternalBuildResult BuildExternal(int mapping_port, int socks_port, int external_stat) override;

        // Parse .ovpn text; fills serverAddress/serverPort/proto from the
        // first "remote" line. Returns false if it does not look like ovpn.
        bool TryParseConfig(const QString &text);

        bool TryParseLink(const QString &link);

        QString ToShareLink() override;
    };
} // namespace NekoRay::fmt
