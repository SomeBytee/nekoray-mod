#pragma once

#include "fmt/AbstractBean.hpp"

namespace NekoRay::fmt {
    // Hysteria2, run through the bundled official hysteria v2 client
    // as an external core (same pattern as Naive / Hysteria v1).
    class Hysteria2Bean : public AbstractBean {
    public:
        QString auth = "";
        // obfs: "" / "salamander" / "gecko"
        QString obfsType = "";
        QString obfsPassword = "";

        QString sni = "";
        bool allowInsecure = true;
        QString pinSHA256 = "";
        QString caText = "";

        int uploadMbps = 0;   // 0 = not set (BBR)
        int downloadMbps = 0; // 0 = not set (BBR)

        // port hopping range, e.g. "20000-50000" (empty = single port)
        QString hopPort = "";
        int hopInterval = 30; // seconds

        bool fastOpen = true;
        bool lazy = true;

        Hysteria2Bean() : AbstractBean(0) {
            _add(new configItem("auth", &auth, itemType::string));
            _add(new configItem("obfsType", &obfsType, itemType::string));
            _add(new configItem("obfsPassword", &obfsPassword, itemType::string));
            _add(new configItem("sni", &sni, itemType::string));
            _add(new configItem("allowInsecure", &allowInsecure, itemType::boolean));
            _add(new configItem("pinSHA256", &pinSHA256, itemType::string));
            _add(new configItem("caText", &caText, itemType::string));
            _add(new configItem("uploadMbps", &uploadMbps, itemType::integer));
            _add(new configItem("downloadMbps", &downloadMbps, itemType::integer));
            _add(new configItem("hopPort", &hopPort, itemType::string));
            _add(new configItem("hopInterval", &hopInterval, itemType::integer));
            _add(new configItem("fastOpen", &fastOpen, itemType::boolean));
            _add(new configItem("lazy", &lazy, itemType::boolean));
        };

        QString DisplayAddress() override {
            if (!hopPort.trimmed().isEmpty()) return WrapIPV6Host(serverAddress) + ":" + hopPort;
            return ::DisplayAddress(serverAddress, serverPort);
        }

        QString DisplayCoreType() override { return "Hysteria2"; };

        QString DisplayType() override { return "Hysteria2"; };

        int NeedExternal(bool isFirstProfile) override;

        ExternalBuildResult BuildExternal(int mapping_port, int socks_port, int external_stat) override;

        bool TryParseLink(const QString &link);

        QString ToShareLink() override;
    };
} // namespace NekoRay::fmt
