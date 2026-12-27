#pragma once

#include "fmt/AbstractBean.hpp"
#include "fmt/V2RayStreamSettings.hpp"

namespace NekoRay::fmt {
    class TrojanVLESSBean : public AbstractBean {
    public:
        static constexpr int proxy_Trojan = 0;
        static constexpr int proxy_VLESS = 1;
        int proxy_type = proxy_Trojan;

        QString password = "";
        QString flow = "";

        QSharedPointer<V2rayStreamSettings> stream = QSharedPointer<V2rayStreamSettings>(new V2rayStreamSettings());

        explicit TrojanVLESSBean(int _proxy_type) : AbstractBean(0) {
            proxy_type = _proxy_type;
            _add(new configItem("pass", &password, itemType::string));
            _add(new configItem("flow", &flow, itemType::string));
            _add(new configItem("stream", dynamic_cast<JsonStore *>(stream.get()), itemType::jsonStore));
        };

        QString DisplayType() override { return proxy_type == proxy_VLESS ? "VLESS" : "Trojan"; };

        // XHTTP, VLESS encryption and Reality run through the bundled
        // Xray external core. The internal V2Ray 5.3.0 core has no Reality
        // (its stream builder drops pbk/sid/spx/flow and dials plain TLS,
        // which Reality servers drop: EOF / HTTP Unavailable).
        bool NeedXrayExternal() const {
            return stream->IsReality() ||
                   stream->network == "xhttp" || stream->network == "httpupgrade" || stream->network == "kcp" ||
                   (proxy_type == proxy_VLESS && !stream->encryption.isEmpty() && stream->encryption != "none");
        }

        QString DisplayCoreType() override { return NeedXrayExternal() ? "Xray" : software_core_name; };

        int NeedExternal(bool isFirstProfile) override;

        ExternalBuildResult BuildExternal(int mapping_port, int socks_port, int external_stat) override;

        CoreObjOutboundBuildResult BuildCoreObjV2Ray() override;

        CoreObjOutboundBuildResult BuildCoreObjSingBox() override;

        bool TryParseLink(const QString &link);

        QString ToShareLink() override;
    };
} // namespace NekoRay::fmt