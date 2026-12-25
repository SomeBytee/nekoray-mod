#pragma once

#include "main/NekoRay.hpp"
#include "TrafficData.hpp"
#include "fmt/AbstractBean.hpp"

namespace NekoRay {
    namespace fmt {
        class SocksHttpBean;

        class ShadowSocksBean;

        class VMessBean;

        class TrojanVLESSBean;

        class NaiveBean;

        class HysteriaBean;

        class Hysteria2Bean;

        class SSHBean;

        class WireGuardBean;

        class DnsttBean;

        class SlipstreamBean;

        class OpenVpnBean;

        class CustomBean;

        class ChainBean;
    }; // namespace fmt

    class ProxyEntity : public JsonStore {
    public:
        QString type;

        int id = -1;
        int gid = 0;
        int latency = 0;
        QString speed_report = ""; // mod4: e.g. "↓ 85.2 Mbps ↑ 40.1 Mbps"
        qint64 speed_test_time = 0; // mod4: epoch seconds
        QSharedPointer<fmt::AbstractBean> bean;
        QSharedPointer<traffic::TrafficData> traffic_data = QSharedPointer<traffic::TrafficData>(new traffic::TrafficData(""));

        QString full_test_report;

        ProxyEntity(fmt::AbstractBean *bean, const QString &type_);

        [[nodiscard]] QString DisplayLatency() const;
        // mod4/mod5: "HTTP 123 ms" (+ speed report if present); real ping reverted in mod5
        [[nodiscard]] QString DisplayTestResult() const;

        [[nodiscard]] QColor DisplayLatencyColor() const;

        [[nodiscard]] fmt::ChainBean *ChainBean() const {
            return (fmt::ChainBean *) bean.get();
        };

        [[nodiscard]] fmt::SocksHttpBean *SocksHTTPBean() const {
            return (fmt::SocksHttpBean *) bean.get();
        };

        [[nodiscard]] fmt::ShadowSocksBean *ShadowSocksBean() const {
            return (fmt::ShadowSocksBean *) bean.get();
        };

        [[nodiscard]] fmt::VMessBean *VMessBean() const {
            return (fmt::VMessBean *) bean.get();
        };

        [[nodiscard]] fmt::TrojanVLESSBean *TrojanVLESSBean() const {
            return (fmt::TrojanVLESSBean *) bean.get();
        };

        [[nodiscard]] fmt::NaiveBean *NaiveBean() const {
            return (fmt::NaiveBean *) bean.get();
        };

        [[nodiscard]] fmt::HysteriaBean *HysteriaBean() const {
            return (fmt::HysteriaBean *) bean.get();
        };

        [[nodiscard]] fmt::Hysteria2Bean *Hysteria2Bean() const {
            return (fmt::Hysteria2Bean *) bean.get();
        };

        [[nodiscard]] fmt::SSHBean *SSHBean() const {
            return (fmt::SSHBean *) bean.get();
        };

        [[nodiscard]] fmt::WireGuardBean *WireGuardBean() const {
            return (fmt::WireGuardBean *) bean.get();
        };

        [[nodiscard]] fmt::DnsttBean *DnsttBean() const {
            return (fmt::DnsttBean *) bean.get();
        };

        [[nodiscard]] fmt::SlipstreamBean *SlipstreamBean() const {
            return (fmt::SlipstreamBean *) bean.get();
        };

        [[nodiscard]] fmt::OpenVpnBean *OpenVpnBean() const {
            return (fmt::OpenVpnBean *) bean.get();
        };

        [[nodiscard]] fmt::CustomBean *CustomBean() const {
            return (fmt::CustomBean *) bean.get();
        };
    };
} // namespace NekoRay
