#pragma once

#include "fmt/AbstractBean.hpp"

namespace NekoRay::fmt {
    // SSH tunnel, run through the bundled sshcore external core
    // (SOCKS5 inbound -> SSH direct-tcpip, like Bitvise dynamic forwarding).
    class SSHBean : public AbstractBean {
    public:
        QString username = "";
        QString password = "";
        // private key: either a file path on this PC, or the PEM text itself
        QString privateKey = "";
        QString privateKeyPassphrase = "";
        // expected host key fingerprint, e.g. "SHA256:xxxx" (empty = accept any, see below)
        QString hostKeyFingerprint = "";
        bool insecureIgnoreHostKey = true;
        // optional local forwards, one per line: listenPort:targetHost:targetPort
        QString localForwards = "";

        SSHBean() : AbstractBean(0) {
            _add(new configItem("username", &username, itemType::string));
            _add(new configItem("password", &password, itemType::string));
            _add(new configItem("privateKey", &privateKey, itemType::string));
            _add(new configItem("privateKeyPassphrase", &privateKeyPassphrase, itemType::string));
            _add(new configItem("hostKeyFingerprint", &hostKeyFingerprint, itemType::string));
            _add(new configItem("insecureIgnoreHostKey", &insecureIgnoreHostKey, itemType::boolean));
            _add(new configItem("localForwards", &localForwards, itemType::string));
        };

        QString DisplayCoreType() override { return "SSH"; };

        QString DisplayType() override { return "SSH"; };

        int NeedExternal(bool isFirstProfile) override;

        ExternalBuildResult BuildExternal(int mapping_port, int socks_port, int external_stat) override;

        bool TryParseLink(const QString &link);

        QString ToShareLink() override;
    };
} // namespace NekoRay::fmt
