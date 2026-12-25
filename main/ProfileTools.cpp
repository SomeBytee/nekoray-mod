#include "ProfileTools.hpp"

#include "main/NekoRay.hpp"
#include "fmt/includes.h"

#include <QApplication>
#include <QFile>
#include <QHostAddress>
#include <QHostInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QTimer>
#include <QUrl>
#include <QUrlQuery>


namespace NekoRay::tools {

    // ---------- Flag emoji ----------

    // Regional indicator symbol: U+1F1E6..U+1F1FF, in UTF-16 a surrogate
    // pair D83C DDE6..DDFF. A pair of them spells a country code.
    static bool RegionalIndicatorAt(const QString &s, int i, QChar *letter) {
        if (i + 1 >= s.length()) return false;
        if (s[i].unicode() != 0xD83C) return false;
        auto lo = s[i + 1].unicode();
        if (lo < 0xDDE6 || lo > 0xDDFF) return false;
        if (letter) *letter = QChar('A' + (lo - 0xDDE6));
        return true;
    }

    bool ContainsFlagEmoji(const QString &text) {
        for (int i = 0; i + 3 < text.length(); i++) {
            QChar a, b;
            if (RegionalIndicatorAt(text, i, &a) && RegionalIndicatorAt(text, i + 2, &b)) return true;
        }
        return false;
    }

    QString FlagRichText(const QString &text, int height) {
        QString out;
        for (int i = 0; i < text.length();) {
            QChar a, b;
            if (i + 3 < text.length() && RegionalIndicatorAt(text, i, &a) && RegionalIndicatorAt(text, i + 2, &b)) {
                auto code = QString(a).toLower() + QString(b).toLower();
                auto path = ":/flags/" + code + ".png";
                if (QFile::exists(path)) {
                    out += QString("<img src=\"%1\" height=\"%2\"/>").arg(path).arg(height);
                    i += 4;
                    continue;
                }
                // unknown code: fall through, keep the original text
            }
            auto ch = text[i];
            if (ch == '&') out += "&amp;";
            else if (ch == '<') out += "&lt;";
            else if (ch == '>') out += "&gt;";
            else if (ch == '"') out += "&quot;";
            else out += ch;
            i++;
        }
        return out;
    }

    // ---------- Domain resolution ----------

    QStringList ParseDohJson(const QByteArray &data) {
        QStringList ips;
        auto doc = QJsonDocument::fromJson(data);
        if (!doc.isObject()) return ips;
        for (const auto &v: doc.object()["Answer"].toArray()) {
            auto obj = v.toObject();
            auto type = obj["type"].toInt();
            if (type != 1 && type != 28) continue; // A / AAAA only
            auto ip = obj["data"].toString().trimmed();
            QHostAddress addr(ip);
            if (!addr.isNull() && !ips.contains(ip)) ips << ip;
        }
        return ips;
    }

    void ResolveDomainAsync(const QString &domain,
                            const std::function<void(const QStringList &, const QString &, const QString &)> &callback) {
        if (domain.trimmed().isEmpty()) {
            callback({}, "", "empty domain");
            return;
        }
        if (IsIpAddress(domain)) {
            callback({domain}, "already an IP", "");
            return;
        }
        // DoH endpoints, IP-literal first (works when DNS names are blocked).
        struct Endpoint {
            QString url;
            QString label;
        };
        auto endpoints = QSharedPointer<QVector<Endpoint>>(new QVector<Endpoint>{
            {"https://8.8.8.8/resolve", "DoH 8.8.8.8"},
            {"https://dns.google/resolve", "DoH dns.google"},
            {"https://cloudflare-dns.com/dns-query", "DoH cloudflare-dns.com"},
            {"https://1.1.1.1/dns-query", "DoH 1.1.1.1"},
        });
        auto index = QSharedPointer<int>(new int(0));
        auto holder = new QObject();
        auto nam = new QNetworkAccessManager(holder);

        auto tryNext = QSharedPointer<std::function<void()>>(new std::function<void()>());
        *tryNext = [=]() {
            if (*index >= endpoints->size()) {
                // system resolver fallback
                QHostInfo::lookupHost(domain, holder, [=](const QHostInfo &host) {
                    holder->deleteLater();
                    QStringList ips;
                    for (const auto &a: host.addresses()) {
                        auto s = a.toString();
                        if (!ips.contains(s)) ips << s;
                    }
                    if (ips.isEmpty()) {
                        callback({}, "system DNS", host.errorString());
                    } else {
                        callback(ips, "system DNS", "");
                    }
                });
                return;
            }
            auto ep = endpoints->at(*index);
            (*index)++;
            // A and AAAA in one go is not possible in dns-json; ask A first,
            // then AAAA, and merge. Most configs only need A.
            auto results = QSharedPointer<QStringList>(new QStringList());
            auto types = QSharedPointer<QStringList>(new QStringList{"A", "AAAA"});
            auto typeIndex = QSharedPointer<int>(new int(0));
            auto askType = QSharedPointer<std::function<void()>>(new std::function<void()>());
            *askType = [=]() {
                if (*typeIndex >= types->size()) {
                    if (!results->isEmpty()) {
                        holder->deleteLater();
                        callback(*results, ep.label, "");
                    } else {
                        (*tryNext)();
                    }
                    return;
                }
                auto type = types->at(*typeIndex);
                (*typeIndex)++;
                QUrl url(ep.url);
                QUrlQuery q;
                q.addQueryItem("name", domain);
                q.addQueryItem("type", type);
                url.setQuery(q);
                QNetworkRequest req(url);
                req.setHeader(QNetworkRequest::UserAgentHeader, "Nekoray");
                req.setRawHeader("Accept", "application/dns-json");
                auto *reply = nam->get(req);
                auto *timer = new QTimer(reply);
                timer->setSingleShot(true);
                QObject::connect(timer, &QTimer::timeout, reply, &QNetworkReply::abort);
                timer->start(4000);
                QObject::connect(reply, &QNetworkReply::finished, reply, [=]() {
                    auto data = reply->readAll();
                    auto ok = reply->error() == QNetworkReply::NoError;
                    reply->deleteLater();
                    if (ok) {
                        for (const auto &ip: ParseDohJson(data)) {
                            if (!results->contains(ip)) *results << ip;
                        }
                        (*askType)();
                    } else if (results->isEmpty() && type == "A") {
                        (*tryNext)(); // endpoint unreachable, try next
                    } else {
                        (*askType)();
                    }
                });
            };
            (*askType)();
        };
        (*tryNext)();
    }

    // ---------- Domain/IP swap ----------

    bool BeanAddressSwappable(fmt::AbstractBean *bean, QString *reason) {
        auto no = [&](const QString &r) {
            if (reason) *reason = r;
            return false;
        };
        if (bean == nullptr) return no("no profile");
        if (dynamic_cast<fmt::ChainBean *>(bean)) return no("chain profiles have no single server address");
        if (dynamic_cast<fmt::CustomBean *>(bean)) return no("custom profiles manage their own address");
        if (dynamic_cast<fmt::DnsttBean *>(bean)) return no("DNSTT tunnel domain must stay a domain (it is the DNS delegation)");
        if (dynamic_cast<fmt::SlipstreamBean *>(bean)) return no("Slipstream tunnel domain must stay a domain (it is the DNS delegation)");
        return true;
    }

    QString BeanDomain(fmt::AbstractBean *bean) {
        if (bean == nullptr) return "";
        if (!bean->addr_domain.trimmed().isEmpty()) return bean->addr_domain.trimmed();
        if (!IsIpAddress(bean->serverAddress)) return bean->serverAddress.trimmed();
        return "";
    }

    void PreserveDomainForIp(fmt::AbstractBean *bean, const QString &domain) {
        if (bean == nullptr || domain.isEmpty() || IsIpAddress(domain)) return;
        auto stream = GetStreamSettings(bean);
        if (stream != nullptr) {
            if (stream->security == "tls" && stream->sni.isEmpty()) stream->sni = domain;
            if (stream->host.isEmpty() &&
                (stream->network == "ws" || stream->network == "http" || stream->network == "xhttp" ||
                 stream->network == "httpupgrade" || stream->network == "tcp")) {
                stream->host = domain;
            }
        }
        if (auto *b = dynamic_cast<fmt::HysteriaBean *>(bean)) {
            if (b->sni.isEmpty()) b->sni = domain;
        } else if (auto *b = dynamic_cast<fmt::Hysteria2Bean *>(bean)) {
            if (b->sni.isEmpty()) b->sni = domain;
        } else if (auto *b = dynamic_cast<fmt::NaiveBean *>(bean)) {
            if (b->sni.isEmpty()) b->sni = domain;
        }
    }

    void ApplyBeanAddress(fmt::AbstractBean *bean, const QString &address, const QString &domain) {
        if (bean == nullptr || address.isEmpty()) return;
        bean->serverAddress = address;
        if (auto *ovpn = dynamic_cast<fmt::OpenVpnBean *>(bean)) {
            // rewrite the first remote host inside the .ovpn text too
            auto lines = ovpn->configText.split("\n");
            bool inBlock = false;
            bool done = false;
            bool hasVerifyName = false;
            for (auto &line: lines) {
                auto t = line.trimmed();
                if (t.startsWith("<") && !t.startsWith("</")) inBlock = true;
                if (t.startsWith("</")) inBlock = false;
                if (inBlock) continue;
                auto parts = t.split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);
                if (!parts.isEmpty() && parts[0].toLower() == "verify-x509-name") hasVerifyName = true;
                if (!done && parts.length() >= 2 && parts[0].toLower() == "remote") {
                    parts[1] = address;
                    line = parts.join(" ");
                    done = true;
                }
            }
            if (IsIpAddress(address) && !domain.isEmpty() && !hasVerifyName) {
                lines << "verify-x509-name " + domain + " name";
            }
            ovpn->configText = lines.join("\n");
        }
    }

    QString SwapBeanAddress(fmt::AbstractBean *bean) {
        if (!BeanAddressSwappable(bean)) return "";
        auto domain = BeanDomain(bean);
        if (domain.isEmpty() || bean->addr_ips.isEmpty()) return "";
        bean->addr_domain = domain;
        QString next;
        if (bean->serverAddress == domain) {
            next = bean->addr_ips.first();
        } else {
            auto idx = bean->addr_ips.indexOf(bean->serverAddress);
            if (idx < 0 || idx + 1 >= bean->addr_ips.size()) {
                next = domain;
            } else {
                next = bean->addr_ips[idx + 1];
            }
        }
        if (IsIpAddress(next)) PreserveDomainForIp(bean, domain);
        ApplyBeanAddress(bean, next, domain);
        return next;
    }

    QString SwapStateLabel(fmt::AbstractBean *bean) {
        if (bean == nullptr) return "";
        auto domain = BeanDomain(bean);
        if (domain.isEmpty()) return QObject::tr("IP");
        if (bean->serverAddress == domain) return QObject::tr("Domain");
        auto idx = bean->addr_ips.indexOf(bean->serverAddress);
        if (idx >= 0 && bean->addr_ips.size() > 1) {
            return QString("IP %1/%2").arg(idx + 1).arg(bean->addr_ips.size());
        }
        return QObject::tr("IP");
    }

    // ---------- Speed test math ----------

    double Mbps(qint64 bytes, qint64 elapsedMs) {
        if (bytes <= 0 || elapsedMs <= 0) return 0;
        return (bytes * 8.0) / (elapsedMs / 1000.0) / 1000000.0;
    }

    QString FormatMbps(double mbps) {
        if (mbps <= 0) return "-";
        if (mbps < 10) return QString::number(mbps, 'f', 2) + " Mbps";
        if (mbps < 100) return QString::number(mbps, 'f', 1) + " Mbps";
        return QString::number(mbps, 'f', 0) + " Mbps";
    }

} // namespace NekoRay::tools
