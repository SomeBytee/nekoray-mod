#pragma once

#include <QString>
#include <QStringList>
#include <functional>

namespace NekoRay::fmt {
    class AbstractBean;
}

namespace NekoRay::tools {

    // ---- Flag emoji (mod4) ----
    // Windows Segoe UI Emoji has no flag glyphs, so regional-indicator
    // pairs (e.g. U+1F1F3 U+1F1F1 = NL) show as letters. Convert them to
    // inline flag images from Qt resources (:/flags/nl.png) for rich-text
    // labels. Stored names are never changed.
    bool ContainsFlagEmoji(const QString &text);
    QString FlagRichText(const QString &text, int height = 14);

    // ---- Domain resolution (mod4): DoH first, system fallback ----
    // Parse a DoH JSON response (Google/Cloudflare dns-json). Returns IPs.
    QStringList ParseDohJson(const QByteArray &data);
    // Async resolve; callback(ips, source, error). Source is e.g.
    // "DoH 8.8.8.8" or "system DNS". IPs are A records first, then AAAA.
    void ResolveDomainAsync(const QString &domain,
                            const std::function<void(const QStringList &, const QString &, const QString &)> &callback);

    // ---- Domain/IP swap (mod4) ----
    // A bean remembers addr_domain + addr_ips; serverAddress holds the
    // currently selected plate (domain or one of the IPs).
    bool BeanAddressSwappable(fmt::AbstractBean *bean, QString *reason = nullptr);
    // The domain for this bean (stored, or current address if it is one).
    QString BeanDomain(fmt::AbstractBean *bean);
    // Set SNI/host fields from domain where empty, so an IP address still
    // connects with the right TLS/WS/XHTTP host.
    void PreserveDomainForIp(fmt::AbstractBean *bean, const QString &domain);
    // Apply an address (domain or IP) to the bean, incl. OpenVPN remote.
    void ApplyBeanAddress(fmt::AbstractBean *bean, const QString &address, const QString &domain);
    // Advance domain -> IP1 -> IP2 -> ... -> domain. Needs addr_ips filled.
    // Returns the new address, or "" if it cannot swap.
    QString SwapBeanAddress(fmt::AbstractBean *bean);
    // Human label for the swap button, e.g. "Domain" / "IP 1/3".
    QString SwapStateLabel(fmt::AbstractBean *bean);


    // ---- Speed test math (mod4) ----
    double Mbps(qint64 bytes, qint64 elapsedMs);
    QString FormatMbps(double mbps);

} // namespace NekoRay::tools
