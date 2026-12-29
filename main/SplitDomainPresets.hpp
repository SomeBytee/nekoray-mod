#pragma once
// mod47: one-click domain preset sets for sites with many
// subdomains (YouTube, Twitch, ...). Importing a preset adds
// its patterns as ordinary domain/IP rules in the current
// scope (per-app or global group), Full mode, enabled.
// Duplicates already in the scope are skipped (a disabled
// duplicate is re-enabled); manual rules are untouched.
#include "main/SplitDomainRules.hpp"

namespace NekoRay {

    struct SplitDomainPreset {
        QString name;
        QStringList patterns;
    };

    inline QList<SplitDomainPreset> SplitDomainPresets() {
        return {
            {QStringLiteral("YouTube"),
             {QStringLiteral("*.youtube.com"), QStringLiteral("*.youtu.be"),
              QStringLiteral("*.googlevideo.com"), QStringLiteral("*.ytimg.com"),
              QStringLiteral("*.youtube-nocookie.com"), QStringLiteral("*.ggpht.com")}},
            {QStringLiteral("Twitch"),
             {QStringLiteral("*.twitch.tv"), QStringLiteral("*.twitchcdn.net"),
              QStringLiteral("*.ttvnw.net"), QStringLiteral("*.jtvnw.net"),
              QStringLiteral("*.twitchsvc.net")}},
            {QStringLiteral("Discord"),
             {QStringLiteral("*.discord.com"), QStringLiteral("*.discord.gg"),
              QStringLiteral("*.discordapp.com"), QStringLiteral("*.discordapp.net"),
              QStringLiteral("*.discord.media"), QStringLiteral("*.discordcdn.com")}},
            {QStringLiteral("Google"),
             {QStringLiteral("*.google.com"), QStringLiteral("*.googleapis.com"),
              QStringLiteral("*.gstatic.com"),
              QStringLiteral("*.googleusercontent.com"),
              QStringLiteral("*.ggpht.com"), QStringLiteral("*.gmail.com")}},
            {QStringLiteral("Microsoft / Xbox"),
             {QStringLiteral("*.microsoft.com"),
              QStringLiteral("*.microsoftonline.com"), QStringLiteral("*.live.com"),
              QStringLiteral("*.xbox.com"), QStringLiteral("*.xboxlive.com"),
              QStringLiteral("*.msftncsi.com"),
              QStringLiteral("*.msftconnecttest.com"),
              QStringLiteral("*.windows.net"), QStringLiteral("*.office.com"),
              QStringLiteral("*.office365.com")}},
            {QStringLiteral("Steam"),
             {QStringLiteral("*.steampowered.com"),
              QStringLiteral("*.steamcommunity.com"),
              QStringLiteral("*.steamstatic.com"),
              QStringLiteral("*.steamcontent.com"),
              QStringLiteral("*.steamserver.net")}},
            {QStringLiteral("GitHub"),
             {QStringLiteral("*.github.com"),
              QStringLiteral("*.githubusercontent.com"),
              QStringLiteral("*.githubassets.com"), QStringLiteral("*.github.io")}},
            {QStringLiteral("Telegram"),
             {QStringLiteral("*.telegram.org"), QStringLiteral("*.t.me"),
              QStringLiteral("*.telegram.me"), QStringLiteral("*.tdesktop.com")}},
            {QStringLiteral("Spotify"),
             {QStringLiteral("*.spotify.com"), QStringLiteral("*.spotifycdn.com"),
              QStringLiteral("*.scdn.co"), QStringLiteral("*.spotifycharts.com")}},
            {QStringLiteral("Netflix"),
             {QStringLiteral("*.netflix.com"), QStringLiteral("*.nflxvideo.net"),
              QStringLiteral("*.nflximg.net"), QStringLiteral("*.nflxso.net")}},
        };
    }

    // Same scope matching as the domain manager: group scopes
    // compare by name, app scopes by normalized entry key.
    inline bool SplitDomainScopeMatches(const QString &scope,
                                        const QString &ruleScope) {
        if (IsSplitDomainGroupScope(scope))
            return ruleScope.compare(scope, Qt::CaseInsensitive) == 0;
        return !IsSplitDomainGroupScope(ruleScope) && !ruleScope.isEmpty() &&
               AppRoutingEntryKey(ruleScope) == AppRoutingEntryKey(scope);
    }

    // Merge preset patterns into rules for scope. Returns added
    // count; skipped = already-enabled duplicates, reenabled =
    // disabled duplicates switched back on.
    inline int MergeSplitDomainPreset(QList<SplitDomainRule> &rules,
                                      const QString &scope,
                                      const QStringList &patterns,
                                      int *skipped = nullptr,
                                      int *reenabled = nullptr) {
        int added = 0, skip = 0, reen = 0;
        for (const auto &raw : patterns) {
            const auto pattern = NormalizeSplitDomainPattern(raw);
            if (pattern.isEmpty()) continue;
            bool exists = false;
            for (auto &r : rules) {
                if (SplitDomainScopeMatches(scope, r.scope) &&
                    r.pattern == pattern) {
                    exists = true;
                    if (r.enabled) skip++;
                    else { r.enabled = true; reen++; }
                }
            }
            if (!exists) {
                rules << SplitDomainRule{scope, pattern, true,
                                         SplitAppMode::Full};
                added++;
            }
        }
        if (skipped) *skipped = skip;
        if (reenabled) *reenabled = reen;
        return added;
    }

} // namespace NekoRay
