#pragma once

// mod9: group-tab right-click menu logic (pure helpers, harness-
// tested in test/mod9_harness.cpp).
//
// Right-clicking a group tab offers "Open subscription link in
// browser" / "Update subscription" / "Edit group...". The actions
// always target the RIGHT-CLICKED tab's group (resolved from
// QTabBar::tabAt + tabData), not the selected tab, and right-click
// does not switch tabs.
//
// Subscription URLs may contain access tokens, so they are never
// logged in full (host only). Only http/https URLs with a host are
// handed to the browser; a stored URL without a scheme or with any
// other scheme (file:, javascript:, ...) is refused with a message
// instead of being opened.

#include <QString>
#include <QUrl>
#include <QVector>

namespace NekoRay::tabmenu {

    // Resolve the group id for a tab index from the tabData list.
    // Returns -1 when the index is out of range (right-click on the
    // empty area of the tab bar).
    inline int GidForTabIndex(const QVector<int> &tabGids, int index) {
        if (index < 0 || index >= tabGids.size()) return -1;
        return tabGids[index];
    }

    struct SubscriptionUrlCheck {
        bool hasUrl = false;   // non-empty after trimming
        bool openable = false; // http/https with a host
        QUrl url;              // valid only when openable
        QString scheme;        // lower-case scheme as stored (may be empty)
        QString host;          // host only, safe to log
    };

    inline SubscriptionUrlCheck CheckSubscriptionUrl(const QString &raw) {
        SubscriptionUrlCheck c;
        auto s = raw.trimmed();
        c.hasUrl = !s.isEmpty();
        if (!c.hasUrl) return c;
        QUrl u(s, QUrl::StrictMode);
        c.scheme = u.scheme().toLower();
        c.host = u.host();
        c.openable = u.isValid() && (c.scheme == "http" || c.scheme == "https") &&
                     !c.host.isEmpty();
        if (c.openable) c.url = u;
        return c;
    }

    struct TabMenuState {
        bool showOpen = true;    // always shown; disabled for local groups
        bool openEnabled = false;
        bool updateEnabled = false;
        bool editEnabled = true;
    };

    // Menu enable-state for a group with the given subscription URL.
    // - Local group (no URL): Open/Update disabled (greyed, with a
    //   tooltip explaining why), Edit still available.
    // - Group with URL: both enabled. Open stays enabled even for a
    //   non-http(s) URL so clicking it can explain the refusal
    //   instead of silently doing nothing.
    inline TabMenuState MenuStateForUrl(const QString &rawUrl) {
        auto c = CheckSubscriptionUrl(rawUrl);
        TabMenuState st;
        st.openEnabled = c.hasUrl;
        st.updateEnabled = c.hasUrl;
        st.editEnabled = true;
        return st;
    }

} // namespace NekoRay::tabmenu
