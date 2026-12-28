#pragma once

// mod9: group-tab right-click menu logic (pure helpers, harness-
// tested in test/mod9_harness.cpp).
//
// Right-clicking a group tab offers "Open subscription link in
// browser" / "Update subscription" / "Edit group..." /
// "Delete group" (mod31, below Edit group; harness-tested in
// test/mod31_delete_group_harness.cpp). The actions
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
        bool deleteEnabled = true; // mod31: local + subscription alike
    };

    // Menu enable-state for a group with the given subscription URL.
    // - Local group (no URL): Open/Update disabled (greyed, with a
    //   tooltip explaining why), Edit still available.
    // - Group with URL: both enabled. Open stays enabled even for a
    //   non-http(s) URL so clicking it can explain the refusal
    //   instead of silently doing nothing.
    // - Delete group (mod31) is enabled for local and subscription
    //   groups alike; the only gate is CanDeleteGroup below.
    inline TabMenuState MenuStateForUrl(const QString &rawUrl) {
        auto c = CheckSubscriptionUrl(rawUrl);
        TabMenuState st;
        st.openEnabled = c.hasUrl;
        st.updateEnabled = c.hasUrl;
        st.editEnabled = true;
        st.deleteEnabled = true;
        return st;
    }

    // mod31: the last remaining group can never be deleted (the
    // profile list always needs a group). The menu greys Delete
    // group out in that case, and PlanDeleteGroup / the database
    // re-check it, so no path can remove the final group.
    inline bool CanDeleteGroup(int groupCount) {
        return groupCount > 1;
    }

    // mod31: everything deleting one group must settle first,
    // decided purely from ids so it is harness-testable. The UI
    // (MainWindow::deleteGroupById) executes the plan in order:
    // confirm (cancel = nothing below happens), stop the running
    // profile, stop Split, clear remembered/Split selections,
    // select the neighbour tab, then delete profiles + group in
    // the database (persisted).
    struct DeleteGroupPlan {
        bool canDelete = false;         // group exists and is not the last
        bool stopRunning = false;       // running profile is in the group
        bool clearRemembered = false;   // remembered profile is in the group
        bool clearSplitSelection = false; // persisted Split config is in the group
        bool stopSplit = false;         // Split active on a profile in the group
        int selectGroupId = -1;         // tab to show after deletion
    };

    // orderedGids: group ids in tab order. profileIds: the ids of
    // the profiles in the group being deleted. splitActiveId: the
    // profile Split is starting/running/stopping on (-1919 when
    // none); splitSelectedId: the persisted Split selection.
    inline DeleteGroupPlan PlanDeleteGroup(const QVector<int> &orderedGids, int gid,
                                           const QVector<int> &profileIds, int currentGid,
                                           int startedId, int rememberId,
                                           int splitSelectedId, int splitActiveId,
                                           bool splitActive) {
        DeleteGroupPlan plan;
        plan.selectGroupId = currentGid;
        const int index = orderedGids.indexOf(gid);
        if (index < 0 || !CanDeleteGroup(orderedGids.size())) return plan;
        plan.canDelete = true;
        plan.stopRunning = startedId >= 0 && profileIds.contains(startedId);
        plan.clearRemembered = rememberId >= 0 && profileIds.contains(rememberId);
        plan.clearSplitSelection =
            splitSelectedId >= 0 && profileIds.contains(splitSelectedId);
        // Stop Split only when it is actually active on a profile
        // of this group (the running one, or the selected one it
        // was started from); a merely selected-but-stopped Split
        // config is just cleared above, nothing to stop.
        plan.stopSplit = splitActive &&
                         ((splitActiveId >= 0 && profileIds.contains(splitActiveId)) ||
                          plan.clearSplitSelection);
        // Neighbour tab: only when the deleted group is the one
        // being shown (or the shown group is already gone) does
        // the selection move -- to the tab on its right, else the
        // tab on its left. Deleting another group leaves the
        // current tab exactly as it is.
        if (currentGid == gid || !orderedGids.contains(currentGid)) {
            plan.selectGroupId = index + 1 < orderedGids.size() ? orderedGids[index + 1]
                                                                : orderedGids[index - 1];
        }
        return plan;
    }

} // namespace NekoRay::tabmenu
