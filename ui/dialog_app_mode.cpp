#include "dialog_app_mode.h"
#include "dialog_running_processes.h"
#include "mainwindow.h"

#include "db/Database.hpp"
#include "main/AppMode.hpp"
#include "main/AppRoutingEntries.hpp"
#include "main/GuiUtils.hpp"
#include "main/ProfileTools.hpp"
#include "main/ProxiFyreWin.hpp"
#include "main/SplitDomainPresets.hpp"
#include "main/SplitDomainRules.hpp"
#include "main/SplitRowMeta.hpp"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QPointer>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLabel>
#include <QFileIconProvider>
#include <QLineEdit>
#include <QMenu>
#include <QListWidget>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSettings>
#include <QShortcut>
#include <QTextBrowser>
#include <QStyle>
#include <QTimer>
#include <QUrl>
#include <QVBoxLayout>


// mod13: explanation behind the "?" next to Split connection (top
// bar and panel header). Plain inherited colours only, so it stays
// readable on blacksoft and on the System theme; resizable and
// scrollable via the shared dialog helper.
void ShowSplitConnectionHelp(QWidget *parent) {
    QDialog dialog(parent);
    dialog.setWindowTitle(QObject::tr("Split connection — how it works"));
    auto *vbox = new QVBoxLayout(&dialog);
    auto *text = new QTextBrowser(&dialog);
    text->setOpenExternalLinks(false);
    text->setHtml(QObject::tr(
            // mod22: this used to be the long paragraph at the top of
            // the Split panel; it now lives only here, behind "?".
            "<p>Only the apps listed in the panel go through the selected "
            "config, per row: tick TCP and/or UDP for the protocols that "
            "should use the config; unticked protocols are completely "
            "direct on your own internet. Both ticked (default) = Full "
            "tunnel like Netch. TCP only = Proxy-style like System Proxy / "
            "Proxifier (Discord via config, voice direct). UDP only = "
            "game/voice UDP via config, TCP direct. Neither = "
            "direct/excluded. Engine: the ProxiFyre engine (Windows "
            "Packet Filter driver — install it once in the panel). "
            "Everything else keeps following the main connection / System "
            "Proxy / VPN mode. No virtual adapter is created and no routes "
            "are changed. Administrator approval (UAC) is needed to start, "
            "and may be asked again to stop. Connections an app already "
            "opened are not moved; new connections are routed.</p>"
            "<p><b>This section is different from everywhere else in Nekoray.</b> "
            "The main connection, System Proxy and VPN mode decide where "
            "<i>everything</i> goes. Split connection is separate from all of "
            "them: here you pick <b>specific apps</b> and send only those apps "
            "over a <b>specific config</b> of your choice.</p>"
            "<p><b>How to use it</b></p>"
            "<ul>"
            "<li>Pick a config from your existing groups. Use <b>HTTP ping</b> "
            "to check that it works before starting.</li>"
            "<li>Add the apps to tunnel: an exe name (<i>chrome.exe</i>), a full "
            "exe path, or a folder (everything launched from that folder, "
            "including subfolders). Tick/untick entries to enable or disable "
            "them.</li>"
            "<li>Press <b>Start Split connection</b>. The dot next to the "
            "top-bar button turns green while it runs, red while stopped.</li>"
            "</ul>"
            "<p><b>TCP / UDP checkboxes per app</b></p>"
            "<ul>"
            "<li>Each app/folder row has <b>TCP</b> and <b>UDP</b> "
            "checkboxes, both ticked by default. A ticked protocol "
            "goes through the chosen config; an unticked protocol "
            "is completely direct on your own internet and is "
            "never touched, even with System Proxy / VPN on.</li>"
            "<li><b>TCP + UDP ticked — Full tunnel</b> (default): "
            "everything through the config, like Netch.</li>"
            "<li><b>TCP only (UDP unticked) — Proxy-style</b>, like "
            "System Proxy / Proxifier: Discord is handled through "
            "your config, but voice connects direct.</li>"
            "<li><b>UDP only (TCP unticked)</b>: voice/game UDP "
            "through your config, TCP direct on your own internet.</li>"
            "<li><b>Neither ticked — direct/excluded</b>: the entry "
            "stays in the list but nothing of it is captured.</li>"
            "<li>With <b>DNS through Split config (ProxiFyre DNS "
            "Proxy)</b> ticked (default), routed apps never resolve "
            "through your adapter DNS: conventional DNS itself is "
            "tunneled through the Split config whenever any routed "
            "entry exists (Windows Dnscache/svchost sends those "
            "queries, not the app, so per-app capture alone could "
            "never see them), exactly like the ProxiFyre GUI setup "
            "(dns mode Proxy, first routed rule selected, server "
            "override empty) and your adapter DNS is left completely "
            "untouched. Hostnames are also read from connections "
            "(TLS SNI / HTTP Host / QUIC) and re-resolved through "
            "the Split config. Nothing reaches your adapter "
            "resolver/AdGuard with your real IP. Honest scope: DNS "
            "tunneling is global, so Direct/unlisted programs' "
            "conventional DNS queries may also be tunneled while "
            "Split runs; their traffic itself stays "
            "direct/untouched, and with no routed entry DNS is "
            "untouched. Untick the checkbox and conventional DNS "
            "stays on your adapter/system resolver (dns mode "
            "Direct).</li>"
            "</ul>"
            "<p><b>What happens</b></p>"
            "<ul>"
            "<li>Only the selected apps go through the chosen "
            "config, per their TCP/UDP checkboxes (see above), "
            "including programs they start if "
            "<b>child processes</b> is ticked.</li>"
            "<li><b>DNS:</b> a routed app's connection is "
            "captured, the hostname is read from it (TLS SNI / "
            "HTTP Host / QUIC, sniff override), and the Split "
            "config re-resolves that hostname through the "
            "tunnel and connects by name — even if your "
            "adapter DNS gave a filtered/poisoned answer "
            "(127.0.0.1, private, CDN/avatar domains included). "
            "Conventional DNS itself is tunneled via the "
            "engine DNS Proxy while <b>DNS through Split config "
            "(ProxiFyre DNS Proxy)</b> is ticked (default) and "
            "any routed entry exists (Full, TCP-only or "
            "UDP-only; Everything on or off) -- dns mode Proxy, "
            "first routed rule selected, server override empty, "
            "adapter DNS untouched, exactly like the ProxiFyre "
            "GUI setup -- because Windows Dnscache (svchost) "
            "sends those queries, not the routed app: per-app "
            "capture alone let them escape to your adapter "
            "resolver/AdGuard, whose poisoned answer broke e.g. "
            "Twitch icons. So AdGuard/adapter sees no "
            "conventional query and no real IP while Split runs, "
            "and the Windows DNS cache is flushed on Start so "
            "stale poisoned answers are dropped. Unticked, dns "
            "mode is Direct and conventional DNS uses your "
            "adapter/system resolver. "
            "Honest scope: engine DNS policy is global and "
            "Dnscache queries cannot be attributed per app, "
            "so Direct/unlisted programs' conventional DNS "
            "queries may also be tunneled; their traffic "
            "itself stays direct/untouched, and Everything "
            "off still captures no unlisted traffic. "
            "TCP-only/UDP-only: only DNS is the exception, "
            "the other protocol's traffic stays direct. "
            "No routed entry (all Direct/disabled): no DNS "
            "tunneling, exactly mod50. Limits: a browser's "
            "own DNS cache/DoH is separate (restart it if "
            "icons stay stale); IP-literal with no hostname "
            "keeps its IP through the tunnel; local-only "
            "names may not resolve inside routed apps.</li>"
            "<li>Everything else is unchanged: other apps keep following the "
            "main connection / System Proxy / VPN mode, exactly as before. "
            "No virtual adapter is created and no routes are changed. "
            "Selected apps that use the System Proxy themselves (Chrome, "
            "Discord) are handed from the main connection to the Split "
            "config automatically — System Proxy and Split can stay on "
            "together.</li>"
            "<li>Loopback and link-local destinations always stay "
            "direct. Private/LAN destinations stay direct too "
            "while <b>Keep LAN destinations direct</b> is ticked "
            "(default) — unless a hostname was read from the "
            "connection, in which case it is re-resolved through "
            "the tunnel even if the DNS answer was a private "
            "address (that is the poisoned-answer rescue; reach "
            "a LAN device by its IP address if it must stay "
            "direct). Untick it and private destinations of "
            "selected apps go through the config too (loopback "
            "still stays direct).</li>"
            "<li>Connections an app already opened are not moved; only new "
            "connections are routed. Restart the app if it keeps using old "
            "connections.</li>"
            "<li>The engine is ProxiFyre (Windows Packet Filter driver), "
            "in the <i>proxifyre</i> folder beside Nekoray (included "
            "in the ZIP; if it is missing, press <b>Download engine</b> "
            "once — the official ProxiFyre ZIP, ~1.8 MB, hash-verified). "
            "Install the driver once "
            "with the <b>Install driver</b> button in the panel: the "
            "official signed driver installer (~0.8 MB) is downloaded "
            "once from GitHub (wiresock/ndisapi), verified, and cached "
            "— it is not bundled in the ZIP. The Microsoft Visual C++ "
            "runtime is likewise downloaded from Microsoft only if it "
            "is missing. Installing also adds two inbound "
            "Windows Firewall allow rules for the engine "
            "(<i>Nekoray Split Connection (ProxiFyre TCP/UDP)</i>); "
            "<b>Uninstall driver</b> removes the driver and those "
            "rules. Administrator approval (UAC) is needed when "
            "starting, and may be asked again when stopping.</li>"
            "<li>Known limit: fragmented IPv6 UDP traffic is not "
            "redirected by the driver and passes direct, outside the "
            "tunnel. Ordinary IPv6 TCP/UDP is tunneled.</li>"
            "<li>Changing the apps or config while it runs applies on the "
            "next Start (Stop, then Start) — except with <b>Don't refresh "
            "main connection</b> on, where changes apply automatically "
            "without touching the main connection.</li>"
            "</ul>"
            "<p><b>Domain / IP rules</b></p>"
            "<ul>"
            "<li>Each app/folder row has a <b>Domains…</b> button: rules "
            "there (<i>*.example.com</i>, <i>example.com</i>, an IP or CIDR) "
            "apply only inside that app. <b>New domain group…</b> adds a "
            "🌐 global domain group row. The group row itself only has "
            "Enable and its <b>Domains…</b> button — each domain inside "
            "carries its own TCP/UDP/Direct (a disabled group switches "
            "them all off).</li>"
            "<li>Priority is list order, simply: a global group "
            "<b>below</b> an app never touches it, even if the app is "
            "Direct. A group <b>above</b> an app can control its matched "
            "domains only if that app is not using its own domains — "
            "its <b>Dom</b> toggle is OFF, or its row is Direct. "
            "Dom ON + routed (TCP/UDP) = the app's own domains control "
            "it and groups above are ignored for it; per-app rules "
            "beat group rules where both apply. Example: Chromium "
            "Dom OFF + Direct with a group above it — the group's "
            "matched domains go through the Split config, everything "
            "else stays direct. A <b>Direct</b> rule keeps that "
            "domain/IP direct on your system/adapter DNS even inside "
            "a tunneled app.</li>"
            "</ul>"
            "<p>Example: keep your main connection on config A for everything, "
            "and put only Discord's folder here on config B — Discord uses B, "
            "the rest of the PC never notices.</p>"));
    vbox->addWidget(text);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, &dialog);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    vbox->addWidget(buttons);
    MakeDialogResizableScrollable(&dialog, "split-connection-help");
    dialog.exec();
}

DialogAppMode::DialogAppMode(MainWindow *mw_, QWidget *parent) : QDialog(parent), mw(mw_) {
    setWindowTitle(tr("Split connection"));
    auto *vbox = new QVBoxLayout(this);
    vbox->setSpacing(6); // mod22: fit without scrolling

    // mod13: header with "?" help (same dialog as the top bar).
    auto *headerRow = new QHBoxLayout;
    auto *header = new QLabel(tr("<b>Split connection</b> — selected apps only, "
                                 "through a config you pick"),
                              this);
    header->setWordWrap(true);
    headerRow->addWidget(header, 1);
    auto *helpBtn = new QPushButton(QStringLiteral("?"), this);
    helpBtn->setToolTip(tr("How Split connection works — click for the full explanation"));
    helpBtn->setAccessibleName(tr("What is Split connection?"));
    helpBtn->setMaximumWidth(helpBtn->fontMetrics().horizontalAdvance(QStringLiteral("?")) + 36);
    helpBtn->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Preferred);
    headerRow->addWidget(helpBtn);
    vbox->addLayout(headerRow);
    connect(helpBtn, &QPushButton::clicked, this, [this] { ShowSplitConnectionHelp(this); });

    // mod47: Apply/Discard + pending summary at the TOP, always
    // visible without scrolling; greyed until edits pend.
    auto *applyRow = new QHBoxLayout;
    applyBtn = new QPushButton(tr("Apply"), this);
    applyBtn->setEnabled(false);
    applyBtn->setToolTip(tr("Apply pending Split changes live (queued, "
                            "one apply at a time). Nothing changes until "
                            "you click Apply — check HTTP ping first."));
    discardBtn = new QPushButton(tr("Discard"), this);
    discardBtn->setEnabled(false);
    discardBtn->setToolTip(tr("Throw away pending changes, back to the "
                              "settings Split is currently running."));
    pendingLabel = new QLabel(this);
    pendingLabel->setWordWrap(true);
    applyRow->addWidget(applyBtn);
    applyRow->addWidget(discardBtn);
    applyRow->addWidget(pendingLabel, 1);
    vbox->addLayout(applyRow);

    // mod22: Start/Stop at the TOP, always reachable without
    // scrolling; status dot + status text beside it. The long
    // explanation that used to sit here is behind "?" above.
    auto *topRow = new QHBoxLayout;
    statusDot = new QLabel(QStringLiteral("\u25CF"), this);
    statusDot->setToolTip(tr("Green: Split connection running. Red: stopped."));
    topRow->addWidget(statusDot);
    statusLabel = new QLabel(this);
    statusLabel->setWordWrap(true);
    topRow->addWidget(statusLabel, 1);
    startStopBtn = new QPushButton(this);
    startStopBtn->setMinimumWidth(150);
    topRow->addWidget(startStopBtn);
    vbox->addLayout(topRow);
    // mod50: global ? below Start/Stop — complete routing summary.
    auto *globalHelpRow = new QHBoxLayout;
    auto *globalHelpBtn = new QPushButton(tr("? Routing summary — all rules"), this);
    globalHelpBtn->setToolTip(tr("Plain summary of every Split rule: how each program/domain group is routed right now, pending vs applied."));
    globalHelpRow->addWidget(globalHelpBtn);
    globalHelpRow->addStretch(1);
    vbox->addLayout(globalHelpRow);
    connect(globalHelpBtn, &QPushButton::clicked, this, [this] { showGlobalGuidance(); });

    auto *configRow = new QHBoxLayout;
    configRow->addWidget(new QLabel(tr("Config:"), this));
    profileCombo = new QComboBox(this);
    profileCombo->setToolTip(tr("Config from your existing groups"));
    profileCombo->setMinimumWidth(180);
    configRow->addWidget(profileCombo, 1);
    // mod13: check the selected config works before starting.
    pingBtn = new QPushButton(tr("HTTP ping"), this);
    pingBtn->setToolTip(tr("Test the selected config (same URL test as the "
                           "profile list). Does not disturb the main connection "
                           "or a running Split connection."));
    configRow->addWidget(pingBtn);
    pingLabel = new QLabel(this);
    pingLabel->setWordWrap(true);
    configRow->addWidget(pingLabel, 1);
    vbox->addLayout(configRow);

    // mod19: column header for the per-row checkboxes.
    // mod22: right side captions the per-entry live-speed column.
    auto *appHeaderRow = new QHBoxLayout;
    auto *appHeader = new QLabel(
        tr("Apps to tunnel:   Enable      TCP      UDP      Direct      App / folder"),
        this);
    appHeader->setToolTip(
        tr("Each row: Enable, then TCP and UDP checkboxes. Ticked protocol "
           "goes through the Split config; unticked is completely direct. "
           "Both ticked = Full tunnel. TCP only = Proxy-style (Discord via "
           "config, voice direct). UDP only = game UDP via config, TCP "
           "direct. Neither = direct/excluded. Domains… on a row manages "
           "that app's domain/IP rules; 🌐 rows are global domain groups "
           "(Enable + Domains… only; the domains inside carry their own "
           "TCP/UDP/Direct) applying to every Split app."));
    appHeaderRow->addWidget(appHeader, 1);
    auto *statsHeader = new QLabel(tr("↓ speed      ↑ speed      total since start"), this);
    statsHeader->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    statsHeader->setFixedWidth(240); // mod51: fixed column, no push left/right
    statsHeader->setToolTip(tr("Live per-entry Split traffic (updated every second "
                               "while the panel is open). Total is since Split start."));
    appHeaderRow->addWidget(statsHeader);
    vbox->addLayout(appHeaderRow);
    appList = new QListWidget(this);
    appList->setSelectionMode(QAbstractItemView::ExtendedSelection);
    appList->setMinimumHeight(48);
    appList->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    // mod50: drag rows to organize (visual order only, not priority).
    appList->setDragDropMode(QAbstractItemView::InternalMove);
    appList->setDefaultDropAction(Qt::MoveAction);
    vbox->addWidget(appList, 1);

    auto *inputRow = new QHBoxLayout;
    input = new QPlainTextEdit(this);
    input->setPlaceholderText(tr("chrome.exe or D:\\Games\\ (paste many lines ok)"));
    input->setMaximumHeight(28);
    input->setTabChangesFocus(true);
    auto *addBtn = new QPushButton(tr("Add"), this);
    inputRow->addWidget(input, 1);
    inputRow->addWidget(addBtn);
    vbox->addLayout(inputRow);

    auto *btnRow = new QHBoxLayout;
    auto *browse = new QPushButton(tr("Browse exe..."), this);
    auto *browseFolder = new QPushButton(tr("Browse folder..."), this);
    auto *running = new QPushButton(tr("Running processes..."), this);
    running->setToolTip(tr("Pick from programs that are running right now"));
    removeBtn = new QPushButton(tr("Remove selected"), this);
    removeBtn->setEnabled(false);
    // mod44: global domain groups are rows in the same list.
    auto *newGroupBtn = new QPushButton(tr("New domain group…"), this);
    newGroupBtn->setToolTip(
        tr("Add a 🌐 global domain group row. Its domain/IP rules "
           "(Domains… button on the row) apply to every captured "
           "Split app; each domain carries its own TCP/UDP/Direct. "
           "Per-app rules beat group rules."));
    btnRow->addWidget(browse);
    btnRow->addWidget(browseFolder);
    btnRow->addWidget(running);
    btnRow->addWidget(removeBtn);
    btnRow->addWidget(newGroupBtn);
    btnRow->addStretch(1);
    vbox->addLayout(btnRow);
    connect(newGroupBtn, &QPushButton::clicked, this, [this] {
        bool ok = false;
        auto name = QInputDialog::getText(
                        this, tr("New domain group"),
                        tr("Group name (its rules apply to every Split app):"),
                        QLineEdit::Normal, QString(), &ok)
                        .replace('\t', ' ')
                        .replace('\n', ' ')
                        .trimmed();
        if (!ok || name.isEmpty()) return;
        if (name.startsWith('#')) {
            hintLabel->setText(tr("Group name cannot start with #."));
            return;
        }
        auto groups = NekoRay::ParseSplitDomainGroups(
            NekoRay::dataStore->appmode_domain_groups);
        for (const auto &g : groups) {
            if (g.name.compare(name, Qt::CaseInsensitive) == 0) {
                hintLabel->setText(tr("Domain group \"%1\" already exists.").arg(g.name));
                return;
            }
        }
        groups << NekoRay::SplitDomainGroup{name, true}; // mod49: no group mode
        NekoRay::dataStore->appmode_domain_groups =
            NekoRay::SerializeSplitDomainGroups(groups);
        NekoRay::dataStore->Save();
        fillApps();
        appList->scrollToBottom();
        if (appList->count() > 0) appList->setCurrentRow(appList->count() - 1);
        hintLabel->setText(tr("Added domain group \"%1\" — press its Domains… "
                              "button to add rules.")
                               .arg(name));
        refreshStatus();
    });

    hintLabel = new QLabel(this);
    vbox->addWidget(hintLabel);

    includeChildrenCheck = new QCheckBox(
        tr("Also route child processes started by these apps"), this);
    includeChildrenCheck->setChecked(NekoRay::dataStore->appmode_include_children);
    includeChildrenCheck->setToolTip(
        tr("Programs launched by a selected app (helpers, updaters, game "
           "launchers' children) use the same config, even from other folders."));
    vbox->addWidget(includeChildrenCheck);
    // mod62: DNS checkbox, replacing the mod54 note label
    // (panel stays compact). Default ON, persisted as
    // appmode_dns_through_split, staged like every other
    // Split edit (pending until Apply; Discard reverts).
    // ON replicates the working ProxiFyre GUI setup:
    // dns mode Proxy, first routed real rule selected,
    // serverOverride empty, adapter DNS untouched.
    // OFF = dns mode Direct.
    dnsThroughSplitCheck = new QCheckBox(
        tr("DNS through Split config (ProxiFyre DNS Proxy)"), this);
    dnsThroughSplitCheck->setChecked(
        NekoRay::dataStore->appmode_dns_through_split);
    dnsThroughSplitCheck->setToolTip(
        tr("ON (default): whenever any routed entry exists, conventional "
           "DNS is tunneled through the Split config exactly like the "
           "ProxiFyre GUI setup -- engine dns mode Proxy, the first "
           "routed rule selected, server override empty, and your "
           "adapter DNS is left completely untouched. Windows resolves "
           "names centrally via Dnscache (svchost.exe), not per app, so "
           "per-app capture alone let routed apps' DNS escape to your "
           "adapter resolver (e.g. AdGuard) and a poisoned answer broke "
           "sites before any connection existed. Because Dnscache "
           "queries cannot be attributed per app, Direct/unlisted "
           "programs' conventional DNS queries may also be tunneled "
           "while Split runs; their traffic itself stays "
           "direct/untouched. No routed entry: DNS untouched.\n"
           "OFF: engine dns mode Direct -- conventional DNS stays on "
           "your adapter/system resolver exactly as without Split "
           "(routed hostnames are still re-resolved through the Split "
           "config from the connection itself).\n"
           "Changing this while Split runs is a pending change: click "
           "Apply to apply it live (the engine restarts briefly), or "
           "Discard to revert."));
    vbox->addWidget(dnsThroughSplitCheck);
    bypassLanCheck = new QCheckBox(
        tr("Keep LAN destinations direct"), this);
    bypassLanCheck->setChecked(NekoRay::dataStore->appmode_bypass_lan);
    bypassLanCheck->setToolTip(
        tr("Private/LAN destinations of selected apps stay direct, "
           "unless a hostname was read from the connection (then it is "
           "re-resolved through the tunnel — the poisoned-DNS rescue; "
           "use the LAN device's IP address to keep it direct). "
           "Unticked: private destinations go through the config too. "
           "Loopback always stays direct."));
    vbox->addWidget(bypassLanCheck);
    // mod22: no-refresh option. Persisted immediately; the
    // effective value is captured at program startup, so a change
    // only applies after a restart (note label says so when the
    // saved value differs from the effective one).
    auto *noRefreshRow = new QHBoxLayout;
    noMainRefreshCheck = new QCheckBox(
        tr("Don't refresh main connection on Split start/stop "
           "(requires program restart)"),
        this);
    noMainRefreshCheck->setChecked(NekoRay::dataStore->appmode_no_main_refresh);
    noMainRefreshCheck->setToolTip(
        tr("Normally starting/stopping Split reloads the main "
           "connection (existing main connections drop). With this on, "
           "Split start/stop never touches the main connection. The "
           "setting is read once when Nekoray starts, so changing it "
           "requires restarting the program."));
    noRefreshRow->addWidget(noMainRefreshCheck);
    noMainRefreshNote = new QLabel(this);
    noMainRefreshNote->setWordWrap(true);
    noRefreshRow->addWidget(noMainRefreshNote, 1);
    vbox->addLayout(noRefreshRow);

    auto *driverRow = new QHBoxLayout;
    driverLabel = new QLabel(this);
    driverLabel->setWordWrap(true);
    driverRow->addWidget(driverLabel, 1);
    installDriverBtn = new QPushButton(tr("Install driver"), this);
    installDriverBtn->setToolTip(
        tr("One-time: downloads the official signed Windows Packet "
           "Filter driver installer (~0.8 MB) from GitHub "
           "(wiresock/ndisapi), verifies its hash and signature, "
           "installs it, adds inbound firewall rules for the engine, "
           "and downloads + installs the official Microsoft Visual "
           "C++ runtime (~25 MB) only if it is missing. Both "
           "installers are cached, so this needs internet only the "
           "first time. Administrator approval is asked."));
    uninstallDriverBtn = new QPushButton(tr("Uninstall driver"), this);
    uninstallDriverBtn->setToolTip(
        tr("Removes the Windows Packet Filter driver (using the "
           "cached official installer, downloaded again if needed) "
           "and the inbound firewall rules Install driver added."));
    downloadEngineBtn = new QPushButton(tr("Download engine"), this);
    downloadEngineBtn->setToolTip(
        tr("Downloads the official ProxiFyre v2.12.0 engine ZIP "
           "(~1.8 MB) from GitHub (wiresock/proxifyre), verifies its "
           "pinned SHA-256, and installs the engine files into the "
           "proxifyre folder beside Nekoray. Only needed when that "
           "folder is missing or incomplete — the full Nekoray ZIP "
           "already includes it. The engine is not embedded in "
           "nekoray.exe."));
    driverRow->addWidget(downloadEngineBtn);
    driverRow->addWidget(installDriverBtn);
    driverRow->addWidget(uninstallDriverBtn);
    vbox->addLayout(driverRow);

    // mod22: bottom row is total Split speed + Close only; the
    // single Start/Stop button lives at the top (no mirror, so
    // there is never a question which one is authoritative).
    // mod47: Apply/Discard/pending live at the top (see above);
    // bottom row is total speed + Close only.
    auto *bottomRow = new QHBoxLayout;
    totalSpeedLabel = new QLabel(this);
    totalSpeedLabel->setToolTip(
        tr("Total Split traffic since Split start, all entries plus "
           "any traffic that could not be attributed to an entry."));
    bottomRow->addWidget(totalSpeedLabel, 1);
    // mod55: continuous logs + diagnostics export.
    auto *openLogsBtn = new QPushButton(tr("Open logs folder"), this);
    openLogsBtn->setToolTip(tr("Continuous redacted logs in the logs folder beside Nekoray"));
    connect(openLogsBtn, &QPushButton::clicked, this,
            [this] { mw->openLogsFolder(); });
    bottomRow->addWidget(openLogsBtn);
    auto *exportDiagBtn = new QPushButton(tr("Export diagnostics ZIP"), this);
    exportDiagBtn->setToolTip(tr("ZIP with recent redacted logs + settings/Split snapshots, written in the program folder"));
    connect(exportDiagBtn, &QPushButton::clicked, this,
            [this] { mw->exportDiagnosticsZip(); });
    bottomRow->addWidget(exportDiagBtn);
    auto *closeBtn = new QPushButton(tr("Close"), this);
    closeBtn->setObjectName(QStringLiteral("closeBtn"));
    bottomRow->addWidget(closeBtn);
    vbox->addLayout(bottomRow);

    fillProfiles();
    migrateDomainStorage(); // mod44: mod43 global rules -> Global group
    fillApps();
    refreshDriverStatus();
    refreshStatus();
    refreshPingLabel();

    auto addFromInput = [this] {
        addEntries(NekoRay::SplitAppRoutingInput(input->toPlainText()));
        input->clear();
    };
    connect(addBtn, &QPushButton::clicked, this, addFromInput);
    for (auto key: {Qt::Key_Return, Qt::Key_Enter}) {
        auto *sc = new QShortcut(QKeySequence(key), input, nullptr, nullptr, Qt::WidgetShortcut);
        connect(sc, &QShortcut::activated, this, addFromInput);
    }
    connect(browse, &QPushButton::clicked, this, [this] {
        auto fns = QFileDialog::getOpenFileNames(this, tr("Select exe"), "",
                                                 tr("Programs (*.exe);;All files (*)"));
        QStringList entries;
        for (const auto &fn: fns) entries << QDir::toNativeSeparators(fn);
        addEntries(entries);
    });
    connect(browseFolder, &QPushButton::clicked, this, [this] {
        auto dir = QFileDialog::getExistingDirectory(this, tr("Select folder"), "",
                                                     QFileDialog::ShowDirsOnly | QFileDialog::DontResolveSymlinks);
        if (dir.isEmpty()) return;
        auto entry = QDir::toNativeSeparators(dir);
        if (!entry.endsWith('\\')) entry += '\\';
        addEntries({entry});
    });
    connect(running, &QPushButton::clicked, this, [this] {
        DialogRunningProcesses dialog(this, tr("Split connection apps"));
        if (dialog.exec() == QDialog::Accepted) addEntries(dialog.selectedEntries());
    });
    auto removeSelected = [this] {
        auto selected = appList->selectedItems();
        if (selected.isEmpty()) return;
        // mod44: removing a row also deletes its domain/IP
        // rules (group rules for a 🌐 group, per-app rules for
        // an app/folder), so no ghost rules survive.
        for (int i = selected.size() - 1; i >= 0; i--)
            if (NekoRay::IsSplitCatchAllScope(
                    selected[i]->data(Qt::UserRole).toString()))
                selected.removeAt(i); // mod51 catch-all: toggle off, never remove
        if (selected.isEmpty()) {
            hintLabel->setText(tr("Everything else cannot be removed — "
                                  "untick its Enable box to switch it off."));
            return;
        }
        QStringList removedAppKeys, removedGroupScopes;
        for (auto *item: selected) {
            const auto text = item->data(Qt::UserRole).toString();
            if (item->data(Qt::UserRole + 3).toBool())
                removedGroupScopes << NekoRay::SplitDomainGroupScope(text);
            else
                removedAppKeys << NekoRay::AppRoutingEntryKey(text);
        }
        for (auto *item: selected) delete appList->takeItem(appList->row(item));
        auto rules = NekoRay::ParseSplitDomainRules(
            NekoRay::dataStore->appmode_domain_rules);
        QList<NekoRay::SplitDomainRule> kept;
        for (const auto &r : rules) {
            const bool groupRule = NekoRay::IsSplitDomainGroupScope(r.scope);
            bool drop = false;
            if (groupRule) {
                for (const auto &scope : removedGroupScopes)
                    if (scope.compare(r.scope, Qt::CaseInsensitive) == 0) drop = true;
            } else if (!r.scope.isEmpty()) {
                if (removedAppKeys.contains(NekoRay::AppRoutingEntryKey(r.scope)))
                    drop = true;
            }
            if (!drop) kept << r;
        }
        if (kept.size() != rules.size()) {
            NekoRay::dataStore->appmode_domain_rules =
                NekoRay::SerializeSplitDomainRules(kept);
        }
        hintLabel->setText(tr("Removed %1 entr%2.").arg(selected.count())
                               .arg(selected.count() == 1 ? "y" : "ies"));
        saveSettings(); // writes remaining apps + groups, and Save()
        refreshStatus();
    };
    connect(removeBtn, &QPushButton::clicked, this, removeSelected);
    auto *delSc = new QShortcut(QKeySequence::Delete, appList, nullptr, nullptr, Qt::WidgetShortcut);
    connect(delSc, &QShortcut::activated, this, removeSelected);
    connect(appList->model(), &QAbstractItemModel::rowsMoved, this,
            [this](const QModelIndex &, int, int, const QModelIndex &, int) {
                // mod51: catch-all always bottom, lowest priority.
                for (int i = 0; i < appList->count() - 1; i++) {
                    if (NekoRay::IsSplitCatchAllScope(
                            appList->item(i)->data(Qt::UserRole).toString())) {
                        auto *it = appList->takeItem(i);
                        auto *w = appList->itemWidget(it);
                        appList->addItem(it);
                        if (w) appList->setItemWidget(it, w);
                        break;
                    }
                }
                saveSettings(); // persists order = priority (mod51)
                hintLabel->setText(tr("Order saved — list order is priority: a "
                                      "group only touches rows below it (Dom OFF "
                                      "or Direct). Pending — click Apply."));
                refreshStatus();
            });
    connect(appList, &QListWidget::itemSelectionChanged, this, [this] {
        removeBtn->setEnabled(!appList->selectedItems().isEmpty());
    });
    connect(profileCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this](int) {
        saveSettings();
        refreshStatus();
        if (pingCancel == nullptr) refreshPingLabel();
    });
    connect(pingBtn, &QPushButton::clicked, this, [this] { onPingClicked(); });
    connect(startStopBtn, &QPushButton::clicked, this, [this] {
        if (pingCancel != nullptr) onPingClicked(); // cancel first
        saveSettings();
        // mod15: both are async now — the button flips to
        // Stop/Stopping immediately and refreshStatus (1 s timer)
        // tracks the worker's completion. Closing the panel while
        // starting/stopping is safe; state lives in MainWindow.
        if (mw->appModeState == MainWindow::AppModeState::Running ||
            mw->appModeState == MainWindow::AppModeState::Starting) {
            mw->stopAppMode();
        } else if (mw->appModeState == MainWindow::AppModeState::Stopped) {
            QString err;
            mw->startAppMode(&err);
        }
        refreshStatus();
    });
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);
    connect(applyBtn, &QPushButton::clicked, this, [this] {
        saveSettings();
        // mod55: Apply event with the pending list
        mw->logDiagnosticsEvent(
            "[event] Split Apply clicked (panel), pending: " +
            (pendingChanges().isEmpty()
                 ? QString("(none)")
                 : pendingChanges().join("; ")));
        QString err;
        setLiveLock(true);
        hintLabel->setText(tr("Applying…"));
        if (!mw->applyLiveSplitEdit(&err)) {
            setLiveLock(false);
            hintLabel->setText(tr("Apply failed: %1 Pending changes kept.").arg(err));
        } else if (!mw->appModeLiveApplying) {
            setLiveLock(false); // mod48 no-op completed instantly
            hintLabel->setText(tr("Rule changed!"));
        }
        refreshStatus();
    });
    connect(discardBtn, &QPushButton::clicked, this, [this] {
        mw->logDiagnosticsEvent(
            "[event] Split Discard clicked (panel), discarding pending: " +
            (pendingChanges().isEmpty()
                 ? QString("(none)")
                 : pendingChanges().join("; ")));
        mw->restoreAppliedSplitSettings();
        mw->logSplitSnapshot("Split Discard");
        fillProfiles(); fillApps();
        includeChildrenCheck->setChecked(NekoRay::dataStore->appmode_include_children);
        dnsThroughSplitCheck->setChecked(NekoRay::dataStore->appmode_dns_through_split);
        bypassLanCheck->setChecked(NekoRay::dataStore->appmode_bypass_lan);
        hintLabel->setText(tr("Pending changes discarded."));
        refreshStatus();
    });
    for (auto *check: {includeChildrenCheck, dnsThroughSplitCheck, bypassLanCheck}) {
        connect(check, &QCheckBox::toggled, this, [this](bool) {
            saveSettings();
            refreshStatus();
        });
    }
    connect(noMainRefreshCheck, &QCheckBox::toggled, this, [this](bool checked) {
        NekoRay::dataStore->appmode_no_main_refresh = checked;
        NekoRay::dataStore->Save();
        refreshNoMainRefreshNote();
    });
    refreshNoMainRefreshNote();
    refreshStats();
    connect(downloadEngineBtn, &QPushButton::clicked, this,
            &DialogAppMode::onDownloadEngineClicked);
    connect(installDriverBtn, &QPushButton::clicked, this,
            &DialogAppMode::onInstallDriverClicked);
    connect(uninstallDriverBtn, &QPushButton::clicked, this,
            &DialogAppMode::onUninstallDriverClicked);

    auto *timer = new QTimer(this);
    connect(timer, &QTimer::timeout, this, [this] { refreshStatus(); });
    timer->start(250); // mod45 queue poll

    // mod47: no scroll area — the layout itself shrinks/grows
    // with the window (app list takes the slack), everything
    // stays visible, and the window size is remembered.
    setMinimumSize(680, 520);
    setSizeGripEnabled(true);
    {
        const auto settingsPath = QApplication::applicationDirPath() +
                                  "/config/dialog-sizes.ini";
        QSettings settings(settingsPath, QSettings::IniFormat);
        const auto saved = settings.value("app-mode-mod47").toSize();
        resize(saved.width() >= 680 && saved.height() >= 520
                   ? saved
                   : QSize(860, 640));
        connect(this, &QDialog::finished, this, [this, settingsPath] {
            QDir().mkpath(QApplication::applicationDirPath() + "/config");
            QSettings s(settingsPath, QSettings::IniFormat);
            s.setValue("app-mode-mod47", size());
        });
    }
}

void DialogAppMode::fillProfiles() {
    profileCombo->clear();
    int selectIndex = -1;
    for (auto gid: NekoRay::profileManager->_groups) {
        auto group = NekoRay::profileManager->GetGroup(gid);
        if (group == nullptr || group->archive) continue;
        for (const auto &ent: group->ProfilesWithOrder()) {
            auto label = QStringLiteral("[%1] %2").arg(group->name, ent->bean->DisplayTypeAndName());
            profileCombo->addItem(label, ent->id);
            if (ent->id == NekoRay::dataStore->appmode_profile_id) {
                selectIndex = profileCombo->count() - 1;
            }
            // Flag icon like group tabs, when the name carries one.
            if (NekoRay::tools::ContainsFlagEmoji(ent->bean->name)) {
                const auto &n = ent->bean->name;
                for (int i = 0; i + 3 < n.length(); i++) {
                    if (n[i].unicode() == 0xD83C && n[i + 2].unicode() == 0xD83C) {
                        auto code = QString(QChar('a' + n[i + 1].unicode() - 0xDDE6)) +
                                    QString(QChar('a' + n[i + 3].unicode() - 0xDDE6));
                        if (QFile::exists(":/flags/" + code + ".png")) {
                            profileCombo->setItemIcon(profileCombo->count() - 1,
                                                      QIcon(":/flags/" + code + ".png"));
                        }
                        break;
                    }
                }
            }
        }
    }
    if (selectIndex >= 0) profileCombo->setCurrentIndex(selectIndex);
}

QListWidgetItem *DialogAppMode::findSplitItem(const QString &text, bool isGroup) {
    for (int i = 0; i < appList->count(); i++) {
        auto *it = appList->item(i);
        if (it->data(Qt::UserRole + 3).toBool() == isGroup &&
            it->data(Qt::UserRole).toString() == text)
            return it;
    }
    return nullptr;
}

void DialogAppMode::refreshAppItem(QListWidgetItem *item) {
    // mod48: never dereference a stale item (dump 2026-12-29:
    // Domains lambda refreshed an item deleted by fillApps()
    // during the modal manager -> vtable garbage, c0000005).
    if (item == nullptr || appList == nullptr) return;
    bool alive = false;
    for (int i = 0; i < appList->count(); i++)
        if (appList->item(i) == item) { alive = true; break; }
    if (!alive) return;
    const auto text = item->data(Qt::UserRole).toString();
    const auto mode = static_cast<NekoRay::SplitAppMode>(item->data(Qt::UserRole + 1).toInt());
    const bool enabled = item->data(Qt::UserRole + 2).toBool();
    const bool isGroup = item->data(Qt::UserRole + 3).toBool(); // mod44
    auto kind = NekoRay::ClassifyAppRoutingEntry(text);
    const bool isCatchAll = NekoRay::IsSplitCatchAllScope(text); // mod51
    const QString kindText = isCatchAll
                                 ? tr("Everything else (catch-all, lowest priority): "
                                      "controls every program not listed above, plus "
                                      "listed programs whose own rule is OFF/disabled "
                                      "(treated as not there); ignores programs with "
                                      "an enabled own rule. Off = completely not "
                                      "there, exactly mod50. On: TCP/UDP/Direct + "
                                      "its Domains… rules apply via the Split config.")
                             : isGroup
                                 ? tr("Global domain group: its domain/IP rules apply "
                                      "to every captured Split app. This row only "
                                      "enables/disables the group; each domain inside "
                                      "carries its own TCP/UDP/Direct. Per-app rules "
                                      "beat group rules.")
                             : kind == NekoRay::AppRoutingEntryKind::Folder
                                 ? tr("Folder: everything launched from here, including subfolders")
                             : kind == NekoRay::AppRoutingEntryKind::Path
                                 ? tr("Exe path")
                                 : tr("Exe name");
    const QString modeText = isGroup
        ? tr("Open Domains… to set TCP/UDP/Direct per domain.")
        : (mode == NekoRay::SplitAppMode::Full
               ? tr("Full tunnel: TCP and UDP through the Split config, like Netch.")
           : mode == NekoRay::SplitAppMode::TcpOnly
               ? tr("TCP only (Proxy-style): TCP through the Split config, UDP "
                    "completely direct (Discord voice direct), like System "
                    "Proxy / Proxifier.")
           : mode == NekoRay::SplitAppMode::UdpOnly
               ? tr("UDP only: UDP through the Split config, TCP completely "
                    "direct on your own internet.")
               : tr("Direct/excluded: neither protocol is captured."));
    item->setToolTip(text + "\n" + kindText + "\n" + modeText);
    if (auto *row = appList->itemWidget(item)) {
        const QString scope2 = isGroup ? NekoRay::SplitDomainGroupScope(text) : text;
        const auto meta = NekoRay::SplitMetaFor(
            NekoRay::ParseSplitRowMeta(NekoRay::dataStore->appmode_row_meta), scope2);
        if (auto *label = row->findChild<QLabel *>(QStringLiteral("appNameLabel"))) {
            label->setText(!meta.customName.isEmpty() ? meta.customName
                           : isCatchAll ? tr("🌍 Everything else (catch-all, lowest priority)")
                           : isGroup ? tr("🌐 %1 (global domain group)").arg(text) : text);
            label->setEnabled(enabled);
        }
        if (auto *domCheck = row->findChild<QCheckBox *>(QStringLiteral("domCheck"))) {
            QSignalBlocker blocker(domCheck);
            domCheck->setChecked(item->data(Qt::UserRole + 4).toBool());
            domCheck->setEnabled(enabled);
        }
        if (auto *iconBtn = row->findChild<QPushButton *>(QStringLiteral("iconBtn"))) {
            QIcon icon;
            QFileIconProvider provider;
            if (!meta.iconPath.isEmpty() && QFileInfo::exists(meta.iconPath))
                icon = provider.icon(QFileInfo(meta.iconPath));
            if (icon.isNull() && !isGroup && QFileInfo::exists(text))
                icon = provider.icon(QFileInfo(text));
            if (icon.isNull())
                icon = style()->standardIcon(isGroup ? QStyle::SP_DriveNetIcon
                                             : kind == NekoRay::AppRoutingEntryKind::Folder
                                                 ? QStyle::SP_DirIcon : QStyle::SP_FileIcon);
            iconBtn->setIcon(icon);
        }
        // mod44: Domains… button shows this row's rule count.
        if (auto *domainsBtn = row->findChild<QPushButton *>(QStringLiteral("domainsBtn"))) {
            const QString scope = isGroup ? NekoRay::SplitDomainGroupScope(text) : text;
            int count = 0;
            for (const auto &r : NekoRay::ParseSplitDomainRules(
                     NekoRay::dataStore->appmode_domain_rules)) {
                const bool match = isGroup
                    ? r.scope.compare(scope, Qt::CaseInsensitive) == 0
                    : (!NekoRay::IsSplitDomainGroupScope(r.scope) && !r.scope.isEmpty() &&
                       NekoRay::AppRoutingEntryKey(r.scope) ==
                           NekoRay::AppRoutingEntryKey(scope));
                if (match) count++;
            }
            domainsBtn->setText(count > 0 ? tr("Domains (%1)").arg(count)
                                          : tr("Domains…"));
        }
        if (auto *enableCheck = row->findChild<QCheckBox *>(QStringLiteral("enableCheck"))) {
            QSignalBlocker blocker(enableCheck);
            enableCheck->setChecked(enabled);
        }
        if (auto *tcpCheck = row->findChild<QCheckBox *>(QStringLiteral("tcpCheck"))) {
            QSignalBlocker blocker(tcpCheck);
            tcpCheck->setChecked(NekoRay::SplitModeTcpViaConfig(mode));
            tcpCheck->setEnabled(enabled);
        }
        if (auto *udpCheck = row->findChild<QCheckBox *>(QStringLiteral("udpCheck"))) {
            QSignalBlocker blocker(udpCheck);
            udpCheck->setChecked(NekoRay::SplitModeUdpViaConfig(mode));
            udpCheck->setEnabled(enabled && mode != NekoRay::SplitAppMode::Direct);
        }
        if (auto *tcpCheck = row->findChild<QCheckBox *>(QStringLiteral("tcpCheck"))) {
            tcpCheck->setEnabled(enabled && mode != NekoRay::SplitAppMode::Direct);
        }
        if (auto *directCheck = row->findChild<QCheckBox *>(QStringLiteral("directCheck"))) {
            QSignalBlocker blocker(directCheck);
            directCheck->setChecked(mode == NekoRay::SplitAppMode::Direct);
            directCheck->setEnabled(enabled);
        }
    }
}

void DialogAppMode::migrateDomainStorage() {
    auto rules = NekoRay::ParseSplitDomainRules(NekoRay::dataStore->appmode_domain_rules);
    auto groups = NekoRay::ParseSplitDomainGroups(NekoRay::dataStore->appmode_domain_groups);
    if (NekoRay::MigrateSplitDomainRules(rules, groups)) {
        NekoRay::dataStore->appmode_domain_rules =
            NekoRay::SerializeSplitDomainRules(rules);
        NekoRay::dataStore->appmode_domain_groups =
            NekoRay::SerializeSplitDomainGroups(groups);
        NekoRay::dataStore->Save();
    }
}

void DialogAppMode::fillApps() {
    appList->clear();
    struct Row { QString text; int mode; bool enabled; bool isGroup; int order; };
    QList<Row> rows;
    const auto meta = NekoRay::ParseSplitRowMeta(NekoRay::dataStore->appmode_row_meta);
    for (const auto &e: NekoRay::ParseAppRoutingEntries(NekoRay::dataStore->appmode_apps))
        rows << Row{e.text, static_cast<int>(e.mode), e.enabled, false,
                    NekoRay::SplitMetaFor(meta, e.text).order};
    for (const auto &g: NekoRay::ParseSplitDomainGroups(
             NekoRay::dataStore->appmode_domain_groups))
        rows << Row{g.name, static_cast<int>(NekoRay::SplitAppMode::Full), g.enabled, true,
                    NekoRay::SplitMetaFor(meta, NekoRay::SplitDomainGroupScope(g.name)).order};
    // mod50: saved visual order first (stable), rest natural.
    std::stable_sort(rows.begin(), rows.end(), [](const Row &a, const Row &b) {
        if ((a.order >= 0) != (b.order >= 0)) return a.order >= 0;
        return a.order < b.order;
    });
    for (const auto &r : rows) addSplitRow(r.text, r.mode, r.enabled, r.isGroup);
    // mod51: bottom catch-all, always last / lowest priority.
    addSplitRow(NekoRay::SplitCatchAllScope(),
                static_cast<int>(NekoRay::ParseSplitDomainMode(
                    NekoRay::dataStore->appmode_catchall_mode)),
                NekoRay::dataStore->appmode_catchall_enabled, false);
}

void DialogAppMode::addSplitRow(const QString &text, int modeInt, bool enabled,
                                bool isGroup) {
    auto *item = new QListWidgetItem(appList);
    item->setData(Qt::UserRole, text);
    item->setData(Qt::UserRole + 1, modeInt);
    item->setData(Qt::UserRole + 2, enabled);
    item->setData(Qt::UserRole + 3, isGroup); // mod44
    const QString scope = isGroup ? NekoRay::SplitDomainGroupScope(text) : text;
    const auto meta = NekoRay::SplitMetaFor(
        NekoRay::ParseSplitRowMeta(NekoRay::dataStore->appmode_row_meta), scope);
    item->setData(Qt::UserRole + 4, meta.domainsOn); // mod50
    const bool isCatchAll = NekoRay::IsSplitCatchAllScope(text); // mod51
    item->setData(Qt::UserRole + 5, isCatchAll);
    if (isCatchAll) item->setFlags(item->flags() & ~Qt::ItemIsDragEnabled);
    auto kind = NekoRay::ClassifyAppRoutingEntry(text);
    item->setIcon(style()->standardIcon(isGroup ? QStyle::SP_DriveNetIcon
                                        : kind == NekoRay::AppRoutingEntryKind::Folder
                                            ? QStyle::SP_DirIcon
                                            : QStyle::SP_FileIcon));
    // mod19: per-row checkboxes — [enable] [TCP] [UDP] path.
    // Ticked protocol via Split config, unticked direct.
    // Disabled entries keep their mode (greyed). mod43 added
    // [Direct]; mod44 adds the Domains… button and 🌐 group
    // rows. mod49: group rows show NO TCP/UDP/Direct (only
    // enable + Domains…) — the domains inside carry the modes,
    // so a Direct group over Direct domains can no longer
    // wedge Apply as an effective no-op.
    auto *row = new QWidget(appList);
    auto *rowLayout = new QHBoxLayout(row);
    rowLayout->setContentsMargins(4, 1, 4, 1);
    rowLayout->setSpacing(5);
    auto *enableCheck = new QCheckBox(row);
    enableCheck->setObjectName(QStringLiteral("enableCheck"));
    enableCheck->setToolTip(isGroup ? tr("Enable this domain group (off = all "
                                         "its rules switch off)")
                                    : tr("Enable this entry"));
    enableCheck->setAccessibleName(tr("Enable %1").arg(text));
    auto *tcpCheck = new QCheckBox(tr("TCP"), row);
    tcpCheck->setObjectName(QStringLiteral("tcpCheck"));
    tcpCheck->setToolTip(
        tr("TCP ticked: TCP through the Split config.\n"
           "TCP unticked: TCP completely direct on your own internet."));
    tcpCheck->setAccessibleName(tr("TCP via Split config for %1").arg(text));
    auto *udpCheck = new QCheckBox(tr("UDP"), row);
    udpCheck->setObjectName(QStringLiteral("udpCheck"));
    udpCheck->setToolTip(
        tr("UDP ticked: UDP through the Split config.\n"
           "UDP unticked: UDP completely direct on your own internet "
           "(Discord voice / game ping direct)."));
    udpCheck->setAccessibleName(tr("UDP via Split config for %1").arg(text));
    auto *directCheck = new QCheckBox(tr("Direct"), row);
    directCheck->setObjectName(QStringLiteral("directCheck"));
    directCheck->setToolTip(
        tr("Direct: grey TCP/UDP, this app/folder stays "
           "direct on your system/adapter DNS. Domain/IP "
           "rules can still route specific domains."));
    auto *label = new QLabel(text, row);
    label->setObjectName(QStringLiteral("appNameLabel"));
    label->setTextInteractionFlags(Qt::NoTextInteraction);
    // Long paths clip instead of pushing the stats column
    // off-screen; full text is in the row tooltip.
    label->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    label->setMinimumWidth(0);
    // mod44: per-row domain/IP manager (count in the label).
    auto *domainsBtn = new QPushButton(tr("Domains…"), row);
    domainsBtn->setObjectName(QStringLiteral("domainsBtn"));
    domainsBtn->setFixedWidth(112); // mod51 count text must not push layout
    domainsBtn->setToolTip(
        isGroup ? tr("Domain/IP rules for this global group (only rows "
                     "below it, and only Dom OFF or Direct rows; "
                     "per-app rules beat them where both apply)")
                : tr("Domain/IP rules only inside this app/folder "
                     "(they beat global group rules and the app row)"));
    // mod50: icon (click to change), Domains on/off, rename, ? guidance.
    auto *iconBtn = new QPushButton(row);
    iconBtn->setObjectName(QStringLiteral("iconBtn"));
    iconBtn->setFixedWidth(30);
    iconBtn->setToolTip(tr("Rule icon — click to pick from running processes or a file, or reset to default."));
    auto *domCheck = new QCheckBox(tr("Domains"), row);
    domCheck->setFixedWidth(92); // mod61 full label visible, not cut off
    domCheck->setObjectName(QStringLiteral("domCheck"));
    domCheck->setToolTip(tr("Domain/IP rules for this row on/off. Off = own saved rules ignored; a global group ABOVE this row can then control matched domains (a group below never can). Dom ON + routed = own domains control, groups above ignored. Pending until Apply."));
    auto *renameBtn = new QPushButton(QStringLiteral("✎"), row);
    renameBtn->setObjectName(QStringLiteral("renameBtn"));
    renameBtn->setFixedWidth(30);
    renameBtn->setToolTip(tr("Rename this rule (empty = default). Full path stays in Domains/details."));
    auto *guideBtn = new QPushButton(QStringLiteral("?"), row);
    guideBtn->setObjectName(QStringLiteral("guideBtn"));
    guideBtn->setFixedWidth(30);
    guideBtn->setToolTip(tr("Explain how this rule is routed right now."));
    // mod22: per-entry live speed + total since Split start,
    // right-aligned fixed-width column (refreshStats).
    // mod44: blank for domain group rows.
    auto *statsLabel = new QLabel(isGroup ? QString()
                                          : QStringLiteral("↓ —   ↑ —   Σ —"),
                                  row);
    statsLabel->setObjectName(QStringLiteral("statsLabel"));
    statsLabel->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    statsLabel->setFixedWidth(240); // mod51 fixed: speeds never push rows
    statsLabel->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Preferred);
    rowLayout->addWidget(enableCheck);
    rowLayout->addWidget(iconBtn);
    if (!isGroup) { // mod49: groups have no protocol checkboxes
        rowLayout->addWidget(tcpCheck);
        rowLayout->addWidget(udpCheck);
        rowLayout->addWidget(directCheck);
    } else {
        tcpCheck->hide(); udpCheck->hide(); directCheck->hide();
    }
    rowLayout->addWidget(label, 1);
    rowLayout->addWidget(domCheck);
    rowLayout->addWidget(domainsBtn);
    rowLayout->addWidget(renameBtn);
    rowLayout->addWidget(guideBtn);
    rowLayout->addWidget(statsLabel);
    item->setSizeHint(QSize(0, qMax(28, row->sizeHint().height())));
    appList->setItemWidget(item, row);
    refreshAppItem(item);
    connect(domainsBtn, &QPushButton::clicked, this, [this, text, isGroup] {
        openDomainManager(isGroup ? NekoRay::SplitDomainGroupScope(text) : text,
                          isGroup ? tr("Domain / IP rules — 🌐 %1 (global domain group)")
                                        .arg(text)
                          : NekoRay::IsSplitCatchAllScope(text)
                              ? tr("Domain / IP rules — 🌍 Everything else (catch-all)")
                              : tr("Domain / IP rules — %1").arg(text));
        refreshAppItem(findSplitItem(text, isGroup)); // count; item may be rebuilt
        refreshStatus();
    });
    connect(domCheck, &QCheckBox::toggled, this, [this, text, isGroup](bool checked) {
        auto *item = findSplitItem(text, isGroup);
        if (item == nullptr) return;
        item->setData(Qt::UserRole + 4, checked);
        hintLabel->setText(checked ? tr("Domain rules ON for this row (routed + Dom on = groups above ignored). Pending — click Apply.")
                                   : tr("Domain rules OFF for this row (saved, ignored; a group above can now control matched domains). Pending — click Apply."));
        saveSettings(); refreshStatus();
    });
    connect(renameBtn, &QPushButton::clicked, this, [this, text, isGroup] { renameRow(text, isGroup); });
    connect(guideBtn, &QPushButton::clicked, this, [this, text, isGroup] { showRowGuidance(text, isGroup); });
    connect(iconBtn, &QPushButton::clicked, this, [this, text, isGroup] { pickRowIcon(text, isGroup); });
    connect(enableCheck, &QCheckBox::toggled, this, [this, text, isGroup](bool checked) {
        auto *item = findSplitItem(text, isGroup);
        if (item == nullptr) return;
        item->setData(Qt::UserRole + 2, checked);
        refreshAppItem(item);
        saveSettings();
        refreshStatus();
    });
    auto protocolToggled = [this, text, isGroup](bool tcp, bool checked) {
        auto *item = findSplitItem(text, isGroup);
        if (item == nullptr) return;
        auto mode = static_cast<NekoRay::SplitAppMode>(item->data(Qt::UserRole + 1).toInt());
        const bool tcpVia = tcp ? checked : NekoRay::SplitModeTcpViaConfig(mode);
        const bool udpVia = tcp ? NekoRay::SplitModeUdpViaConfig(mode) : checked;
        mode = NekoRay::SplitModeFromProtocols(tcpVia, udpVia);
        item->setData(Qt::UserRole + 1, static_cast<int>(mode));
        refreshAppItem(item);
        { // mod49: protocol checkboxes exist on app rows only

            hintLabel->setText(
                mode == NekoRay::SplitAppMode::Full
                    ? tr("Full tunnel: TCP and UDP via Split config.")
                : mode == NekoRay::SplitAppMode::TcpOnly
                    ? tr("TCP only (Proxy-style): TCP via Split config, UDP direct.")
                : mode == NekoRay::SplitAppMode::UdpOnly
                    ? tr("UDP only: UDP via Split config, TCP direct.")
                    : tr("Direct/excluded: neither protocol captured."));
        }
        hintLabel->setText(hintLabel->text() +
                           tr(" Pending — click Apply to apply live."));
        saveSettings();
        refreshStatus();
    };
    connect(tcpCheck, &QCheckBox::toggled, this,
            [protocolToggled](bool checked) { protocolToggled(true, checked); });
    connect(udpCheck, &QCheckBox::toggled, this,
            [protocolToggled](bool checked) { protocolToggled(false, checked); });
    connect(directCheck, &QCheckBox::toggled, this, [this, text, isGroup](bool checked) {
        auto *item = findSplitItem(text, isGroup);
        if (item == nullptr) return;
        item->setData(Qt::UserRole + 1, static_cast<int>(
            checked ? NekoRay::SplitAppMode::Direct : NekoRay::SplitAppMode::Full));
        refreshAppItem(item);
        hintLabel->setText(
            checked ? tr("Direct: app stays direct (system DNS); domain/IP rules can still route specific domains.")
                    : tr("Full tunnel: TCP and UDP via Split config."));
        saveSettings();
        refreshStatus();
    });
}

// mod50 guidance / rename / icon.
namespace {
void ShowGuidanceDialog(QWidget *parent, const QString &title, const QString &text) {
    QDialog dialog(parent);
    dialog.setWindowTitle(title);
    auto *vbox = new QVBoxLayout(&dialog);
    auto *browser = new QTextBrowser(&dialog);
    browser->setPlainText(text);
    vbox->addWidget(browser);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, &dialog);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    vbox->addWidget(buttons);
    dialog.resize(620, 460);
    dialog.exec();
}
} // namespace
void DialogAppMode::showRowGuidance(const QString &text, bool isGroup) {
    auto *item = findSplitItem(text, isGroup);
    if (item == nullptr) return;
    const QString scope = isGroup ? NekoRay::SplitDomainGroupScope(text) : text;
    auto meta = NekoRay::SplitMetaFor(
        NekoRay::ParseSplitRowMeta(NekoRay::dataStore->appmode_row_meta), scope);
    meta.domainsOn = item->data(Qt::UserRole + 4).toBool();
    const bool running = mw->appModeState == MainWindow::AppModeState::Running;
    ShowGuidanceDialog(this, tr("How this rule is routed"),
        NekoRay::ExplainSplitRow(scope, isGroup, item->data(Qt::UserRole + 2).toBool(),
            static_cast<NekoRay::SplitAppMode>(item->data(Qt::UserRole + 1).toInt()),
            meta, NekoRay::ParseSplitDomainRules(NekoRay::dataStore->appmode_domain_rules),
            profileCombo->currentText(), running, running && splitSettingsDirty(),
            NekoRay::dataStore->appmode_catchall_enabled));
}
void DialogAppMode::showGlobalGuidance() {
    const bool running = mw->appModeState == MainWindow::AppModeState::Running;
    const bool pending = running && splitSettingsDirty();
    QStringList parts;
    parts << tr("Split connection routing summary");
    parts << tr("Config: %1. Split is %2.%3")
                 .arg(profileCombo->currentText(),
                      running ? tr("running") : tr("stopped"),
                      pending ? tr(" Pending changes (not applied): %1").arg(pendingChanges().join(QStringLiteral("; ")))
                              : tr(" No pending changes."));
    parts << tr("Priority is list order, simply: a global group BELOW an app "
                "never touches it, even if the app is Direct. A group ABOVE "
                "an app can control its matched domains only if that app's "
                "Dom is OFF or its row is Direct (not using its own domains); "
                "Dom ON + routed = the app's own domains control it, groups "
                "above ignored. Per-app rules beat group rules where both "
                "apply. 🌍 Everything else is always bottom/lowest: it ignores "
                "programs with an enabled own rule, controls listed programs "
                "whose rule is OFF/disabled (treated as not there), and when "
                "OFF is completely not there (exactly mod50). Routed = "
                "through Split config, hostname re-resolved there. Direct = "
                "your own internet, system/adapter DNS.");
    const auto rules = NekoRay::ParseSplitDomainRules(NekoRay::dataStore->appmode_domain_rules);
    const auto allMeta = NekoRay::ParseSplitRowMeta(NekoRay::dataStore->appmode_row_meta);
    if (appList->count() == 0) parts << tr("No rules yet.");
    for (int i = 0; i < appList->count(); i++) {
        auto *item = appList->item(i);
        const bool isGroup = item->data(Qt::UserRole + 3).toBool();
        const QString text = item->data(Qt::UserRole).toString();
        const QString scope = isGroup ? NekoRay::SplitDomainGroupScope(text) : text;
        auto meta = NekoRay::SplitMetaFor(allMeta, scope);
        meta.domainsOn = item->data(Qt::UserRole + 4).toBool();
        parts << QStringLiteral("— — —");
        parts << NekoRay::ExplainSplitRow(scope, isGroup,
            item->data(Qt::UserRole + 2).toBool(),
            static_cast<NekoRay::SplitAppMode>(item->data(Qt::UserRole + 1).toInt()),
            meta, rules, profileCombo->currentText(), running, pending,
            NekoRay::dataStore->appmode_catchall_enabled);
    }
    ShowGuidanceDialog(this, tr("Split routing summary — all rules"), parts.join("\n"));
}
void DialogAppMode::renameRow(const QString &text, bool isGroup) {
    const QString scope = isGroup ? NekoRay::SplitDomainGroupScope(text) : text;
    auto metaList = NekoRay::ParseSplitRowMeta(NekoRay::dataStore->appmode_row_meta);
    auto meta = NekoRay::SplitMetaFor(metaList, scope);
    bool ok = false;
    auto name = QInputDialog::getText(this, tr("Rename rule"),
        tr("Custom name (empty = default).\nFull details: %1").arg(scope),
        QLineEdit::Normal, meta.customName, &ok).replace('\t', ' ').trimmed();
    if (!ok) return;
    meta.scope = scope; meta.customName = name;
    NekoRay::UpsertSplitRowMeta(metaList, meta);
    NekoRay::dataStore->appmode_row_meta = NekoRay::SerializeSplitRowMeta(metaList);
    NekoRay::dataStore->Save();
    refreshAppItem(findSplitItem(text, isGroup));
}
void DialogAppMode::pickRowIcon(const QString &text, bool isGroup) {
    const QString scope = isGroup ? NekoRay::SplitDomainGroupScope(text) : text;
    QMenu menu(this);
    auto *fromRunning = menu.addAction(tr("Pick from running processes…"));
    auto *fromFile = menu.addAction(tr("Browse file (exe / ico / png)…"));
    auto *reset = menu.addAction(tr("Default icon"));
    auto *chosen = menu.exec(QCursor::pos());
    if (chosen == nullptr) return;
    QString iconPath;
    bool clear = chosen == reset;
    if (chosen == fromRunning) {
        DialogRunningProcesses dialog(this, tr("Icon for this rule"));
        if (dialog.exec() != QDialog::Accepted || dialog.selectedEntries().isEmpty()) return;
        iconPath = dialog.selectedEntries().first();
    } else if (chosen == fromFile) {
        iconPath = QFileDialog::getOpenFileName(this, tr("Pick icon file"), QString(),
            tr("Programs and images (*.exe *.ico *.png *.jpg);;All files (*)"));
        if (iconPath.isEmpty()) return;
        iconPath = QDir::toNativeSeparators(iconPath);
    }
    auto metaList = NekoRay::ParseSplitRowMeta(NekoRay::dataStore->appmode_row_meta);
    auto meta = NekoRay::SplitMetaFor(metaList, scope);
    meta.scope = scope; meta.iconPath = clear ? QString() : iconPath;
    NekoRay::UpsertSplitRowMeta(metaList, meta);
    NekoRay::dataStore->appmode_row_meta = NekoRay::SerializeSplitRowMeta(metaList);
    NekoRay::dataStore->Save();
    refreshAppItem(findSplitItem(text, isGroup));
    hintLabel->setText(clear ? tr("Icon reset to default.") : tr("Icon changed."));
}

// mod44: modal domain/IP manager for one scope. Changes save
// immediately to appmode_domain_rules (other scopes untouched).
void DialogAppMode::openDomainManager(const QString &scope, const QString &title) {
    const bool isGroup = NekoRay::IsSplitDomainGroupScope(scope);
    QDialog dialog(this);
    dialog.setWindowTitle(title);
    dialog.setMinimumSize(520, 360);
    auto *vbox = new QVBoxLayout(&dialog);
    auto *details = new QLabel(tr("Full details: %1").arg(scope), &dialog);
    details->setWordWrap(true);
    vbox->addWidget(details);
    auto *header = new QLabel(
        isGroup ? tr("Rules can only affect app rows BELOW this group, and "
                     "only when that app's Dom is OFF or its row is Direct; "
                     "rows above are never touched. Each domain here "
                     "carries its own TCP/UDP/Direct (the group row only "
                     "enables/disables the whole group). Per-app rules "
                     "beat these where both apply. Direct ticked greys "
                     "TCP/UDP: that domain/IP stays direct on your "
                     "system/adapter DNS. Edits pend until Apply — here "
                     "or in the Split panel.")
                : tr("Rules apply only inside this app/folder and beat global "
                     "group rules and the app row. A group below this app "
                     "never touches it; a group above can only if Dom is "
                     "OFF or this row is Direct. Direct ticked greys "
                     "TCP/UDP: that domain/IP stays direct on your "
                     "system/adapter DNS. A routed rule inside a Direct "
                     "app sends only that domain through the Split config. "
                     "Edits pend until Apply — here or in the Split panel."),
        &dialog);
    header->setWordWrap(true);
    vbox->addWidget(header);
    auto *colHeader = new QLabel(
        tr("Enable      TCP      UDP      Direct      Domain or IP"), &dialog);
    vbox->addWidget(colHeader);
    auto *list = new QListWidget(&dialog);
    list->setSelectionMode(QAbstractItemView::ExtendedSelection);
    list->setMinimumHeight(80);
    list->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    vbox->addWidget(list, 1);
    auto *inputRow = new QHBoxLayout;
    auto *input = new QLineEdit(&dialog);
    input->setPlaceholderText(tr("*.example.com or 1.2.3.0/24 (paste many, Enter adds)"));
    auto *addBtn = new QPushButton(tr("Add"), &dialog);
    inputRow->addWidget(input, 1);
    inputRow->addWidget(addBtn);
    vbox->addLayout(inputRow);
    // mod47: preset import — one click adds a site's subdomain
    // set as ordinary rules (duplicates skipped).
    auto *presetRow = new QHBoxLayout;
    auto *presetCombo = new QComboBox(&dialog);
    for (const auto &preset : NekoRay::SplitDomainPresets())
        presetCombo->addItem(tr("%1 (%2 domains)").arg(preset.name)
                                 .arg(preset.patterns.size()),
                             preset.name);
    auto *presetBtn = new QPushButton(tr("Import preset"), &dialog);
    presetBtn->setToolTip(tr("Add this site's subdomain set as rules "
                             "here. Duplicates are skipped; manual "
                             "rules are untouched. Pending until Apply."));
    presetRow->addWidget(new QLabel(tr("Preset:"), &dialog));
    presetRow->addWidget(presetCombo, 1);
    presetRow->addWidget(presetBtn);
    vbox->addLayout(presetRow);
    auto *btnRow = new QHBoxLayout;
    auto *removeBtn = new QPushButton(tr("Remove selected"), &dialog);
    removeBtn->setEnabled(false);
    auto *hint = new QLabel(&dialog);
    hint->setWordWrap(true);
    // mod47: Apply/Discard inside the manager too — no
    // back-and-forth to the Split panel.
    auto *discardBtn = new QPushButton(tr("Discard"), &dialog);
    discardBtn->setEnabled(false);
    discardBtn->setToolTip(tr("Throw away all pending Split changes, "
                              "back to the settings Split is running."));
    auto *applyBtn = new QPushButton(tr("Apply"), &dialog);
    applyBtn->setEnabled(false);
    applyBtn->setToolTip(tr("Apply pending Split changes live (queued). "
                            "Greyed until edits pend and Split is running."));
    auto *closeBtn = new QPushButton(tr("Close"), &dialog);
    auto *copySelectedBtn = new QPushButton(tr("Copy selected"), &dialog);
    copySelectedBtn->setToolTip(tr("Copy selected domain/IP patterns, one per "
                                   "line — paste into another rule's Domains… box."));
    auto *copyAllBtn = new QPushButton(tr("Copy all"), &dialog);
    copyAllBtn->setToolTip(tr("Copy every domain/IP pattern here, one per line."));
    btnRow->addWidget(removeBtn);
    btnRow->addWidget(copySelectedBtn);
    btnRow->addWidget(copyAllBtn);
    btnRow->addWidget(hint, 1);
    btnRow->addWidget(discardBtn);
    btnRow->addWidget(applyBtn);
    btnRow->addWidget(closeBtn);
    vbox->addLayout(btnRow);

    // mod47: manager Apply/Discard mirror the panel state.
    auto refreshPending = [this, applyBtn, discardBtn, hint] {
        const bool running =
            mw->appModeState == MainWindow::AppModeState::Running;
        const bool hasPending = running && splitSettingsDirty();
        applyBtn->setEnabled(hasPending && !mw->appModeLiveApplying);
        discardBtn->setEnabled(hasPending); // mod49: always escapable
        if (hasPending && !mw->appModeLiveApplying &&
            (hint->text().isEmpty() || hint->text().startsWith(tr("Pending"))))
            hint->setText(tr("Pending (%1) — Apply here or in the Split panel.")
                              .arg(pendingChanges().size()));
    };
    auto scopeMatches = [scope, isGroup](const QString &ruleScope) {
        return isGroup ? ruleScope.compare(scope, Qt::CaseInsensitive) == 0
                       : (!NekoRay::IsSplitDomainGroupScope(ruleScope) &&
                          !ruleScope.isEmpty() &&
                          NekoRay::AppRoutingEntryKey(ruleScope) ==
                              NekoRay::AppRoutingEntryKey(scope));
    };
    auto loadRules = [] {
        return NekoRay::ParseSplitDomainRules(
            NekoRay::dataStore->appmode_domain_rules);
    };
    auto storeRules = [](const QList<NekoRay::SplitDomainRule> &rules) {
        NekoRay::dataStore->appmode_domain_rules =
            NekoRay::SerializeSplitDomainRules(rules);
        NekoRay::dataStore->Save();
    };
    auto updateRule = [scopeMatches, loadRules, storeRules](
                          const QString &pattern, bool enabled,
                          NekoRay::SplitAppMode mode) {
        auto rules = loadRules();
        for (auto &r : rules) {
            if (scopeMatches(r.scope) && r.pattern == pattern) {
                r.enabled = enabled;
                r.mode = mode;
            }
        }
        storeRules(rules);
    };

    // Rebuild the list from storage. Explicit row height in the
    // size hint: mod43's in-panel list could collapse rows to
    // invisible; here every added rule is guaranteed visible.
    auto fill = [&] {
        list->clear();
        for (const auto &r : loadRules()) {
            if (!scopeMatches(r.scope)) continue;
            auto *item = new QListWidgetItem(list);
            item->setData(Qt::UserRole, r.pattern);
            item->setData(Qt::UserRole + 1, static_cast<int>(r.mode));
            item->setData(Qt::UserRole + 2, r.enabled);
            auto *row = new QWidget(list);
            auto *rowLayout = new QHBoxLayout(row);
            rowLayout->setContentsMargins(4, 2, 4, 2);
            rowLayout->setSpacing(8);
            auto *enableCheck = new QCheckBox(row);
            enableCheck->setObjectName(QStringLiteral("enableCheck"));
            auto *tcpCheck = new QCheckBox(tr("TCP"), row);
            tcpCheck->setObjectName(QStringLiteral("tcpCheck"));
            auto *udpCheck = new QCheckBox(tr("UDP"), row);
            udpCheck->setObjectName(QStringLiteral("udpCheck"));
            auto *directCheck = new QCheckBox(tr("Direct"), row);
            directCheck->setObjectName(QStringLiteral("directCheck"));
            auto *label = new QLabel(r.pattern, row);
            label->setObjectName(QStringLiteral("patternLabel"));
            label->setMinimumWidth(0);
            rowLayout->addWidget(enableCheck);
            rowLayout->addWidget(tcpCheck);
            rowLayout->addWidget(udpCheck);
            rowLayout->addWidget(directCheck);
            rowLayout->addWidget(label, 1);
            item->setSizeHint(QSize(0, qMax(30, row->sizeHint().height())));
            list->setItemWidget(item, row);
            auto syncRow = [item, enableCheck, tcpCheck, udpCheck, directCheck,
                            label] {
                const auto mode = static_cast<NekoRay::SplitAppMode>(
                    item->data(Qt::UserRole + 1).toInt());
                const bool enabled = item->data(Qt::UserRole + 2).toBool();
                {
                    QSignalBlocker b(enableCheck);
                    enableCheck->setChecked(enabled);
                }
                {
                    QSignalBlocker b(tcpCheck);
                    tcpCheck->setChecked(NekoRay::SplitModeTcpViaConfig(mode));
                }
                {
                    QSignalBlocker b(udpCheck);
                    udpCheck->setChecked(NekoRay::SplitModeUdpViaConfig(mode));
                }
                {
                    QSignalBlocker b(directCheck);
                    directCheck->setChecked(mode == NekoRay::SplitAppMode::Direct);
                }
                tcpCheck->setEnabled(enabled && mode != NekoRay::SplitAppMode::Direct);
                udpCheck->setEnabled(enabled && mode != NekoRay::SplitAppMode::Direct);
                directCheck->setEnabled(enabled);
                label->setEnabled(enabled);
            };
            syncRow();
            auto saveItem = [this, item, updateRule, refreshPending] {
                updateRule(item->data(Qt::UserRole).toString(),
                           item->data(Qt::UserRole + 2).toBool(),
                           static_cast<NekoRay::SplitAppMode>(
                               item->data(Qt::UserRole + 1).toInt()));
                refreshStatus();
                refreshPending();
            };
            connect(enableCheck, &QCheckBox::toggled, &dialog,
                    [item, syncRow, saveItem](bool checked) {
                        item->setData(Qt::UserRole + 2, checked);
                        syncRow();
                        saveItem();
                    });
            auto protocolToggled = [item, tcpCheck, udpCheck, syncRow, saveItem] {
                // Neither ticked = Direct (syncRow ticks Direct
                // and greys TCP/UDP).
                const auto mode = NekoRay::SplitModeFromProtocols(
                    tcpCheck->isChecked(), udpCheck->isChecked());
                item->setData(Qt::UserRole + 1, static_cast<int>(mode));
                syncRow();
                saveItem();
            };
            connect(tcpCheck, &QCheckBox::toggled, &dialog,
                    [protocolToggled](bool) { protocolToggled(); });
            connect(udpCheck, &QCheckBox::toggled, &dialog,
                    [protocolToggled](bool) { protocolToggled(); });
            connect(directCheck, &QCheckBox::toggled, &dialog,
                    [item, syncRow, saveItem](bool checked) {
                        item->setData(Qt::UserRole + 1, static_cast<int>(
                            checked ? NekoRay::SplitAppMode::Direct
                                    : NekoRay::SplitAppMode::Full));
                        syncRow();
                        saveItem();
                    });
        }
        removeBtn->setEnabled(!list->selectedItems().isEmpty());
    };
    fill();

    auto addFromInput = [&] {
        auto rules = loadRules();
        int added = 0, reenabled = 0;
        for (auto part : input->text().split(
                 QRegularExpression("[\\s,;]+"), Qt::SkipEmptyParts)) {
            auto pattern = NekoRay::NormalizeSplitDomainPattern(part);
            if (pattern.isEmpty()) continue;
            bool exists = false;
            for (auto &r : rules) {
                if (scopeMatches(r.scope) && r.pattern == pattern) {
                    if (!r.enabled) reenabled++;
                    r.enabled = true;
                    exists = true;
                }
            }
            if (!exists) {
                rules << NekoRay::SplitDomainRule{scope, pattern, true,
                                                  NekoRay::SplitAppMode::Full};
                added++;
            }
        }
        storeRules(rules);
        input->clear();
        input->setFocus();
        fill(); // added rules show immediately
        list->scrollToBottom();
        hint->setText(tr("Added %1 rule(s)%2.")
                          .arg(added)
                          .arg(reenabled > 0
                                   ? tr(", re-enabled %1").arg(reenabled)
                                   : QString()));
        refreshStatus();
        refreshPending();
    };
    connect(addBtn, &QPushButton::clicked, &dialog, addFromInput);
    connect(presetBtn, &QPushButton::clicked, &dialog, [&] {
        const auto name = presetCombo->currentData().toString();
        for (const auto &preset : NekoRay::SplitDomainPresets()) {
            if (preset.name != name) continue;
            auto rules = loadRules();
            int skipped = 0, reenabled = 0;
            const int added = NekoRay::MergeSplitDomainPreset(
                rules, scope, preset.patterns, &skipped, &reenabled);
            storeRules(rules);
            fill();
            list->scrollToBottom();
            hint->setText(tr("Imported %1 preset: added %2 rule(s), "
                             "skipped %3 duplicate(s)%4.")
                              .arg(name).arg(added).arg(skipped)
                              .arg(reenabled > 0
                                       ? tr(", re-enabled %1").arg(reenabled)
                                       : QString()));
            refreshStatus();
            refreshPending();
        }
    });
    connect(applyBtn, &QPushButton::clicked, &dialog, [this, hint, refreshPending] {
        saveSettings();
        mw->logDiagnosticsEvent(
            "[event] Split Apply clicked (domain manager), pending: " +
            (pendingChanges().isEmpty()
                 ? QString("(none)")
                 : pendingChanges().join("; ")));
        QString err;
        hint->setText(tr("Applying…"));
        if (!mw->applyLiveSplitEdit(&err))
            hint->setText(tr("Apply failed: %1 Pending changes kept.").arg(err));
        else if (!mw->appModeLiveApplying)
            hint->setText(tr("Rule changed!")); // mod49 no-op completed
        refreshStatus();
        refreshPending();
    });
    connect(discardBtn, &QPushButton::clicked, &dialog,
            [this, fill, hint, refreshPending] {
                mw->logDiagnosticsEvent(
                    "[event] Split Discard clicked (domain manager), "
                    "discarding pending: " +
                    (pendingChanges().isEmpty()
                         ? QString("(none)")
                         : pendingChanges().join("; ")));
                mw->restoreAppliedSplitSettings();
                mw->logSplitSnapshot("Split Discard (domain manager)");
                fillProfiles();
                fillApps();
                includeChildrenCheck->setChecked(
                    NekoRay::dataStore->appmode_include_children);
                dnsThroughSplitCheck->setChecked(
                    NekoRay::dataStore->appmode_dns_through_split);
                bypassLanCheck->setChecked(NekoRay::dataStore->appmode_bypass_lan);
                fill();
                hint->setText(tr("Pending changes discarded."));
                refreshStatus();
                refreshPending();
            });
    connect(input, &QLineEdit::returnPressed, &dialog, addFromInput);
    auto removeSelected = [&] {
        QStringList patterns;
        for (auto *item : list->selectedItems())
            patterns << item->data(Qt::UserRole).toString();
        if (patterns.isEmpty()) return;
        QList<NekoRay::SplitDomainRule> kept;
        for (const auto &r : loadRules())
            if (!(scopeMatches(r.scope) && patterns.contains(r.pattern)))
                kept << r;
        storeRules(kept);
        fill();
        hint->setText(tr("Removed %1 rule(s).").arg(patterns.count()));
        refreshStatus();
        refreshPending();
    };
    connect(removeBtn, &QPushButton::clicked, &dialog, removeSelected);
    auto copyPatterns = [list, hint](bool selectedOnly) {
        QStringList patterns;
        for (int i = 0; i < list->count(); i++) {
            auto *item = list->item(i);
            if (selectedOnly && !item->isSelected()) continue;
            patterns << item->data(Qt::UserRole).toString();
        }
        if (patterns.isEmpty()) {
            hint->setText(QObject::tr("Nothing to copy — select rule(s) first."));
            return;
        }
        QApplication::clipboard()->setText(patterns.join("\n"));
        hint->setText(QObject::tr("Copied %1 domain/IP pattern(s) — paste into "
                                  "another rule's Domains… box and press Enter.")
                          .arg(patterns.size()));
    };
    connect(copySelectedBtn, &QPushButton::clicked, &dialog,
            [copyPatterns] { copyPatterns(true); });
    connect(copyAllBtn, &QPushButton::clicked, &dialog,
            [copyPatterns] { copyPatterns(false); });
    auto *copySc = new QShortcut(QKeySequence::Copy, list, nullptr, nullptr,
                                 Qt::WidgetShortcut);
    connect(copySc, &QShortcut::activated, &dialog,
            [copyPatterns] { copyPatterns(true); });
    auto *delSc = new QShortcut(QKeySequence::Delete, list, nullptr, nullptr,
                                Qt::WidgetShortcut);
    connect(delSc, &QShortcut::activated, &dialog, removeSelected);
    connect(list, &QListWidget::itemSelectionChanged, &dialog,
            [list, removeBtn, copySelectedBtn] {
        removeBtn->setEnabled(!list->selectedItems().isEmpty());
        copySelectedBtn->setEnabled(!list->selectedItems().isEmpty());
    });
    copySelectedBtn->setEnabled(false);
    connect(closeBtn, &QPushButton::clicked, &dialog, &QDialog::accept);
    // mod45: same live queue inside the manager.
    auto *liveTimer = new QTimer(&dialog);
    quint64 seenSeq = mw->appModeLiveResultSeq;
    connect(liveTimer, &QTimer::timeout, &dialog,
            [this, &dialog, hint, closeBtn, applyBtn, discardBtn, removeBtn,
             list, refreshPending, &seenSeq] {
        mw->checkLiveApplyTimeout(); // mod48
        const bool applying = mw->appModeLiveApplying;
        for (auto *w : dialog.findChildren<QWidget *>()) {
            if (w == closeBtn || w == applyBtn || w == discardBtn ||
                w == removeBtn)
                continue;
            if (qobject_cast<QCheckBox *>(w) || qobject_cast<QPushButton *>(w) ||
                qobject_cast<QLineEdit *>(w) || qobject_cast<QComboBox *>(w) ||
                qobject_cast<QListWidget *>(w))
                w->setEnabled(!applying);
        }
        if (applying) {
            hint->setText(tr("Applying…"));
            applyBtn->setEnabled(false);
            discardBtn->setEnabled(true); // mod48 always escapable
            removeBtn->setEnabled(false);
        } else {
            removeBtn->setEnabled(!list->selectedItems().isEmpty());
            refreshPending();
        }
        if (mw->appModeLiveResultSeq != seenSeq) {
            seenSeq = mw->appModeLiveResultSeq;
            if (mw->appModeLiveLastOk) hint->setText(tr("Rule changed!"));
            else hint->setText(tr("Apply failed: %1 Pending kept.").arg(mw->appModeLiveLastError));
            refreshPending();
        }
    });
    liveTimer->start(250);
    refreshPending();
    // mod47: manager size remembered too; layout shrinks.
    {
        const auto settingsPath = QApplication::applicationDirPath() +
                                  "/config/dialog-sizes.ini";
        QSettings settings(settingsPath, QSettings::IniFormat);
        const auto saved = settings.value("app-mode-domain-manager").toSize();
        dialog.resize(saved.width() >= 520 && saved.height() >= 360
                          ? saved
                          : QSize(640, 500));
        QObject::connect(&dialog, &QDialog::finished, &dialog,
                         [&dialog, settingsPath] {
                             QDir().mkpath(QApplication::applicationDirPath() +
                                           "/config");
                             QSettings s(settingsPath, QSettings::IniFormat);
                             s.setValue("app-mode-domain-manager", dialog.size());
                         });
    }
    input->setFocus();
    dialog.exec();
}

void DialogAppMode::addEntries(const QStringList &texts) {
    if (texts.isEmpty()) return;
    QList<NekoRay::AppRoutingEntry> entries;
    for (int i = 0; i < appList->count(); i++) {
        auto *item = appList->item(i);
        if (item->data(Qt::UserRole + 3).toBool()) continue; // mod44 group row
        if (NekoRay::IsSplitCatchAllScope(item->data(Qt::UserRole).toString()))
            continue; // mod51 catch-all row
        entries << NekoRay::AppRoutingEntry{
            item->data(Qt::UserRole).toString(), item->data(Qt::UserRole + 2).toBool(),
            static_cast<NekoRay::SplitAppMode>(item->data(Qt::UserRole + 1).toInt())};
    }
    int skipped = 0;
    int added = NekoRay::AddAppRoutingEntries(entries, texts, &skipped);
    NekoRay::dataStore->appmode_apps = NekoRay::SerializeAppRoutingEntries(entries);
    NekoRay::dataStore->Save();
    fillApps();
    appList->scrollToBottom();
    QString msg = tr("Added %1 entr%2").arg(added).arg(added == 1 ? "y" : "ies");
    if (skipped > 0) msg += tr(", skipped %1 duplicate(s)").arg(skipped);
    hintLabel->setText(msg + ".");
    refreshStatus();
}

void DialogAppMode::saveSettings() {
    QList<NekoRay::AppRoutingEntry> entries;
    QList<NekoRay::SplitDomainGroup> groups; // mod44
    for (int i = 0; i < appList->count(); i++) {
        auto *item = appList->item(i);
        // mod44: group rows go to appmode_domain_groups, never
        // into appmode_apps.
        if (NekoRay::IsSplitCatchAllScope(item->data(Qt::UserRole).toString())) {
            // mod51: stored in its own keys, never appmode_apps.
            NekoRay::dataStore->appmode_catchall_enabled =
                item->data(Qt::UserRole + 2).toBool();
            NekoRay::dataStore->appmode_catchall_mode =
                NekoRay::SplitDomainModeName(static_cast<NekoRay::SplitAppMode>(
                    item->data(Qt::UserRole + 1).toInt()));
        } else if (item->data(Qt::UserRole + 3).toBool()) {
            groups << NekoRay::SplitDomainGroup{
                item->data(Qt::UserRole).toString(),
                item->data(Qt::UserRole + 2).toBool()}; // mod49 no mode
        } else {
            entries << NekoRay::AppRoutingEntry{
                item->data(Qt::UserRole).toString(), item->data(Qt::UserRole + 2).toBool(),
                static_cast<NekoRay::SplitAppMode>(item->data(Qt::UserRole + 1).toInt())};
        }
    }
    NekoRay::dataStore->appmode_apps = NekoRay::SerializeAppRoutingEntries(entries);
    NekoRay::dataStore->appmode_domain_groups =
        NekoRay::SerializeSplitDomainGroups(groups);
    { // mod50: persist visual order + domains on/off, keep name/icon.
        auto meta = NekoRay::ParseSplitRowMeta(NekoRay::dataStore->appmode_row_meta);
        for (int i = 0; i < appList->count(); i++) {
            auto *item = appList->item(i);
            const bool isGroup = item->data(Qt::UserRole + 3).toBool();
            const QString scope = isGroup
                ? NekoRay::SplitDomainGroupScope(item->data(Qt::UserRole).toString())
                : item->data(Qt::UserRole).toString();
            auto m = NekoRay::SplitMetaFor(meta, scope);
            m.scope = scope; m.order = i;
            m.domainsOn = item->data(Qt::UserRole + 4).toBool();
            NekoRay::UpsertSplitRowMeta(meta, m);
        }
        NekoRay::dataStore->appmode_row_meta = NekoRay::SerializeSplitRowMeta(meta);
    }
    if (includeChildrenCheck != nullptr)
        NekoRay::dataStore->appmode_include_children = includeChildrenCheck->isChecked();
    // mod62: DNS checkbox persisted (legacy appmode_dns_proxy
    // still intentionally untouched).
    if (dnsThroughSplitCheck != nullptr)
        NekoRay::dataStore->appmode_dns_through_split =
            dnsThroughSplitCheck->isChecked();
    if (bypassLanCheck != nullptr)
        NekoRay::dataStore->appmode_bypass_lan = bypassLanCheck->isChecked();
    if (noMainRefreshCheck != nullptr)
        NekoRay::dataStore->appmode_no_main_refresh = noMainRefreshCheck->isChecked();
    auto pid = profileCombo->currentData().toInt();
    if (profileCombo->count() > 0 && pid > 0) {
        NekoRay::dataStore->appmode_profile_id = pid;
        auto ent = NekoRay::profileManager->GetProfile(pid);
        if (ent != nullptr) NekoRay::dataStore->appmode_profile_name = ent->bean->name;
    }
    NekoRay::dataStore->Save();
}

// mod45 live-edit queue lock: edit controls disabled while one
// change applies; Stop/Close/ping stay usable.
void DialogAppMode::setLiveLock(bool locked) {
    liveLocked = locked;
    for (auto *w : findChildren<QWidget *>()) {
        if (w == startStopBtn || w == pingBtn || w == discardBtn) continue; // mod48 Discard always
        if (qobject_cast<QCheckBox *>(w) || qobject_cast<QPushButton *>(w) ||
            qobject_cast<QComboBox *>(w) || qobject_cast<QPlainTextEdit *>(w) ||
            qobject_cast<QListWidget *>(w)) {
            if (w->objectName() == QStringLiteral("closeBtn")) continue;
            w->setEnabled(!locked);
        }
    }
    if (!locked) {
        removeBtn->setEnabled(!appList->selectedItems().isEmpty());
        refreshDriverStatus();
    }
}
bool DialogAppMode::splitSettingsDirty() const {
    auto *ds = NekoRay::dataStore;
    // mod49: compare groups canonically — the name-only
    // re-save after legacy-mode migration is not a pending
    // change by itself.
    auto canonGroups = [](const QString &s) {
        return NekoRay::SerializeSplitDomainGroups(
            NekoRay::ParseSplitDomainGroups(s));
    };
    auto domainsOff = [](const QString &stored) {
        QStringList off;
        for (const auto &m : NekoRay::ParseSplitRowMeta(stored))
            if (!m.domainsOn) off << NekoRay::SplitRowMetaKey(m.scope);
        off.sort(); return off;
    };
    auto orderOf = [](const QString &stored) {
        QStringList out;
        for (const auto &m : NekoRay::ParseSplitRowMeta(stored))
            if (m.order >= 0)
                out << QStringLiteral("%1=%2").arg(NekoRay::SplitRowMetaKey(m.scope)).arg(m.order);
        out.sort(); return out;
    };
    return orderOf(ds->appmode_row_meta) != orderOf(mw->appModeAppliedRowMeta) ||
           ds->appmode_catchall_enabled != mw->appModeAppliedCatchAllEnabled ||
           ds->appmode_catchall_mode != mw->appModeAppliedCatchAllMode ||
           domainsOff(ds->appmode_row_meta) != domainsOff(mw->appModeAppliedRowMeta) ||
           ds->appmode_apps != mw->appModeAppliedApps ||
           ds->appmode_domain_rules != mw->appModeAppliedRules ||
           canonGroups(ds->appmode_domain_groups) !=
               canonGroups(mw->appModeAppliedGroups) ||
           ds->appmode_profile_id != mw->appModeAppliedProfileSetting ||
           ds->appmode_include_children != mw->appModeAppliedChildren ||
           ds->appmode_dns_through_split != mw->appModeAppliedDnsThroughSplit ||
           ds->appmode_bypass_lan != mw->appModeAppliedBypassLan;
}
// mod46: human pending-change list vs applied snapshot.
QStringList DialogAppMode::pendingChanges() const {
    auto *ds = NekoRay::dataStore;
    QStringList out;
    if (ds->appmode_profile_id != mw->appModeAppliedProfileSetting) {
        auto ent = NekoRay::profileManager->GetProfile(ds->appmode_profile_id);
        out << tr("config → %1").arg(ent ? ent->bean->DisplayTypeAndName()
                                         : QString::number(ds->appmode_profile_id));
    }
    auto modeName = [](NekoRay::SplitAppMode m) {
        return m == NekoRay::SplitAppMode::Full ? QStringLiteral("TCP+UDP")
             : m == NekoRay::SplitAppMode::TcpOnly ? QStringLiteral("TCP only")
             : m == NekoRay::SplitAppMode::UdpOnly ? QStringLiteral("UDP only")
                                                   : QStringLiteral("Direct");
    };
    QMap<QString, NekoRay::AppRoutingEntry> oldApps, newApps;
    for (const auto &e : NekoRay::ParseAppRoutingEntries(mw->appModeAppliedApps))
        oldApps[NekoRay::AppRoutingEntryKey(e.text)] = e;
    for (const auto &e : NekoRay::ParseAppRoutingEntries(ds->appmode_apps))
        newApps[NekoRay::AppRoutingEntryKey(e.text)] = e;
    for (auto it = newApps.begin(); it != newApps.end(); ++it) {
        if (!oldApps.contains(it.key())) out << tr("add %1").arg(it->text);
        else {
            const auto &o = oldApps[it.key()];
            if (o.enabled != it->enabled)
                out << tr("%1 %2").arg(it->text, it->enabled ? tr("enabled") : tr("disabled"));
            if (o.mode != it->mode)
                out << tr("%1 → %2").arg(it->text, modeName(it->mode));
        }
    }
    for (auto it = oldApps.begin(); it != oldApps.end(); ++it)
        if (!newApps.contains(it.key())) out << tr("remove %1").arg(it->text);
    if (ds->appmode_domain_rules != mw->appModeAppliedRules)
        out << tr("domain/IP rules changed");
    { // mod50 domains on/off pending (name/order/icon are visual, not pending)
        auto offSet = [](const QString &stored) {
            QStringList off;
            for (const auto &m : NekoRay::ParseSplitRowMeta(stored))
                if (!m.domainsOn) off << NekoRay::SplitRowMetaKey(m.scope);
            return off;
        };
        const auto oldOff = offSet(mw->appModeAppliedRowMeta);
        const auto newOff = offSet(ds->appmode_row_meta);
        for (const auto &k : newOff) if (!oldOff.contains(k)) out << tr("domain rules OFF: %1 (a group above can now control matched domains)").arg(k);
        for (const auto &k : oldOff) if (!newOff.contains(k)) out << tr("domain rules ON: %1").arg(k);
    }
    {
        QMap<QString, bool> oldGroups, newGroups;
        for (const auto &g : NekoRay::ParseSplitDomainGroups(mw->appModeAppliedGroups))
            oldGroups[g.name.toLower()] = g.enabled;
        for (const auto &g : NekoRay::ParseSplitDomainGroups(ds->appmode_domain_groups)) {
            newGroups[g.name.toLower()] = g.enabled;
            if (!oldGroups.contains(g.name.toLower()))
                out << tr("add domain group %1").arg(g.name);
            else if (oldGroups.value(g.name.toLower()) != g.enabled)
                out << tr("domain group %1 %2")
                           .arg(g.name, g.enabled ? tr("enabled") : tr("disabled"));
        }
        for (auto it = oldGroups.begin(); it != oldGroups.end(); ++it)
            if (!newGroups.contains(it.key()))
                out << tr("remove domain group %1").arg(it.key());
    }
    if (ds->appmode_catchall_enabled != mw->appModeAppliedCatchAllEnabled ||
        ds->appmode_catchall_mode != mw->appModeAppliedCatchAllMode)
        out << tr("Everything else (catch-all) → %1")
                   .arg(ds->appmode_catchall_enabled
                            ? modeName(NekoRay::ParseSplitDomainMode(ds->appmode_catchall_mode))
                            : tr("off"));
    {   // mod51 order = priority
        auto orderOf = [](const QString &stored) {
            QStringList o;
            for (const auto &m : NekoRay::ParseSplitRowMeta(stored))
                if (m.order >= 0) o << QStringLiteral("%1=%2").arg(NekoRay::SplitRowMetaKey(m.scope)).arg(m.order);
            o.sort(); return o;
        };
        if (orderOf(ds->appmode_row_meta) != orderOf(mw->appModeAppliedRowMeta))
            out << tr("rule order / priority changed (group touches only rows below it, Dom OFF or Direct)");
    }
    if (ds->appmode_include_children != mw->appModeAppliedChildren)
        out << tr("child processes %1").arg(ds->appmode_include_children ? tr("on") : tr("off"));
    if (ds->appmode_dns_through_split != mw->appModeAppliedDnsThroughSplit)
        out << tr("DNS through Split config (ProxiFyre DNS Proxy) %1")
                   .arg(ds->appmode_dns_through_split
                            ? tr("ON (dns mode Proxy, adapter DNS untouched)")
                            : tr("OFF (dns mode Direct)"));
    if (ds->appmode_bypass_lan != mw->appModeAppliedBypassLan)
        out << tr("LAN direct %1").arg(ds->appmode_bypass_lan ? tr("on") : tr("off"));
    return out;
}
void DialogAppMode::refreshStatus() {
    mw->checkLiveApplyTimeout(); // mod48
    refreshDriverStatus();
    // mod15: reflect the authoritative MainWindow state machine.
    const auto state = mw->appModeState;
    startStopBtn->setText(state == MainWindow::AppModeState::Running ||
                                  state == MainWindow::AppModeState::Starting
                              ? tr("Stop Split connection")
                          : state == MainWindow::AppModeState::Stopping
                              ? tr("Stopping…")
                              : tr("Start Split connection"));
    startStopBtn->setEnabled(state != MainWindow::AppModeState::Stopping && !driverBusy());
    // HTTP ping is gated while starting/stopping (see
    // MainWindow::httpPingProfile); mirror that on the button.
    pingBtn->setEnabled(pingCancel != nullptr || // cancel stays clickable
                        (profileCombo->count() > 0 &&
                         state != MainWindow::AppModeState::Starting &&
                         state != MainWindow::AppModeState::Stopping));
    auto entries = NekoRay::ParseAppRoutingEntries(NekoRay::dataStore->appmode_apps);
    int enabled = NekoRay::appmode::EnabledAppCount(entries);
    QString status = mw->appModeStatusText;
    if (status.isEmpty()) status = tr("Stopped.");
    status += " " + tr("%1 app entr%2 enabled.").arg(enabled).arg(enabled == 1 ? "y" : "ies");
    // mod44: domain groups counted separately, never as apps.
    const auto domainGroups = NekoRay::ParseSplitDomainGroups(
        NekoRay::dataStore->appmode_domain_groups);
    if (!domainGroups.isEmpty()) {
        int groupsEnabled = 0;
        for (const auto &g : domainGroups) if (g.enabled) groupsEnabled++;
        status += " " + tr("%1 of %2 domain group(s) enabled.")
                            .arg(groupsEnabled)
                            .arg(domainGroups.size());
    }
    if (state == MainWindow::AppModeState::Running) {
        // mod45: live editing in both modes, one change at a time.
        if (mw->appModeLiveResultSeq != lastSeenLiveSeq) {
            lastSeenLiveSeq = mw->appModeLiveResultSeq;
            setLiveLock(false);
            if (mw->appModeLiveLastOk) {
                hintLabel->setText(tr("Rule changed!"));
            } else {
                hintLabel->setText(tr("Apply failed: %1 Running rule unchanged; pending kept.")
                                       .arg(mw->appModeLiveLastError));
            }
        }
        if (mw->appModeLiveApplying) {
            if (!liveLocked) setLiveLock(true);
            status += " " + tr("Applying live change… edit controls locked.");
        } else if (splitSettingsDirty()) {
            // mod46 staged: nothing applies until Apply clicked.
            status += " " + tr("Pending changes — not applied yet.");
        } else {
            status += " " + tr("Live edit on: stage changes, then Apply.");
        }
    } else {
        lastAutoApplyKey.clear();
        if (state == MainWindow::AppModeState::Starting) {
            status += " " + tr("You can close this panel; Split connection keeps starting.");
        }
    }
    {
        const bool running = state == MainWindow::AppModeState::Running;
        const auto pending = running ? pendingChanges() : QStringList{};
        const bool hasPending = running && splitSettingsDirty();
        if (applyBtn) applyBtn->setEnabled(hasPending && !mw->appModeLiveApplying);
        // mod49: Discard stays enabled even while Applying… —
        // it is the escape hatch, never greyed by the queue.
        if (discardBtn) discardBtn->setEnabled(hasPending);
        if (pendingLabel) {
            pendingLabel->setText(
                mw->appModeLiveApplying ? tr("Applying…")
                : hasPending ? tr("Pending (%1): %2 — click Apply to apply live, "
                                  "or Discard. HTTP ping checks the selected "
                                  "config before applying.")
                                   .arg(pending.size())
                                   .arg(pending.join(QStringLiteral("; ")))
                             : QString());
        }
    }
    statusLabel->setText(status);
    // mod22: status dot beside the top Start/Stop button.
    if (statusDot != nullptr) {
        const char *color = state == MainWindow::AppModeState::Running    ? "#2e9e4f"
                            : state == MainWindow::AppModeState::Stopped  ? "#c0392b"
                                                                          : "#d9930d";
        statusDot->setStyleSheet(QStringLiteral("color: %1; font-size: 16px;").arg(color));
    }
    refreshStats();
}

// mod22 formatting helpers (file-local).
namespace {
    QString SplitRateText(double bytesPerSec) {
        return ReadableSize(static_cast<qint64>(bytesPerSec)) + QStringLiteral("/s");
    }
    QString SplitTotalText(quint64 bytes) {
        const double mb = static_cast<double>(bytes) / (1024.0 * 1024.0);
        if (mb >= 1024.0) return QStringLiteral("%1 GB").arg(mb / 1024.0, 0, 'f', 2);
        return QStringLiteral("%1 MB").arg(mb, 0, 'f', 2);
    }
} // namespace

void DialogAppMode::refreshNoMainRefreshNote() {
    if (noMainRefreshNote == nullptr) return;
    const bool saved = NekoRay::dataStore->appmode_no_main_refresh;
    const bool effective = NekoRay::dataStore->split_no_refresh_effective;
    noMainRefreshNote->setText(
        saved == effective
            ? QString()
            : tr("Saved — restart Nekoray to apply (currently %1).")
                  .arg(effective ? tr("on") : tr("off")));
}

// mod22: 1 s timer (refreshStatus) drives this while the panel is
// open. Rows are matched to snapshot entries by entryText, per
// spec; entries are keyed by enabled-entry index in the snapshot.
void DialogAppMode::refreshStats() {
    if (appList == nullptr || totalSpeedLabel == nullptr) return;
    const auto snap = mw->splitStatsSnapshot();
    QMap<QString, SplitEntryStats> byText;
    for (const auto &e: snap.entries) byText.insert(e.entryText, e);
    for (int i = 0; i < appList->count(); i++) {
        auto *item = appList->item(i);
        auto *row = appList->itemWidget(item);
        if (row == nullptr) continue;
        auto *stats = row->findChild<QLabel *>(QStringLiteral("statsLabel"));
        if (stats == nullptr) continue;
        if (item->data(Qt::UserRole + 3).toBool()) { // mod44 group: blank
            stats->setText(QString());
            continue;
        }
        const auto it = byText.constFind(item->data(Qt::UserRole).toString());
        if (it == byText.constEnd()) {
            stats->setText(QStringLiteral("↓ —   ↑ —   Σ —"));
            stats->setEnabled(false);
        } else {
            stats->setEnabled(true);
            stats->setText(QStringLiteral("↓ %1   ↑ %2   Σ %3")
                               .arg(SplitRateText(it->downRate),
                                    SplitRateText(it->upRate),
                                    SplitTotalText(it->down + it->up)));
        }
    }
    QString total = snap.running
                        ? tr("Split total: ↓ %1   ↑ %2   Σ %3 since start")
                              .arg(SplitRateText(snap.downRate),
                                   SplitRateText(snap.upRate),
                                   SplitTotalText(snap.totalDown + snap.totalUp))
                        : (snap.totalDown + snap.totalUp > 0
                               ? tr("Split total (last run): Σ %1")
                                     .arg(SplitTotalText(snap.totalDown + snap.totalUp))
                               : tr("Split total: —"));
    if (snap.unattributedDown + snap.unattributedUp > 0) {
        total += tr("   (unattributed Σ %1)")
                     .arg(SplitTotalText(snap.unattributedDown + snap.unattributedUp));
    }
    totalSpeedLabel->setText(total);
}

void DialogAppMode::refreshPingLabel() {
    auto ent = profileCombo->count() > 0
                   ? NekoRay::profileManager->GetProfile(profileCombo->currentData().toInt())
                   : nullptr;
    pingBtn->setEnabled(ent != nullptr);
    if (ent == nullptr) {
        pingLabel->setText(tr("No config selected."));
    } else if (ent->latency > 0) {
        pingLabel->setText(tr("Last HTTP ping: %1 ms").arg(ent->latency));
    } else if (ent->latency < 0) {
        pingLabel->setText(tr("Last HTTP ping: unavailable (test failed)"));
    } else {
        pingLabel->setText(tr("Not tested yet — press HTTP ping to check this config."));
    }
}

void DialogAppMode::onPingClicked() {
    if (pingCancel != nullptr) {
        // Cancel: result is dropped by MainWindow (not persisted).
        pingCancel->store(true);
        pingCancel = nullptr;
        pingBtn->setText(tr("HTTP ping"));
        pingLabel->setText(tr("HTTP ping cancelled."));
        return;
    }
    auto ent = profileCombo->count() > 0
                   ? NekoRay::profileManager->GetProfile(profileCombo->currentData().toInt())
                   : nullptr;
    if (ent == nullptr) {
        refreshPingLabel();
        return;
    }
    saveSettings();
    pingCancel = QSharedPointer<std::atomic<bool>>(new std::atomic<bool>(false));
    auto cancel = pingCancel;
    pingBtn->setText(tr("Cancel ping"));
    pingLabel->setText(tr("HTTP pinging %1 …").arg(ent->bean->DisplayTypeAndName()));
    QPointer<DialogAppMode> self(this);
    auto name = ent->bean->DisplayTypeAndName();
    mw->httpPingProfile(ent->id, cancel, [self, cancel, name](bool ok, int ms, const QString &error) {
        if (self == nullptr || self->pingCancel != cancel) return; // closed/cancelled
        self->pingCancel = nullptr;
        self->pingBtn->setText(tr("HTTP ping"));
        self->pingLabel->setText(ok ? tr("HTTP ping %1: %2 ms").arg(name).arg(ms)
                                    : tr("HTTP ping %1 failed: %2").arg(name, error));
    });
}


// ---- mod16: driver row ----

void DialogAppMode::refreshDriverStatus() {
    if (driverLabel == nullptr) return;
    if (driverBusy()) return; // download/pollInstaller owns the label
    using namespace NekoRay::appmode::win;
    const auto driver = QueryDriverStatus();
    QString text;
    switch (driver.kind) {
        case DriverStatus::Kind::Compatible:
            text = tr("Windows Packet Filter driver: installed (%1)")
                       .arg(driver.version.toString());
            break;
        case DriverStatus::Kind::Incompatible:
            text = tr("Windows Packet Filter driver: incompatible (%1, need "
                      "3.6.1.0 to 3.9.x) — press Install driver to repair")
                       .arg(driver.version.valid ? driver.version.toString()
                                                 : tr("partial install"));
            break;
        case DriverStatus::Kind::NotInstalled:
            text = tr("Windows Packet Filter driver: not installed — press "
                      "Install driver once (downloads the official signed "
                      "installer, ~0.8 MB, from GitHub)");
            break;
    }
    const bool engineOk = NekoRay::appmode::VerifyProxiFyreFiles(
                              QApplication::applicationDirPath())
                              .isEmpty();
    text += engineOk ? tr(" Engine: proxifyre folder complete.")
                     : tr(" Engine: proxifyre folder missing/incomplete — "
                          "press Download engine once.");
    const bool vcMissing = !IsVcRuntimeInstalled();
    if (vcMissing) {
        text += tr(" Visual C++ runtime: missing — Install driver "
                   "downloads it from Microsoft too.");
    }
    driverLabel->setText(text);
    downloadEngineBtn->setText(tr("Download engine"));
    downloadEngineBtn->setEnabled(!engineOk);
    installDriverBtn->setText(tr("Install driver"));
    installDriverBtn->setEnabled(driver.kind != DriverStatus::Kind::Compatible || vcMissing);
    uninstallDriverBtn->setEnabled(driver.kind != DriverStatus::Kind::NotInstalled);
    if (mw->appModeState != MainWindow::AppModeState::Stopped) {
        // Never install/uninstall the driver under a running (or
        // starting/stopping) engine.
        downloadEngineBtn->setEnabled(false);
        installDriverBtn->setEnabled(false);
        uninstallDriverBtn->setEnabled(false);
    }
}

// Launch one elevated installer stage. Hashes and Authenticode
// signatures of the downloaded installers are verified
// before anything runs elevated; a mismatch aborts with nothing
// launched. Stages 4/5 are the firewall-rule batch: one elevated
// cmd.exe running netsh, so the whole flow asks UAC once per
// stage, not once per rule. The batch is written fresh into the
// cache dir right before launch and deleted when it finishes.
bool DialogAppMode::launchInstallerStage(int stage, QString *errorOut) {
    using namespace NekoRay::appmode::win;
    const auto appDir = QApplication::applicationDirPath();
    QString path, label;
    QStringList args;
    bool showWindow = true;
    if (stage == 1) {
        path = VcRedistPath(appDir);
        label = tr("Visual C++ runtime");
        args = QStringList{QStringLiteral("/install"), QStringLiteral("/quiet"),
                QStringLiteral("/norestart")};
    } else if (stage == 4 || stage == 5) {
        const QString cacheDir = DriverMsiCacheDir(appDir);
        QDir().mkpath(cacheDir);
        const QString batPath = cacheDir + QStringLiteral("/firewall-rules.bat");
        QFile bat(batPath);
        const QByteArray script =
            NekoRay::appmode::BuildFirewallBatchScript(
                QDir::toNativeSeparators(ProxiFyreExePath(appDir)), stage == 4)
                .toLocal8Bit();
        if (!bat.open(QIODevice::WriteOnly | QIODevice::Truncate) ||
            bat.write(script) != script.size()) {
            *errorOut = tr("Cannot write firewall rule script: %1")
                            .arg(QDir::toNativeSeparators(batPath));
            return false;
        }
        bat.close();
        path = System32Dir() + QStringLiteral("/cmd.exe");
        label = stage == 4 ? tr("firewall rules for the engine")
                           : tr("removal of the engine firewall rules");
        args = QStringList{QStringLiteral("/c"),
                           QDir::toNativeSeparators(batPath)};
        showWindow = false;
    } else {
        label = tr("Windows Packet Filter driver");
        args = QStringList{stage == 3 ? QStringLiteral("/x") : QStringLiteral("/i"),
                QDir::toNativeSeparators(DriverMsiPath(appDir)),
                QStringLiteral("/passive"), QStringLiteral("/norestart")};
        path = System32Dir() + QStringLiteral("/msiexec.exe");
    }
    if (stage >= 1 && stage <= 3) {
        const QString installerPath = stage == 1 ? VcRedistPath(appDir)
                                                 : DriverMsiPath(appDir);
        const QString expectedHash = stage == 1
                                         ? NekoRay::appmode::VcRedistSha256()
                                         : NekoRay::appmode::DriverMsiSha256();
        if (!QFile::exists(installerPath)) {
            *errorOut = tr("%1 installer is missing: %2")
                            .arg(label, QDir::toNativeSeparators(installerPath));
            return false;
        }
        if (Sha256OfFile(installerPath) != expectedHash) {
            // A cached installer that no longer verifies is
            // deleted so the next attempt re-downloads it.
            QFile::remove(installerPath);
            *errorOut = tr("%1 installer failed SHA-256 verification and was "
                           "NOT run: %2")
                            .arg(label, QDir::toNativeSeparators(installerPath));
            return false;
        }
        {
            QString sigError;
            if (!VerifyAuthenticodeSignature(installerPath, &sigError)) {
                QFile::remove(installerPath);
                *errorOut = tr("%1 installer failed signature verification "
                               "and was NOT run (%2). The cached copy was "
                               "deleted; press the button again to "
                               "re-download it.")
                                .arg(label, sigError);
                return false;
            }
        }
    }
    ElevatedProcess proc;
    QString launchError;
#ifdef Q_OS_WIN
    const int showCmd = showWindow ? SW_SHOWNORMAL : SW_HIDE;
#else
    const int showCmd = showWindow ? 1 : 0;
#endif
    if (!LaunchElevated(path, args, appDir, showCmd, &proc, &launchError)) {
        if (stage == 4 || stage == 5)
            QFile::remove(DriverMsiCacheDir(appDir) +
                          QStringLiteral("/firewall-rules.bat"));
        *errorOut = launchError;
        return false;
    }
    installHandle = proc.handle;
    installPid = proc.pid;
    installStage = stage;
    driverLabel->setText(stage == 3
                             ? tr("Uninstalling %1… (administrator approval "
                                  "may be asked; this can take a minute)")
                                   .arg(label)
                             : tr("Installing %1… (administrator approval "
                                  "may be asked; this can take a minute)")
                                   .arg(label));
    downloadEngineBtn->setEnabled(false);
    installDriverBtn->setEnabled(false);
    uninstallDriverBtn->setEnabled(false);
    if (installTimer == nullptr) {
        installTimer = new QTimer(this);
        connect(installTimer, &QTimer::timeout, this, &DialogAppMode::pollInstaller);
    }
    installTimer->start(300);
    return true;
}

void DialogAppMode::pollInstaller() {
    using namespace NekoRay::appmode::win;
    ElevatedProcess proc;
    proc.handle = installHandle;
    proc.pid = installPid;
    if (ElevatedProcessAlive(proc)) return;
    const int code = ElevatedProcessExitCode(proc);
    CloseElevatedProcess(&proc);
    installHandle = nullptr;
    installPid = 0;
    if (installTimer != nullptr) installTimer->stop();
    const int stage = installStage;
    installStage = 0;
    if (stage == 4 || stage == 5)
        QFile::remove(DriverMsiCacheDir(QApplication::applicationDirPath()) +
                      QStringLiteral("/firewall-rules.bat"));

    // Installer exit codes: 0 = ok, 3010 = ok but reboot pending,
    // 1638 = VC runtime already installed (newer), 1602 = user
    // cancelled in MSI UI. Firewall batch: 0 = ok, 1/2 = TCP/UDP
    // netsh add failed.
    const bool ok = code == 0 || code == 3010 || (stage == 1 && code == 1638);
    if (!ok && stage != 4 && stage != 5) {
        refreshDriverStatus();
        QMessageBox::warning(
            this, tr("Split connection"),
            code == 1602 ? tr("Installation was cancelled.")
                         : tr("Installer exited with code %1. Nothing was "
                              "changed by Nekoray; see the driver status "
                              "above and try again.")
                               .arg(code));
        return;
    }
    QString error;
    if (stage == 1) {
        if (vcOnlyInstall) {
            vcOnlyInstall = false;
            refreshDriverStatus();
            QMessageBox::information(
                this, tr("Split connection"),
                tr("Visual C++ runtime installed. You can Start Split "
                   "connection now."));
            return;
        }
        // VC runtime done; continue with the driver MSI (already
        // downloaded and verified before the VC stage started).
        if (!launchInstallerStage(2, &error)) {
            refreshDriverStatus();
            QMessageBox::warning(this, tr("Split connection"), error);
        }
        return;
    }
    if (stage == 2) {
        // Driver in; add the inbound firewall rules the ProxiFyre
        // MSI would have created for its own install.
        rebootPending = code == 3010;
        if (!launchInstallerStage(4, &error)) {
            refreshDriverStatus();
            QMessageBox::warning(
                this, tr("Split connection"),
                tr("Driver installed, but the firewall rules could not "
                   "be added (%1). Split connection may still work; "
                   "if Windows Firewall blocks the engine, allow "
                   "proxifyre\\ProxiFyre.exe inbound, or press Install "
                   "driver again after uninstalling.")
                    .arg(error));
        }
        return;
    }
    if (stage == 3) {
        // Driver out; remove our firewall rules too.
        rebootPending = code == 3010;
        if (!launchInstallerStage(5, &error)) {
            refreshDriverStatus();
            QMessageBox::warning(
                this, tr("Split connection"),
                tr("Driver uninstalled, but its firewall rules could "
                   "not be removed (%1). You can delete the "
                   "\"Nekoray Split Connection (ProxiFyre TCP/UDP)\" "
                   "rules in Windows Firewall settings.")
                    .arg(error));
        }
        return;
    }
    // Stages 4/5: firewall batch finished. Failure here is a
    // warning, not fatal — the driver install/uninstall itself
    // already succeeded.
    refreshDriverStatus();
    if (!ok) {
        QMessageBox::warning(
            this, tr("Split connection"),
            stage == 4
                ? tr("Driver installed, but adding the %1 inbound "
                     "firewall rule failed (netsh exit code %2). Split "
                     "connection may still work; if Windows Firewall "
                     "blocks the engine, allow proxifyre\\ProxiFyre.exe "
                     "inbound TCP and UDP.")
                      .arg(code == 1 ? QStringLiteral("TCP")
                                     : QStringLiteral("UDP"))
                      .arg(code)
                : tr("Driver uninstalled, but removing its firewall "
                     "rules failed (netsh exit code %1). You can delete "
                     "the \"Nekoray Split Connection (ProxiFyre "
                     "TCP/UDP)\" rules in Windows Firewall settings.")
                      .arg(code));
        return;
    }
    QMessageBox::information(
        this, tr("Split connection"),
        stage == 5 ? tr("Windows Packet Filter driver and its firewall "
                        "rules were removed.")
                   : rebootPending
                         ? tr("Driver installed. Windows asked for a restart "
                              "to finish; restart, then Start Split connection.")
                         : tr("Driver installed. You can Start Split connection now."));
}

// mod17: engine payload download (kind 3). Reuse the verified
// cache when present; the ZIP is not an installer and is never
// run — payload files are hash-verified after extraction.
void DialogAppMode::onDownloadEngineClicked() {
    using namespace NekoRay::appmode::win;
    if (downloadReply != nullptr) {
        downloadReply->setProperty("nekorayCancelled", true);
        downloadReply->abort();
        return;
    }
    if (driverBusy()) return;
    const QString appDir = QApplication::applicationDirPath();
    if (NekoRay::appmode::VerifyProxiFyreFiles(appDir).isEmpty()) {
        refreshDriverStatus();
        return;
    }
    const QString cachePath = EngineZipPath(appDir);
    if (QFile::exists(cachePath)) {
        if (QFileInfo(cachePath).size() == NekoRay::appmode::ProxiFyreZipSizeBytes() &&
            Sha256OfFile(cachePath) == NekoRay::appmode::ProxiFyreZipSha256()) {
            QString error;
            if (InstallProxiFyrePayloadFromZip(cachePath, appDir, &error)) {
                refreshDriverStatus();
                QMessageBox::information(
                    this, tr("Split connection"),
                    tr("ProxiFyre engine installed into the proxifyre "
                       "folder (official v2.12.0, hash-verified)."));
            } else {
                refreshDriverStatus();
                QMessageBox::warning(this, tr("Split connection"), error);
            }
            return;
        }
        QFile::remove(cachePath);
    }
    startInstallerDownload(3);
}

void DialogAppMode::onInstallDriverClicked() {
    using namespace NekoRay::appmode::win;
    if (downloadReply != nullptr) {
        // The button doubles as Cancel while downloading.
        downloadReply->setProperty("nekorayCancelled", true);
        downloadReply->abort();
        return;
    }
    if (installStage != 0) return;
    if (!NekoRay::appmode::IsNetFramework472OrLater(NetFrameworkRelease())) {
        QMessageBox::warning(
            this, tr("Split connection"),
            tr(".NET Framework 4.7.2 or newer is required by ProxiFyre and "
               "was not found.\n\nInstall it from Microsoft (search "
               "\"Download .NET Framework 4.8\"), then press Install driver "
               "again. Windows 10 1803+ and Windows 11 already include it, "
               "so this usually means a stripped-down Windows install."));
        return;
    }
    QString error;
    if (!ensureDriverMsiThen(2, &error)) {
        QMessageBox::warning(this, tr("Split connection"), error);
    }
}

void DialogAppMode::onUninstallDriverClicked() {
    if (driverBusy()) return;
    auto answer = QMessageBox::question(
        this, tr("Split connection"),
        tr("Uninstall the Windows Packet Filter driver?\n\nSplit connection "
           "will stop working until it is installed again. Other programs "
           "that use this driver (for example your own ProxiFyre or "
           "WireSock) will also stop working. The inbound firewall rules "
           "for the engine are removed too."));
    if (answer != QMessageBox::Yes) return;
    if (mw->appModeState != MainWindow::AppModeState::Stopped) {
        QMessageBox::warning(this, tr("Split connection"),
                             tr("Stop Split connection first, then uninstall "
                                "the driver."));
        return;
    }
    QString error;
    if (!ensureDriverMsiThen(3, &error)) {
        QMessageBox::warning(this, tr("Split connection"), error);
    }
}

// The driver MSI is not bundled (no redistribution rights on the
// free driver tier): reuse the verified cache under
// config/proxifyre-driver/ when present, otherwise download the
// official signed installer once, like ProxiFyre's online setup.
bool DialogAppMode::ensureDriverMsiThen(int action, QString *errorOut) {
    using namespace NekoRay::appmode::win;
    const QString cachePath = DriverMsiPath(QApplication::applicationDirPath());
    if (QFile::exists(cachePath)) {
        if (Sha256OfFile(cachePath) == NekoRay::appmode::DriverMsiSha256()) {
            proceedDriverAction(action);
            return true;
        }
        QFile::remove(cachePath); // stale/corrupt cache: re-download
    }
    Q_UNUSED(errorOut);
    pendingDriverAction = action;
    // Async from here: startInstallerDownload reports its own
    // immediate failures, onInstallerDownloadFinished the rest.
    startInstallerDownload(2);
    return true;
}

void DialogAppMode::proceedDriverAction(int action) {
    using namespace NekoRay::appmode::win;
    rebootPending = false;
    vcOnlyInstall = action != 3 &&
                    QueryDriverStatus().kind == DriverStatus::Kind::Compatible;
    if (action != 3 && !IsVcRuntimeInstalled()) {
        // VC runtime first (downloaded from Microsoft if the
        // verified cache is absent), then pollInstaller continues
        // with the driver MSI stage.
        ensureVcRedistThenInstall();
        return;
    }
    QString error;
    if (!launchInstallerStage(action == 3 ? 3 : 2, &error)) {
        refreshDriverStatus();
        QMessageBox::warning(this, tr("Split connection"), error);
    }
}

// The VC++ redistributable is not bundled either (mod16): reuse
// the verified cache under config/proxifyre-driver/ when present,
// otherwise download the official Microsoft installer once.
void DialogAppMode::ensureVcRedistThenInstall() {
    using namespace NekoRay::appmode::win;
    const QString cachePath = VcRedistPath(QApplication::applicationDirPath());
    if (QFile::exists(cachePath)) {
        if (QFileInfo(cachePath).size() == NekoRay::appmode::VcRedistSizeBytes() &&
            Sha256OfFile(cachePath) == NekoRay::appmode::VcRedistSha256()) {
            QString error;
            if (!launchInstallerStage(1, &error)) {
                refreshDriverStatus();
                QMessageBox::warning(this, tr("Split connection"), error);
            }
            return;
        }
        QFile::remove(cachePath); // stale/corrupt cache: re-download
    }
    startInstallerDownload(1);
}

// Download one installer (kind 1 = VC++ redistributable from
// Microsoft, kind 2 = Windows Packet Filter driver MSI from
// GitHub) to a .part file in the cache dir. Verification and the
// follow-up action happen in onInstallerDownloadFinished.
void DialogAppMode::startInstallerDownload(int kind) {
    using namespace NekoRay::appmode::win;
    downloadKind = kind;
    const QString cacheDir = DriverMsiCacheDir(QApplication::applicationDirPath());
    const QString cachePath = kind == 1
                                  ? VcRedistPath(QApplication::applicationDirPath())
                                  : kind == 3
                                        ? EngineZipPath(QApplication::applicationDirPath())
                                        : DriverMsiPath(QApplication::applicationDirPath());
    const QString url = kind == 1 ? NekoRay::appmode::VcRedistDownloadUrl()
                        : kind == 3 ? NekoRay::appmode::ProxiFyreZipDownloadUrl()
                                    : NekoRay::appmode::DriverMsiDownloadUrl();
    const QString what = kind == 1
                             ? tr("Microsoft Visual C++ runtime installer")
                             : kind == 3
                                   ? tr("official ProxiFyre engine ZIP")
                                   : tr("official signed Windows Packet Filter "
                                        "driver installer");
    const QString from = kind == 1 ? tr("Microsoft") : tr("GitHub");
    if (!QDir().mkpath(cacheDir)) {
        pendingDriverAction = 0;
        downloadKind = 0;
        QMessageBox::warning(
            this, tr("Split connection"),
            tr("Cannot create the installer cache folder: %1")
                .arg(QDir::toNativeSeparators(cacheDir)));
        return;
    }
    const QString partPath = cachePath + QStringLiteral(".part");
    QFile::remove(partPath);
    downloadPartFile = new QFile(partPath, this);
    if (!downloadPartFile->open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        delete downloadPartFile;
        downloadPartFile = nullptr;
        pendingDriverAction = 0;
        downloadKind = 0;
        QMessageBox::warning(
            this, tr("Split connection"),
            tr("Cannot write the installer download to: %1")
                .arg(QDir::toNativeSeparators(partPath)));
        return;
    }
    if (downloadNam == nullptr) downloadNam = new QNetworkAccessManager(this);
    QNetworkRequest request{QUrl(url)};
#if QT_VERSION >= QT_VERSION_CHECK(5, 9, 0)
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
                         QNetworkRequest::NoLessSafeRedirectPolicy);
#else
    request.setAttribute(QNetworkRequest::FollowRedirectsAttribute, true);
#endif
    request.setHeader(QNetworkRequest::UserAgentHeader,
                      QStringLiteral("Nekoray Split connection driver setup"));
    downloadReply = downloadNam->get(request);
    auto *reply = downloadReply;
    connect(reply, &QNetworkReply::readyRead, this, [this, reply] {
        if (downloadPartFile != nullptr) downloadPartFile->write(reply->readAll());
    });
    connect(reply, &QNetworkReply::downloadProgress, this,
            [this, kind, what, from](qint64 received, qint64 total) {
                const qint64 expected = total > 0
                                            ? total
                                            : (kind == 1
                                                   ? NekoRay::appmode::VcRedistSizeBytes()
                                               : kind == 3
                                                   ? NekoRay::appmode::ProxiFyreZipSizeBytes()
                                                   : NekoRay::appmode::DriverMsiSizeBytes());
                const int percent = expected > 0
                                        ? int(received * 100 / expected)
                                        : 0;
                driverLabel->setText(
                    tr("Downloading the %1 from %2… %3 KB of "
                       "~%4 KB (%5%)")
                        .arg(what, from)
                        .arg(received / 1024)
                        .arg(expected / 1024)
                        .arg(percent));
            });
    connect(reply, &QNetworkReply::finished, this,
            &DialogAppMode::onInstallerDownloadFinished);
    if (downloadTimeout == nullptr) {
        downloadTimeout = new QTimer(this);
        downloadTimeout->setSingleShot(true);
        connect(downloadTimeout, &QTimer::timeout, this, [this] {
            if (downloadReply != nullptr) {
                downloadReply->setProperty("nekorayTimedOut", true);
                downloadReply->abort();
            }
        });
    }
    // 0.8 MB driver / ~25 MB VC runtime; generous for slow links.
    downloadTimeout->start(kind == 1 ? 600000 : 120000);
    driverLabel->setText(tr("Downloading the %1 from %2…").arg(what, from));
    if (kind == 3) {
        downloadEngineBtn->setText(tr("Cancel download"));
        downloadEngineBtn->setEnabled(true);
        installDriverBtn->setEnabled(false);
    } else {
        installDriverBtn->setText(tr("Cancel download"));
        installDriverBtn->setEnabled(true);
        downloadEngineBtn->setEnabled(false);
    }
    uninstallDriverBtn->setEnabled(false);
}

void DialogAppMode::onInstallerDownloadFinished() {
    using namespace NekoRay::appmode::win;
    if (downloadTimeout != nullptr) downloadTimeout->stop();
    auto *reply = downloadReply;
    downloadReply = nullptr;
    const int action = pendingDriverAction;
    pendingDriverAction = 0;
    const int kind = downloadKind;
    downloadKind = 0;
    const QString what = kind == 1
                             ? tr("Microsoft Visual C++ runtime installer")
                             : kind == 3 ? tr("official ProxiFyre engine ZIP")
                                         : tr("official driver installer");
    const bool cancelled = reply->property("nekorayCancelled").toBool();
    const bool timedOut = reply->property("nekorayTimedOut").toBool();
    const auto netError = reply->error();
    const QString netErrorText = reply->errorString();
    if (downloadPartFile != nullptr) {
        if (netError == QNetworkReply::NoError)
            downloadPartFile->write(reply->readAll());
        downloadPartFile->close();
    }
    reply->deleteLater();
    const QString cachePath = kind == 1
                                  ? VcRedistPath(QApplication::applicationDirPath())
                                  : kind == 3
                                        ? EngineZipPath(QApplication::applicationDirPath())
                                        : DriverMsiPath(QApplication::applicationDirPath());
    const QString partPath = cachePath + QStringLiteral(".part");
    auto discardPart = [this, partPath] {
        if (downloadPartFile != nullptr) {
            downloadPartFile->deleteLater();
            downloadPartFile = nullptr;
        }
        QFile::remove(partPath);
    };
    if (cancelled) {
        discardPart();
        refreshDriverStatus();
        driverLabel->setText(kind == 3
                                 ? tr("Engine download cancelled. "
                                      "Press Download engine to try again.")
                                 : tr("Installer download cancelled. "
                                      "Press Install driver to try again."));
        return;
    }
    if (netError != QNetworkReply::NoError) {
        discardPart();
        refreshDriverStatus();
        QMessageBox::warning(
            this, tr("Split connection"),
            timedOut ? tr("Downloading the %1 timed out. "
                          "Check your internet connection and press "
                          "Install driver again.")
                           .arg(what)
                     : tr("Could not download the %1 (%2).\n\nCheck your "
                          "internet connection — if it is only "
                          "reachable through your main connection, "
                          "connect it first — then press Install "
                          "driver again. Nothing was installed.")
                           .arg(what, netErrorText));
        return;
    }
    // Verify before the file becomes the cache: pinned size +
    // SHA-256, then the Authenticode signature. Any mismatch
    // deletes the download; no installer ever sees it.
    const qint64 expectedSize = kind == 1
                                    ? NekoRay::appmode::VcRedistSizeBytes()
                                : kind == 3
                                    ? NekoRay::appmode::ProxiFyreZipSizeBytes()
                                    : NekoRay::appmode::DriverMsiSizeBytes();
    const QString expectedHash = kind == 1
                                     ? NekoRay::appmode::VcRedistSha256()
                                 : kind == 3
                                     ? NekoRay::appmode::ProxiFyreZipSha256()
                                     : NekoRay::appmode::DriverMsiSha256();
    const qint64 size = QFileInfo(partPath).size();
    if (size != expectedSize || Sha256OfFile(partPath) != expectedHash) {
        discardPart();
        refreshDriverStatus();
        QMessageBox::warning(
            this, tr("Split connection"),
            tr("The downloaded %1 failed SHA-256 "
               "verification and was deleted; nothing was run. Press "
               "Install driver to download it again.")
                .arg(what));
        return;
    }
    QString sigError;
    // Engine ZIP is unsigned upstream; pinned SHA-256 above is
    // the gate (installers additionally get Authenticode).
    if (kind != 3 && !VerifyAuthenticodeSignature(partPath, &sigError)) {
        discardPart();
        refreshDriverStatus();
        QMessageBox::warning(
            this, tr("Split connection"),
            tr("The downloaded %1 failed signature "
               "verification (%2) and was deleted; nothing was run.")
                .arg(what, sigError));
        return;
    }
    if (downloadPartFile != nullptr) {
        downloadPartFile->deleteLater();
        downloadPartFile = nullptr;
    }
    QFile::remove(cachePath);
    if (!QFile::rename(partPath, cachePath)) {
        QFile::remove(partPath);
        refreshDriverStatus();
        QMessageBox::warning(
            this, tr("Split connection"),
            tr("Downloaded and verified the %1, but "
               "could not save it to the cache: %2")
                .arg(what, QDir::toNativeSeparators(cachePath)));
        return;
    }
    if (kind == 3) {
        QString error;
        const QString appDir = QApplication::applicationDirPath();
        if (InstallProxiFyrePayloadFromZip(cachePath, appDir, &error)) {
            refreshDriverStatus();
            QMessageBox::information(
                this, tr("Split connection"),
                tr("ProxiFyre engine downloaded and installed into the "
                   "proxifyre folder (official v2.12.0, hash-verified). "
                   "You can Start Split connection now."));
        } else {
            refreshDriverStatus();
            QMessageBox::warning(this, tr("Split connection"), error);
        }
    } else if (kind == 1) {
        // VC runtime installer ready; run it, pollInstaller then
        // continues with the driver MSI stage.
        QString error;
        if (!launchInstallerStage(1, &error)) {
            refreshDriverStatus();
            QMessageBox::warning(this, tr("Split connection"), error);
        }
    } else if (action == 2 || action == 3) {
        proceedDriverAction(action);
    }
}
