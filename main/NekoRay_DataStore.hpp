// DO NOT INCLUDE THIS

namespace NekoRay {

    class Routing : public JsonStore {
    public:
        QString direct_ip;
        QString direct_domain;
        QString proxy_ip;
        QString proxy_domain;
        QString block_ip;
        QString block_domain;
        QString def_outbound = "proxy";
        QString custom = "{\"rules\": []}";

        explicit Routing(int preset = 0);

        [[nodiscard]] QString DisplayRouting() const;

        static QStringList List();

        static void SetToActive(const QString &name);
    };

    class ExtraCore : public JsonStore {
    public:
        QString core_map;

        explicit ExtraCore();

        [[nodiscard]] QString Get(const QString &id) const;

        void Set(const QString &id, const QString &path);

        void Delete(const QString &id);
    };

    class InboundAuthorization : public JsonStore {
    public:
        QString username;
        QString password;

        InboundAuthorization();

        [[nodiscard]] bool NeedAuth() const;
    };

    class DataStore : public JsonStore {
    public:
        // Running

        QString core_token;
        int core_port = 19810;
        int started_id = -1919;
        bool core_running = false;
        bool core_prepare_exit = false;
        bool spmode_vpn = false;
        bool spmode_system_proxy = false;
        bool need_keep_vpn_off = false;
        QStringList ignoreConnTag = {};
        // Split conflict-avoidance (runtime only, never persisted:
        // deliberately not registered in DataStore's config items).
        // While a Split connection is Running, traffic from the
        // enabled split entries that still reaches the main
        // connection (System Proxy / VPN TUN) is chained to the
        // private Split instance's SOCKS inbound at
        // 127.0.0.1:split_socks_port (highest precedence; see
        // main/SplitExclusion.hpp). Set when Split reaches Running
        // (private instance already up), cleared before the engine
        // stops (ui/app_mode.cpp).
        bool split_exclusion_active = false;
        QString split_exclusion_entries = "";
        int split_exclusion_count = 0;
        int split_socks_port = 0;
        // mod22 no-refresh Split (runtime only, never persisted):
        // captured once at MainWindow startup from the persisted
        // appmode_no_main_refresh (changing that setting requires
        // a restart). When true, the chain above is permanent:
        // split_socks_port is a fixed port allocated at startup,
        // split_exclusion_active stays true, ConfigBuilder emits
        // chain rules on every main/sidecar build from the
        // CURRENT enabled appmode_apps entries, and a private
        // instance always exists on that port (direct config
        // while Split is off, selected-profile config while on),
        // so Split start/stop never reloads the main core or the
        // VPN sidecar. See main/SplitStats.hpp.
        bool split_no_refresh_effective = false;

        Routing *routing = new Routing;
        int imported_count = 0;
        bool refreshing_group_list = false;
        bool refreshing_group = false;
        int resolve_count = 0;

        // Flags
        QStringList argv = {};
        bool flag_use_appdata = false;
        bool flag_many = false;
        bool flag_tray = false;
        bool flag_debug = false;
        bool flag_linux_run_core_as_admin = false;

        // Saved

        // Misc
        QString log_level = "warning";
        QString test_url = "http://cp.cloudflare.com/";
        int test_concurrent = 5;
        int traffic_loop_interval = 500;
        bool connection_statistics = false;
        int current_group = 0; // group id
        int mux_cool = -8;
        QString theme = "3"; // mod4 default: blacksoft
        QString v2ray_asset_dir = "";
        int language = 0;
        QString mw_size = "";
        bool check_include_pre = false;
        QString system_proxy_format = "";
        QStringList log_ignore = {};
        bool start_minimal = false;
        int max_log_line = 200;
        QString splitter_state = "";

        // Subscription
        QString user_agent = ""; // set at main.cpp
        bool sub_use_proxy = false;
        bool sub_clear = false;
        bool sub_insecure = true; // mod4 default

        // Security
        bool skip_cert = true; // mod4 default
        int enable_js_hook = 0;
        QString utlsFingerprint = "";

        // Remember
        QStringList remember_spmode = {};
        int remember_id = -1919;
        bool remember_enable = true; // mod4 default

        // Socks & HTTP Inbound
        QString inbound_address = "127.0.0.1";
        int inbound_socks_port = 2080; // or Mixed
        int inbound_http_port = 2081; // mod4 default: HTTP inbound enabled
        InboundAuthorization *inbound_auth = new InboundAuthorization;
        QString custom_inbound = "{\"inbounds\": []}";

        // DNS
        QString remote_dns = "8.8.8.8"; // mod4 default
        QString remote_dns_strategy = "";
        QString direct_dns = "localhost";
        QString direct_dns_strategy = "";
        bool dns_routing = true;

        // Routing
        bool fake_dns = true; // mod4 default
        QString domain_strategy = "AsIs";
        QString outbound_domain_strategy = "AsIs";
        int sniffing_mode = SniffingMode::FOR_DESTINATION; // mod4 default (Proxifier)
        bool proxifier_compat = true; // mod4: force sniffing+destination override on all inbounds
        // mod5: app/process routing (one exe name or full path per line)
        QString app_proxy_process = "";
        QString app_direct_process = "";
        QString app_block_process = "";
        // mod5: Microsoft Store & services through proxy (sub-option of
        // System Proxy, checked by default; applied state tracked so
        // WinHTTP/loopback changes can be restored exactly)
        // mod10: App Mode (per-app full tunnel; mod16 engine
        // is ProxiFyre, replacing the WinDivert appcore).
        // Selected profile is an existing profile id (no separate
        // config storage); name kept for rematch after subscription
        // full-replace. Apps stored like routing app lists
        // (#disabled: lines for disabled entries).
        int appmode_profile_id = -1919;
        QString appmode_profile_name = "";
        QString appmode_apps = "";
        QString appmode_domain_rules = ""; // mod43
        QString appmode_domain_groups = ""; // mod44: named global domain groups
        QString appmode_row_meta = ""; // mod50: domains on/off, order, custom name
        bool appmode_catchall_enabled = false; // mod51 Everything else (off = pre-mod51)
        QString appmode_catchall_mode = "full"; // mod51 full|tcp|udp|direct
        // mod16 ProxiFyre options (all default on).
        bool appmode_include_children = true;
        bool appmode_dns_proxy = true; // legacy, ignored since mod31
        // mod62: "DNS through Split config (ProxiFyre DNS
        // Proxy)" checkbox. NEW key (not the legacy one
        // above, which some configs migrated off), so the
        // default is truly ON for everyone.
        bool appmode_dns_through_split = true;
        bool appmode_bypass_lan = true;
        // mod22: no-refresh Split option (default off = mod18-21
        // behavior exactly: main/sidecar reload on Split
        // start/stop). Captured into split_no_refresh_effective
        // at startup only; toggling it requires a restart.
        bool appmode_no_main_refresh = false;
        // mod55: adapter DNS pointed at the local Split DNS
        // listener while Split runs with routed entries.
        // Snapshot (JSON, exact static lists / DHCP mode per
        // adapter) persisted BEFORE the change so a crash
        // can restore it on next start; see
        // main/SplitAdapterDns.hpp. No secrets in it.
        bool split_adapter_dns_applied = false;
        QString split_adapter_dns_snapshot = "";
        bool ms_services_proxy = true;
        bool ms_applied = false;
        QString ms_prev_winhttp_proxy = "";
        QString ms_prev_winhttp_bypass = "";
        QStringList ms_loopback_added = {};
        // mod31: Games compatibility (Riot/Valorant) sub-option of
        // System Proxy, checked by default. Riot bypass entries are
        // merged into WinINET ProxyOverride + WinHTTP bypass list;
        // exact previous values snapshotted here so uncheck / proxy
        // off / exit / crash recovery restore them verbatim (see
        // main/GamesCompat.hpp). games_winhttp_via_ms: the entries
        // reached WinHTTP through the Microsoft apply script, so
        // games_prev_winhttp_bypass is that list without our entries.
        bool games_compat_proxy = true;
        bool games_applied = false;
        QString games_prev_wininet_override = "";
        bool games_prev_wininet_existed = false;
        bool games_winhttp_applied = false;
        bool games_winhttp_via_ms = false;
        QString games_prev_winhttp_proxy = "";
        QString games_prev_winhttp_bypass = "";
        // mod36: VPN TUN adapter (nekoray-tun) DNS set to
        // 8.8.8.8/8.8.4.4 while VPN is on; previous servers
        // snapshotted here (semicolon list, empty = automatic)
        // so stop/exit/crash recovery restore them exactly
        // (see main/VpnTunDns.hpp).
        bool vpn_tun_dns_applied = false;
        QString vpn_tun_dns_prev = "";
        QString custom_route_global = "{\"rules\": []}";
        QString active_routing = "Default";

        // VPN
        bool vpn_internal_tun = true;
        int vpn_implementation = 1; // mod4 default: System
        int vpn_mtu = 1500; // mod4 default
        bool vpn_ipv6 = false;
        bool vpn_hide_console = false;
        bool vpn_strict_route = false;
        bool vpn_rule_white = false;
        QString vpn_rule_process = "";
        QString vpn_rule_cidr = "";

        // Hotkey
        QString hotkey_mainwindow = "";
        QString hotkey_group = "";
        QString hotkey_route = "";
        QString hotkey_system_proxy_menu = "";

        // Core
        int core_box_clash_api = -9090;
        QString core_box_clash_api_secret = "";
        QString core_box_underlying_dns = "";
        bool core_ray_direct_dns = false;
        bool core_ray_windows_disable_auto_interface = false;

        // Other Core
        ExtraCore *extraCore = new ExtraCore;

        // Methods

        DataStore();

        void UpdateStartedId(int id);
    };

    extern DataStore *dataStore;

} // namespace NekoRay
