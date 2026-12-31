/* Every implemented command: its catalogue path below "tailscale" and its handler. Adding a
 * command means writing its handler and adding its row here. Any other
 * catalogue command with an Exec fails as not implemented. */
#ifndef SUBSCALE_CLI_COMMANDS_H
#define SUBSCALE_CLI_COMMANDS_H
#include "cli/cli_frame.h"
#include "cli/cli_kube.h"
#include "cli/cli_systray.h"

#define CLI_COMMANDS(X) \
    X("", cli_root) \
    X("up", cli_up) \
    X("login", cli_login) \
    X("switch", cli_switch) \
    X("switch remove", cli_switch_remove) \
    X("set", cli_set) \
    X("get", cli_get) \
    X("appc-routes", cli_appc_routes) \
    X("down", cli_down) \
    X("logout", cli_logout) \
    X("ip", cli_ip) \
    X("status", cli_status) \
    X("ping", cli_ping) \
    X("netcheck", cli_netcheck) \
    CLI_COMMANDS_ROUTECHECK(X) \
    CLI_COMMANDS_ACME(X) \
    CLI_COMMANDS_METRICS(X) \
    CLI_COMMANDS_DIAGNOSTICS(X) \
    X("nc", cli_nc) \
    X("ssh", cli_ssh) \
    CLI_COMMANDS_DRIVE(X) \
    X("service", cli_usage) \
    X("service list", cli_service) \
    CLI_COMMANDS_SERVE(X) \
    CLI_COMMANDS_WEBCLIENT(X) \
    X("version", cli_version) \
    X("licenses", cli_licenses) \
    X("exit-node list", cli_exit_node) \
    X("exit-node suggest", cli_exit_suggest) \
    X("whois", cli_whois) \
    X("whoami", cli_whoami) \
    X("wait", cli_wait) \
    X("dns status", cli_dns_status) \
    X("dns query", cli_dns_query) \
    X("systray", cli_systray) \
    CLI_COMMANDS_DESKTOP(X) \
    CLI_COMMANDS_KUBE(X) \
    CLI_COMMANDS_APPLIANCE(X) \
    CLI_COMMANDS_UPDATE(X) \
    X("debug", cli_debug) \
    CLI_COMMANDS_DEBUG(X) \
    X("id-token", cli_id_token) \
    CLI_COMMANDS_POLICY(X) \
    X("debug reload-config", cli_reload_config) \
    X("debug set-expire", cli_set_expire) \
    CLI_COMMANDS_TAILDROP(X) \
    CLI_COMMANDS_TAILNETLOCK(X) \
    CLI_COMMANDS_COMPLETION(X)

#ifndef UTS_OMIT_KUBE
#define CLI_COMMANDS_KUBE(X) X("configure kubeconfig", cli_kubeconfig)
#else
#define CLI_COMMANDS_KUBE(X)
#endif
#ifndef UTS_OMIT_SYSTRAY
#define CLI_COMMANDS_DESKTOP(X) X("configure systray", cli_configure_systray)
#else
#define CLI_COMMANDS_DESKTOP(X)
#endif
#ifndef UTS_OMIT_FLASHAPPLIANCE
#define CLI_COMMANDS_APPLIANCE(X) \
    X("configure flash-appliance", cli_flash_appliance) \
    X("configure pve-appliance", cli_pve_appliance)
#else
#define CLI_COMMANDS_APPLIANCE(X)
#endif
#ifndef UTS_OMIT_ROUTECHECK
#define CLI_COMMANDS_ROUTECHECK(X) X("routecheck", cli_routecheck)
#else
#define CLI_COMMANDS_ROUTECHECK(X)
#endif
#ifndef UTS_OMIT_DRIVE
#define CLI_COMMANDS_DRIVE(X) \
    X("drive share", cli_drive_share) \
    X("drive rename", cli_drive_rename) \
    X("drive unshare", cli_drive_unshare) \
    X("drive list", cli_drive_list)
#else
#define CLI_COMMANDS_DRIVE(X)
#endif
#ifndef UTS_OMIT_CLIENTUPDATE
#define CLI_COMMANDS_UPDATE(X) X("update", cli_update)
#else
#define CLI_COMMANDS_UPDATE(X)
#endif

#define CLI_COMMANDS_METRICS(X) \
    X("metrics", cli_metrics) \
    X("metrics print", cli_metrics_print) \
    X("metrics write", cli_metrics_write)
#ifndef UTS_OMIT_WEBCLIENT
#define CLI_COMMANDS_WEBCLIENT(X) X("web", cli_web)
#else
#define CLI_COMMANDS_WEBCLIENT(X)
#endif
#ifndef UTS_OMIT_SERVE
#define CLI_COMMANDS_SERVE(X) \
    X("serve", cli_serve) \
    X("serve status", cli_serve_status) \
    X("serve reset", cli_serve_reset) \
    X("serve drain", cli_serve_drain) \
    X("serve clear", cli_serve_clear) \
    X("serve advertise", cli_serve_advertise) \
    X("serve get-config", cli_serve_get_config) \
    X("serve set-config", cli_serve_set_config) \
    X("funnel", cli_funnel) \
    X("funnel status", cli_serve_status) \
    X("funnel reset", cli_serve_reset)
#else
#define CLI_COMMANDS_SERVE(X)
#endif
#ifndef UTS_OMIT_ACME
#define CLI_COMMANDS_ACME(X) X("cert", cli_cert)
#else
#define CLI_COMMANDS_ACME(X)
#endif
#ifndef UTS_OMIT_SYSPOLICY
#define CLI_COMMANDS_POLICY(X) \
    X("syspolicy", cli_usage) \
    X("syspolicy list", cli_syspolicy_list) \
    X("syspolicy reload", cli_syspolicy_reload)
#else
#define CLI_COMMANDS_POLICY(X)
#endif
#ifndef UTS_OMIT_DEBUG
#define CLI_COMMANDS_DIAGNOSTICS(X) X("bugreport", cli_bugreport)
#else
#define CLI_COMMANDS_DIAGNOSTICS(X)
#endif

/* The debug subcommands stay when the debug feature is omitted; only the daemon's debug
 * routes go. The guarded rows below belong to features whose commands the generated
 * catalogue drops, and the guards keep those handlers out of the link. */
#define CLI_COMMANDS_DEBUG(X) \
    X("debug metrics", cli_debug_metrics) \
    X("debug derp", cli_debug_derp) \
    X("debug peer-endpoint-changes", cli_debug_peer_changes) \
    X("debug dial-types", cli_debug_dial_types) \
    X("debug watch-ipn", cli_debug_watch) \
    X("debug daemon-logs", cli_debug_daemon_logs) \
    X("debug derp-map", cli_debug_derp_map) \
    X("debug prefs", cli_debug_prefs) \
    X("debug control-knobs", cli_debug_knobs) \
    X("debug peer-relay-servers", cli_debug_relay_servers) \
    X("debug netmap", cli_debug_netmap) \
    X("debug statedir", cli_debug_statedir) \
    X("debug restun", cli_debug_restun) \
    X("debug rebind", cli_debug_rebind) \
    X("debug rotate-disco-key", cli_debug_rotate_disco_key) \
    X("debug derp-set-on-demand", cli_debug_derp_set) \
    X("debug derp-unset-on-demand", cli_debug_derp_unset) \
    X("debug break-tcp-conns", cli_debug_break_tcp) \
    X("debug break-derp-conns", cli_debug_break_derp) \
    X("debug pick-new-derp", cli_debug_pick_derp) \
    X("debug force-prefer-derp", cli_debug_prefer_derp) \
    X("debug force-netmap-update", cli_debug_force_netmap) \
    X("debug localapi", cli_debug_localapi) \
    X("debug component-logs", cli_debug_component_logs) \
    X("debug dev-store-set", cli_debug_store) \
    X("debug env", cli_debug_env) \
    X("debug stat", cli_debug_stat) \
    X("debug local-creds", cli_debug_creds) \
    X("debug via", cli_debug_via) \
    X("debug resolve", cli_debug_resolve) \
    X("debug hostinfo", cli_debug_hostinfo) \
    X("debug daemon-goroutines", cli_debug_goroutines) \
    X("debug daemon-bus-events", cli_debug_bus_events) \
    X("debug daemon-bus-graph", cli_debug_bus_graph) \
    X("debug daemon-bus-queues", cli_debug_bus_queues) \
    X("debug go-buildinfo", cli_debug_go_buildinfo) \
    X("debug test-risk", cli_debug_test_risk) \
    X("debug ts2021", cli_debug_ts2021) \
    CLI_COMMANDS_DEBUG_PORTMAP(X) \
    CLI_COMMANDS_DEBUG_CACHE(X) \
    CLI_COMMANDS_DEBUG_RELAY(X) \
    CLI_COMMANDS_CAPTURE(X)
#ifndef UTS_OMIT_CAPTURE
#define CLI_COMMANDS_CAPTURE(X) X("debug capture", cli_capture)
#else
#define CLI_COMMANDS_CAPTURE(X)
#endif
#ifndef UTS_OMIT_DEBUGPORTMAPPER
#define CLI_COMMANDS_DEBUG_PORTMAP(X) X("debug portmap", cli_debug_portmap)
#else
#define CLI_COMMANDS_DEBUG_PORTMAP(X)
#endif
#ifndef UTS_OMIT_RELAYSERVER
#define CLI_COMMANDS_DEBUG_RELAY(X) X("debug peer-relay-sessions", cli_debug_peer_relay_sessions)
#else
#define CLI_COMMANDS_DEBUG_RELAY(X)
#endif
#ifndef UTS_OMIT_CACHENETMAP
#define CLI_COMMANDS_DEBUG_CACHE(X) X("debug clear-netmap-cache", cli_debug_clear_cache)
#else
#define CLI_COMMANDS_DEBUG_CACHE(X)
#endif
#ifndef UTS_OMIT_TAILNETLOCK
#define CLI_COMMANDS_TAILNETLOCK(X) \
    X("lock", cli_lock) \
    X("lock status", cli_lock_status) \
    X("lock log", cli_lock_log) \
    X("lock init", cli_lock_init) \
    X("lock sign", cli_lock_sign) \
    X("lock add", cli_lock_add) \
    X("lock remove", cli_lock_remove) \
    X("lock local-disable", cli_lock_local_disable) \
    X("lock disable", cli_lock_disable) \
    X("lock disablement-kdf", cli_lock_disablement_kdf) \
    X("lock revoke-keys", cli_lock_revoke_keys)
#else
#define CLI_COMMANDS_TAILNETLOCK(X)
#endif
#ifndef UTS_OMIT_TAILDROP
#define CLI_COMMANDS_TAILDROP(X) \
    X("file", cli_usage) \
    X("file cp", cli_file_cp) \
    X("file get", cli_file_get)
#else
#define CLI_COMMANDS_TAILDROP(X)
#endif
#if defined UTS_OMIT_COMPLETION
#define CLI_COMMANDS_COMPLETION(X)
#else
#define CLI_COMMANDS_COMPLETION(X) \
    X("completion", cli_usage) \
    X("completion __complete", cli_completion) \
    CLI_COMMANDS_COMPLETION_SCRIPTS(X)
#endif
#ifndef UTS_OMIT_COMPLETION_SCRIPTS
#define CLI_COMMANDS_COMPLETION_SCRIPTS(X) \
    X("completion bash", cli_completion_bash) \
    X("completion zsh", cli_completion_zsh) \
    X("completion fish", cli_completion_fish) \
    X("completion powershell", cli_completion_powershell)
#else
#define CLI_COMMANDS_COMPLETION_SCRIPTS(X)
#endif

#define CLI_DECLARE(path, handler) cli_handler handler;
CLI_COMMANDS(CLI_DECLARE)
#undef CLI_DECLARE
#endif
