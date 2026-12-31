/* The handlers, header hooks and body-streaming tests that localapi_routes names. Every file
 * that defines one includes this header, so the compiler checks each definition against the
 * type the route table calls it through. */
#ifndef SUBSCALE_LOCALAPI_HANDLERS_H
#define SUBSCALE_LOCALAPI_HANDLERS_H
#include "localapi/localapi_internal.h"

/* The backend: login, prefs, profiles and lifecycle. */
localapi_handler localapi_serve_start, localapi_serve_login_interactive, localapi_serve_logout,
    localapi_serve_prefs, localapi_serve_check_prefs, localapi_serve_profiles,
    localapi_serve_reset_auth, localapi_serve_shutdown, localapi_serve_reload_config,
    localapi_serve_disconnect_control, localapi_serve_set_udp_gro, localapi_serve_push_message,
    localapi_serve_push_device_token, localapi_serve_pprof, localapi_serve_policy;
#ifndef UTS_OMIT_APPCONNECTORS
localapi_handler localapi_serve_appc_route_info;
#endif
#ifndef UTS_OMIT_CONN25
localapi_handler localapi_serve_conn25_state;
#endif
#ifndef UTS_OMIT_DRIVE
localapi_handler localapi_serve_drive_shares, localapi_serve_drive_address;
#endif
/* Control requests. */
localapi_handler localapi_serve_id_token, localapi_serve_set_expiry, localapi_serve_device_attrs,
    localapi_serve_query_feature;
/* Status, identity and the network map. */
localapi_handler localapi_serve_status, localapi_serve_whois, localapi_serve_peer_by_id,
    localapi_serve_user_profile, localapi_serve_derpmap, localapi_serve_services,
    localapi_serve_ping, localapi_serve_watch_ipn_bus, localapi_serve_resume_ipn_bus;
/* Host and DNS information. */
localapi_handler localapi_serve_dns_config, localapi_serve_dns_osconfig, localapi_serve_dns_query,
    localapi_serve_cert_domains, localapi_serve_check_so_mark, localapi_serve_update_check,
    localapi_serve_set_gui_visible, localapi_serve_ip_forwarding_check,
    localapi_serve_udp_gro_check, localapi_serve_suggest_exit, localapi_serve_set_exit_enabled;
/* Features: serve, certificates, Taildrop, dial, metrics, logs and the peer relay. */
localapi_handler localapi_serve_pins, localapi_serve_service_client_prefs;
localapi_handler localapi_serve_config, localapi_serve_cert, localapi_serve_set_dns,
    localapi_serve_files, localapi_serve_file_put, localapi_serve_file_targets, localapi_serve_dial,
    localapi_serve_metrics, localapi_serve_usermetrics, localapi_serve_upload_metrics,
    localapi_serve_logtap, localapi_serve_peer_relay_sessions, localapi_serve_unavailable;
/* Debugging. */
localapi_handler localapi_serve_debug, localapi_serve_debug_rotate, localapi_serve_debug_store,
    localapi_serve_debug_component, localapi_serve_debug_filter_rules,
    localapi_serve_debug_filter_matches, localapi_serve_debug_features,
    localapi_serve_debug_dial_types, localapi_serve_debug_derp, localapi_serve_debug_peer_changes,
    localapi_serve_debug_portmap, localapi_serve_bugreport, localapi_serve_capture,
    localapi_serve_rejects, localapi_serve_debug_log;
localapi_handler localapi_serve_debug_bus_absent;
#ifndef UTS_OMIT_CLIENTUPDATE
localapi_handler localapi_serve_update_install, localapi_serve_update_progress;
#endif
/* Tailnet lock. */
localapi_handler localapi_serve_tka_status, localapi_serve_tka_log,
    localapi_serve_tka_verify_deeplink, localapi_serve_tka_init, localapi_serve_tka_sign,
    localapi_serve_tka_modify, localapi_serve_tka_affected_sigs, localapi_serve_tka_disable,
    localapi_serve_tka_local_disable, localapi_serve_tka_generate_recovery,
    localapi_serve_tka_cosign_recovery, localapi_serve_tka_submit_recovery,
    localapi_serve_tka_wrap_preauth_key;

localapi_header_fn localapi_dial_header;
#ifndef UTS_OMIT_TAILDROP
localapi_header_fn localapi_file_put_header;
#else
static inline void localapi_file_put_header(struct localapi_req *r, const char *name,
                                            const char *value)
{
    (void)r;
    (void)name;
    (void)value;
}
#endif
#ifndef UTS_OMIT_SERVE
localapi_header_fn localapi_serve_header;
#else
static inline void localapi_serve_header(struct localapi_req *r, const char *name,
                                         const char *value)
{
    (void)r;
    (void)name;
    (void)value;
}
#endif
#ifndef UTS_OMIT_DEBUG
localapi_header_fn localapi_debug_header;
int localapi_bugreport_streams(struct localapi_req *r);
#else
static inline void localapi_debug_header(struct localapi_req *r, const char *name,
                                         const char *value)
{
    (void)r;
    (void)name;
    (void)value;
}
static inline int localapi_bugreport_streams(struct localapi_req *r)
{
    (void)r;
    return 0;
}
#endif
#endif
