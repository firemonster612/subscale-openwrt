/* Fixed diagnostic counters shared by producers and the Prometheus exporters. */
#ifndef SUBSCALE_METRICS_H
#define SUBSCALE_METRICS_H
#include <stddef.h>
#include <stdint.h>

#define CLIENT_METRICS(X, G) \
    X(LOCALAPI_DEBUG, "localapi_debugmetric_requests") \
    X(LOCALAPI_USER, "localapi_usermetric_requests") \
    X(LOCALAPI_BUG, "localapi_bugreport_requests") \
    X(NETCHECK_REPORT, "netcheck_report") \
    X(NETCHECK_FULL, "netcheck_report_full") \
    X(NETCHECK_ERROR, "netcheck_report_error") \
    X(NETMON_LINK_CHANGE, "netmon_link_change") \
    X(NETMON_LINK_EQUAL, "netmon_link_change_eq") \
    X(NETMON_LINK_MAJOR, "netmon_link_change_major") \
    X(NETMON_TIME_JUMP, "netmon_link_change_timejump") \
    X(ENGINE_LINK_MAJOR, "wgengine_major_changes") \
    X(ENGINE_LINK_MINOR, "wgengine_minor_changes") \
    X(DIAL_NO_DEFAULT_ROUTE, "tsdial_changedelta_no_default_route") \
    X(STUN_SEND4, "netcheck_stun_send_ipv4") \
    X(STUN_SEND6, "netcheck_stun_send_ipv6") \
    X(STUN_RECV4, "netcheck_stun_recv_ipv4") \
    X(STUN_RECV6, "netcheck_stun_recv_ipv6") \
    X(REBIND, "magicsock_rebind_calls") \
    X(RESTUN, "magicsock_restun_calls") \
    X(ENDPOINTS, "magicsock_update_endpoints") \
    X(SEND_DATA, "magicsock_send_data") \
    X(SEND_DOWN, "magicsock_send_data_network_down") \
    X(SEND_UDP_ERROR, "magicsock_send_udp_error") \
    X(SEND_UDP, "magicsock_send_udp") \
    X(SEND_DERP, "magicsock_send_derp") \
    X(SEND_PEER_RELAY, "magicsock_send_peer_relay") \
    X(LOCALAPI_INVALID, "localapi_invalid_requests") \
    X(WATCH_BUS_CLOSED, "localbackend_watch_ipn_bus_behind_closed") \
    X(WATCH_BUS_SUSPENDED, "localbackend_watch_ipn_bus_behind_suspended") \
    X(MAP_REQUEST, "controlclient_map_requests") \
    X(MAP_REQUEST_POLL, "controlclient_map_requests_poll") \
    X(MAP_REQUEST_LITE, "controlclient_map_requests_lite") \
    X(MAP_RESPONSE, "controlclient_map_response_message") \
    X(MAP_RESPONSE_PING, "controlclient_map_response_ping") \
    X(MAP_KEEPALIVE, "controlclient_map_response_keepalive") \
    X(MAP_RESPONSE_MAP, "controlclient_map_response_map") \
    X(MAP_RESPONSE_DELTA, "controlclient_map_response_map_delta") \
    X(MAP_HANDLED_FULL, "controlclient_map_response_handled_full_rebuild") \
    X(MAP_HANDLED_DELTA, "controlclient_map_response_handled_incrementally") \
    X(NETMAP_DELTA_UPSERT, "localbackend_netmap_delta_peer_upserted") \
    X(NETMAP_DELTA_REMOVE, "localbackend_netmap_delta_peer_removed") \
    X(NETMAP_DELTA_PATCH, "localbackend_netmap_delta_peer_patched") \
    X(NETMAP_FILTER_UPDATE, "localbackend_update_packet_filter") \
    X(NETMAP_USER_UPDATE, "localbackend_update_user_profiles") \
    X(MAP_PATCH_DERP, "controlclient_patch_derp") \
    X(MAP_PATCH_ENDPOINTS, "controlclient_patch_endpoints") \
    X(MAP_PATCH_CAP, "controlclient_patch_capver") \
    X(MAP_PATCH_KEY, "controlclient_patch_key") \
    X(MAP_PATCH_DISCO, "controlclient_patch_discokey") \
    X(MAP_PATCH_ONLINE, "controlclient_patch_online") \
    X(MAP_PATCH_SEEN, "controlclient_patch_lastseen") \
    X(MAP_PATCH_EXPIRY, "controlclient_patch_keyexpiry") \
    X(MAP_PATCH_CAPMAP, "controlclient_patch_capmap") \
    X(MAP_PATCH_SIGNATURE, "controlclient_patch_keysig") \
    X(MAP_PATCHIFIED, "controlclient_patchified_peer") \
    X(MAP_PATCHIFIED_EQUAL, "controlclient_patchified_peer_equal") \
    X(DERP_HOME_CHANGE, "derp_home_change") \
    X(DERP_HOME_FALLBACK, "derp_home_fallback") \
    X(DERP_HOME_NO_CONTROL, "derp_home_no_change_no_control") \
    X(DERP_STALE_CLEANED, "derp_stale_cleaned") \
    X(PROFILES_NEW, "profiles_new") \
    X(PROFILES_SWITCH, "profiles_switch") \
    X(PROFILES_DELETE, "profiles_delete") \
    X(PROFILES_DELETE_ALL, "profiles_delete_all") \
    X(DNS_EXIT_QUERY, "dns_exit_node_query") \
    X(DNS_EXIT_NAME, "dns_exit_node_error_name") \
    X(DNS_EXIT_RESOLVCONF, "dns_exit_node_error_resolvconf") \
    X(DNS_EXIT_FORWARD, "dns_exit_node_error_forward") \
    X(DNS_LOCAL_QUEUE, "dns_query_local_error_queue") \
    X(DNS_LOCAL, "dns_query_local") \
    X(DNS_RESPOND_NO_QUESTION, "dns_query_respond_error_no_question") \
    X(DNS_RESPOND_PARSE, "dns_query_respond_error_parse") \
    X(DNS_NAME_ANSWER, "dns_query_magic_success_name") \
    X(DNS_REVERSE_ANSWER, "dns_query_magic_success_reverse") \
    X(DNS_RESOLVE_ONION, "dns_resolve_local_error_onion") \
    X(DNS_RESOLVE_MISSING, "dns_resolve_local_error_missing") \
    X(DNS_RESOLVE_OK_A, "dns_resolve_local_ok_a") \
    X(DNS_RESOLVE_OK_AAAA, "dns_resolve_local_ok_aaaa") \
    X(DNS_RESOLVE_OK_ALL, "dns_resolve_local_ok_all") \
    X(DNS_RESOLVE_NO_A, "dns_resolve_local_no_a") \
    X(DNS_RESOLVE_NO_AAAA, "dns_resolve_local_no_aaaa") \
    X(DNS_RESOLVE_NO_ALL, "dns_resolve_local_no_all") \
    X(DNS_RESOLVE_NOT_IMPL, "dns_resolve_local_not_impl_type") \
    X(DNS_RESOLVE_NO_RECORD, "dns_resolve_local_no_record_type") \
    X(DNS_FWD, "dns_query_fwd") \
    X(DNS_FWD_SUCCESS, "dns_query_fwd_success") \
    X(DNS_FWD_CONTEXT, "dns_query_fwd_error_context") \
    X(DNS_FWD_TRUNCATED, "dns_query_fwd_truncated") \
    X(DNS_FWD_UDP, "dns_query_fwd_udp") \
    X(DNS_FWD_UDP_WROTE, "dns_query_fwd_udp_wrote") \
    X(DNS_FWD_UDP_DROP_SRC, "dns_query_fwd_udp_drop_src") \
    X(DNS_FWD_UDP_WRITE, "dns_query_fwd_udp_error_write") \
    X(DNS_FWD_UDP_READ, "dns_query_fwd_udp_error_read") \
    X(DNS_FWD_UDP_SERVER, "dns_query_fwd_udp_error_server") \
    X(DNS_FWD_UDP_REFUSED, "dns_query_fwd_udp_error_refused") \
    X(DNS_FWD_UDP_TXID, "dns_query_fwd_udp_error_txid") \
    X(DNS_FWD_UDP_SUCCESS, "dns_query_fwd_udp_success") \
    X(DNS_FWD_TCP, "dns_query_fwd_tcp") \
    X(DNS_FWD_TCP_WROTE, "dns_query_fwd_tcp_wrote") \
    X(DNS_FWD_TCP_WRITE, "dns_query_fwd_tcp_error_write") \
    X(DNS_FWD_TCP_READ, "dns_query_fwd_tcp_error_read") \
    X(DNS_FWD_TCP_SERVER, "dns_query_fwd_tcp_error_server") \
    X(DNS_FWD_TCP_REFUSED, "dns_query_fwd_tcp_error_refused") \
    X(DNS_FWD_TCP_TXID, "dns_query_fwd_tcp_error_txid") \
    X(DNS_FWD_TCP_SUCCESS, "dns_query_fwd_tcp_success") \
    X(DNS_FWD_DOH, "dns_query_fwd_doh") \
    X(DNS_DOH_TRANSPORT, "dns_query_fwd_doh_error_transport") \
    X(DNS_DOH_STATUS, "dns_query_fwd_doh_error_status") \
    X(DNS_DOH_CONTENT_TYPE, "dns_query_fwd_doh_error_content_type") \
    X(DNS_DOH_BODY, "dns_query_fwd_doh_error_body") \
    X(DNS_FWD_TYPE, "dns_query_fwd_error_type") \
    X(DNS_FWD_CONTEXT_ERROR, "dns_query_fwd_error_context_got_error") \
    X(DISCO_SEND_UDP, "magicsock_disco_send_udp") \
    X(DISCO_SEND_DERP, "magicsock_disco_send_derp") \
    X(DISCO_SENT_UDP, "magicsock_disco_sent_udp") \
    X(DISCO_SENT_DERP, "magicsock_disco_sent_derp") \
    X(DISCO_SENT_PING, "magicsock_disco_sent_ping") \
    X(DISCO_SENT_PONG, "magicsock_disco_sent_pong") \
    X(DISCO_SENT_CMM, "magicsock_disco_sent_callmemaybe") \
    X(DISCO_SENT_CMM_VIA, "magicsock_disco_sent_callmemaybevia") \
    X(DISCO_SENT_BIND, "magicsock_disco_sent_bind_udp_relay_endpoint") \
    X(DISCO_SENT_BIND_ANSWER, "magicsock_disco_sent_bind_udp_relay_endpoint_answer") \
    X(DISCO_SENT_ALLOC_REQ, "magicsock_disco_sent_alloc_udp_relay_endpoint_request") \
    X(DISCO_SENT_ALLOC_RES, "magicsock_disco_sent_alloc_udp_relay_endpoint_response") \
    X(DISCO_RECV_UDP, "magicsock_disco_recv_udp") \
    X(DISCO_RECV_DERP, "magicsock_disco_recv_derp") \
    X(DISCO_RECV_PING, "magicsock_disco_recv_ping") \
    X(DISCO_RECV_PONG, "magicsock_disco_recv_pong") \
    X(DISCO_RECV_CMM, "magicsock_disco_recv_callmemaybe") \
    X(DISCO_RECV_CMM_VIA, "magicsock_disco_recv_callmemaybevia") \
    X(DISCO_RECV_BAD_PEER, "magicsock_disco_recv_bad_peer") \
    X(DISCO_RECV_BAD_KEY, "magicsock_disco_recv_bad_key") \
    X(DISCO_RECV_BAD_PARSE, "magicsock_disco_recv_bad_parse") \
    X(DISCO_RECV_BIND_CHALLENGE, "magicsock_disco_recv_bind_udp_relay_endpoint_challenge") \
    X(DISCO_RECV_ALLOC_REQ, "magicsock_disco_recv_alloc_udp_relay_endpoint_request") \
    X(DISCO_RECV_ALLOC_RES, "magicsock_disco_recv_alloc_udp_relay_endpoint_response") \
    X(FORWARDING_CHECK_ERROR, "localbackend_ip_forwarding_check_error") \
    X(PREFS_EXIT_ON, "prefs_exit_node_enabled") \
    X(PREFS_EXIT_MULLVAD, "prefs_exit_node_enabled_mullvad") \
    X(PREFS_EXIT_SUGGESTED, "prefs_exit_node_enabled_suggested") \
    X(PREFS_RUNNING_ON, "prefs_want_running_enabled") \
    X(PREFS_RUNNING_OFF, "prefs_want_running_disabled") \
    X(SET_DNS, "controlclient_setdns") \
    X(SET_DNS_ERROR, "controlclient_setdns_error") \
    X(TCP_FORWARD_LIMIT, "netstack_tcp_forward_dropped_attempts") \
    X(TCP_FORWARD_CLIENT_LIMIT, "netstack_tcp_forward_dropped_attempts_per_client") \
    X(VIA_HOST_SCOPED_DROP, "netstack_via_host_scoped_dropped") \
    X(PEERAPI_INVALID, "peerapi_invalid_requests") \
    X(PEERAPI_DNS, "peerapi_dns") \
    X(DNS_RESOLVE, "dns_resolve_local") \
    X(DNS_RESOLVE_REFUSED, "dns_resolve_local_error_refused") \
    X(DNS_RESPOND_FQDN, "dns_query_respond_error_not_fqdn") \
    X(DNS_REVERSE_BONJOUR, "dns_reverse_miss_bonjour") \
    X(DNS_REVERSE_OTHER, "dns_reverse_miss_other") \
    X(DNS_FWD_BONJOUR, "dns_query_fwd_drop_bonjour") \
    X(DNS_FWD_NO_UPSTREAM, "dns_query_fwd_error_no_upstream") \
    X(WG_INITIATION_INITIAL, "wireguard_message_initiation_tx_attempt_initial") \
    X(WG_INITIATION_RETRY, "wireguard_message_initiation_tx_attempt_retry") \
    X(WG_RESPONSE, "wireguard_message_response_tx_attempt") \
    X(WG_COOKIE, "wireguard_message_cookie_reply_tx_attempt") \
    X(WG_INITIATOR_COMPLETE, "wireguard_handshake_initiator_completed") \
    X(WG_RESPONDER_COMPLETE, "wireguard_handshake_responder_completed") \
    X(WG_REPLAY, "wireguard_message_transport_rx_dropped_replay") \
    X(CACHED_CONTACT_DERP, "magicsock_cached_peer_contact_derp") \
    X(CACHED_CONTACT_DIRECT, "magicsock_cached_peer_contact_direct") \
    X(DISCO_LOCAL_ALLOC_REQ, "magicsock_disco_local_alloc_udp_relay_endpoint_request") \
    X(DISCO_LOCAL_ALLOC_RES, "magicsock_disco_local_alloc_udp_relay_endpoint_response") \
    X(DISCO_BAD_ALLOC_REQ, "magicsock_disco_recv_alloc_udp_relay_endpoint_request_bad_disco") \
    X(DISCO_BAD_ALLOC_RES, "magicsock_disco_recv_alloc_udp_relay_endpoint_response_bad_disco") \
    X(DISCO_BAD_CMM_DISCO, "magicsock_disco_recv_callmemaybe_bad_disco") \
    X(DISCO_BAD_CMM_NODE, "magicsock_disco_recv_callmemaybe_bad_node") \
    X(DISCO_BAD_CMM_VIA_DISCO, "magicsock_disco_recv_callmemaybevia_bad_disco") \
    X(DISCO_BAD_CMM_VIA_NODE, "magicsock_disco_recv_callmemaybevia_bad_node") \
    X(DERP_GONE_UNKNOWN, "magicsock_disco_recv_derp_peer_gone_unknown") \
    X(DERP_NOT_HERE, "magicsock_disco_recv_derp_peer_not_here") \
    X(RECV_UDP_REACHABILITY, "magicsock_recv_udp_error_reachability") \
    X(RECV_UDP_UNKNOWN, "magicsock_recv_udp_error_unknown") \
    X(DERP_SEND_DROPPED, "magicsock_send_derp_dropped") \
    X(DERP_SEND_ERROR, "magicsock_send_derp_error") \
    X(DERP_SEND_NO_REGION, "magicsock_send_derp_error_chan") \
    X(DERP_SEND_CLOSED, "magicsock_send_derp_error_closed") \
    X(DERP_SEND_QUEUE_FULL, "magicsock_send_derp_error_queue") \
    X(DERP_SEND_QUEUED, "magicsock_send_derp_queued") \
    X(SEND_PEER_RELAY_ERROR, "magicsock_send_peer_relay_error") \
    X(TSMP_DISCO_APPLIED, "magicsock_tsmp_disco_key_advertisement_applied") \
    X(TSMP_DISCO_ERROR, "magicsock_tsmp_disco_key_advertisement_error") \
    X(TSMP_DISCO_RECEIVED, "magicsock_tsmp_disco_key_advertisement_received") \
    X(TSMP_DISCO_SENT, "magicsock_tsmp_disco_key_advertisement_sent") \
    X(TSMP_DISCO_UNCHANGED, "magicsock_tsmp_disco_key_advertisement_unchanged") \
    X(REFLECT_TO_OS, "packet_reflect_to_os") \
    X(TSTUN_IN, "tstun_in_from_wg") \
    X(TSTUN_IN_DROP, "tstun_in_from_wg_drop") \
    X(TSTUN_IN_FILTER, "tstun_in_from_wg_drop_filter") \
    X(TSTUN_IN_SELF_DISCO, "tstun_in_from_wg_drop_self_disco") \
    X(TSTUN_OUT, "tstun_out_to_wg") \
    X(TSTUN_OUT_DROP, "tstun_out_to_wg_drop") \
    X(TSTUN_OUT_FILTER, "tstun_out_to_wg_drop_filter") \
    X(TSTUN_OUT_SELF_DISCO, "tstun_out_to_wg_drop_self_disco") \
    X(TSTUN_OUT_TSMP, "tstun_out_to_wg_drop_tsmp") \
    X(DISCO_SENT_MTU_PROBES, "magicsock_disco_sent_peer_mtu_probes") \
    X(DISCO_SENT_MTU_PROBE_BYTES, "magicsock_disco_sent_peer_mtu_probe_bytes") \
    G(DISCO_MAX_MTU, "magicsock_max_peer_mtu_probed") \
    G(DNS_MODE_DIRECT, "dns_manager_linux_mode_direct") \
    G(DNS_MODE_OPENRESOLV, "dns_manager_linux_mode_openresolv") \
    G(DNS_MODE_DEBIAN, "dns_manager_linux_mode_debian_resolvconf") \
    G(DNS_MODE_RESOLVED, "dns_manager_linux_mode_systemd_resolved") \
    G(WG_STATE_HANDSHAKE, "localbackend_peer_wireguard_state_handshake") \
    G(WG_STATE_ESTABLISHED, "localbackend_peer_wireguard_state_established") \
    G(WG_STATE_EXPIRED, "localbackend_peer_wireguard_state_expired") \
    G(WATCH_BUS_CURRENT, "localbackend_current_watch_ipn_bus") \
    G(MAP_REQUEST_ACTIVE, "controlclient_map_requests_active") \
    G(MAGIC_PEERS, "magicsock_netmap_num_peers") \
    G(MAGIC_DERP_CONNS, "magicsock_num_derp_conns") \
    G(PROFILES_COUNT, "profiles_count")

#ifndef UTS_OMIT_NETSTACK
#define CLIENT_NETSTACK_GAUGES(G) G(VIA_ALLOW_LOCAL, "4via6_allow_local")
#else
#define CLIENT_NETSTACK_GAUGES(G)
#endif

#define CLIENT_FEATURE_METRICS(X, G) \
    X(UDP_RXQ_OVERFLOWS, "magicsock_udp_rxq_overflows", UTS_HAS_UDPTRANSPORT) \
    X(CAPTIVE_PORTAL_DETECTED, "captiveportal_detected", UTS_HAS_CAPTIVEPORTAL) \
    X(TUN_TXQ_DROPS, "tundev_txq_drops", UTS_HAS_TUNDEVSTATS) \
    X(PORTMAP_PMP_SENT, "portmap_pmp_sent", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_PCP_SENT, "portmap_pcp_sent", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_UPNP_SENT, "portmap_upnp_sent", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_PXP_RESPONSE, "portmap_pxp_response", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_PMP_OK, "portmap_pmp_ok", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_PMP_OPCODE, "portmap_pmp_unhandled_opcode", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_PMP_AUTH, "portmap_pmp_not_authorized", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_PMP_NETWORK, "portmap_pmp_network_failure", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_PMP_RESOURCES, "portmap_pmp_out_of_resources", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_PMP_CODE, "portmap_pmp_unhandled_response_code", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_PCP_OK, "portmap_pcp_ok", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_PCP_AUTH, "portmap_pcp_not_authorized", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_PCP_MISMATCH, "portmap_pcp_address_mismatch", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_PCP_CODE, "portmap_pcp_unhandled_response_code", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_UPNP_RESPONSE, "portmap_upnp_response", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_UPNP_ALT_PORT, "portmap_upnp_response_alternate_port", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_UPNP_PARSE, "portmap_upnp_parse_err", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_UPNP_OK, "portmap_upnp_ok", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_UPNP_SINGLE, "portmap_upnp_select_single", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_UPNP_MULTIPLE, "portmap_upnp_select_multiple", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_UPNP_PUBLIC, "portmap_upnp_select_external_public", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_UPNP_PRIVATE, "portmap_upnp_select_external_private", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_UPNP_UP, "portmap_upnp_select_up", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_UPNP_NONE, "portmap_upnp_select_none", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_UPNP_LEGACY, "portmap_upnp_select_legacy", UTS_HAS_PORTMAPPER) \
    X(PORTMAP_UPNP_META, "portmap_upnp_updated_meta", UTS_HAS_PORTMAPPER) \
    X(APPC_RATE_1, "appc_store_routes_rate_1", UTS_HAS_APPCONNECTORS) \
    X(APPC_RATE_2, "appc_store_routes_rate_2", UTS_HAS_APPCONNECTORS) \
    X(APPC_RATE_3, "appc_store_routes_rate_3", UTS_HAS_APPCONNECTORS) \
    X(APPC_RATE_4, "appc_store_routes_rate_4", UTS_HAS_APPCONNECTORS) \
    X(APPC_RATE_5, "appc_store_routes_rate_5", UTS_HAS_APPCONNECTORS) \
    X(APPC_RATE_10, "appc_store_routes_rate_10", UTS_HAS_APPCONNECTORS) \
    X(APPC_RATE_100, "appc_store_routes_rate_100", UTS_HAS_APPCONNECTORS) \
    X(APPC_RATE_1000, "appc_store_routes_rate_1000", UTS_HAS_APPCONNECTORS) \
    X(APPC_RATE_OVER, "appc_store_routes_rate_over", UTS_HAS_APPCONNECTORS) \
    X(APPC_ROUTES_1, "appc_store_routes_n_routes_1", UTS_HAS_APPCONNECTORS) \
    X(APPC_ROUTES_2, "appc_store_routes_n_routes_2", UTS_HAS_APPCONNECTORS) \
    X(APPC_ROUTES_3, "appc_store_routes_n_routes_3", UTS_HAS_APPCONNECTORS) \
    X(APPC_ROUTES_4, "appc_store_routes_n_routes_4", UTS_HAS_APPCONNECTORS) \
    X(APPC_ROUTES_5, "appc_store_routes_n_routes_5", UTS_HAS_APPCONNECTORS) \
    X(APPC_ROUTES_10, "appc_store_routes_n_routes_10", UTS_HAS_APPCONNECTORS) \
    X(APPC_ROUTES_100, "appc_store_routes_n_routes_100", UTS_HAS_APPCONNECTORS) \
    X(APPC_ROUTES_1000, "appc_store_routes_n_routes_1000", UTS_HAS_APPCONNECTORS) \
    X(APPC_ROUTES_10000, "appc_store_routes_n_routes_10000", UTS_HAS_APPCONNECTORS) \
    X(APPC_ROUTES_OVER, "appc_store_routes_n_routes_over", UTS_HAS_APPCONNECTORS) \
    X(ROUTECHECK_REFRESH, "routecheck_refresh", UTS_HAS_ROUTECHECK) \
    X(ROUTECHECK_NEEDS_REFRESH, "routecheck_needs_refresh", UTS_HAS_ROUTECHECK) \
    X(ROUTECHECK_REPORT, "routecheck_report", UTS_HAS_ROUTECHECK) \
    X(ROUTECHECK_PROBE, "routecheck_probe", UTS_HAS_ROUTECHECK) \
    X(ROUTECHECK_PING, "routecheck_ping", UTS_HAS_ROUTECHECK) \
    X(ROUTECHECK_PING_TIMEOUT, "routecheck_ping_timeout", UTS_HAS_ROUTECHECK) \
    X(ROUTECHECK_PING_ERROR, "routecheck_ping_error", UTS_HAS_ROUTECHECK) \
    X(ROUTECHECK_PING_REACHABLE, "routecheck_ping_reachable", UTS_HAS_ROUTECHECK) \
    X(FILE_PUT, "localapi_file_put", UTS_HAS_TAILDROP) \
    X(ACME_DNS_START, "cert_acme_dns01_start", UTS_HAS_ACME) \
    X(ACME_DNS_SUCCESS, "cert_acme_dns01_success", UTS_HAS_ACME) \
    X(ACME_DNS_FAILURE, "cert_acme_dns01_failure", UTS_HAS_ACME) \
    X(ACME_ALPN_START, "cert_acme_tls_alpn01_start", UTS_HAS_ACME) \
    X(ACME_ALPN_SUCCESS, "cert_acme_tls_alpn01_success", UTS_HAS_ACME) \
    X(ACME_ALPN_FAILURE, "cert_acme_tls_alpn01_failure", UTS_HAS_ACME) \
    X(PEERAPI_INGRESS, "peerapi_ingress", UTS_HAS_SERVE) \
    X(PEERAPI_PUT, "peerapi_put", UTS_HAS_TAILDROP) \
    X(PEERAPI_WOL, "peerapi_wol", UTS_HAS_WAKEONLAN) \
    X(SSH_CONNECTION, "ssh_incoming_connections", UTS_HAS_SSH) \
    X(SSH_ACCEPT, "ssh_terminalaction_accept", UTS_HAS_SSH) \
    X(SSH_REJECT, "ssh_terminalaction_reject", UTS_HAS_SSH) \
    X(SSH_MALFORMED, "ssh_terminalaction_malformed", UTS_HAS_SSH) \
    X(SSH_FETCH_ERROR, "ssh_terminalaction_fetch_error", UTS_HAS_SSH) \
    X(SSH_HOLD, "ssh_holds", UTS_HAS_SSH) \
    X(SSH_SFTP, "ssh_sftp_sessions", UTS_HAS_SSH_EXTRAS) \
    X(SSH_FORWARD_LOCAL_REQUESTS, "ssh_local_port_forward_requests", UTS_HAS_SSH_EXTRAS) \
    X(SSH_FORWARD_REMOTE_REQUESTS, "ssh_remote_port_forward_requests", UTS_HAS_SSH_EXTRAS) \
    X(SSH_REVOKE, "ssh_policy_change_kick", UTS_HAS_SSH) \
    G(SSH_SESSIONS, "ssh_active_sessions", UTS_HAS_SSH)

/* The paths packets are counted by: the user metrics' path label, the label's rank in name
 * order (the reference sorts by it), and the client metrics' name suffix. Each IPv6 path
 * directly follows its IPv4 one. */
#define METRIC_PATH_NAMES(X) \
    X(IPV4, "direct_ipv4", 1, "ipv4") \
    X(IPV6, "direct_ipv6", 2, "ipv6") \
    X(DERP, "derp", 0, "derp") \
    X(RELAY4, "peer_relay_ipv4", 3, "peer_relay_ipv4") \
    X(RELAY6, "peer_relay_ipv6", 4, "peer_relay_ipv6")
enum metric_path {
#define METRIC_PATH_ENUM(id, label, rank, suffix) METRIC_PATH_##id,
    METRIC_PATH_NAMES(METRIC_PATH_ENUM)
#undef METRIC_PATH_ENUM
    METRIC_PATHS
};
/* The user metrics' dropped-packet reasons, inbound then outbound, with their labels. */
#define METRIC_DROP_REASONS(X) \
    X(IN_ACL, "acl") \
    X(IN_ERROR, "error") \
    X(OUT_ERROR, "error") \
    X(OUT_LINK_LOCAL, "link_local_unicast") \
    X(OUT_MULTICAST, "multicast") \
    X(OUT_TOO_SHORT, "too_short") \
    X(OUT_UNKNOWN, "unknown_protocol")
enum metric_drop_reason {
#define METRIC_REASON_ENUM(id, label) METRIC_REASON_##id,
    METRIC_DROP_REASONS(METRIC_REASON_ENUM)
#undef METRIC_REASON_ENUM
    METRIC_REASONS
};

enum metric_id {
#define METRIC_ENUM(id, name) METRIC_##id,
    CLIENT_METRICS(METRIC_ENUM, METRIC_ENUM)
    CLIENT_NETSTACK_GAUGES(METRIC_ENUM)
#undef METRIC_ENUM
#define METRIC_FEATURE_ENUM(id, name, feature) METRIC_##id,
        CLIENT_FEATURE_METRICS(METRIC_FEATURE_ENUM, METRIC_FEATURE_ENUM)
#undef METRIC_FEATURE_ENUM
            METRIC_CLIENT_END,
    /* Packet and byte counters, METRIC_PATHS of each, indexed by enum metric_path. */
    METRIC_RX_PACKETS = METRIC_CLIENT_END,
    METRIC_RX_BYTES = METRIC_RX_PACKETS + METRIC_PATHS,
    METRIC_TX_PACKETS = METRIC_RX_BYTES + METRIC_PATHS,
    METRIC_TX_BYTES = METRIC_TX_PACKETS + METRIC_PATHS,
    METRIC_CLIENT_VALUES = METRIC_TX_BYTES + METRIC_PATHS,
    /* Dropped-packet counters, indexed by enum metric_drop_reason. */
#define METRIC_DROP_ENUM(id, label) METRIC_DROP_##id = METRIC_CLIENT_VALUES + METRIC_REASON_##id,
    METRIC_DROP_REASONS(METRIC_DROP_ENUM)
#undef METRIC_DROP_ENUM
    METRIC_END = METRIC_CLIENT_VALUES + METRIC_REASONS
};
/* Add n to counter id. */
void metrics_add(enum metric_id id, uint64_t n);
void metrics_set(enum metric_id id, uint64_t n);
/* Count one packet of n bytes received, or sent, on path. */
void metrics_count_rx(enum metric_path path, uint64_t n);
void metrics_count_tx(enum metric_path path, uint64_t n);
/* Count packets packets, of bytes bytes in all, received or sent, on path. */
void metrics_count_rx_batch(enum metric_path path, uint64_t packets, uint64_t bytes);
void metrics_count_tx_batch(enum metric_path path, uint64_t packets, uint64_t bytes);
#ifndef UTS_OMIT_RELAYSERVER
enum metrics_relay_endpoint {
    METRICS_RELAY_CLOSED,
    METRICS_RELAY_CONNECTING,
    METRICS_RELAY_OPEN,
};
void metrics_relay_start(void);
void metrics_relay_stop(void);
void metrics_relay_endpoint(enum metrics_relay_endpoint from, enum metrics_relay_endpoint to);
void metrics_relay_forward(int in_family, int out_family, size_t bytes);
/* A delta from a UDP socket whose SO_RXQ_OVFL counts are enabled. */
void metrics_relay_overflow(uint32_t delta);
#endif
/* Count one event of client metric id (a CLIENT_METRICS row's first column). */
#ifdef UTS_OMIT_CLIENTMETRICS
#define metric_change(id, n) ((void)sizeof(n))
#define metric_gauge(id, n) ((void)sizeof(n))
#else
#define metric_change(id, n) metrics_add(METRIC_##id, (uint64_t)(n))
#define metric_gauge(id, n) metrics_set(METRIC_##id, (uint64_t)(n))
#endif
#define metric_inc(id) metric_change(id, 1)

/* Measurements registered only after the first event. */
void metrics_disco_mtu(uint32_t mtu);
void metrics_tun_txq_drops(uint64_t delta);
void metrics_udp_rxq_enabled(void);
void metrics_appc_sample(uint64_t writes, size_t routes);
#ifndef UTS_OMIT_PORTMAPPER
void metrics_upnp_fault(int64_t code);
#else
static inline void metrics_upnp_fault(int64_t code)
{
    (void)code;
}
#endif

struct packet;
/* Account for the reference RunOut pre-filter drop reasons. */
void metrics_drop_outbound(const struct packet *packet);

enum {
    METRICS_NAME_MAX = 128 /* a client metric's name and its NUL */
};
struct metrics_client_cursor {
    char previous[METRICS_NAME_MAX];
    uint8_t done;
};
/* Fill a piece with complete entries in name order. Start with a zeroed cursor.
 * Returns cap if even the first entry does not fit, or 0 at the end. */
size_t metrics_client_piece(char *out, size_t cap, struct metrics_client_cursor *cursor);

/* The client metrics as Prometheus text, in name order. Returns its length, or cap when it
 * does not fit. */
size_t metrics_client(char *out, size_t cap);
struct metrics_status {
    unsigned home, warnings, advertised, approved;
};
enum {
    METRICS_USER_MIN = 8192
};
/* The user metrics. A cap below METRICS_USER_MIN writes nothing and returns cap, as if full. */
size_t metrics_user(char *out, size_t cap, const struct metrics_status *status);
/* MetricUpdate array; returns NULL, or a bounded diagnostic in error. There are
 * at most 32 uploaded metrics with names of at most 127 ASCII characters. */
const char *metrics_upload(const char *body, size_t len, char error[256]);
/* clientmetric.EncodeLogTailMetricsDelta: the client metrics that changed since the last
 * call as N (name), S (set) and I (increment) records, NUL-terminated, or "" within 15 s
 * of the last call. Records that do not fit cap wait for the next call. */
#ifndef UTS_OMIT_CLIENTMETRICS
size_t metrics_logtail_delta(char *out, size_t cap, uint64_t now_ms);
#else
static inline size_t metrics_logtail_delta(char *out, size_t cap, uint64_t now_ms)
{
    (void)cap;
    (void)now_ms;
    *out = 0;
    return 0;
}
#endif
#endif
