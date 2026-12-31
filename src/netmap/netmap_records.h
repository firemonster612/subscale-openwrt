/* The published map's records: each kind of tailcfg object the netmap keeps, the typed
 * reference that names one, and the typed list head that names the first of a list. */
#ifndef SUBSCALE_NETMAP_RECORDS_H
#define SUBSCALE_NETMAP_RECORDS_H
#include "base/gotime.h"
#include "base/netaddr.h"
#include <stdint.h>
#include <string.h>

/* An offset into the netmap's published bank; 0 is none. */
typedef uint32_t nm_off;
struct nm_str {
    nm_off off;
    uint32_t len;
};
/* A reference to one record, typed by its kind, so netmap_at returns that type and a
 * reference to one kind passed where another is meant does not compile. Same layout as
 * nm_off; off=0 is none. */
struct nm_text_ref {
    nm_off off;
};
struct nm_prefix_ref {
    nm_off off;
};
struct nm_endpoint_ref {
    nm_off off;
};
struct nm_hostinfo_ref {
    nm_off off;
};
struct nm_node_ref {
    nm_off off;
};
struct nm_user_ref {
    nm_off off;
};
struct nm_resolver_ref {
    nm_off off;
};
struct nm_route_ref {
    nm_off off;
};
struct nm_record_ref {
    nm_off off;
};
struct nm_dns_ref {
    nm_off off;
};
struct nm_derp_node_ref {
    nm_off off;
};
struct nm_region_ref {
    nm_off off;
};
struct nm_derp_ref {
    nm_off off;
};
struct nm_filter_addr_ref {
    nm_off off;
};
struct nm_filter_rule_ref {
    nm_off off;
};
struct nm_filter_group_ref {
    nm_off off;
};
/* A list of one kind of record: intrusive, in wire order, each element linking the next by
 * its own typed next. first.off=0 is empty; nonnil tells an explicit [] from an omitted or
 * null list. Walk it with netmap_first and netmap_next (netmap.h). */
struct nm_text_list {
    struct nm_text_ref first;
    uint32_t nonnil;
};
struct nm_prefix_list {
    struct nm_prefix_ref first;
    uint32_t nonnil;
};
struct nm_endpoint_list {
    struct nm_endpoint_ref first;
    uint32_t nonnil;
};
struct nm_node_list {
    struct nm_node_ref first;
    uint32_t nonnil;
};
struct nm_user_list {
    struct nm_user_ref first;
    uint32_t nonnil;
};
struct nm_resolver_list {
    struct nm_resolver_ref first;
    uint32_t nonnil;
};
struct nm_route_list {
    struct nm_route_ref first;
    uint32_t nonnil;
};
struct nm_record_list {
    struct nm_record_ref first;
    uint32_t nonnil;
};
struct nm_derp_node_list {
    struct nm_derp_node_ref first;
    uint32_t nonnil;
};
struct nm_region_list {
    struct nm_region_ref first;
    uint32_t nonnil;
};
struct nm_filter_addr_list {
    struct nm_filter_addr_ref first;
    uint32_t nonnil;
};
struct nm_filter_rule_list {
    struct nm_filter_rule_ref first;
    uint32_t nonnil;
};
struct nm_filter_group_list {
    struct nm_filter_group_ref first;
    uint32_t nonnil;
};
struct nm_text {
    struct nm_text_ref next;
    struct nm_str value;
};
/* family is AF_INET or AF_INET6; ip holds 4 or 16 network-order bytes. */
struct nm_prefix {
    struct nm_prefix_ref next;
    struct netprefix prefix;
};
/* Arena storage, packed: read the address through netmap_endpoint_addr. */
struct nm_endpoint {
    struct nm_endpoint_ref next;
    uint8_t ip[16];
    struct nm_str zone;
    uint16_t port;
    uint8_t family;
};
/* e's address and port as the shared type; an IPv6 zone stays in e->zone. */
static inline struct netaddr netmap_endpoint_addr(const struct nm_endpoint *e)
{
    struct netaddr a = {.family = e->family, .port = e->port};
    memcpy(a.ip, e->ip, sizeof a.ip);
    return a;
}
struct nm_hostinfo {
    struct nm_hostinfo_ref next;
    struct nm_str hostname, os, osversion;
    struct nm_text_list ssh_hostkeys;
};
struct nm_node {
    struct nm_node_ref next;
    uint8_t present, unsigned_peer_api_only, dns_caps, jailed;
    int64_t id, user, sharer, home_derp, cap;
    uint64_t full_hash;
    /* Arena bytes: read them as their kinds through netmap_node_key and netmap_node_disco_key
     * (netmap/netmap_key.h). */
    uint8_t key[32], disco_key[32];
    struct gotime key_expiry, last_seen;
    /* masq4/masq6: SelfNodeV4/V6MasqAddrForThisPeer, the address text this
     * peer knows us by, empty when it uses our own address. */
    struct nm_str stable_id, name, legacy_derp, masq4, masq6;
    struct nm_prefix_list addresses, allowed_ips;
    struct nm_endpoint_list endpoints;
    struct nm_text_list tags;
    struct nm_prefix_list primary_routes;
    struct nm_resolver_list exit_dns;
    struct nm_hostinfo_ref hostinfo;
    uint8_t online, machine_authorized, expired, wireguard_only;
    /* metadata: the tailcfg members LocalAPI writes verbatim, as one JSON
     * object; capmap: the CapMap object. Both live in the same bounded arena as
     * the typed fields. */
    struct nm_str metadata, capmap;
};
/* The netmap keeps region IDs and ports as the int64 tailcfg's JSON carries. This reads one as
 * the uint16 it names, 0 when out of range. */
static inline uint16_t netmap_u16(int64_t v)
{
    return v > 0 && v <= UINT16_MAX ? (uint16_t)v : 0;
}
/* nm_node.online is an optional bool: 0 means absent. */
enum {
    NETMAP_OFFLINE = 1,
    NETMAP_ONLINE = 2
};
/* A peer's LastSeen in the map session: PeerSeenChange false clears it there, while the
 * published one stays until the next full map. */
struct gotime netmap_session_last_seen(const struct nm_node *peer);
enum {
    NETMAP_DNS_SUBDOMAIN = 1,
    NETMAP_DNS_AAAA = 2
};
struct nm_user {
    struct nm_user_ref next;
    int64_t id;
    struct nm_str login, display, picture;
    struct nm_text_list groups;
};
struct nm_resolver {
    struct nm_resolver_ref next;
    struct nm_str addr;
    struct nm_prefix_list bootstrap;
    uint8_t use_with_exit;
};
struct nm_route {
    struct nm_route_ref next;
    struct nm_str domain;
    struct nm_resolver_list resolvers;
};
struct nm_record {
    struct nm_record_ref next;
    struct nm_str name, type, value;
};
struct nm_dns {
    struct nm_dns_ref next;
    struct nm_resolver_list resolvers;
    struct nm_route_list routes;
    struct nm_resolver_list fallback;
    struct nm_text_list domains;
    struct nm_prefix_list nameservers;
    struct nm_text_list cert_domains;
    struct nm_record_list extra_records;
    struct nm_text_list exit_filtered;
    uint8_t proxied;
    struct nm_str temp_url;
};
struct nm_derp_node {
    struct nm_derp_node_ref next;
    int64_t region_id, stun_port, derp_port;
    struct nm_str name, hostname, certname, ipv4, ipv6, stun_test_ip;
    uint16_t stun_target_port, stun_debug_port;
    uint8_t stun_only, insecure, port80;
};
struct nm_region {
    struct nm_region_ref next;
    int64_t map_id, region_id;
    struct nm_str code, name, latitude, longitude;
    struct nm_derp_node_list nodes;
    uint8_t avoid, no_measure;
};
struct nm_derp {
    struct nm_derp_ref next;
    struct nm_region_list regions;
    uint8_t omit_default;
    struct nm_str home_params;
};
/* Inclusive IP ranges avoid expanding a single ACL range into many CIDRs.
 * family is AF_INET or AF_INET6 for a range, or one of the values below; cap names a
 * cap: source when nonzero, whose family is NETMAP_FILTER_NONE. has_bits: a DstPorts entry
 * carried the legacy Bits member, which makes the whole policy invalid.
 * Each rule is 64 bytes, each source/destination 48 bytes, plus cap strings
 * rounded to 8 bytes. Port ranges are inclusive and host order. */
struct nm_filter_addr {
    struct nm_filter_addr_ref next;
    uint8_t first_ip[16], last_ip[16];
    nm_off cap;
    uint16_t first_port, last_port;
    uint8_t family, has_bits;
};
enum {
    NETMAP_FILTER_ANY = 0,   /* "*": every address of either family */
    NETMAP_FILTER_NONE = 255 /* no address: unparsable, or a cap: source */
};
struct nm_filter_rule {
    struct nm_filter_rule_ref next;
    struct nm_filter_addr_list srcs, dsts;
    uint8_t proto[32], proto_seen;
    uint8_t has_src_bits; /* the legacy SrcBits member, which makes the whole policy invalid */
    struct nm_str grants;
    struct nm_str rule_json; /* the rule's JSON, kept for debug and the netmap cache */
};
struct nm_filter_group {
    struct nm_filter_group_ref next;
    struct nm_str name;
    struct nm_filter_rule_list rules;
};
struct nm_state {
    struct nm_node_ref self;
    struct nm_dns_ref dns;
    struct nm_derp_ref derp;
    struct nm_node_list peers;
    struct nm_user_list users;
    struct nm_filter_group_list filters;
    struct nm_str domain;
    struct nm_str client_version, ssh_policy;
    struct nm_str display_messages, domain_audit_log_id;
    struct nm_str legacy_health;
    uint8_t debug_collect_services;
};
/* Every record kind above, for code generated once per kind (netmap_at's accessors). */
#define NETMAP_RECORD_KINDS(X) \
    X(text) \
    X(prefix) \
    X(endpoint) \
    X(hostinfo) \
    X(node) \
    X(user) \
    X(resolver) \
    X(route) \
    X(record) \
    X(dns) \
    X(derp_node) \
    X(region) \
    X(derp) \
    X(filter_addr) \
    X(filter_rule) \
    X(filter_group)
#endif
