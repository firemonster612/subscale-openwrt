/* Schemas for parsing, cloning and comparing the tailcfg values the netmap keeps; the
 * walkers that clone and compare by them are in netmap_schema_walk.c.
 * Field names from Tailscale tailcfg, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/gotime.h"
#include "base/static_check.h"
#include "netmap/netmap.h"
#include "netmap/netmap_internal.h"
#include <stddef.h>
#include <stdint.h>

/* What a field type stores, so a descriptor whose type tag does not match its member's
 * own C type fails to compile instead of writing the wrong width. */
enum storage {
    STORES_I64 = 1,
    STORES_U8,
    STORES_U16,
    STORES_STR,
    STORES_OFF,
    STORES_TIME,
    STORES_KEY,
    STORES_NODE_REF,
    STORES_DNS_REF,
    STORES_DERP_REF,
    STORES_HOST_REF,
    STORES_LIST_OF = 64 /* plus the element schema, as LIST_STORAGE names it */
};
#define TYPE_STORAGE(type, schema) \
    ((type) == NETMAP_T_I64       ? STORES_I64 \
         : (type) == NETMAP_T_U16 ? STORES_U16 \
         : (type) == NETMAP_T_BOOL || (type) == NETMAP_T_OPTBOOL || (type) == NETMAP_T_DNS_CAPS || \
             (type) == NETMAP_T_BADBITS \
         ? STORES_U8 \
         : (type) == NETMAP_T_STRING || (type) == NETMAP_T_DECIMAL || (type) == NETMAP_T_RAW || \
             (type) == NETMAP_T_BLOB || (type) == NETMAP_T_SSH_POLICY \
         ? STORES_STR \
         : (type) == NETMAP_T_LIST || (type) == NETMAP_T_MAP         ? LIST_STORAGE(schema) \
         : (type) == NETMAP_T_OBJECT                                 ? OBJECT_STORAGE(schema) \
         : (type) == NETMAP_T_TIME                                   ? STORES_TIME \
         : (type) == NETMAP_T_NODEKEY || (type) == NETMAP_T_DISCOKEY ? STORES_KEY \
                                                                     : 0)
/* A NETMAP_T_LIST or NETMAP_T_MAP field stores the typed list head of its elements' record
 * kind. */
#define LIST_STORAGE(schema) \
    (STORES_LIST_OF + \
     ((schema) == NETMAP_S_PATCH            ? NETMAP_S_NODE \
          : (schema) == NETMAP_S_IP_ITEM    ? NETMAP_S_PREFIX_ITEM \
          : (schema) == NETMAP_S_FILTER_DST ? NETMAP_S_FILTER_SRC \
          : (schema) == NETMAP_S_ID_ITEM    ? NETMAP_S_CHANGE \
                                            : (schema)))
/* An NETMAP_T_OBJECT field of a schema with a typed reference stores that reference. */
#define OBJECT_STORAGE(schema) \
    ((schema) == NETMAP_S_NODE       ? STORES_NODE_REF \
         : (schema) == NETMAP_S_DNS  ? STORES_DNS_REF \
         : (schema) == NETMAP_S_DERP ? STORES_DERP_REF \
         : (schema) == NETMAP_S_HOST ? STORES_HOST_REF \
                                     : STORES_OFF)
#define MEMBER_STORAGE(st, member) \
    _Generic(&((struct st *)0)->member, \
        int64_t *: STORES_I64, \
        uint8_t *: STORES_U8, \
        uint16_t *: STORES_U16, \
        struct nm_str *: STORES_STR, \
        struct nm_text_list *: STORES_LIST_OF + NETMAP_S_TEXT, \
        struct nm_prefix_list *: STORES_LIST_OF + NETMAP_S_PREFIX_ITEM, \
        struct nm_endpoint_list *: STORES_LIST_OF + NETMAP_S_ENDPOINT_ITEM, \
        struct nm_node_list *: STORES_LIST_OF + NETMAP_S_NODE, \
        struct nm_user_list *: STORES_LIST_OF + NETMAP_S_USER, \
        struct nm_resolver_list *: STORES_LIST_OF + NETMAP_S_RESOLVER, \
        struct nm_route_list *: STORES_LIST_OF + NETMAP_S_ROUTE, \
        struct nm_record_list *: STORES_LIST_OF + NETMAP_S_RECORD, \
        struct nm_derp_node_list *: STORES_LIST_OF + NETMAP_S_DERPNODE, \
        struct nm_region_list *: STORES_LIST_OF + NETMAP_S_REGION, \
        struct nm_filter_addr_list *: STORES_LIST_OF + NETMAP_S_FILTER_SRC, \
        struct nm_filter_rule_list *: STORES_LIST_OF + NETMAP_S_FILTER_RULE, \
        struct nm_filter_group_list *: STORES_LIST_OF + NETMAP_S_FILTER_GROUP, \
        struct nm_change_list *: STORES_LIST_OF + NETMAP_S_CHANGE, \
        nm_off *: STORES_OFF, \
        struct nm_node_ref *: STORES_NODE_REF, \
        struct nm_dns_ref *: STORES_DNS_REF, \
        struct nm_derp_ref *: STORES_DERP_REF, \
        struct nm_hostinfo_ref *: STORES_HOST_REF, \
        struct gotime *: STORES_TIME, \
        uint8_t(*)[32]: STORES_KEY)
/* offsetof(struct st, member), checked against the field's type tag. */
#define CHECKED_OFFSET(st, member, type, schema) \
    (offsetof(struct st, member) + \
     STATIC_CHECK(TYPE_STORAGE(type, schema) == MEMBER_STORAGE(st, member), \
                  #st "." #member " does not store " #type))
/* A row: struct st's member, its JSON key, its field type, and a NETMAP_T_OBJECT,
 * NETMAP_T_LIST or NETMAP_T_MAP's record schema. A new field type needs an enum nm_type entry,
 * a TYPE_STORAGE case, parsing, clone_fields and netmap_schema_equal
 * (netmap_schema_walk.c; the compiler names the latter's switch). */
#define FIELD_MEMBERS(st, member, name, type, schema) \
    name, CHECKED_OFFSET(st, member, type, schema), type, schema
#define FIELD(st, member, name, type, schema) {FIELD_MEMBERS(st, member, name, type, schema), 0, 0}
/* A node field that also sets bit in nm_node.present when it holds a value. */
#define PRESENCE_FIELD(member, name, type, bit) \
    {FIELD_MEMBERS(nm_node, member, name, type, 0), bit, 0}
static const struct nm_field response_fields[] = {
    FIELD(nm_response, debug_collect_services, "CollectServices", NETMAP_T_OPTBOOL, 0),
    FIELD(nm_response, control_time, "ControlTime", NETMAP_T_TIME, 0),
    FIELD(nm_response, self, "Node", NETMAP_T_OBJECT, NETMAP_S_NODE),
    FIELD(nm_response, peers, "Peers", NETMAP_T_LIST, NETMAP_S_NODE),
    FIELD(nm_response, changed, "PeersChanged", NETMAP_T_LIST, NETMAP_S_NODE),
    FIELD(nm_response, removed, "PeersRemoved", NETMAP_T_LIST, NETMAP_S_ID_ITEM),
    FIELD(nm_response, patches, "PeersChangedPatch", NETMAP_T_LIST, NETMAP_S_PATCH),
    FIELD(nm_response, seen, "PeerSeenChange", NETMAP_T_MAP, NETMAP_S_CHANGE),
    FIELD(nm_response, online, "OnlineChange", NETMAP_T_MAP, NETMAP_S_CHANGE),
    FIELD(nm_response, users, "UserProfiles", NETMAP_T_LIST, NETMAP_S_USER),
    FIELD(nm_response, domain, "Domain", NETMAP_T_STRING, 0),
    FIELD(nm_response, domain_audit_log_id, "DomainDataPlaneAuditLogID", NETMAP_T_STRING, 0),
    FIELD(nm_response, display_messages, "DisplayMessages", NETMAP_T_RAW, 0),
#if !defined(UTS_OMIT_DEBUG) || !defined(UTS_OMIT_CACHENETMAP) || !defined(UTS_OMIT_HEALTH)
    FIELD(nm_response, health, "Health", NETMAP_T_LIST, NETMAP_S_TEXT),
#endif
    FIELD(nm_response, derp, "DERPMap", NETMAP_T_OBJECT, NETMAP_S_DERP),
    FIELD(nm_response, dns, "DNSConfig", NETMAP_T_OBJECT, NETMAP_S_DNS),
    FIELD(nm_response, filter, "PacketFilter", NETMAP_T_LIST, NETMAP_S_FILTER_RULE),
    FIELD(nm_response, filters, "PacketFilters", NETMAP_T_MAP, NETMAP_S_FILTER_GROUP),
    FIELD(nm_response, keepalive, "KeepAlive", NETMAP_T_BOOL, 0),
    FIELD(nm_response, client_version, "ClientVersion", NETMAP_T_RAW, 0),
    FIELD(nm_response, ssh_policy, "SSHPolicy", NETMAP_T_SSH_POLICY, 0),
    FIELD(nm_response, ping, "PingRequest", NETMAP_T_OBJECT, NETMAP_S_PING),
#ifndef UTS_OMIT_LOGTAIL
    {.name = "Debug", .type = NETMAP_T_EMBED, .schema = NETMAP_S_DEBUG},
#endif
#if NETMAP_TKA
    FIELD(nm_response, tka, "TKAInfo", NETMAP_T_OBJECT, NETMAP_S_TKA_INFO),
#endif
};
#if NETMAP_TKA
static const struct nm_field tka_fields[] = {
    FIELD(nm_tka, head, "Head", NETMAP_T_STRING, 0),
    FIELD(nm_tka, disabled, "Disabled", NETMAP_T_BOOL, 0),
};
#endif
#ifndef UTS_OMIT_LOGTAIL
static const struct nm_field debug_fields[] = {
    FIELD(nm_response, disable_logtail, "DisableLogTail", NETMAP_T_BOOL, 0),
};
#endif
static const struct nm_field ping_fields[] = {
    FIELD(nm_ping, url, "URL", NETMAP_T_STRING, 0),
    FIELD(nm_ping, url_is_noise, "URLIsNoise", NETMAP_T_BOOL, 0),
    FIELD(nm_ping, log, "Log", NETMAP_T_BOOL, 0),
    FIELD(nm_ping, types, "Types", NETMAP_T_STRING, 0),
    FIELD(nm_ping, ip, "IP", NETMAP_T_STRING, 0),
    FIELD(nm_ping, payload, "Payload", NETMAP_T_BLOB, 0),
};
static const struct nm_field node_fields[] = {
    FIELD(nm_node, id, "ID", NETMAP_T_I64, 0),
    FIELD(nm_node, user, "User", NETMAP_T_I64, 0),
    FIELD(nm_node, sharer, "Sharer", NETMAP_T_I64, 0),
    FIELD(nm_node, stable_id, "StableID", NETMAP_T_STRING, 0),
    FIELD(nm_node, name, "Name", NETMAP_T_STRING, 0),
    PRESENCE_FIELD(key, "Key", NETMAP_T_NODEKEY, NETMAP_KEY_SET),
    PRESENCE_FIELD(disco_key, "DiscoKey", NETMAP_T_DISCOKEY, NETMAP_DISCO_SET),
    PRESENCE_FIELD(key_expiry, "KeyExpiry", NETMAP_T_TIME, NETMAP_EXPIRY_SET),
    PRESENCE_FIELD(last_seen, "LastSeen", NETMAP_T_TIME, NETMAP_SEEN_SET),
    PRESENCE_FIELD(online, "Online", NETMAP_T_OPTBOOL, NETMAP_ONLINE_SET),
    FIELD(nm_node, addresses, "Addresses", NETMAP_T_LIST, NETMAP_S_PREFIX_ITEM),
    FIELD(nm_node, allowed_ips, "AllowedIPs", NETMAP_T_LIST, NETMAP_S_PREFIX_ITEM),
    FIELD(nm_node, endpoints, "Endpoints", NETMAP_T_LIST, NETMAP_S_ENDPOINT_ITEM),
    FIELD(nm_node, legacy_derp, "DERP", NETMAP_T_STRING, 0),
    FIELD(nm_node, home_derp, "HomeDERP", NETMAP_T_I64, 0),
    FIELD(nm_node, hostinfo, "Hostinfo", NETMAP_T_OBJECT, NETMAP_S_HOST),
    FIELD(nm_node, cap, "Cap", NETMAP_T_I64, 0),
    FIELD(nm_node, tags, "Tags", NETMAP_T_LIST, NETMAP_S_TEXT),
    FIELD(nm_node, primary_routes, "PrimaryRoutes", NETMAP_T_LIST, NETMAP_S_PREFIX_ITEM),
    FIELD(nm_node, machine_authorized, "MachineAuthorized", NETMAP_T_BOOL, 0),
    FIELD(nm_node, expired, "Expired", NETMAP_T_BOOL, 0),
    FIELD(nm_node, wireguard_only, "IsWireGuardOnly", NETMAP_T_BOOL, 0),
    FIELD(nm_node, jailed, "IsJailed", NETMAP_T_BOOL, 0),
    FIELD(nm_node, unsigned_peer_api_only, "UnsignedPeerAPIOnly", NETMAP_T_BOOL, 0),
    FIELD(nm_node, masq4, "SelfNodeV4MasqAddrForThisPeer", NETMAP_T_STRING, 0),
    FIELD(nm_node, masq6, "SelfNodeV6MasqAddrForThisPeer", NETMAP_T_STRING, 0),
    FIELD(nm_node, exit_dns, "ExitNodeDNSResolvers", NETMAP_T_LIST, NETMAP_S_RESOLVER),
    PRESENCE_FIELD(dns_caps, "CapMap", NETMAP_T_DNS_CAPS, NETMAP_CAPS_SET),
};
static const struct nm_field patch_fields[] = {
    FIELD(nm_node, id, "NodeID", NETMAP_T_I64, 0),
    FIELD(nm_node, home_derp, "DERPRegion", NETMAP_T_I64, 0),
    FIELD(nm_node, cap, "Cap", NETMAP_T_I64, 0),
    FIELD(nm_node, endpoints, "Endpoints", NETMAP_T_LIST, NETMAP_S_ENDPOINT_ITEM),
    PRESENCE_FIELD(key, "Key", NETMAP_T_NODEKEY, NETMAP_KEY_SET),
    PRESENCE_FIELD(disco_key, "DiscoKey", NETMAP_T_DISCOKEY, NETMAP_DISCO_SET),
    PRESENCE_FIELD(key_expiry, "KeyExpiry", NETMAP_T_TIME, NETMAP_EXPIRY_SET),
    PRESENCE_FIELD(last_seen, "LastSeen", NETMAP_T_TIME, NETMAP_SEEN_SET),
    PRESENCE_FIELD(online, "Online", NETMAP_T_OPTBOOL, NETMAP_ONLINE_SET),
    PRESENCE_FIELD(dns_caps, "CapMap", NETMAP_T_DNS_CAPS, NETMAP_CAPS_SET),
};
_Static_assert(sizeof patch_fields / sizeof patch_fields[0] == 10,
               "apply_patch in netmap_delta.c copies each patch field but NodeID onto the stored "
               "node: give a new field its branch there, then update this count");
static const struct nm_field host_fields[] = {
    FIELD(nm_hostinfo, hostname, "Hostname", NETMAP_T_STRING, 0),
    FIELD(nm_hostinfo, os, "OS", NETMAP_T_STRING, 0),
    FIELD(nm_hostinfo, osversion, "OSVersion", NETMAP_T_STRING, 0),
    FIELD(nm_hostinfo, ssh_hostkeys, "sshHostKeys", NETMAP_T_LIST, NETMAP_S_TEXT),
};
static const struct nm_field user_fields[] = {
    FIELD(nm_user, id, "ID", NETMAP_T_I64, 0),
    FIELD(nm_user, login, "LoginName", NETMAP_T_STRING, 0),
    FIELD(nm_user, display, "DisplayName", NETMAP_T_STRING, 0),
    FIELD(nm_user, picture, "ProfilePicURL", NETMAP_T_STRING, 0),
    FIELD(nm_user, groups, "Groups", NETMAP_T_LIST, NETMAP_S_TEXT),
};
static const struct nm_field dns_fields[] = {
    FIELD(nm_dns, resolvers, "Resolvers", NETMAP_T_LIST, NETMAP_S_RESOLVER),
    FIELD(nm_dns, routes, "Routes", NETMAP_T_MAP, NETMAP_S_ROUTE),
    FIELD(nm_dns, fallback, "FallbackResolvers", NETMAP_T_LIST, NETMAP_S_RESOLVER),
    FIELD(nm_dns, domains, "Domains", NETMAP_T_LIST, NETMAP_S_TEXT),
    FIELD(nm_dns, proxied, "Proxied", NETMAP_T_BOOL, 0),
    FIELD(nm_dns, nameservers, "Nameservers", NETMAP_T_LIST, NETMAP_S_IP_ITEM),
    FIELD(nm_dns, cert_domains, "CertDomains", NETMAP_T_LIST, NETMAP_S_TEXT),
    FIELD(nm_dns, extra_records, "ExtraRecords", NETMAP_T_LIST, NETMAP_S_RECORD),
    FIELD(nm_dns, exit_filtered, "ExitNodeFilteredSet", NETMAP_T_LIST, NETMAP_S_TEXT),
    FIELD(nm_dns, temp_url, "TempCorpIssue13969", NETMAP_T_STRING, 0),
};
static const struct nm_field resolver_fields[] = {
    FIELD(nm_resolver, addr, "Addr", NETMAP_T_STRING, 0),
    FIELD(nm_resolver, bootstrap, "BootstrapResolution", NETMAP_T_LIST, NETMAP_S_IP_ITEM),
    FIELD(nm_resolver, use_with_exit, "UseWithExitNode", NETMAP_T_BOOL, 0),
};
static const struct nm_field route_fields[] = {
    [NETMAP_ENTRY_KEY] = FIELD(nm_route, domain, "", NETMAP_T_STRING, 0),
    [NETMAP_ENTRY_VALUE] = FIELD(nm_route, resolvers, "", NETMAP_T_LIST, NETMAP_S_RESOLVER),
};
static const struct nm_field record_fields[] = {
    FIELD(nm_record, name, "Name", NETMAP_T_STRING, 0),
    FIELD(nm_record, type, "Type", NETMAP_T_STRING, 0),
    FIELD(nm_record, value, "Value", NETMAP_T_STRING, 0),
};
static const struct nm_field derp_fields[] = {
    FIELD(nm_derp, home_params, "HomeParams", NETMAP_T_RAW, 0),
    FIELD(nm_derp, regions, "Regions", NETMAP_T_MAP, NETMAP_S_REGION),
    FIELD(nm_derp, omit_default, "omitDefaultRegions", NETMAP_T_BOOL, 0)};
/* DERPRegion and DERPNode declare these JSON fields without omitempty. Their rows are in Go's
 * struct order: netmap_json_derp.c writes them in row order, and Nodes must stay last. */
#define DERP_REQUIRED(st, member, name, type) {FIELD_MEMBERS(st, member, name, type, 0), 0, 1}
static const struct nm_field region_fields[] = {
    DERP_REQUIRED(nm_region, region_id, "RegionID", NETMAP_T_I64),
    DERP_REQUIRED(nm_region, code, "RegionCode", NETMAP_T_STRING),
    DERP_REQUIRED(nm_region, name, "RegionName", NETMAP_T_STRING),
    FIELD(nm_region, latitude, "Latitude", NETMAP_T_DECIMAL, 0),
    FIELD(nm_region, longitude, "Longitude", NETMAP_T_DECIMAL, 0),
    FIELD(nm_region, avoid, "Avoid", NETMAP_T_BOOL, 0),
    FIELD(nm_region, no_measure, "NoMeasureNoHome", NETMAP_T_BOOL, 0),
    FIELD(nm_region, nodes, "Nodes", NETMAP_T_LIST, NETMAP_S_DERPNODE),
};
static const struct nm_field derpnode_fields[] = {
    DERP_REQUIRED(nm_derp_node, name, "Name", NETMAP_T_STRING),
    DERP_REQUIRED(nm_derp_node, region_id, "RegionID", NETMAP_T_I64),
    DERP_REQUIRED(nm_derp_node, hostname, "HostName", NETMAP_T_STRING),
    FIELD(nm_derp_node, certname, "CertName", NETMAP_T_STRING, 0),
    FIELD(nm_derp_node, ipv4, "IPv4", NETMAP_T_STRING, 0),
    FIELD(nm_derp_node, ipv6, "IPv6", NETMAP_T_STRING, 0),
    FIELD(nm_derp_node, stun_port, "STUNPort", NETMAP_T_I64, 0),
    FIELD(nm_derp_node, stun_only, "STUNOnly", NETMAP_T_BOOL, 0),
    FIELD(nm_derp_node, derp_port, "DERPPort", NETMAP_T_I64, 0),
    FIELD(nm_derp_node, insecure, "InsecureForTests", NETMAP_T_BOOL, 0),
    FIELD(nm_derp_node, stun_test_ip, "STUNTestIP", NETMAP_T_STRING, 0),
    FIELD(nm_derp_node, port80, "CanPort80", NETMAP_T_BOOL, 0),
};
#undef DERP_REQUIRED
static const struct nm_field change_fields[] = {
    [NETMAP_ENTRY_KEY] = FIELD(nm_change, id, "", NETMAP_T_I64, 0),
    [NETMAP_ENTRY_VALUE] = FIELD(nm_change, value, "", NETMAP_T_BOOL, 0),
};
static const struct nm_field text_fields[] = {FIELD(nm_text, value, "", NETMAP_T_STRING, 0)};
static const struct nm_field prefix_fields[] = {{.name = "", .type = NETMAP_T_PREFIX}};
static const struct nm_field endpoint_fields[] = {{.name = "", .type = NETMAP_T_ENDPOINT}};
static const struct nm_field ip_fields[] = {{.name = "", .type = NETMAP_T_IP}};
static const struct nm_field filter_rule_fields[] = {
    FIELD(nm_filter_rule, rule_json, "\001rule", NETMAP_T_RAW, 0),
    FIELD(nm_filter_rule, srcs, "SrcIPs", NETMAP_T_LIST, NETMAP_S_FILTER_SRC),
    FIELD(nm_filter_rule, dsts, "DstPorts", NETMAP_T_LIST, NETMAP_S_FILTER_DST),
    {.name = "IPProto", .type = NETMAP_T_PROTOS, .schema = NETMAP_S_FILTER_PROTO},
    {.name = "SrcBits", .type = NETMAP_T_OLDBITS, .schema = NETMAP_S_FILTER_BITS},
    FIELD(nm_filter_rule, grants, "CapGrant", NETMAP_T_RAW, 0),
};
static const struct nm_field filter_src_fields[] = {{.name = "", .type = NETMAP_T_FILTERIP}};
static const struct nm_field filter_dst_fields[] = {
    {.name = "IP", .type = NETMAP_T_FILTERIP},
    {.name = "Ports", .type = NETMAP_T_EMBED, .schema = NETMAP_S_FILTER_PORTS},
    FIELD(nm_filter_addr, has_bits, "Bits", NETMAP_T_BADBITS, 0),
};
static const struct nm_field filter_port_fields[] = {
    FIELD(nm_filter_addr, first_port, "First", NETMAP_T_U16, 0),
    FIELD(nm_filter_addr, last_port, "Last", NETMAP_T_U16, 0),
};
static const struct nm_field filter_group_fields[] = {
    [NETMAP_ENTRY_KEY] = FIELD(nm_filter_group, name, "", NETMAP_T_STRING, 0),
    [NETMAP_ENTRY_VALUE] = FIELD(nm_filter_group, rules, "", NETMAP_T_LIST, NETMAP_S_FILTER_RULE),
};
/* A schema's fields and record size; scalar marks a list of bare JSON values. */
#define LAYOUT(fields, st, scalar) \
    {fields, sizeof(struct st), sizeof(fields) / sizeof((fields)[0]), scalar}
/* NETMAP_S_SKIP, NETMAP_S_FILTER_PROTO and NETMAP_S_FILTER_BITS have no fields: their values are
 * skipped or folded into the rule by netmap_parse.c. */
const struct nm_layout netmap_layouts[NETMAP_S_COUNT] = {
    [NETMAP_S_RESPONSE] = LAYOUT(response_fields, nm_response, 0),
    [NETMAP_S_NODE] = LAYOUT(node_fields, nm_node, 0),
    [NETMAP_S_HOST] = LAYOUT(host_fields, nm_hostinfo, 0),
    [NETMAP_S_USER] = LAYOUT(user_fields, nm_user, 0),
    [NETMAP_S_DNS] = LAYOUT(dns_fields, nm_dns, 0),
    [NETMAP_S_RESOLVER] = LAYOUT(resolver_fields, nm_resolver, 0),
    [NETMAP_S_ROUTE] = LAYOUT(route_fields, nm_route, 0),
    [NETMAP_S_RECORD] = LAYOUT(record_fields, nm_record, 0),
    [NETMAP_S_DERP] = LAYOUT(derp_fields, nm_derp, 0),
    [NETMAP_S_REGION] = LAYOUT(region_fields, nm_region, 0),
    [NETMAP_S_DERPNODE] = LAYOUT(derpnode_fields, nm_derp_node, 0),
    [NETMAP_S_CHANGE] = LAYOUT(change_fields, nm_change, 0),
    [NETMAP_S_TEXT] = LAYOUT(text_fields, nm_text, 1),
    [NETMAP_S_PREFIX_ITEM] = LAYOUT(prefix_fields, nm_prefix, 1),
    [NETMAP_S_ENDPOINT_ITEM] = LAYOUT(endpoint_fields, nm_endpoint, 1),
    [NETMAP_S_IP_ITEM] = LAYOUT(ip_fields, nm_prefix, 1),
    [NETMAP_S_ID_ITEM] = LAYOUT(change_fields, nm_change, 1),
    [NETMAP_S_PATCH] = LAYOUT(patch_fields, nm_node, 0),
    [NETMAP_S_FILTER_RULE] = LAYOUT(filter_rule_fields, nm_filter_rule, 0),
    [NETMAP_S_FILTER_SRC] = LAYOUT(filter_src_fields, nm_filter_addr, 1),
    [NETMAP_S_FILTER_DST] = LAYOUT(filter_dst_fields, nm_filter_addr, 0),
    [NETMAP_S_FILTER_PORTS] = LAYOUT(filter_port_fields, nm_filter_addr, 0),
    [NETMAP_S_FILTER_GROUP] = LAYOUT(filter_group_fields, nm_filter_group, 0),
    [NETMAP_S_PING] = LAYOUT(ping_fields, nm_ping, 0),
#ifndef UTS_OMIT_LOGTAIL
    [NETMAP_S_DEBUG] = LAYOUT(debug_fields, nm_response, 0),
#endif
#if NETMAP_TKA
    [NETMAP_S_TKA_INFO] = LAYOUT(tka_fields, nm_tka, 0),
#endif
};
#undef FIELD
#undef FIELD_MEMBERS
#undef PRESENCE_FIELD
#undef LAYOUT
#undef CHECKED_OFFSET
#undef MEMBER_STORAGE
#undef OBJECT_STORAGE
#undef LIST_STORAGE
#undef TYPE_STORAGE
