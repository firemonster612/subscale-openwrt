/* Full tailcfg.Node output, including fields maintained by peer mutations.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/key.h"
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include "netmap/netmap_json.h"
#include "netmap/netmap_json_internal.h"
#include "netmap/netmap_key.h"
#include "netmap/netmap_metadata.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>
#include <strings.h>

void netmap_json_node_endpoints(struct json_w *w, const struct netmap *m,
                                const struct nm_node *node)
{
    json_key(w, "Endpoints");
    json_arr(w);
    for (const struct nm_endpoint *e = netmap_first(m, node->endpoints); e; e = netmap_next(m, e)) {
        struct netaddr a = netmap_endpoint_addr(e);
        char text[320], ip[64];
        if (e->zone.len) {
            netaddr_format(&a, ip, sizeof ip);
            fmt(text, sizeof text, "[%s%%%s]:%u", ip, netmap_string(m, e->zone), e->port);
        } else
            netaddr_format_port(&a, text, sizeof text);
        json_str(w, text, strlen(text));
    }
    json_arr_end(w);
}

void netmap_display_names(const struct netmap *m, const struct nm_node *node, char name[static 256],
                          char host[static 64])
{
    char suffix[256];
    netmap_magic_dns_suffix(m, suffix, sizeof suffix);
    const char *full = netmap_string(m, node->name);
    size_t n = strlen(full), sn = strlen(suffix);
    if (n && full[n - 1] == '.')
        n--;
    if (sn && n > sn && full[n - sn - 1] == '.' && !memcmp(full + n - sn, suffix, sn))
        n -= sn + 1;
    fmt(name, 256, "%.*s", (int)n, full);
    const struct nm_hostinfo *hi = netmap_at(m, node->hostinfo);
    const char *raw = hi ? netmap_string(m, hi->hostname) : "";
    size_t hn = strlen(raw), len = 0;
    static const char *const common[] = {".local", ".localdomain", ".lan"};
    for (unsigned i = 0; i < sizeof common / sizeof common[0]; i++) {
        size_t size = strlen(common[i]);
        if (hn >= size && !memcmp(raw + hn - size, common[i], size))
            hn -= size;
    }
    if (hn > 63)
        hn = 63;
    size_t start = 0;
    while (start < hn && !ascii_is_alnum(raw[start]))
        start++;
    while (hn > start && !ascii_is_alnum(raw[hn - 1]))
        hn--;
    for (size_t i = start; i < hn; i++) {
        unsigned char c = (unsigned char)raw[i];
        if (ascii_is_upper(c))
            c += 'a' - 'A';
        if (ascii_is_lower(c) || ascii_is_digit(c) || c == '-')
            host[len++] = (char)c;
        else if (i != start && i != hn - 1 && (c == ' ' || c == '.' || c == '@' || c == '_'))
            host[len++] = '-';
    }
    while (len && host[len - 1] == '-')
        len--;
    host[len] = 0;
    if (!name[0]) {
        if (host[0])
            fmt_copy(name, 256, host);
        else
            key_node_text(name, netmap_node_key(node));
        host[0] = 0;
    }
    if (!strcasecmp(name, host))
        host[0] = 0;
}

static void display_names(struct json_w *w, const struct netmap *m, const struct nm_node *node)
{
    char name[256], host[64], combined[336];
    netmap_display_names(m, node, name, host);
    fmt(combined, sizeof combined, host[0] ? "%s (%s)" : "%s", name, host);
    json_key_str(w, "ComputedName", name);
    json_key_str(w, "ComputedNameWithHost", combined);
}

typedef void node_cap_writer(struct json_w *w, const struct netmap *m, const struct nm_node *node);

static void cloned_caps(struct json_w *w, const struct netmap *m, const struct nm_node *node)
{
    if (!node->capmap.len)
        return;
    json_key(w, "CapMap");
    size_t cursor = 0, n;
    char key[JSON_KEY_MAX], after[JSON_KEY_MAX] = "";
    const char *caps = netmap_string(m, node->capmap);
    const char *value;
    json_obj(w);
    while ((value = UTS_HAS_TAILDROP
                ? json_value_next_key(caps, node->capmap.len, after, key, sizeof key, &n)
                : json_value_next(caps, node->capmap.len, &cursor, key, sizeof key, &n))) {
        json_key(w, key);
        if (json_value_is_null(value, n))
            json_raw(w, "[]", 2);
        else
            json_raw(w, value, n);
        if (UTS_HAS_TAILDROP)
            fmt_copy(after, sizeof after, key);
    }
    json_obj_end(w);
}

static void view_caps(struct json_w *w, const struct netmap *m, const struct nm_node *node)
{
    if (node->capmap.len) {
        json_key(w, "CapMap");
        json_raw(w, netmap_string(m, node->capmap), node->capmap.len);
    }
}

static void node_tail(struct json_w *w, const struct netmap *m, const struct nm_node *node,
                      node_cap_writer *write_caps)
{
    if (node->tags.first.off) {
        json_key(w, "Tags");
        netmap_json_texts(w, m, node->tags);
    }
    if (node->primary_routes.first.off) {
        json_key(w, "PrimaryRoutes");
        netmap_json_prefixes(w, m, node->primary_routes, NETMAP_PREFIX_BITS);
    }
    if (node->last_seen.present)
        netmap_json_time(w, "LastSeen", &node->last_seen);
    if (node->online)
        json_key_bool(w, "Online", node->online == NETMAP_ONLINE);
    if (node->machine_authorized)
        json_key_bool(w, "MachineAuthorized", 1);
    netmap_json_metadata(w, m, node, NM_META_CAPABILITIES);
    write_caps(w, m, node);
    if (node->unsigned_peer_api_only)
        json_key_bool(w, "UnsignedPeerAPIOnly", 1);
    display_names(w, m, node);
    netmap_json_metadata(w, m, node, NM_META_DATA_PLANE_AUDIT_LOG_ID);
    if (node->expired)
        json_key_bool(w, "Expired", 1);
    netmap_json_metadata(w, m, node, NM_META_MASQ4);
    netmap_json_metadata(w, m, node, NM_META_MASQ6);
    if (node->wireguard_only)
        json_key_bool(w, "IsWireGuardOnly", 1);
    netmap_json_metadata(w, m, node, NM_META_IS_JAILED);
    netmap_json_metadata(w, m, node, NM_META_EXIT_NODE_DNS_RESOLVERS);
    netmap_json_metadata(w, m, node, NM_META_STABLE_TAILNET_ID);
}

static void write_node(struct json_w *w, const struct netmap *m, const struct nm_node *node,
                       node_cap_writer *write_caps)
{
    json_obj(w);
    json_key_i64(w, "ID", node->id);
    json_key_str(w, "StableID", netmap_string(m, node->stable_id));
    json_key_str(w, "Name", netmap_string(m, node->name));
    json_key_i64(w, "User", node->user);
    if (node->sharer)
        json_key_i64(w, "Sharer", node->sharer);
    char node_key[KEY_NODE_TEXT_MAX];
    key_node_text(node_key, netmap_node_key(node));
    json_key_str(w, "Key", node_key);
    if (node->key_expiry.present && node->key_expiry.sec)
        netmap_json_time(w, "KeyExpiry", &node->key_expiry);
    netmap_json_metadata(w, m, node, NM_META_KEY_SIGNATURE);
    netmap_json_metadata(w, m, node, NM_META_MACHINE);
    if (!key_disco_is_zero(netmap_node_disco_key(node))) {
        char disco_key[KEY_DISCO_TEXT_MAX];
        key_disco_text(disco_key, netmap_node_disco_key(node));
        json_key_str(w, "DiscoKey", disco_key);
    }
    json_key(w, "Addresses");
    netmap_json_prefixes(w, m, node->addresses, NETMAP_PREFIX_BITS);
    if (node->allowed_ips.nonnil || node->allowed_ips.first.off) {
        json_key(w, "AllowedIPs");
        netmap_json_prefixes(w, m, node->allowed_ips, NETMAP_PREFIX_BITS);
    }
    if (node->endpoints.first.off)
        netmap_json_node_endpoints(w, m, node);
    if (node->home_derp)
        json_key_i64(w, "HomeDERP", node->home_derp);
    netmap_json_metadata(w, m, node, NM_META_HOSTINFO);
    netmap_json_metadata(w, m, node, NM_META_CREATED);
    if (node->cap)
        json_key_i64(w, "Cap", node->cap);
    node_tail(w, m, node, write_caps);
    json_obj_end(w);
}

/* Node.Clone writes a nil capability as []. */
void netmap_json_node(struct json_w *w, const struct netmap *m, const struct nm_node *node)
{
    write_node(w, m, node, cloned_caps);
}

void netmap_json_node_view(struct json_w *w, const struct netmap *m, const struct nm_node *node)
{
    write_node(w, m, node, view_caps);
}
