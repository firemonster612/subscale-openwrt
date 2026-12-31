/* Validate transit registrations and keep connector address mappings in wire order.
 * Behavior follows feature/conn25/{conn25,connector,api}.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/loop.h"
#include "base/netaddr.h"
#include "conn25/conn25.h"
#include "conn25/conn25_internal.h"
#include "netmap/netmap.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

enum transit_code {
    TRANSIT_OK,
    TRANSIT_FULL,
    TRANSIT_DUPLICATE,
    TRANSIT_NO_PEER_IP,
    TRANSIT_FAMILY_MISMATCH,
    TRANSIT_UNKNOWN_APP,
    TRANSIT_DENIED,
    TRANSIT_OUTSIDE_POOL,
};

struct transit_request {
    struct netaddr transit, destination;
    char app[CONN25_APP_NAME];
};
struct transit_mapping {
    struct transit_request request;
    struct netaddr peer;
    uint64_t expires;
};

static struct transit_mapping conn25_mappings[CONN25_MAPPING_MAX];
static size_t conn25_mapping_count;

void conn25_mappings_reset(void)
{
    conn25_mapping_count = 0;
}

static void expire_mappings(void)
{
    uint64_t now = loop_now();
    size_t count = 0;
    for (size_t i = 0; i < conn25_mapping_count; i++)
        if (conn25_mappings[i].expires > now)
            conn25_mappings[count++] = conn25_mappings[i];
    conn25_mapping_count = count;
}

int conn25_transit_destination(const struct netaddr *addr)
{
    return conn25_configured() &&
        conn25_pool_contains(
               &conn25_config()->pools[CONN25_V4_TRANSIT + netaddr_slot(addr->family)], addr);
}

const struct netaddr *conn25_real_for_transit(const struct netaddr *source,
                                              const struct netaddr *transit)
{
    uint64_t now = loop_now();
    for (size_t i = 0; i < conn25_mapping_count; i++) {
        const struct transit_mapping *m = &conn25_mappings[i];
        if (m->expires > now && netaddr_ip_equal(source, &m->peer) &&
            netaddr_ip_equal(transit, &m->request.transit))
            return &m->request.destination;
    }
    return NULL;
}

static int mapping_compare(const struct transit_mapping *a, const struct transit_mapping *b)
{
    int order = conn25_addr_compare(&a->peer, &b->peer);
    if (!order)
        order = strcmp(a->request.app, b->request.app);
    return order ? order : conn25_addr_compare(&a->request.transit, &b->request.transit);
}

static enum transit_code store_mapping(const struct netaddr *peer,
                                       const struct transit_request *req)
{
    for (size_t i = 0; i < conn25_mapping_count; i++) {
        const struct transit_mapping *m = &conn25_mappings[i];
        if (netaddr_ip_equal(peer, &m->peer) &&
            netaddr_ip_equal(&req->transit, &m->request.transit)) {
            conn25_mapping_count--;
            memmove(conn25_mappings + i, conn25_mappings + i + 1,
                    (conn25_mapping_count - i) * sizeof *m);
            break;
        }
    }
    if (conn25_mapping_count == CONN25_MAPPING_MAX)
        return TRANSIT_FULL;
    enum {
        TRANSIT_EXPIRY_MS = 60 * 60 * 1000
    };
    struct transit_mapping m = {
        .request = *req, .peer = *peer, .expires = loop_now() + TRANSIT_EXPIRY_MS};
    size_t i = conn25_mapping_count++;
    while (i && mapping_compare(&conn25_mappings[i - 1], &m) > 0) {
        conn25_mappings[i] = conn25_mappings[i - 1];
        i--;
    }
    conn25_mappings[i] = m;
    return TRANSIT_OK;
}

static void first_peer_addresses(struct netaddr ips[NETADDR_SLOTS], const struct netmap *map,
                                 const struct nm_node *peer)
{
    for (const struct nm_prefix *p = peer ? netmap_first(map, peer->addresses) : NULL; p;
         p = netmap_next(map, p)) {
        struct netaddr ip = prefix_addr(&p->prefix);
        enum netaddr_slot slot = netaddr_slot(ip.family);
        if (!ips[slot].family && prefix_is_single(&p->prefix) && netaddr_is_tailscale(&ip))
            ips[slot] = ip;
    }
}

static int read_address(struct netaddr *addr, const char *obj, size_t n, const char *key)
{
    size_t len;
    const char *value = json_value_member(obj, n, key, &len);
    if (!value || json_value_is_null(value, len))
        return 0;
    char text[NETADDR_TEXT_MAX];
    size_t decoded;
    if (json_value_string_n(value, len, text, sizeof text, &decoded) || decoded != strlen(text))
        return -1;
    if (decoded && netaddr_parse(addr, text))
        return -1;
    netaddr_unmap(addr);
    return 0;
}

static int read_request(struct transit_request *req, const char *item, size_t n)
{
    if (*item != '{' && !json_value_is_null(item, n))
        return -1;
    size_t len;
    const char *app = json_value_member(item, n, "app", &len);
    size_t decoded;
    if (app && !json_value_is_null(app, len) &&
        (json_value_string_n(app, len, req->app, sizeof req->app, &decoded) ||
         decoded != strlen(req->app)))
        return -1;
    return read_address(&req->transit, item, n, "transitIP") ||
            read_address(&req->destination, item, n, "destinationIP")
        ? -1
        : 0;
}

static int read_batch(struct transit_request *batch, const char *body, size_t len)
{
    if (!json_value_object_or_null(body, len))
        return -1;
    size_t size, cursor = 0, n;
    const char *list = json_value_member(body, len, "transitIPs", &size);
    if (!list || json_value_is_null(list, size))
        return 0;
    if (*list != '[')
        return -1;
    const char *item;
    unsigned count = 0;
    while ((item = json_value_item(list, size, &cursor, &n))) {
        if (count == CONN25_BATCH_MAX || read_request(&batch[count], item, n))
            return -1;
        count++;
    }
    return (int)count;
}

static enum transit_code register_address(const struct netaddr ips[NETADDR_SLOTS],
                                          const struct transit_request *req)
{
    const struct netaddr *transit = &req->transit;
    if ((transit->family == AF_INET) != (req->destination.family == AF_INET))
        return TRANSIT_FAMILY_MISMATCH;
    enum conn25_pool_id pool = transit->family == AF_INET ? CONN25_V4_TRANSIT : CONN25_V6_TRANSIT;
    if (!conn25_pool_contains(&conn25_config()->pools[pool], transit))
        return TRANSIT_OUTSIDE_POOL;
    if (!req->destination.family)
        return TRANSIT_FAMILY_MISMATCH;
    const struct netaddr *peer = &ips[netaddr_slot(transit->family)];
    return peer->family ? store_mapping(peer, req) : TRANSIT_NO_PEER_IP;
}

static void write_result(struct json_w *w, enum transit_code code)
{
    static const char *const messages[] = {
        [TRANSIT_FULL] = "Transit IP mapping table is full",
        [TRANSIT_DUPLICATE] = "Duplicate transit address in ConnectorTransitIPRequest",
        [TRANSIT_NO_PEER_IP] = "No peer IP found with matching IP family",
        [TRANSIT_FAMILY_MISMATCH] =
            "Transit and Destination addresses must have matching IP family",
        [TRANSIT_UNKNOWN_APP] = "The App name in the request does not match a configured App",
        [TRANSIT_DENIED] = "You do not have permission to use this App",
        [TRANSIT_OUTSIDE_POOL] = "The transit address is not in a configured transit IP pool",
    };
    json_obj(w);
    if (code) {
        json_key_i64(w, "code", code);
        json_key_str(w, "message", messages[code]);
    }
    json_obj_end(w);
}

int conn25_register(struct json_w *w, const struct netmap *map, const struct netaddr *remote,
                    const char *body, size_t len)
{
    struct transit_request batch[CONN25_BATCH_MAX] = {0};
    int count = read_batch(batch, body, len);
    if (count < 0)
        return -1;
    json_obj(w);
    if (count) {
        const struct nm_node *peer = netmap_source_node(map, remote);
        struct netaddr ips[NETADDR_SLOTS] = {0};
        first_peer_addresses(ips, map, peer);
        expire_mappings();
        json_key(w, "transitIPs");
        json_arr(w);
        uint32_t seen = 0;
        for (int i = 0; i < count; i++) {
            const struct transit_request *req = &batch[i];
            enum transit_code code = TRANSIT_OK;
            for (int j = 0; j < i; j++)
                if ((seen & (UINT32_C(1) << j)) &&
                    netaddr_ip_equal(&req->transit, &batch[j].transit)) {
                    code = TRANSIT_DUPLICATE;
                    break;
                }
            if (!code && !conn25_granted(map, peer, remote, req->app))
                code = TRANSIT_DENIED;
            else if (!code && !conn25_find_app(req->app))
                code = TRANSIT_UNKNOWN_APP;
            else if (!code) {
                code = register_address(ips, req);
                seen |= UINT32_C(1) << i;
            }
            write_result(w, code);
        }
        json_arr_end(w);
    }
    json_obj_end(w);
    return 0;
}

static void write_addresses(struct json_w *w, const struct transit_mapping **mapping,
                            const struct transit_mapping *end)
{
    const struct transit_mapping *first = *mapping;
    json_obj(w);
    if (*first->request.app)
        json_key_str(w, "app", first->request.app);
    json_key(w, "addresses");
    json_arr(w);
    for (; *mapping != end && netaddr_ip_equal(&(*mapping)->peer, &first->peer) &&
         !strcmp((*mapping)->request.app, first->request.app);
         (*mapping)++) {
        char ip[NETADDR_TEXT_MAX];
        json_obj(w);
        netaddr_format(&(*mapping)->request.destination, ip, sizeof ip);
        json_key_str(w, "destinationIP", ip);
        netaddr_format(&(*mapping)->request.transit, ip, sizeof ip);
        json_key_str(w, "transitIP", ip);
        json_obj_end(w);
    }
    json_arr_end(w);
    json_obj_end(w);
}

void conn25_connector_state(struct json_w *w)
{
    expire_mappings();
    if (!conn25_mapping_count)
        return;
    json_key(w, "connector");
    json_obj(w);
    json_key(w, "peers");
    json_arr(w);
    const struct transit_mapping *m = conn25_mappings, *end = m + conn25_mapping_count;
    while (m != end) {
        char ip[NETADDR_TEXT_MAX];
        struct netaddr peer = m->peer;
        netaddr_format(&peer, ip, sizeof ip);
        json_obj(w);
        json_key_str(w, "clientIP", ip);
        json_key(w, "apps");
        json_arr(w);
        while (m != end && netaddr_ip_equal(&m->peer, &peer))
            write_addresses(w, &m, end);
        json_arr_end(w);
        json_obj_end(w);
    }
    json_arr_end(w);
    json_obj_end(w);
}
