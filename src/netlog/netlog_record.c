/* Count and encode one audit record, after Tailscale wgengine/netlog/record.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "netlog/netlog_record.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

enum {
    NETLOG_FLOW_SLOTS = 2 * NETLOG_FLOWS
};
_Static_assert(!(NETLOG_FLOW_SLOTS & (NETLOG_FLOW_SLOTS - 1)), "flow slots are a power of two");
_Static_assert(NETLOG_NODE_BYTES < UINT16_MAX, "metadata offsets fit in uint16_t");

void netlog_record_begin(struct netlog_record *r, struct timespec start)
{
    r->start = start;
    r->flows = r->nodes = r->used = 0;
    memset(r->slots, 0, sizeof r->slots);
}

static int addr_compare(const struct netaddr *a, const struct netaddr *b)
{
    if (a->family != b->family)
        return a->family < b->family ? -1 : 1;
    int order = memcmp(a->ip, b->ip, netaddr_ip_len(a->family));
    return order ? order : (int)a->port - (int)b->port;
}

static int tuple_compare(const struct netlog_connection *a, const struct netlog_connection *b)
{
    int order = addr_compare(&a->src, &b->src);
    if (!order)
        order = addr_compare(&a->dst, &b->dst);
    return order ? order : (int)a->proto - (int)b->proto;
}

static int connection_compare(const struct netlog_connection *a, const struct netlog_connection *b)
{
    return a->traffic == b->traffic ? tuple_compare(a, b) : (int)a->traffic - (int)b->traffic;
}

static int add_nodes(struct netlog_record *r, const struct netmap *map, const struct nm_node *src,
                     const struct nm_node *dst)
{
    size_t used = r->used;
    if (!netlog_record_node(r, map, src) && !netlog_record_node(r, map, dst))
        return 0;
    size_t kept = 0;
    for (size_t i = 0; i < r->nodes; i++)
        if (r->node[i].id_offset < used)
            r->node[kept++] = r->node[i];
    r->nodes = kept;
    r->used = used;
    return -1;
}

static int physical(const struct netlog_connection *conn)
{
    return conn->traffic == NETLOG_PHYSICAL;
}

static uint16_t *flow_slot(struct netlog_record *r, const struct netlog_connection *conn)
{
    uint32_t a = netaddr_hash(conn->src.family, conn->src.ip) ^ conn->src.port;
    uint32_t b = netaddr_hash(conn->dst.family, conn->dst.ip) ^ conn->dst.port;
    size_t at = (31u * a + b + conn->proto + (unsigned)physical(conn)) & (NETLOG_FLOW_SLOTS - 1);
    while (r->slots[at]) {
        const struct netlog_connection *key = &r->flow[r->slots[at] - 1].conn;
        if (physical(key) == physical(conn) && !tuple_compare(key, conn))
            break;
        at = (at + 1) & (NETLOG_FLOW_SLOTS - 1);
    }
    return &r->slots[at];
}

struct netlog_flow *netlog_record_lookup(struct netlog_record *r,
                                         const struct netlog_connection *conn)
{
    uint16_t slot = *flow_slot(r, conn);
    return slot ? &r->flow[slot - 1] : NULL;
}

struct netlog_flow *netlog_record_reserve(struct netlog_record *r,
                                          const struct netlog_connection *conn,
                                          const struct netmap *map, const struct nm_node *src,
                                          const struct nm_node *dst)
{
    uint16_t *slot = flow_slot(r, conn);
    if (!*slot) {
        if (r->flows == NETLOG_FLOWS || add_nodes(r, map, src, dst))
            return NULL;
        r->flow[r->flows++] = (struct netlog_flow){.conn = *conn};
        *slot = (uint16_t)r->flows;
    }
    return &r->flow[*slot - 1];
}

static void field(struct json_w *w, const char *key, const char *s, size_t len)
{
    json_key(w, key);
    json_str_plain(w, s, len);
}

static void addresses(struct json_w *w, const struct netmap *map, const struct nm_node *node)
{
    const struct netprefix *addr[NETADDR_SLOTS] = {0};
    for (const struct nm_prefix *p = netmap_first(map, node->addresses); p; p = netmap_next(map, p))
        if (prefix_is_single(&p->prefix))
            addr[netaddr_slot(p->prefix.family)] = &p->prefix;
    if (!addr[NETADDR_V4] && !addr[NETADDR_V6])
        return;
    json_key(w, "addresses");
    json_arr(w);
    for (enum netaddr_slot i = NETADDR_V4; i < NETADDR_SLOTS; i++) {
        if (!addr[i])
            continue;
        struct netaddr a = prefix_addr(addr[i]);
        char text[NETADDR_TEXT_MAX];
        if (!netaddr_format(&a, text, sizeof text))
            json_str_plain(w, text, strlen(text));
    }
    json_arr_end(w);
}

static void tags(struct json_w *w, const struct netmap *map, const struct nm_node *node)
{
    json_key(w, "tags");
    json_arr(w);
    const char *last = NULL;
    for (;;) {
        const struct nm_text *next = NULL;
        for (const struct nm_text *tag = netmap_first(map, node->tags); tag;
             tag = netmap_next(map, tag)) {
            const char *s = netmap_string(map, tag->value);
            if ((!last || strcmp(s, last) > 0) &&
                (!next || strcmp(s, netmap_string(map, next->value)) < 0))
                next = tag;
        }
        if (!next || w->overflow)
            break;
        last = netmap_string(map, next->value);
        json_str_plain(w, last, next->value.len);
    }
    json_arr_end(w);
}

static void node_json(struct json_w *w, const struct netmap *map, const struct nm_node *node)
{
    json_obj(w);
    field(w, "nodeId", netmap_string(map, node->stable_id), node->stable_id.len);
    const char *name = netmap_string(map, node->name);
    size_t len = node->name.len;
    if (len && name[len - 1] == '.')
        len--;
    if (len)
        field(w, "name", name, len);
    addresses(w, map, node);
    const struct nm_hostinfo *host = netmap_at(map, node->hostinfo);
    if (host && host->os.len)
        field(w, "os", netmap_string(map, host->os), host->os.len);
    if (node->tags.first.off)
        tags(w, map, node);
    else {
        const struct nm_user *user = netmap_user(map, node->user);
        if (user && user->login.len)
            field(w, "user", netmap_string(map, user->login), user->login.len);
    }
    json_obj_end(w);
}

int netlog_record_node(struct netlog_record *r, const struct netmap *map,
                       const struct nm_node *node)
{
    if (!node)
        return 0;
    for (size_t i = 0; i < r->nodes; i++)
        if (r->node[i].id == node->id)
            return 0;
    if (r->nodes == NETLOG_NODES || node->stable_id.len + 1u > sizeof r->metadata - r->used)
        return -1;
    size_t offset = r->used + node->stable_id.len + 1u;
    struct json_w w;
    json_w_init(&w, r->metadata + offset, sizeof r->metadata - offset);
    node_json(&w, map, node);
    if (w.overflow)
        return -1;

    memcpy(r->metadata + r->used, netmap_string(map, node->stable_id), node->stable_id.len);
    r->metadata[offset - 1] = 0;
    struct netlog_node entry = {node->id, (uint16_t)r->used, (uint16_t)node->stable_id.len,
                                (uint16_t)offset, (uint16_t)w.len};
    size_t i = r->nodes;
    while (i > 1 &&
           strcmp(r->metadata + entry.id_offset, r->metadata + r->node[i - 1].id_offset) < 0) {
        r->node[i] = r->node[i - 1];
        i--;
    }
    r->node[i] = entry;
    r->nodes++;
    r->used = offset + w.len;
    return 0;
}

static void record_time(struct json_w *w, const char *name, struct timespec ts)
{
    char time[40];
    fmt_time(time, sizeof time, ts.tv_sec, (uint32_t)ts.tv_nsec, 0);
    json_key_str(w, name, time);
}

static void endpoint(struct json_w *w, const char *name, const struct netaddr *addr)
{
    if (addr->family) {
        char text[NETADDR_PORT_TEXT_MAX];
        netaddr_format_port(addr, text, sizeof text);
        json_key_str(w, name, text);
    }
}

static void flow_json(struct json_w *w, const struct netlog_flow *f)
{
    static const char *const count_key[] = {"txPkts", "txBytes", "rxPkts", "rxBytes"};
    json_obj(w);
    if (f->conn.proto)
        json_key_u64(w, "proto", f->conn.proto);
    endpoint(w, "src", &f->conn.src);
    endpoint(w, "dst", &f->conn.dst);
    for (size_t i = 0; i < sizeof f->count / sizeof f->count[0]; i++)
        if (f->count[i])
            json_key_u64(w, count_key[i], f->count[i]);
    json_obj_end(w);
}

static void redact(struct netlog_connection *conn)
{
    if (!conn->redact)
        return;
    conn->proto = 0;
    conn->src.port = conn->dst.port = 0;
    if (conn->redact & NETLOG_REDACT_SRC)
        conn->src = (struct netaddr){0};
    if (conn->redact & NETLOG_REDACT_DST)
        conn->dst = (struct netaddr){0};
}

static void traffic_json(struct json_w *w, struct netlog_record *r)
{
    static const char *const keys[] = {"virtualTraffic", "subnetTraffic", "exitTraffic",
                                       "physicalTraffic"};
    uint16_t order[NETLOG_FLOWS] = {0};
    for (size_t i = 0; i < r->flows; i++) {
        redact(&r->flow[i].conn);
        size_t j = i;
        while (j && connection_compare(&r->flow[i].conn, &r->flow[order[j - 1]].conn) < 0) {
            order[j] = order[j - 1];
            j--;
        }
        order[j] = (uint16_t)i;
    }
    unsigned group = NETLOG_TRAFFIC_TYPES;
    for (size_t i = 0; i < r->flows;) {
        struct netlog_flow flow = r->flow[order[i++]];
        while (i < r->flows && !connection_compare(&flow.conn, &r->flow[order[i]].conn)) {
            for (size_t j = 0; j < sizeof flow.count / sizeof *flow.count; j++)
                flow.count[j] += r->flow[order[i]].count[j];
            i++;
        }
        if (flow.conn.traffic != group) {
            if (group != NETLOG_TRAFFIC_TYPES)
                json_arr_end(w);
            group = flow.conn.traffic;
            json_key(w, keys[group]);
            json_arr(w);
        }
        flow_json(w, &flow);
    }
    if (r->flows)
        json_arr_end(w);
}

void netlog_record_json(struct json_w *w, struct netlog_record *r, struct timespec end)
{
    const struct netlog_node *self = r->node;
    if (r->nodes)
        field(w, "nodeId", r->metadata + self->id_offset, self->id_len);
    else
        json_key_str(w, "nodeId", "");
    record_time(w, "start", r->start);
    record_time(w, "end", end);
    if (r->nodes) {
        json_key(w, "srcNode");
        json_raw(w, r->metadata + self->offset, self->len);
    }
    if (r->nodes > 1) {
        json_key(w, "dstNodes");
        json_arr(w);
        for (size_t i = 1; i < r->nodes; i++)
            json_raw(w, r->metadata + r->node[i].offset, r->node[i].len);
        json_arr_end(w);
    }
    traffic_json(w, r);
}
