/* Snapshot routers for the same prefix, after Tailscale net/routecheck.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "netmap/netmap_routecheck.h"
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include "netmap/netmap_internal.h"
#include "netmap/netmap_traffic.h"
#include "proto/json_write.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>

#define REACHABILITY_CAP "client-side-reachability"
#define ROUTECHECK_CAP "client-side-reachability-routecheck"

int netmap_routecheck_enabled(const struct netmap *map)
{
    const struct nm_node *self = map ? netmap_self(map) : NULL;
    return netmap_node_has_cap(map, self, REACHABILITY_CAP) &&
        netmap_node_has_cap(map, self, ROUTECHECK_CAP);
}

static bool advertised(const struct netmap *map, const struct nm_node *node,
                       const struct netprefix *p)
{
    for (const struct nm_prefix *a = netmap_first(map, node->addresses); a;
         a = netmap_next(map, a)) {
        if (prefix_equal(p, &a->prefix))
            return false;
    }
    return true;
}

static uint64_t router_hash(const struct netmap *map, const struct nm_node *node)
{
    uint64_t hash = netmap_fnv1a(node->full_hash, &node->online, sizeof node->online);
    bool router = false;
    for (const struct nm_prefix *a = netmap_first(map, node->allowed_ips); a;
         a = netmap_next(map, a)) {
        if (advertised(map, node, &a->prefix)) {
            hash = netmap_fnv1a(hash, &a->prefix, sizeof a->prefix);
            router = true;
        }
    }
    return router ? hash : 0;
}

uint64_t netmap_routecheck_routers(const struct netmap *map)
{
    uint64_t hash = NETMAP_FNV_OFFSET;
    for (const struct nm_node *n = netmap_first(map, netmap_state(map)->peers); n;
         n = netmap_next(map, n))
        hash += router_hash(map, n);
    return hash;
}

static unsigned families(const struct netmap *map, const struct nm_node *self)
{
    unsigned mask = 0;
    for (const struct nm_prefix *a = netmap_first(map, self->addresses); a; a = netmap_next(map, a))
        mask |= 1u << netaddr_slot(a->prefix.family);
    return mask;
}

static struct netaddr probe_address(const struct netmap *map, const struct nm_node *n,
                                    unsigned mask)
{
    for (const struct nm_prefix *a = netmap_first(map, n->addresses); a; a = netmap_next(map, a))
        if (mask & (1u << netaddr_slot(a->prefix.family)))
            return prefix_addr(&a->prefix);
    return (struct netaddr){0};
}

static void peer_json(struct json_w *w, const struct netmap *map, const struct nm_node *node,
                      const struct netaddr *addr)
{
    char text[NETADDR_PREFIX_TEXT_MAX];
    netaddr_format(addr, text, sizeof text);
    json_obj(w);
    json_key_i64(w, "id", node->id);
    json_key_str(w, "name", netmap_string(map, node->name));
    json_key_str(w, "addr", text);
    json_key(w, "routes");
    json_arr(w);
    for (const struct nm_prefix *p = netmap_first(map, node->allowed_ips); p;
         p = netmap_next(map, p)) {
        if (advertised(map, node, &p->prefix) && !prefix_format(&p->prefix, text, sizeof text))
            json_str(w, text, strlen(text));
    }
    json_arr_end(w);
    json_obj_end(w);
}

/* A bank's routes and names bound the serialized snapshot, including escaping. */
#define SNAPSHOT_MAX (3 * (size_t)NETMAP_STORE_BYTES)
void netmap_routecheck_release(struct routecheck_snapshot *snapshot)
{
    if (snapshot->arena)
        munmap(snapshot->arena, SNAPSHOT_MAX);
    *snapshot = (struct routecheck_snapshot){0};
}

static struct routecheck_peer *reserve_peer(struct routecheck_snapshot *snapshot, size_t bytes)
{
    size_t align = _Alignof(struct routecheck_peer);
    size_t offset = (snapshot->used + align - 1) & ~(align - 1);
    if (offset > SNAPSHOT_MAX || bytes > SNAPSHOT_MAX - offset)
        return NULL;
    if (!snapshot->arena) {
        void *arena =
            mmap(NULL, SNAPSHOT_MAX, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (arena == MAP_FAILED)
            return NULL;
        snapshot->arena = arena;
    }
    snapshot->used = offset + bytes;
    return (struct routecheck_peer *)((uint8_t *)snapshot->arena + offset);
}

static struct routecheck_peer *snapshot_peer(const struct netmap *map, const struct nm_node *n,
                                             const struct netaddr *addr,
                                             struct routecheck_snapshot *snapshot)
{
    struct json_window size = {0};
    struct json_w w;
    json_w_window(&w, &size);
    peer_json(&w, map, n, addr);
    struct routecheck_peer *p = reserve_peer(snapshot, sizeof *p + size.total);
    if (!p)
        return NULL;
    *p = (struct routecheck_peer){.id = n->id,
                                  .priority = netmap_traffic_priority(map, n),
                                  .rank = netmap_traffic_rank(netmap_self(map)->id, n->id),
                                  .addr = *addr,
                                  .online = n->online == NETMAP_ONLINE,
                                  .wireguard_only = n->wireguard_only,
                                  .len = (uint32_t)size.total};
    json_w_init(&w, p->json, size.total);
    peer_json(&w, map, n, addr);
    return p;
}

struct prefix_owner {
    const struct netprefix *prefix;
    uint16_t first;
};

static struct prefix_owner *owner_slot(struct prefix_owner *table, size_t mask,
                                       const struct netprefix *p)
{
    size_t slot = (netaddr_hash(p->family, p->ip) ^ p->bits) & mask;
    while (table[slot].prefix && !prefix_equal(table[slot].prefix, p))
        slot = (slot + 1) & mask;
    return &table[slot];
}

static size_t prefix_table_size(const struct netmap *map)
{
    size_t count = 0;
    for (const struct nm_node *n = netmap_first(map, netmap_state(map)->peers); n;
         n = netmap_next(map, n))
        for (const struct nm_prefix *p = netmap_first(map, n->allowed_ips); p;
             p = netmap_next(map, p))
            if (advertised(map, n, &p->prefix) && ++count == NETMAP_SOURCE_MAX)
                return NETMAP_SOURCE_SLOTS;
    if (count < 2)
        return 0;
    size_t size = 2;
    while (size < 2 * count)
        size *= 2;
    return size;
}

static void mark_overlaps(const struct netmap *map, struct prefix_owner *table, size_t mask,
                          uint8_t *overlap)
{
    uint16_t index = 0;
    for (const struct nm_node *n = netmap_first(map, netmap_state(map)->peers); n;
         n = netmap_next(map, n), index++) {
        for (const struct nm_prefix *a = netmap_first(map, n->allowed_ips); a;
             a = netmap_next(map, a)) {
            if (!advertised(map, n, &a->prefix))
                continue;
            struct prefix_owner *slot = owner_slot(table, mask, &a->prefix);
            if (slot->prefix)
                overlap[index] = overlap[slot->first] = 1;
            else
                *slot = (struct prefix_owner){.prefix = &a->prefix, .first = index};
        }
    }
}

static bool precedes(const struct routecheck_peer *a, const struct routecheck_peer *b)
{
    if (a->priority != b->priority)
        return a->priority > b->priority;
    if (a->rank != b->rank)
        return a->rank > b->rank;
    return a->id > b->id;
}

static void insert(struct routecheck_peer **head, struct routecheck_peer *p)
{
    while (*head && precedes(*head, p))
        head = &(*head)->next;
    p->next = *head;
    *head = p;
}

int netmap_routecheck_snapshot(const struct netmap *map, struct routecheck_snapshot *snapshot)
{
    const struct nm_node *self = netmap_self(map);
    unsigned mask = self ? families(map, self) : 0;
    size_t size = mask ? prefix_table_size(map) : 0;
    if (!size)
        return 0;
    size_t bytes = size * sizeof(struct prefix_owner);
    struct prefix_owner *table =
        mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (table == MAP_FAILED)
        return -1;
    uint8_t overlap[NETMAP_MAX_PEERS] = {0};
    mark_overlaps(map, table, size - 1, overlap);
    munmap(table, bytes);

    size_t index = 0;
    for (const struct nm_node *n = netmap_first(map, netmap_state(map)->peers); n;
         n = netmap_next(map, n), index++) {
        if (!overlap[index])
            continue;
        const struct netaddr addr = probe_address(map, n, mask);
        if (!addr.family)
            continue;
        struct routecheck_peer *p = snapshot_peer(map, n, &addr, snapshot);
        if (!p)
            return -1;
        insert(&snapshot->head, p);
    }
    return 0;
}
