/* The route table: WireGuard slots by destination, longest prefix first, and each slot's own
 * source prefixes, as binary tries with host routes in a hash table. engine_routes.c
 * decides which routes it holds, after Tailscale net/routemanager.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/netaddr.h"
#include "conn25/conn25.h"
#include "engine/engine_routes.h"
#include "netmap/netmap.h"
#include "netmap/netmap_vip.h"
#include "os/router.h"
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* route[i] belongs to WireGuard slot route_slot[i]. OS-only routes are appended past nroutes. */
_Static_assert(ENGINE_OS_ROUTES_RESERVE + UTS_HAS_SERVE * NETMAP_VIP_MAX < ROUTER_MAX_ROUTES,
               "peer routes fit past the reserve");
#define ENGINE_ROUTE_CAP (ROUTER_MAX_ROUTES + UTS_HAS_CONN25 * CONN25_MAPPING_MAX)
/* OS-only conn25 routes never enter the WireGuard index. */
#define ENGINE_INDEX_CAP (ENGINE_ROUTE_CAP - UTS_HAS_CONN25 * CONN25_MAGIC_ROUTES_MAX)
static struct netprefix route[ENGINE_ROUTE_CAP];
static uint16_t route_slot[ENGINE_ROUTE_CAP];
static int64_t peer_ids[NETMAP_MAX_PEERS];
static size_t nroutes;
static unsigned vip_reserve;
/* Transit prefixes live past the OS scratch space and are indexed only by WireGuard. */
static size_t ntransit;

/* Compressed binary tries for each family, both global and per peer. A branch borrows a route
 * with the same prefix for comparisons. It owns a route when their lengths
 * agree. Each insertion needs at most one route node and one branch. */
/* Node and route indexes: 16 bits unless MAX_PEERS needs more. */
#if 4 * ENGINE_INDEX_CAP <= UINT16_MAX && ENGINE_ROUTE_CAP <= UINT16_MAX
typedef uint16_t route_link;
#else
typedef uint32_t route_link;
#endif
struct route_node {
    route_link child[2], route_index;
    uint16_t bits;
};
static struct route_node route_nodes[4 * ENGINE_INDEX_CAP];
static route_link peer_roots[NETMAP_MAX_PEERS][2];
static size_t peer_roots_used; /* one past the highest slot with a root, so untouched pages stay */
static route_link route_roots[2], nroute_nodes;
static unsigned route_generation; /* changes with every index rebuild */
static bool routes_unindexed;     /* routes changed or moved since the index was built */
/* Host routes, /32 and /128, stay out of the trie: one always wins a longest-prefix match.
 * Open addressing over the smallest power-of-two prefix of slots at least twice them; a
 * slot holds the winning route's one-based index. */
static route_link host_slots[4 * ENGINE_INDEX_CAP];
static size_t host_mask;

static route_link *host_slot(int family, const uint8_t *ip)
{
    size_t i = netaddr_hash(family, ip) & host_mask;
    while (host_slots[i] &&
           (route[host_slots[i] - 1].family != family ||
            memcmp(route[host_slots[i] - 1].ip, ip, netaddr_ip_len(family)) != 0))
        i = (i + 1) & host_mask;
    return &host_slots[i];
}

static void route_index_reset(void)
{
    route_roots[0] = route_roots[1] = nroute_nodes = 0;
    if (peer_roots_used) {
        memset(peer_roots, 0, peer_roots_used * sizeof peer_roots[0]);
        peer_roots_used = 0;
    }
    route_generation++;
    host_mask = 0;
    if (host_slots[0])
        host_slots[0] = 0;
}

static unsigned address_bit(const uint8_t *ip, unsigned bit)
{
    return (ip[bit / 8] >> (7 - bit % 8)) & 1u;
}

static unsigned common_bits(const uint8_t *a, const uint8_t *b, unsigned limit)
{
    for (unsigned bit = 0; bit < limit; bit += 8) {
        unsigned diff = a[bit / 8] ^ b[bit / 8];
        if (diff) {
            unsigned first = bit + (unsigned)__builtin_clz(diff) - 24;
            return first < limit ? first : limit;
        }
    }
    return limit;
}

static route_link new_route_node(route_link index, unsigned bits)
{
    route_nodes[++nroute_nodes] = (struct route_node){.route_index = index, .bits = (uint16_t)bits};
    return nroute_nodes;
}

/* routemanager resolves equal scores by node ID. */
static bool route_precedes(size_t a, size_t b)
{
    return peer_ids[route_slot[a]] < peer_ids[route_slot[b]];
}

static void index_route(route_link *link, route_link index)
{
    const struct netprefix *p = &route[index];
    while (*link) {
        struct route_node *node = &route_nodes[*link];
        const struct netprefix *old = &route[node->route_index];
        unsigned limit = p->bits < node->bits ? p->bits : node->bits;
        unsigned shared = common_bits(p->ip, old->ip, limit);
        if (shared < node->bits) {
            route_link child = *link;
            unsigned branch = address_bit(old->ip, shared);
            *link = new_route_node(index, shared);
            struct route_node *parent = &route_nodes[*link];
            parent->child[branch] = child;
            if (shared < p->bits)
                parent->child[1u - branch] = new_route_node(index, p->bits);
            return;
        }
        if (shared == p->bits) {
            if (node->bits != old->bits || route_precedes(index, node->route_index))
                node->route_index = index;
            return;
        }
        link = &node->child[address_bit(p->ip, shared)];
    }
    *link = new_route_node(index, p->bits);
}

static void count_vip(void *ctx, const char *name, const struct netaddr *ip)
{
    (void)name;
    (void)ip;
    unsigned *count = ctx;
    if (*count < NETMAP_VIP_MAX)
        ++*count;
}

void engine_routes_reset(const struct netmap *map)
{
    nroutes = 0;
    if (UTS_HAS_CONN25)
        engine_route_table_clear_transit();
    if (UTS_HAS_SERVE) {
        vip_reserve = 0;
        netmap_vip_foreach(map, count_vip, &vip_reserve);
    }
    route_index_reset();
    routes_unindexed = false;
}

static void index_range(size_t first, size_t end)
{
    for (size_t i = first; i < end; i++) {
        const struct netprefix *p = &route[i];
        unsigned v6 = p->family == AF_INET6;
        index_route(&peer_roots[route_slot[i]][v6], (route_link)i);
        if (route_slot[i] >= peer_roots_used)
            peer_roots_used = route_slot[i] + 1u;
        route_link *slot = prefix_is_single(p) ? host_slot(p->family, p->ip) : NULL;
        if (!slot)
            index_route(&route_roots[v6], (route_link)i);
        else if (!*slot || (UTS_HAS_CONN25 && i >= ROUTER_MAX_ROUTES) ||
                 route_precedes(i, *slot - 1))
            *slot = (route_link)(i + 1);
    }
}

void engine_routes_index(void)
{
    if (!routes_unindexed)
        return;
    route_index_reset();
    size_t hosts = 0, slots = 2;
    if (UTS_HAS_CONN25)
        hosts = ntransit;
    for (size_t i = 0; i < nroutes; i++)
        hosts += prefix_is_single(&route[i]);
    while (slots < 2 * hosts)
        slots *= 2;
    host_mask = slots - 1;
    memset(host_slots, 0, slots * sizeof host_slots[0]);
    index_range(0, nroutes);
    if (UTS_HAS_CONN25)
        index_range(ROUTER_MAX_ROUTES, ROUTER_MAX_ROUTES + ntransit);
    routes_unindexed = false;
}

#ifndef UTS_OMIT_CONN25
void engine_route_table_clear_transit(void)
{
    if (!ntransit)
        return;
    routes_unindexed = true;
    ntransit = 0;
}

void engine_route_table_add_transit(const struct netaddr *transit, size_t slot)
{
    if (ntransit == CONN25_MAPPING_MAX)
        return;
    size_t i = ROUTER_MAX_ROUTES + ntransit++;
    route[i] = prefix_host(transit);
    route_slot[i] = (uint16_t)slot;
    routes_unindexed = true;
}
#endif

size_t engine_route_table_add(const struct netprefix *p, size_t slot, int64_t node)
{
    peer_ids[slot] = node;
    if (nroutes == ROUTER_MAX_ROUTES - ENGINE_OS_ROUTES_RESERVE - (UTS_HAS_SERVE ? vip_reserve : 0))
        return 1;
    route[nroutes] = *p;
    route_slot[nroutes++] = (uint16_t)slot;
    routes_unindexed = true;
    return 0;
}

static int trie_lookup(route_link link, const uint8_t *ip, unsigned width)
{
    int index = -1;
    while (link) {
        const struct route_node *node = &route_nodes[link];
        const struct netprefix *p = &route[node->route_index];
        if (common_bits(p->ip, ip, node->bits) != node->bits)
            break;
        if (node->bits == p->bits)
            index = node->route_index;
        if (node->bits == width)
            break;
        link = node->child[address_bit(ip, node->bits)];
    }
    return index;
}

unsigned engine_routes_generation(void)
{
    engine_routes_index();
    return route_generation;
}
int engine_routes_lookup(const struct netaddr *addr)
{
    int family = addr->family;
    if (family != AF_INET && family != AF_INET6)
        return -1;
    engine_routes_index();
    route_link host = *host_slot(family, addr->ip);
    if (host)
        return route_slot[host - 1];
    int index = trie_lookup(route_roots[family == AF_INET6], addr->ip, netaddr_bit_len(family));
    return index < 0 ? -1 : route_slot[index];
}

bool engine_routes_peer_allows(size_t slot, const struct netaddr *src)
{
    engine_routes_index();
    bool v6 = src->family == AF_INET6;
    return trie_lookup(peer_roots[slot][v6], src->ip, v6 ? 128 : 32) >= 0;
}
size_t engine_route_table_group(size_t start, int (*matches)(const struct netprefix *))
{
    size_t end = start;
    for (size_t i = start; i < nroutes; i++) {
        if (!matches(&route[i]))
            continue;
        if (i != end) {
            struct netprefix p = route[i];
            uint16_t slot = route_slot[i];
            route[i] = route[end];
            route_slot[i] = route_slot[end];
            route[end] = p;
            route_slot[end] = slot;
            routes_unindexed = true;
        }
        end++;
    }
    return end;
}
size_t engine_route_table_count(void)
{
    return nroutes;
}
struct netprefix *engine_route_table_from(size_t first, size_t *cap)
{
    *cap = ROUTER_MAX_ROUTES - first;
    return route + first;
}
