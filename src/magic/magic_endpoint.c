/* magicsock paths: the table of per-peer path state, candidate endpoints and
 * betterAddr. Ported from Tailscale wgengine/magicsock (endpoint.go, magicsock.go).
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/bitset.h"
#include "base/feature.h"
#include "base/key.h"
#include "base/key_bucket.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "crypto/crypto.h"
#include "magic/magic_debug.h"
#include "magic/magic_disco_internal.h"
#include "magic/magic_internal.h"
#include "magic/magic_netlog.h"
#include "magic/magic_path.h"
#include "magic/magicsock.h"
#include "netmap/netmap.h"
#include "netmap/netmap_key.h"
#include "wg/wg.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* One-based path slots by key hash, zero ending a chain. */
struct path_index {
    uint16_t head[MAGIC_PATHS], next[MAGIC_PATHS];
};
/* Slots go out in order and loops stop at used, so the table costs what the peers in use
 * cost. The indexes sit in front of the first paths to share their pages instead of
 * costing pages of their own. */
static struct {
    size_t used;
    uint64_t full_logged; /* when the last table-full log line went out, ms */
    struct path_index by_node, by_disco;
    struct path paths[MAGIC_PATHS];
} table;
const struct nm_node *magic_netmap_peer(const struct node_public *key)
{
    const struct netmap *nm = magic_netmap();
    return nm ? netmap_peer(nm, key) : NULL;
}
static uint16_t *chain(struct path_index *c, const uint8_t key[32])
{
    return c->head + key_bucket(key, MAGIC_PATHS);
}
static void chain_add(struct path_index *c, const uint8_t key[32], const struct path *p)
{
    uint16_t *head = chain(c, key), slot = (uint16_t)(p - table.paths + 1);
    c->next[slot - 1] = *head;
    *head = slot;
}
static void chain_remove(struct path_index *c, const uint8_t key[32], const struct path *p)
{
    uint16_t *link = chain(c, key), slot = (uint16_t)(p - table.paths + 1);
    while (*link != slot)
        link = &c->next[*link - 1];
    *link = c->next[slot - 1];
}
/* The first path after `after` (NULL: the first) whose disco key is disco. */
struct path *magic_path_next_disco(const struct disco_public *disco, const struct path *after)
{
    uint16_t slot =
        after ? table.by_disco.next[after - table.paths] : *chain(&table.by_disco, disco->b);
    for (; slot; slot = table.by_disco.next[slot - 1])
        if (key_disco_equal(&table.paths[slot - 1].disco, disco))
            return &table.paths[slot - 1];
    return NULL;
}
/* Unlink and wipe a path, ending its relay work. */
static void path_free(struct path *p)
{
    if (!p->used)
        return;
    magic_relay_stop(p);
    magic_netlog_forget(p);
    chain_remove(&table.by_node, p->node.b, p);
    chain_remove(&table.by_disco, p->disco.b, p);
    crypto_wipe(p, sizeof *p);
}
void magic_path_set_disco(struct path *p, const struct disco_public *key)
{
    chain_remove(&table.by_disco, p->disco.b, p);
    memmove(&p->disco, key, sizeof p->disco);
    chain_add(&table.by_disco, p->disco.b, p);
    p->has_disco = !key_disco_is_zero(&p->disco);
    if (p->has_disco && magic_disco_secret(&p->shared, &p->disco))
        p->has_disco = 0;
}
void magic_path_clear_best(struct path *p)
{
    memset(&p->best, 0, sizeof p->best);
    memset(&p->best_relay, 0, sizeof p->best_relay);
    p->trust_until = 0;
}
void magic_path_bad_endpoint(struct path *p)
{
    struct ep *e = p->best.addr.vni ? NULL : magic_ep_find(p, &p->best.addr.ap);
    magic_path_clear_best(p);
    if (!e)
        return;
    e->last_ping = 0;
    if (p->wireguard_only)
        e->by_mode.latency_us = 0;
    else
        e->call_me_maybe = 0;
}
void magic_path_rebound(struct path *p)
{
    magic_path_clear_best(p);
    p->last_full_ping = 0;
    for (size_t i = 0; i < PATH_EPS; i++) {
        struct ep *e = &p->eps[i];
        e->last_ping = e->call_me_maybe = 0;
        memset(&e->by_mode, 0, sizeof e->by_mode);
    }
}
struct ep *magic_ep_find(struct path *p, const struct netaddr *a)
{
    for (size_t i = 0; i < PATH_EPS; i++)
        if (p->eps[i].addr.family && netaddr_equal(&p->eps[i].addr, a))
            return &p->eps[i];
    return NULL;
}
void magic_ep_delete(struct path *p, struct ep *e, enum magic_delete_reason reason)
{
    static const unsigned kinds[] = {MAGIC_DEBUG_DELETE, MAGIC_DEBUG_DELETE_SEND,
                                     MAGIC_DEBUG_DELETE_CANDIDATE, MAGIC_DEBUG_DELETE_CMM};
    if (e->addr.family && reason != MAGIC_DELETE_CONTROL)
        magic_debug_history_event(&p->node, kinds[reason], &e->addr, 1);
    int best = !p->best.addr.vni && netaddr_equal(&p->best.addr.ap, &e->addr);
    if (e->addr.family && best)
        magic_debug_history_event(&p->node, kinds[reason], NULL, 0);
    if (best)
        magic_path_clear_best(p);
    if (p->wireguard_only && e->addr.family)
        magic_netlog_unbind(p, &e->addr);
    memset(e, 0, sizeof *e);
}
/* endpointState.shouldDeleteLocked */
bool magic_ep_stale(const struct ep *e, uint64_t now)
{
    if (e->call_me_maybe)
        return false;
    if (!e->last_got_ping)
        return e->index < 0;
    return now - e->last_got_ping > MAGIC_SESSION_ACTIVE_TIMEOUT_MS;
}
/* The candidate's place in the netmap's Endpoints for ranking: index -1 (absent)
 * converts to UINT8_MAX, after every place an int8_t index can hold. */
static uint8_t ep_netmap_rank(const struct ep *e)
{
    return (uint8_t)e->index;
}
/* Whether candidate a is worth more than b: a ping received from it more recently,
 * then an earlier place in the netmap's Endpoints. */
static bool ep_outranks(const struct ep *a, const struct ep *b)
{
    if (a->last_got_ping != b->last_got_ping)
        return a->last_got_ping > b->last_got_ping;
    return ep_netmap_rank(a) < ep_netmap_rank(b);
}
static bool ep_in_netmap(const struct path *p, const struct netaddr *a)
{
    const struct netmap *nm = magic_netmap();
    const struct nm_node *n = magic_netmap_peer(&p->node);
    for (const struct nm_endpoint *x = n ? netmap_first(nm, n->endpoints) : NULL; x;
         x = netmap_next(nm, x)) {
        struct netaddr addr = netmap_endpoint_addr(x);
        if (netaddr_equal(&addr, a))
            return true;
    }
    return false;
}

/* Reclaim stale slots, then take the lowest-ranked candidate the newcomer can
 * replace, excluding the best path. */
struct ep *magic_ep_add(struct path *p, const struct ep *want, uint64_t now)
{
    struct ep *slot = NULL;
    for (size_t i = 0; i < PATH_EPS && !slot; i++)
        if (!p->eps[i].addr.family)
            slot = &p->eps[i];
    for (size_t i = 0; i < PATH_EPS && !slot; i++)
        if (magic_ep_stale(&p->eps[i], now))
            slot = &p->eps[i];
    if (!slot) {
        bool new_cmm = want->call_me_maybe && !ep_in_netmap(p, &want->addr);
        for (size_t i = 0; i < PATH_EPS; i++) {
            struct ep *e = &p->eps[i];
            if (new_cmm ? e->index <= 0 || e->heard : !ep_outranks(want, e))
                continue;
            if ((p->best.addr.vni || !netaddr_equal(&e->addr, &p->best.addr.ap)) &&
                (!slot || ep_outranks(slot, e)))
                slot = e;
        }
    }
    if (!slot)
        return NULL;
    magic_ep_delete(p, slot, MAGIC_DELETE_CANDIDATE);
    *slot = *want;
    if (p->wireguard_only && slot->index >= 0)
        magic_netlog_bind(p, &(struct magic_addr){.ap = slot->addr});
    return slot;
}
/* updateFromNode: disco key, home DERP, expiry and the netmap's endpoints. */
static void path_update(struct path *p, const struct nm_node *n, uint64_t now)
{
    const struct netmap *nm = magic_netmap();
    p->expired = n->expired;
    if (p->wireguard_only != n->wireguard_only) {
        magic_netlog_forget(p);
        magic_path_clear_best(p);
        memset(p->eps, 0, sizeof p->eps);
        memset(p->pings, 0, sizeof p->pings);
        p->heartbeat_at = p->last_full_ping = 0;
    }
    p->wireguard_only = n->wireguard_only;
    p->relay_capable = n->cap >= MAGIC_RELAY_CAPVER;
    p->home_derp = netmap_u16(n->home_derp);
    if (!key_disco_equal(magic_disco_control_key(p), netmap_node_disco_key(n)))
        magic_disco_control(p, netmap_node_disco_key(n));
    /* setEndpointsLocked: renumber what stays, drop what left, add what is new. */
    for (size_t i = 0; i < PATH_EPS; i++)
        p->eps[i].index = -1;
    int i = 0;
    for (const struct nm_endpoint *x = netmap_first(nm, n->endpoints); x && i < INT8_MAX;
         x = netmap_next(nm, x), i++) {
        struct netaddr a = netmap_endpoint_addr(x);
        struct ep *e = magic_ep_find(p, &a);
        if (e)
            e->index = (int8_t)i;
    }
    for (size_t k = 0; k < PATH_EPS; k++)
        if (p->eps[k].addr.family && magic_ep_stale(&p->eps[k], now))
            magic_ep_delete(p, &p->eps[k], MAGIC_DELETE_CONTROL);
    i = 0;
    for (const struct nm_endpoint *x = netmap_first(nm, n->endpoints); x && i < INT8_MAX;
         x = netmap_next(nm, x), i++) {
        struct netaddr a = netmap_endpoint_addr(x);
        if (!a.port || (a.family != AF_INET && a.family != AF_INET6) || magic_ep_find(p, &a))
            continue;
        (void)magic_ep_add(p, &(struct ep){.addr = a, .index = (int8_t)i}, now);
    }
}
struct path *magic_path_find(const struct node_public *node)
{
    for (uint16_t slot = *chain(&table.by_node, node->b); slot; slot = table.by_node.next[slot - 1])
        if (key_node_equal(&table.paths[slot - 1].node, node))
            return &table.paths[slot - 1];
    return NULL;
}
struct path *magic_path_next(const struct path *after)
{
    for (size_t i = after ? (size_t)(after - table.paths) + 1 : 0; i < table.used; i++)
        if (table.paths[i].used)
            return &table.paths[i];
    return NULL;
}
bool magic_path_indexes_valid(void)
{
    size_t active = 0;
    for (size_t i = 0; i < table.used; i++)
        active += table.paths[i].used != 0;
    const struct path_index *indexes[] = {&table.by_node, &table.by_disco};
    for (size_t i = 0; i < sizeof indexes / sizeof *indexes; i++) {
        const struct path_index *index = indexes[i];
        size_t linked = 0;
        for (size_t bucket = 0; bucket < MAGIC_PATHS; bucket++)
            for (uint16_t slot = index->head[bucket]; slot; slot = index->next[slot - 1])
                if (slot > table.used || !table.paths[slot - 1].used || ++linked > active)
                    return false;
        if (linked != active)
            return false;
    }
    return true;
}
static bool probe_pending(const struct path *p)
{
    for (size_t i = 0; i < PATH_PINGS; i++)
        if (p->pings[i].used && p->pings[i].purpose == MAGIC_PING_ROUTECHECK)
            return true;
    return false;
}

/* Reuse a free or idle slot. A probe never evicts other probes in flight, and
 * regular traffic can always reclaim a slot last_used leaves at zero. */
static struct path *path_slot(uint64_t now, bool probing)
{
    struct path *oldest = NULL;
    for (size_t i = 0; i < table.used; i++) {
        struct path *p = &table.paths[i];
        if (!p->used)
            return p;
        if (probing) {
            if (probe_pending(p))
                continue;
            if (!p->last_used)
                return p;
        }
        if (!oldest || p->last_used < oldest->last_used)
            oldest = p;
    }
    if (table.used < MAGIC_PATHS)
        return &table.paths[table.used++];
    if (oldest &&
        ((UTS_HAS_ROUTECHECK && !oldest->last_used) || now - oldest->last_used >= WG_SESSION_BUSY))
        return oldest;
    if (!probing && (!table.full_logged || now - table.full_logged >= 60000)) {
        table.full_logged = now ? now : 1;
        log_printf("magicsock: more peers active than %u paths; a new peer waits",
                   (unsigned)MAGIC_PATHS);
    }
    return NULL;
}

static struct path *get_path(const struct node_public *node, bool probing)
{
    struct path *p = magic_path_find(node);
    if (p)
        return p;
    const struct nm_node *n = magic_netmap_peer(node);
    uint64_t now = loop_now();
    p = n ? path_slot(now, probing) : NULL;
    if (!p)
        return NULL;
    path_free(p);
    p->used = 1;
    p->node = *node;
    if (!probing)
        magic_path_touch(p, now);
    chain_add(&table.by_node, p->node.b, p);
    chain_add(&table.by_disco, p->disco.b, p);
    path_update(p, n, now);
    return p;
}

struct path *magic_path_get(const struct node_public *node)
{
    return get_path(node, false);
}

#ifndef UTS_OMIT_ROUTECHECK
struct path *magic_path_probe(const struct node_public *node)
{
    return get_path(node, true);
}
#endif
struct path *magic_path_for_disco(const struct disco_public *disco)
{
    for (struct path *p = NULL; (p = magic_path_next_disco(disco, p));)
        if (p->has_disco)
            return p;
    for (struct path *p = NULL; (p = magic_path_next(p));)
        if (p->has_disco && magic_path_has_disco(p, disco))
            return p;
    return NULL;
}
void magic_derp_route_learn(const struct node_public *node, uint16_t region)
{
    struct path *p = magic_path_get(node);
    if (p)
        p->derp_route = region;
}
void magic_derp_route_forget(const struct node_public *node, uint16_t region)
{
    struct path *p = magic_path_find(node);
    if (p && p->derp_route == region)
        p->derp_route = 0;
}
void magic_derp_routes_drop(uint16_t region)
{
    for (struct path *p = NULL; (p = magic_path_next(p));)
        if (p->derp_route == region)
            p->derp_route = 0;
}
uint16_t magic_peer_derp_route(const struct node_public *node)
{
    struct path *p = magic_path_find(node);
    return p ? p->derp_route : 0;
}
/* betterAddr's bonus points: loopback, then link-local, then private, plus IPv6. */
static int addr_points(const struct netaddr *a)
{
    int points = a->family == AF_INET ? 0 : 10;
    if (netaddr_is_loopback(a))
        points += 50;
    if (netaddr_is_link_local_unicast(a))
        points += 30;
    if (netaddr_is_private(a))
        points += 20;
    return points;
}
bool magic_better_addr(const struct magic_quality *a, const struct magic_quality *b)
{
    if (magic_addr_equal(&a->addr, &b->addr))
        return a->mtu > b->mtu;
    if (!b->addr.ap.family)
        return true;
    if (!a->addr.ap.family)
        return false;
    if (!a->addr.vni != !b->addr.vni)
        return !a->addr.vni;
    uint32_t alat = a->latency_us, blat = b->latency_us;
    int ap = 0, bp = 0;
    if (alat > blat && alat > 0)
        bp = (int)(100 - (uint64_t)blat * 100 / alat);
    else if (blat > 0)
        ap = (int)(100 - (uint64_t)alat * 100 / blat);
    ap += addr_points(&a->addr.ap);
    bp += addr_points(&b->addr.ap);
    if (ap <= 1 && bp == 0)
        return false;
    return ap > bp;
}
bool magic_best_direct(const struct path *p, uint64_t now)
{
    return p->best.addr.ap.family && !p->best.addr.vni && now <= p->trust_until;
}
void magic_paths_clear(void)
{
    magic_debug_history_reset();
    for (size_t i = 0; i < table.used; i++)
        path_free(&table.paths[i]);
    magic_disarm();
}
void magic_paths_refresh(uint64_t now)
{
    /* One walk of the peers, each finding its path through by_node, ending once every live
     * path has its peer; then the paths whose peer left go. Linear in peers plus paths. */
    uint8_t found[BITSET_BYTES(MAGIC_PATHS)] = {0};
    size_t live = 0, updated = 0;
    for (size_t i = 0; i < table.used; i++)
        live += table.paths[i].used;
    const struct netmap *nm = magic_netmap();
    for (const struct nm_node *n = nm ? netmap_first(nm, netmap_state(nm)->peers) : NULL;
         n && updated < live; n = netmap_next(nm, n)) {
        struct path *p = magic_path_find(netmap_node_key(n));
        size_t i = p ? (size_t)(p - table.paths) : 0;
        if (!p || bitset_test(found, i))
            continue; /* no path, or a later peer with the same key */
        bitset_set(found, i);
        updated++;
        path_update(p, n, now);
    }
    for (size_t i = 0; i < table.used; i++)
        if (!bitset_test(found, i))
            path_free(&table.paths[i]);
}

uint64_t magic_peer_last_write(const struct node_public *peer)
{
    const struct path *p = magic_path_find(peer);
    return p ? p->last_send_ext : 0;
}
int magic_peer_active(const struct node_public *peer)
{
    uint64_t last = magic_peer_last_write(peer);
    return last && loop_now() - last < MAGIC_SESSION_ACTIVE_TIMEOUT_MS;
}
void magic_peer_path(const struct node_public *peer, char cur_addr[MAGIC_ADDR_TEXT],
                     char peer_relay[MAGIC_ADDR_TEXT])
{
    *cur_addr = *peer_relay = 0;
    const struct path *p = magic_path_find(peer);
    if (!p || !p->last_send_ext)
        return;
    if (p->best.addr.ap.family && (loop_now() <= p->trust_until || p->wireguard_only))
        magic_addr_format(&p->best.addr, p->best.addr.vni ? peer_relay : cur_addr);
}
