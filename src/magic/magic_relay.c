/* The peer relay client, part one: which netmap nodes may relay for us, when to look
 * for relay paths, and allocating endpoints on relay servers. Ported from Tailscale
 * wgengine/magicsock (relaymanager.go, endpoint.go, magicsock.go).
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "magic/magic_relay.h"
#include "base/feature.h"
#include "base/key.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "crypto/crypto.h"
#include "magic/magic_debug.h"
#include "magic/magic_disco_internal.h"
#include "magic/magic_internal.h"
#include "magic/magic_path.h"
#include "magic/magicsock.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "netmap/netmap_grants.h"
#include "netmap/netmap_key.h"
#include "proto/disco.h"
#include "proto/json_write.h"
#include "relay/relay.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* candidatePeerRelay: a node whose relay server we may allocate on. */
struct relay_server {
    struct node_public node;
    struct disco_public disco;
    uint16_t region; /* home DERP, which carries the allocation request */
};
/* relayEndpointAllocWork. path NULL: a free slot. */
struct relay_alloc {
    struct path *path; /* the endpoint, once allocated, goes to it */
    struct node_public server;
    uint64_t sent; /* first request, ms */
    uint32_t gen;
    uint8_t retried;
};
static struct magic_relay_client {
    struct relay_server servers[RELAY_SERVERS];
    struct relay_alloc allocs[RELAY_ALLOCS];
    uint32_t alloc_gen;
    uint8_t nservers, enabled;
} magic_relay_client;
#define rc magic_relay_client

static int relay_candidate(const struct netmap *nm, const struct nm_node *n, int self)
{
    return (self || n->cap >= MAGIC_RELAY_CAPVER) && !n->unsigned_peer_api_only &&
        netmap_grants_has(nm, n, NULL, "tailscale.com/cap/relay-target");
}

static void add_server(const struct netmap *nm, const struct nm_node *n, int self)
{
    if (!relay_candidate(nm, n, self))
        return;
    if (rc.nservers == RELAY_SERVERS) {
        log_printf("magicsock: relayManager: server limit (%d) reached", RELAY_SERVERS);
        return;
    }
    struct relay_server *s = &rc.servers[rc.nservers++];
    s->node = *netmap_node_key(n);
    s->disco = *netmap_node_disco_key(n);
    s->region = netmap_u16(n->home_derp);
}
/* setNetworkMapInternal: the disable-relay-client and only-tcp-443 attributes stop us
 * being a client, which empties the server set. Work in flight finishes. Without UDP
 * there is no client, as the reference's nattraversal tag needs udptransport. */
void magic_relay_config(void)
{
    const struct netmap *nm = magic_netmap();
    rc.nservers = rc.enabled = 0;
    const struct nm_node *self =
        MAGIC_UDP_ENABLED && magic_identity()->have_key && nm ? netmap_self(nm) : NULL;
    if (!self || netmap_node_has_cap(nm, self, "disable-relay-client") ||
        netmap_node_has_cap(nm, self, "only-tcp-443"))
        return;
    rc.enabled = 1;
    add_server(nm, self, 1);
    for (const struct nm_node *n = netmap_first(nm, netmap_state(nm)->peers); n;
         n = netmap_next(nm, n))
        add_server(nm, n, 0);
}
void magic_relay_peer(const struct nm_node *n)
{
    for (size_t i = 0; i < rc.nservers; i++)
        if (key_node_equal(&rc.servers[i].node, netmap_node_key(n)))
            rc.servers[i].region = netmap_u16(n->home_derp);
}
#ifndef UTS_OMIT_DEBUG
/* netip.Addr.Compare orders IPv4 before IPv6, then by the address bytes. */
static int compare_ip(const struct netaddr *a, const struct netaddr *b)
{
    if (a->family != b->family)
        return a->family == AF_INET ? -1 : 1;
    return memcmp(a->ip, b->ip, netaddr_ip_len(a->family));
}

static struct netaddr relay_diagnostic_addrs[NETMAP_MAX_PEERS + 1];

static void add_diagnostic_addr(const struct netmap *nm, const struct nm_node *node, size_t *count)
{
    const struct nm_prefix *p = netmap_first(nm, node->addresses);
    if (!p)
        return;
    struct netaddr addr = prefix_addr(&p->prefix);
    struct netaddr *addrs = relay_diagnostic_addrs;
    size_t j = 0;
    while (j < *count && compare_ip(&addrs[j], &addr) < 0)
        j++;
    if (j < *count && netaddr_ip_equal(&addrs[j], &addr))
        return;
    memmove(addrs + j + 1, addrs + j, (*count - j) * sizeof addr);
    addrs[j] = addr;
    (*count)++;
}

void magic_debug_relay_servers(struct json_w *w)
{
    const struct netmap *nm = magic_netmap();
    size_t count = 0;
    if (rc.enabled && nm) {
        const struct nm_node *self = netmap_self(nm);
        if (self && relay_candidate(nm, self, 1))
            add_diagnostic_addr(nm, self, &count);
        for (const struct nm_node *n = netmap_first(nm, netmap_state(nm)->peers); n;
             n = netmap_next(nm, n))
            if (relay_candidate(nm, n, 0))
                add_diagnostic_addr(nm, n, &count);
    }
    json_arr(w);
    for (size_t i = 0; i < count; i++) {
        char ip[NETADDR_TEXT_MAX];
        netaddr_format(&relay_diagnostic_addrs[i], ip, sizeof ip);
        json_str(w, ip, strlen(ip));
    }
    json_arr_end(w);
}
#endif
static int allocating(const struct path *p)
{
    for (size_t i = 0; i < RELAY_ALLOCS; i++)
        if (rc.allocs[i].path == p)
            return 1;
    return 0;
}
/* key.NewSortedPairOfDiscoPublic of our disco key and the peer's. */
static void disco_pair(const struct path *p, struct disco_public out[2])
{
    key_disco_sorted_pair(out, magic_disco_public(), &p->disco);
}
static const struct relay_server *server_for(const struct node_public *node)
{
    for (size_t i = 0; i < rc.nservers; i++)
        if (key_node_equal(&rc.servers[i].node, node))
            return &rc.servers[i];
    return NULL;
}
static void allocated(struct relay_alloc *a, struct disco_msg *response, uint64_t now);
/* sendDiscoAllocateUDPRelayEndpointRequest: over the server's home DERP, or straight
 * to our own server when we are the candidate. */
static void send_alloc(struct relay_alloc *a)
{
    const struct relay_server *s = server_for(&a->server);
    if (!s)
        return;
    struct disco_msg msg;
    struct disco_msg *m = &msg;
    disco_msg_reset(m, DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_REQUEST);
    disco_pair(a->path, m->relay.client_keys);
    m->generation = a->gen;
    if (UTS_HAS_RELAYSERVER && key_node_equal(&s->node, &magic_identity()->pub)) {
        /* The response replaces the request in msg, so the server reads a copy of its
         * fields; the session counts for our own node. */
        struct disco_msg req;
        memcpy(&req, m, offsetof(struct disco_msg, endpoints));
        req.node_key = magic_identity()->pub;
        metric_inc(DISCO_LOCAL_ALLOC_REQ);
        if (!relay_allocate(&req, m)) {
            metric_inc(DISCO_LOCAL_ALLOC_RES);
            allocated(a, m, loop_now());
        }
        return;
    }
    struct disco_shared shared;
    if (!s->region || magic_disco_shared_key(&shared, &s->disco))
        return;
    (void)magic_disco_send(&shared, &(struct magic_addr){magic_derp_addr(s->region), 0}, &s->node,
                           m);
    crypto_wipe(&shared, sizeof shared);
}
/* allocateAllServersRunLoop: one request per server, unless the same pair of disco
 * keys already waits on it (a key shared by two peers). */
static void allocate_all(struct path *p, uint64_t now)
{
    struct disco_public pair[2];
    disco_pair(p, pair);
    for (size_t i = 0; i < rc.nservers; i++) {
        struct relay_alloc *slot = NULL;
        int dup = 0;
        for (size_t j = 0; j < RELAY_ALLOCS; j++) {
            struct relay_alloc *a = &rc.allocs[j];
            if (!a->path)
                slot = slot ? slot : a;
            else if (key_node_equal(&a->server, &rc.servers[i].node)) {
                struct disco_public other[2];
                disco_pair(a->path, other);
                dup |= !memcmp(other, pair, sizeof pair);
            }
        }
        if (dup) {
            log_printf("[unexpected] magicsock: relayManager: suspected disco key collision");
            continue;
        }
        if (!slot)
            return;
        *slot = (struct relay_alloc){.path = p, .sent = now, .gen = ++rc.alloc_gen};
        slot->server = rc.servers[i].node;
        send_alloc(slot);
        magic_arm(now + RELAY_ALLOC_RETRY_MS);
    }
}
/* wantUDPRelayPathDiscoveryLocked, then discoverUDPRelayPathsLocked: not over a
 * trusted direct path, at most every 30 s, and while a path is trusted only every
 * minute to look for a better relay. */
void magic_relay_discover(struct path *p, uint64_t now)
{
    uint64_t last = p->last_relay_discovery;
    if (!rc.nservers || !p->relay_capable || p->wireguard_only || magic_best_direct(p, now))
        return;
    if (last && now - last < RELAY_DISCOVER_EVERY_MS)
        return;
    if (now <= p->trust_until && !(last && now - last >= RELAY_UPGRADE_EVERY_MS))
        return;
    p->last_relay_discovery = now;
    if (!p->has_disco || allocating(p))
        return;
    /* A handshake in flight skips a round, as in the reference, but never two in a row:
     * a peer renewing CallMeMaybeVia endpoints would otherwise hold off ours for good. */
    if (magic_relay_handshakes(p) && !p->relay_skipped) {
        p->relay_skipped = 1;
        return;
    }
    p->relay_skipped = 0;
    allocate_all(p, now);
}
void magic_relay_stop(const struct path *p)
{
    for (size_t i = 0; i < RELAY_ALLOCS; i++)
        if (rc.allocs[i].path == p)
            rc.allocs[i].path = NULL;
    magic_relay_handshakes_stop(p);
}
/* handleAllocWorkDoneRunLoop with an endpoint: response, which this consumes. */
static void allocated(struct relay_alloc *a, struct disco_msg *response, uint64_t now)
{
    struct path *p = a->path;
    a->path = NULL;
    magic_relay_endpoint(p, response, 1, now);
}
/* An AllocateUDPRelayEndpointResponse from server: the work waiting on it with the
 * same disco pair takes it when the generation matches. */
static void alloc_response(const struct node_public *server, struct disco_msg *m, uint64_t now)
{
    for (size_t i = 0; i < RELAY_ALLOCS; i++) {
        struct relay_alloc *a = &rc.allocs[i];
        struct disco_public pair[2];
        if (!a->path || !key_node_equal(&a->server, server))
            continue;
        disco_pair(a->path, pair);
        struct disco_public got[2];
        key_disco_sorted_pair(got, &m->relay.client_keys[0], &m->relay.client_keys[1]);
        if (memcmp(got, pair, sizeof pair) != 0)
            continue;
        if (m->generation == a->gen)
            allocated(a, m, now);
        return;
    }
}
int magic_relay_cmm_allowed(const struct path *p)
{
    if (!MAGIC_UDP_ENABLED)
        return 0;
    if (rc.enabled && p->relay_capable)
        return 1;
    char key[KEY_DISCO_SHORT_MAX];
    key_disco_short(key, &p->disco);
    if (!rc.enabled)
        log_printf("magicsock: disco: ignoring CallMeMaybeVia from %s; disable-relay-client node "
                   "attr is set",
                   key);
    else
        log_printf("magicsock: disco: ignoring CallMeMaybeVia from %s; %s is not known to be "
                   "relay capable",
                   key, key);
    return 0;
}
void magic_relay_disco(struct path *p, const struct magic_src *src, struct disco_msg *m,
                       uint64_t now)
{
    if (!MAGIC_UDP_ENABLED)
        return;
    if (src->vni)
        magic_relay_probe(p, src, m);
    else if (m->type == DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_RESPONSE)
        alloc_response(&p->node, m, now);
    else if (m->type == DISCO_CALL_ME_MAYBE_VIA)
        magic_relay_endpoint(p, m, 0, now);
}
/* allocateServerEndpoint's timers: one retry after 3 s, given up after 10 s. */
uint64_t magic_relay_tick(uint64_t now)
{
    uint64_t next = magic_relay_handshakes_tick(now);
    for (size_t i = 0; i < RELAY_ALLOCS; i++) {
        struct relay_alloc *a = &rc.allocs[i];
        if (a->path && now - a->sent >= RELAY_ALLOC_TIMEOUT_MS)
            a->path = NULL;
        else if (a->path && !a->retried && now - a->sent >= RELAY_ALLOC_RETRY_MS) {
            a->retried = 1;
            send_alloc(a);
        }
        uint64_t due = a->sent + (a->retried ? RELAY_ALLOC_TIMEOUT_MS : RELAY_ALLOC_RETRY_MS);
        if (a->path && due < next)
            next = due;
    }
    return next;
}
