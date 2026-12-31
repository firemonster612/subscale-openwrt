/* Discovery messages carried only by DERP: call-me-maybe and relay allocation.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/key.h"
#include "base/log.h"
#include "base/netaddr.h"
#include "magic/magic_debug.h"
#include "magic/magic_disco_internal.h"
#include "magic/magic_internal.h"
#include "magic/magic_path.h"
#include "magic/magicsock.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "netmap/netmap_grants.h"
#include "proto/disco.h"
#include "relay/relay.h"
#include "tailcfg/tailcfg.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

static void handle_call_me_maybe(struct path *p, const struct disco_msg *m, uint64_t now)
{
    struct netaddr added[TAILCFG_MAX_ENDPOINTS]; /* for the debug history */
    size_t nadded = 0;
    for (size_t i = 0; i < PATH_EPS; i++)
        if (p->eps[i].cmm) {
            size_t j = 0;
            while (j < m->nendpoints && !netaddr_equal(&p->eps[i].addr, &m->endpoints[j]))
                j++;
            if (j == m->nendpoints)
                magic_ep_delete(p, &p->eps[i], MAGIC_DELETE_CMM);
        }
    for (size_t i = 0; i < m->nendpoints; i++) {
        const struct netaddr *a = &m->endpoints[i];
        if (a->family == AF_INET6 && netaddr_is_link_local_unicast(a))
            continue;
        struct ep *e = magic_ep_find(p, a);
        if (!e)
            e = magic_ep_add(p, &(struct ep){.addr = *a, .index = -1, .call_me_maybe = now}, now);
        if (!e)
            continue;
        if (!e->cmm && nadded < TAILCFG_MAX_ENDPOINTS)
            added[nadded++] = *a;
        e->cmm = 1;
        e->call_me_maybe = now;
    }
    if (nadded)
        magic_debug_history_event(&p->node, MAGIC_DEBUG_CMM, added, nadded);
    for (size_t i = 0; i < PATH_EPS; i++)
        p->eps[i].last_ping = 0;
    magic_send_pings(p, now, 0);
    /* A peer's `tailscale ping` never reaches WireGuard, so look for relay paths here,
     * where its CallMeMaybe arrives; our relay servers may differ from the peer's. */
    magic_relay_discover(p, now);
}
/* An AllocateUDPRelayEndpointRequest for our relay server: only over DERP, from the
 * netmap peer whose disco key sent it, naming the sender as one of the two clients, and
 * from a peer the packet filter grants tailscale.com/cap/relay toward us. The response
 * goes back over the peer's home DERP. */
static void handle_allocate(struct path *p, struct disco_msg *m, struct disco_msg *out)
{
    const struct nm_node *peer = magic_netmap_peer(&p->node);
    if (!peer)
        return;
    if (!key_disco_equal(&m->relay.client_keys[0], &p->disco) &&
        !key_disco_equal(&m->relay.client_keys[1], &p->disco)) {
        log_printf("magicsock: disco: AllocateUDPRelayEndpointRequest does not contain sender's "
                   "disco key");
        return;
    }
    if (!netmap_grants_has(magic_netmap(), peer, NULL, "tailscale.com/cap/relay") || !p->home_derp)
        return;
    m->node_key = p->node; /* relay_allocate's requester */
    if (relay_allocate(m, out))
        return;
    struct magic_addr derp = {magic_derp_addr(p->home_derp), 0};
    (void)magic_disco_send(&p->shared, &derp, &p->node, out);
}
void magic_disco_cmm(const struct magic_src *src, const struct path *p, struct disco_msg *m,
                     uint64_t now)
{
    bool via = m->type == DISCO_CALL_ME_MAYBE_VIA;
    metric_change(DISCO_RECV_CMM, !via);
    metric_change(DISCO_RECV_CMM_VIA, via);
    if (!src->derp_node)
        return;
    struct path *peer = magic_path_get(src->derp_node);
    if (!peer) {
        metric_change(DISCO_BAD_CMM_NODE, !via);
        metric_change(DISCO_BAD_CMM_VIA_NODE, via);
        return;
    }
    if (via && !magic_relay_cmm_allowed(peer))
        return;
    if (!peer->has_disco)
        return;
    if (!key_disco_equal(&peer->disco, &p->disco)) {
        metric_change(DISCO_BAD_CMM_DISCO, !via);
        metric_change(DISCO_BAD_CMM_VIA_DISCO, via);
        return;
    }
    if (UTS_HAS_CACHENETMAP && netmap_is_cached(magic_netmap()))
        metric_inc(CACHED_CONTACT_DERP);
    if (via)
        magic_relay_disco(peer, src, m, now);
    else
        handle_call_me_maybe(peer, m, now);
}

void magic_disco_alloc(const struct magic_src *src, const struct path *p, struct disco_msg *m,
                       struct disco_msg *out, uint64_t now)
{
    bool response = m->type == DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_RESPONSE;
    metric_change(DISCO_RECV_ALLOC_REQ, !response);
    metric_change(DISCO_RECV_ALLOC_RES, response);
    if (!src->derp_node) {
        if (!response && UTS_HAS_RELAYSERVER)
            log_printf(
                "[unexpected] AllocateUDPRelayEndpointRequest packets should only come via DERP");
        return;
    }
    struct path *peer = magic_path_get(src->derp_node);
    if (!peer || !peer->has_disco)
        return;
    if (!key_disco_equal(&peer->disco, &p->disco)) {
        metric_change(DISCO_BAD_ALLOC_REQ, !response);
        metric_change(DISCO_BAD_ALLOC_RES, response);
        return;
    }
    if (response && UTS_HAS_NATTRAVERSAL)
        magic_relay_disco(peer, src, m, now);
    else if (!response && UTS_HAS_RELAYSERVER)
        handle_allocate(peer, m, out);
}
