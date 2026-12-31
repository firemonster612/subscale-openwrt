/* Peer identity, browser-request validation and endpoint authorization.
 * Policy follows ipn/ipnlocal/peerapi.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/netaddr.h"
#include "engine/engine.h"
#include "netmap/netmap.h"
#include "netmap/netmap_grants.h"
#include "peerapi/peerapi_internal.h"
#include "prefs/ipn_prefs.h"
#include <string.h>
#include <sys/socket.h>

static const struct nm_node *self_node(void)
{
    const struct netmap *map = peerapi_current_map();
    return map ? netmap_self(map) : NULL;
}
static int same_untagged(const struct nm_node *peer, const struct nm_node *self)
{
    return peer->user == self->user && !peer->tags.first.off && !self->tags.first.off;
}
const struct nm_node *peerapi_peer(const struct netaddr *remote)
{
    return netmap_source_node(peerapi_current_map(), remote);
}
int peerapi_host_valid(const struct peerapi_conn *c, const char *host)
{
    if (!strcmp(host, "peer"))
        return 1;
    struct netaddr addr;
    if (netaddr_parse_port(&addr, host))
        return 0;
    const struct nm_node *peer = peerapi_peer(&c->remote), *self = self_node();
    if (!peer || !self)
        return 0;
    struct nm_str masq = addr.family == AF_INET ? peer->masq4 : peer->masq6;
    if (masq.len) {
        struct netaddr want;
        return !netaddr_parse(&want, netmap_string(peerapi_current_map(), masq)) &&
            netaddr_equal(&addr, &want);
    }
    return netmap_source_node(peerapi_current_map(), &addr) == self;
}
int peerapi_dns_allowed(const struct peerapi_conn *c)
{
    const struct nm_node *peer = peerapi_peer(&c->remote), *self = self_node();
    if (!peer || !self)
        return 0;
    if (same_untagged(peer, self))
        return 1;
    size_t cursor = 0;
    struct netprefix prefix;
    int have4 = 0, have6 = 0;
    while (ipn_prefs_next_route(peerapi_current_prefs(), &cursor, &prefix)) {
        if (!prefix.bits) {
            have4 |= prefix.family == AF_INET;
            have6 |= prefix.family == AF_INET6;
        }
    }
    struct netaddr dst = {.family = c->remote.family, .port = 53};
    if (dst.family == AF_INET6)
        dst.ip[0] = 0x20;
    return ((have4 && have6) || peerapi_appc_offering()) && engine_tcp_allowed(&c->remote, &dst);
}
int peerapi_debug_allowed(const struct peerapi_conn *c)
{
    const struct nm_node *peer = peerapi_peer(&c->remote), *self = self_node();
    if (!peer || !self || peer->unsigned_peer_api_only ||
        !netmap_node_has_cap(peerapi_current_map(), self, "https://tailscale.com/cap/debug"))
        return 0;
    if (peer->user == self->user)
        return 1;
    return netmap_grants_has(peerapi_current_map(), peer, &c->remote,
                             "https://tailscale.com/cap/debug-peer");
}
#ifndef UTS_OMIT_WAKEONLAN
int peerapi_wol_allowed(const struct peerapi_conn *c)
{
    const struct nm_node *peer = peerapi_peer(&c->remote), *self = self_node();
    return peer && self && !peer->unsigned_peer_api_only &&
        (same_untagged(peer, self) ||
         netmap_grants_has(peerapi_current_map(), peer, &c->remote,
                           "https://tailscale.com/cap/wake-on-lan"));
}
#endif
