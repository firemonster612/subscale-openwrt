/* Match Taildrop node capability and peer application grants.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include "netmap/netmap_grants.h"
#include "taildrop/taildrop.h"
#include <string.h>

int taildrop_enabled(const struct netmap *map)
{
    const struct nm_node *self = map ? netmap_self(map) : NULL;
    return netmap_node_has_cap(map, self, "https://tailscale.com/cap/file-sharing");
}
int taildrop_can_receive(const struct netmap *map, const struct nm_node *peer,
                         const struct netaddr *source)
{
    if (!peer || peer->unsigned_peer_api_only || !taildrop_enabled(map))
        return 0;
    const struct nm_node *self = netmap_self(map);
    if (peer->user == self->user && !peer->tags.first.off && !self->tags.first.off)
        return 1;
    return netmap_grants_has(map, peer, source, "https://tailscale.com/cap/file-send");
}
static enum taildrop_target_status target_check(const struct netmap *map,
                                                const struct nm_node *peer)
{
    const struct nm_node *self = netmap_self(map);
    const struct nm_hostinfo *hi = netmap_at(map, peer->hostinfo);
    if (hi && !strcmp(netmap_string(map, hi->os), "tvOS"))
        return TAILDROP_TARGET_UNSUPPORTED_OS;
    if (self->user != peer->user) {
        const char *cap = "https://tailscale.com/cap/file-sharing-target";
        const struct nm_prefix *p = netmap_first(map, peer->addresses);
        for (; p; p = netmap_next(map, p)) {
            struct netaddr ip = prefix_addr(&p->prefix);
            if (netmap_grants_has(map, peer, &ip, cap))
                break;
        }
        if (!p)
            return TAILDROP_TARGET_OWNED_BY_OTHER_USER;
    }
    struct netaddr addr;
    return netmap_peerapi(map, peer, &addr) ? TAILDROP_TARGET_AVAILABLE
                                            : TAILDROP_TARGET_NO_PEERAPI;
}
int taildrop_target(const struct netmap *map, const struct nm_node *peer)
{
    return peer && taildrop_enabled(map) && target_check(map, peer) == TAILDROP_TARGET_AVAILABLE;
}

enum taildrop_target_status taildrop_target_status(const struct netmap *map,
                                                   const struct nm_node *peer)
{
    if (!taildrop_enabled(map))
        return TAILDROP_TARGET_MISSING_CAP;
    if (!peer)
        return TAILDROP_TARGET_NO_PEER_INFO;
    if (peer->online != NETMAP_ONLINE)
        return TAILDROP_TARGET_OFFLINE;
    return target_check(map, peer);
}
