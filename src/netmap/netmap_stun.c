/* STUN targets in the DERP map, for magicsock's netcheck and the peer relay server.
 * After Tailscale net/netcheck. Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

int netmap_stun_node(const struct netmap *m, const struct nm_derp_node *n, int family,
                     struct netaddr *to, const char **host)
{
    if (!n->stun_target_port)
        return -1;
    struct nm_str ip = n->stun_test_ip;
    if (!ip.len)
        ip = family == AF_INET ? n->ipv4 : n->ipv6;
    if (!ip.len) {
        if (!n->hostname.len)
            return -1;
        *host = netmap_string(m, n->hostname);
        to->family = (uint8_t)family;
        to->port = n->stun_target_port;
        return 1;
    }
    struct netaddr a;
    if (netaddr_parse(&a, netmap_string(m, ip)) || a.family != family)
        return -1;
    *to = a;
    to->port = n->stun_target_port;
    return 0;
}

int netmap_stun_target(const struct netmap *m, const struct nm_region *g, int family,
                       struct netaddr *to)
{
    const char *host;
    for (const struct nm_derp_node *n = netmap_first(m, g->nodes); n; n = netmap_next(m, n))
        if (!netmap_stun_node(m, n, family, to, &host))
            return 0;
    return -1;
}
