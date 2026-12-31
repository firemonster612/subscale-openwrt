/* The node magicsock dials in a DERP region, copied out of the netmap for the connection.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "derp/derpconn.h"
#include "magic/magic_derp_internal.h"
#include "magic/magic_internal.h"
#include "netmap/netmap.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Use an ordinal across netmap compaction. derphttp names the region's first node in
 * Ideal-Node when it dialed another one. */
int magic_derp_node(uint16_t region, unsigned index, struct derp_node *node, char *text, size_t cap)
{
    const struct netmap *nm = magic_netmap();
    const struct nm_region *g = netmap_region(nm, region);
    const struct nm_derp_node *first = g ? netmap_first(nm, g->nodes) : NULL, *n = first;
    unsigned passed = 0;
    while (n && (n->stun_only || passed++ < index))
        n = netmap_next(nm, n);
    if (!n)
        return -1;
    const struct nm_str fields[] = {n->hostname, n->ipv4, n->ipv6, n->certname, first->name};
    const char **out[] = {&node->hostname, &node->ipv4, &node->ipv6, &node->certname,
                          &node->ideal_node};
    size_t used = 0;
    for (size_t i = 0; i < sizeof fields / sizeof *fields; i++) {
        if (fields[i].len >= cap - used)
            return -1;
        memcpy(text + used, netmap_string(nm, fields[i]), fields[i].len + 1);
        *out[i] = text + used;
        used += fields[i].len + 1;
    }
    if (n == first)
        node->ideal_node = NULL;
    node->port = netmap_u16(n->derp_port);
    node->insecure_for_tests = n->insecure;
    return 0;
}
