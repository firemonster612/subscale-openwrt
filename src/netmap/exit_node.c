/* Exit-node location and eligibility from the existing netmap metadata.
 * After Tailscale v1.104.7. Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "netmap/exit_node.h"
#include "base/feature.h"
#include "netmap/netmap.h"
#include "netmap/netmap_metadata.h"
#include "proto/json_value.h"
#include <stddef.h>

#include <sys/socket.h>

const char *exit_node_location(const struct netmap *m, const struct nm_node *n, size_t *len)
{
    const char *hi = netmap_metadata(m, n, NM_META_HOSTINFO, len);
    return hi ? json_value_member(hi, *len, "Location", len) : NULL;
}

int exit_node_offered(const struct netmap *m, const struct nm_node *n)
{
    if (!UTS_HAS_USEEXITNODE)
        return 0;
    unsigned defaults = 0;
    for (const struct nm_prefix *p = netmap_first(m, n->allowed_ips); p; p = netmap_next(m, p))
        if (!p->prefix.bits)
            defaults |= p->prefix.family == AF_INET ? 1U : 2U;
    return defaults == 3;
}
