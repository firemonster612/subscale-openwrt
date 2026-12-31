/* The jail lookup filter tests and the filter oracle install in struct filter: the
 * peer whose AllowedIPs hold ip by longest prefix, as tstun selects a peer by source
 * inbound and destination outbound. Unjailed more-specific routes override jailed
 * covering routes too. The engine's lookup also follows route acceptance and the
 * selected exit node. */
#ifndef SUBSCALE_TEST_FILTER_JAIL_FIXTURE_H
#define SUBSCALE_TEST_FILTER_JAIL_FIXTURE_H
#include "filter/filter.h"

static inline int filter_jail_by_allowed_ips(const struct netmap *map, const struct netaddr *ip)
{
    int best = -1, result = 0;
    for (const struct nm_node *n = netmap_first(map, netmap_state(map)->peers); n;
         n = netmap_next(map, n))
        for (const struct nm_prefix *a = netmap_first(map, n->allowed_ips); a;
             a = netmap_next(map, a))
            if (a->prefix.bits > best && prefix_contains(&a->prefix, ip)) {
                best = a->prefix.bits;
                result = n->jailed;
            }
    return result;
}
#endif
