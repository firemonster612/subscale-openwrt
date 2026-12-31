/* Whether a published map's packet policy may be used at all. When it may not,
 * ipnlocal installs a filter without rules, which also grants no capabilities:
 * under shields-up, when a rule carries SrcBits or a DstPorts Bits, when the rules
 * overflowed our bounds, or when they admit an unsigned peer.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "netmap/netmap_policy.h"
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include "netmap/netmap_internal.h"
#include <stdint.h>
#include <string.h>

/* ShieldsUp, which applies to the one installed filter of this process. */
static uint8_t policy_shields_up;

int netmap_policy_contains(const struct nm_filter_addr *a, const struct netaddr *addr)
{
    if (a->family == NETMAP_FILTER_NONE)
        return 0;
    if (a->family == NETMAP_FILTER_ANY)
        return 1;
    return a->family == addr->family && memcmp(addr->ip, a->first_ip, 16) >= 0 &&
        memcmp(addr->ip, a->last_ip, 16) <= 0;
}
const char *netmap_policy_cap(const struct netmap *m, const struct nm_filter_addr *a)
{
    return netmap_at_off(m, a->cap);
}
/* Whether a parsed source set overlaps p, as netipx.IPSet.OverlapsPrefix. */
static int source_overlaps(const struct nm_filter_addr *a, const struct netprefix *p)
{
    if (a->family != p->family) /* "*" overlaps every prefix; NETMAP_FILTER_NONE none. */
        return a->family == NETMAP_FILTER_ANY;
    uint8_t mask[16], first[16] = {0}, last[16] = {0};
    prefix_mask(mask, p->bits);
    for (unsigned i = 0; i < netaddr_ip_len(p->family); i++) {
        first[i] = p->ip[i] & mask[i];
        last[i] = (uint8_t)(first[i] | ~mask[i]);
    }
    return memcmp(a->first_ip, last, 16) <= 0 && memcmp(a->last_ip, first, 16) >= 0;
}
/* A rule whose destinations parse to at least one prefix (Match.Dsts not empty)
 * and whose sources overlap p. */
static int rule_admits(const struct netmap *m, const struct nm_filter_rule *r,
                       const struct netprefix *p)
{
    int has_dst = 0;
    for (const struct nm_filter_addr *d = netmap_first(m, r->dsts); d; d = netmap_next(m, d))
        has_dst |= d->family != NETMAP_FILTER_NONE;
    if (!has_dst)
        return 0;
    for (const struct nm_filter_addr *s = netmap_first(m, r->srcs); s; s = netmap_next(m, s))
        if (source_overlaps(s, p))
            return 1;
    return 0;
}
/* SrcBits or a DstPorts Bits: MatchesFromFilterRules returns no rules at all. */
static int rules_invalid(const struct netmap *m)
{
    const struct nm_state *s = netmap_state(m);
    for (const struct nm_filter_group *g = netmap_first(m, s->filters); g; g = netmap_next(m, g))
        for (const struct nm_filter_rule *r = netmap_first(m, g->rules); r; r = netmap_next(m, r)) {
            if (r->has_src_bits)
                return 1;
            for (const struct nm_filter_addr *d = netmap_first(m, r->dsts); d;
                 d = netmap_next(m, d))
                if (d->has_bits)
                    return 1;
        }
    return 0;
}
static int rules_admit(const struct netmap *m, const struct netprefix *p)
{
    const struct nm_state *s = netmap_state(m);
    for (const struct nm_filter_group *g = netmap_first(m, s->filters); g; g = netmap_next(m, g))
        for (const struct nm_filter_rule *r = netmap_first(m, g->rules); r; r = netmap_next(m, r))
            if (rule_admits(m, r, p))
                return 1;
    return 0;
}
/* ipnlocal's packetFilterPermitsUnlockedNodes, over AllowedIPs, not only addresses. */
static int unlocked_permitted(const struct netmap *m)
{
    for (const struct nm_node *n = netmap_first(m, netmap_state(m)->peers); n;
         n = netmap_next(m, n)) {
        if (!n->unsigned_peer_api_only)
            continue;
        for (const struct nm_prefix *a = netmap_first(m, n->allowed_ips); a; a = netmap_next(m, a))
            if (rules_admit(m, &a->prefix))
                return 1;
    }
    return 0;
}
void netmap_policy_publish(struct netmap *m)
{
    /* With invalid rules the reference has none, so none admit an unsigned peer. */
    m->policy_invalid = (uint8_t)rules_invalid(m);
    m->policy_unlocked = (uint8_t)(!m->policy_invalid && unlocked_permitted(m));
}
void netmap_policy_set_shields_up(int enabled)
{
    policy_shields_up = !!enabled;
}
int netmap_policy_shields_up(void)
{
    return policy_shields_up;
}
int netmap_policy_unlocked(const struct netmap *m)
{
    return m->policy_unlocked;
}
int netmap_policy_rules_usable(const struct netmap *m)
{
    return !m->filter_overflow && !m->policy_invalid && !m->policy_unlocked;
}
int netmap_policy_usable(const struct netmap *m)
{
    return !policy_shields_up && netmap_policy_rules_usable(m);
}
