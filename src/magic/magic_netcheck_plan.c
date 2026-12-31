/* The netcheck probe plan: which DERP nodes a round sends STUN to, for which family and
 * when. After Tailscale net/netcheck makeProbePlan, makeProbePlanInitial and nodeAddrPort.
 * The interface families are the bound UDP sockets, standing in for HaveV4 and HaveV6.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/netaddr.h"
#include "magic/magic_net_internal.h"
#include "magic/netcheck.h"
#include "netmap/netmap.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

enum {
    INITIAL_TRIES = 3,
    INITIAL_RETRANSMIT_US = 100000, /* defaultInitialRetransmitTime */
    ACTIVE_RETRANSMIT_US = 200000,  /* defaultActiveRetransmitTime */
    TRY_BACKOFF_US = 50000,         /* added per try from the third on */
    FASTEST_TRIES = 2,              /* the two fastest regions */
    HOME_TRIES = 4
};

struct plan {
    const struct netmap *m;
    struct netcheck_probe *probes;
    size_t n;
    bool have[NETADDR_SLOTS];
    bool initial; /* makeProbePlanInitial: a family's address must also fit it */
};

static const struct nm_derp_node *node_at(const struct netmap *m, const struct nm_region *g,
                                          size_t index)
{
    const struct nm_derp_node *n = netmap_first(m, g->nodes);
    while (n && index--)
        n = netmap_next(m, n);
    return n;
}

static size_t node_count(const struct netmap *m, const struct nm_region *g)
{
    size_t count = 0;
    for (const struct nm_derp_node *n = netmap_first(m, g->nodes); n; n = netmap_next(m, n))
        count++;
    return count;
}

static bool text_is(const struct netmap *m, struct nm_str s, const char *text)
{
    return s.len == strlen(text) && !memcmp(netmap_string(m, s), text, s.len);
}

/* DERPNode.IsTestNode */
static bool test_node(const struct netmap *m, const struct nm_derp_node *n)
{
    return n->stun_test_ip.len || text_is(m, n->ipv4, "127.0.0.1");
}

/* nodeMight4 and nodeMight6: empty, or an address of the family. */
static bool node_might(const struct netmap *m, struct nm_str ip, int family)
{
    struct netaddr a;
    return !ip.len || (!netaddr_parse(&a, netmap_string(m, ip)) && a.family == family);
}

/* Plan try of g's set for slot, sending to node try % its node count after delay_us,
 * when the node's address field for the family is not "none" and want or the node is a
 * test node. Probes past the table's bound are dropped. */
static void add(struct plan *p, const struct nm_region *g, enum netaddr_slot slot, unsigned try,
                uint64_t delay_us, bool want)
{
    size_t count = node_count(p->m, g);
    size_t index = count ? try % count : 0;
    const struct nm_derp_node *n = node_at(p->m, g, index);
    if (!n)
        return;
    int family = netaddr_slot_family(slot);
    struct nm_str ip = family == AF_INET ? n->ipv4 : n->ipv6;
    want = want && (!p->initial || node_might(p->m, ip, family));
    if (text_is(p->m, ip, "none") || (!want && !test_node(p->m, n)) || p->n == NETCHECK_PROBES)
        return;
    uint64_t ms = (delay_us + 999) / 1000;
    p->probes[p->n++] =
        (struct netcheck_probe){.region = netmap_u16(g->region_id),
                                .node = (uint8_t)index,
                                .at_ms = ms > UINT16_MAX ? UINT16_MAX : (uint16_t)ms,
                                .to.family = (uint8_t)family};
}

/* makeProbePlanInitial: three tries per family, 100 ms apart, rotating through the nodes. */
static void plan_initial(struct plan *p, const struct nm_region *g)
{
    for (enum netaddr_slot slot = NETADDR_V4; slot < NETADDR_SLOTS; slot++)
        for (unsigned try = 0; try < INITIAL_TRIES; try++)
            add(p, g, slot, try, (uint64_t)try * INITIAL_RETRANSMIT_US, p->have[slot]);
}

/* makeProbePlan for the region at sorted position ri: one try, two for the two fastest,
 * four for home; on dual-stack hosts the slower regions alternate families. Tries are
 * spaced by the region's last latency plus 20%, or 200 ms without one. */
static void plan_incremental(struct plan *p, const struct nm_region *g, size_t ri, bool home,
                             unsigned measured)
{
    bool had4 = measured & MAGIC_MEASURED_V4, had6 = measured & MAGIC_MEASURED_V6;
    bool fastest = ri < FASTEST_TRIES;
    bool want[NETADDR_SLOTS] = {p->have[NETADDR_V4], p->have[NETADDR_V6]};
    unsigned tries = fastest ? FASTEST_TRIES : 1;
    if (home)
        tries = HOME_TRIES;
    if (!home && !fastest && p->have[NETADDR_V6] && had4 && had6) {
        want[NETADDR_V4] = ri % 2 == 0;
        want[NETADDR_V6] = ri % 2 != 0;
    }
    if (!home && !fastest && !had6)
        want[NETADDR_V6] = false;
    uint32_t last = magic_last_latency(netmap_u16(g->region_id));
    uint64_t step = last ? (uint64_t)last * 120 / 100 : ACTIVE_RETRANSMIT_US;
    for (enum netaddr_slot slot = NETADDR_V4; slot < NETADDR_SLOTS; slot++)
        for (unsigned try = 0; try < tries; try++) {
            uint64_t delay = try * step + (try > 1 ? try * (uint64_t)TRY_BACKOFF_US : 0);
            add(p, g, slot, try, delay, want[slot] && (slot == NETADDR_V4 || !try || had6));
        }
}

size_t magic_check_plan(const struct netmap *m, enum magic_check_round round, uint16_t home,
                        struct netcheck_probe probes[NETCHECK_PROBES])
{
    struct plan p = {.m = m, .probes = probes};
    for (enum netaddr_slot slot = NETADDR_V4; slot < NETADDR_SLOTS; slot++)
        p.have[slot] = magic_socket_fd(slot) >= 0;
    unsigned measured = magic_last_measured();
    p.initial = round == MAGIC_CHECK_FULL || !(measured & MAGIC_MEASURED_ANY);
    if (p.initial) {
        for (const struct nm_region *g = netmap_regions(m); g; g = netmap_next(m, g))
            if (!g->no_measure && netmap_u16(g->region_id) && node_count(m, g))
                plan_initial(&p, g);
        return p.n;
    }
    const struct nm_region *selected[MAGIC_CHECK_INCREMENTAL_REGIONS + 1];
    size_t count = magic_check_regions(m, home, selected);
    for (size_t i = 0; i < count; i++)
        if (netmap_u16(selected[i]->region_id) && node_count(m, selected[i]))
            plan_incremental(&p, selected[i], i, home && selected[i]->region_id == home, measured);
    return p.n;
}

const struct nm_derp_node *magic_check_node(const struct netmap *m, const struct netcheck_probe *p)
{
    const struct nm_region *g = netmap_region(m, p->region);
    return g ? node_at(m, g, p->node) : NULL;
}
int magic_check_target(const struct netmap *m, struct netcheck_probe *p, const char **host)
{
    const struct nm_derp_node *n = magic_check_node(m, p);
    return n ? netmap_stun_node(m, n, p->to.family, &p->to, host) : -1;
}
