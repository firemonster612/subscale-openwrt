/* Packet decisions and fixed-budget return-flow state.
 * Ported from Tailscale wgengine/filter and net/packet.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "filter/filter.h"
#include "base/bitset.h"
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include "netmap/netmap_policy.h"
#include "proto/packet.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

enum {
    MATCH_PORTS = 0,
    MATCH_IPS = 1,
    MATCH_ALL_PORTS = 2
};
static int pre(const struct packet *q)
{
    struct netaddr dst = q->dst;
    netaddr_unmap(&dst);
    if (netaddr_is_multicast(&dst) || packet_restricted_link_local(&dst, q->dst.family))
        return FILTER_DROP;
    return q->proto == PROTO_FRAGMENT ? FILTER_ACCEPT : FILTER_NO_VERDICT;
}
_Static_assert(!(FILTER_HASH_BUCKETS & (FILTER_HASH_BUCKETS - 1)), "buckets: a power of two");
static void cache_init(struct filter_cache *s)
{
    if (!s->count)
        return;
    memset(s->buckets, 0, sizeof s->buckets);
    s->count = s->newest = s->oldest = 0;
}
void filter_state_init(struct filter_state *s)
{
    cache_init(&s->normal);
    cache_init(&s->jailed);
}
void filter_set_shields_up(struct filter *f, int enabled)
{
    if (enabled && !f->config.shields_up && f->config.state)
        cache_init(&f->config.state->normal);
    f->config.shields_up = enabled;
}
void filter_init(struct filter *f, const struct filter_config *config)
{
    *f = (struct filter){.config = *config};
    const struct netmap *map = config->map;
    for (const struct nm_node *n = netmap_first(map, netmap_state(map)->peers); n;
         n = netmap_next(map, n))
        f->have_jailed |= n->jailed;
}
static int local_ip(const struct filter *f, const struct netaddr *a)
{
    for (size_t i = 0; i < f->config.nlocal; i++)
        if (prefix_contains(&f->config.local[i], a))
            return 1;
    return 0;
}
static int jailed(const struct filter *f, const struct netaddr *ip)
{
    return f->have_jailed && f->config.peer_is_jailed(f->config.map, ip);
}
int filter_shields_up(const struct filter *f, const struct netaddr *src)
{
    return f->config.shields_up || jailed(f, src);
}
static int proto_match(const struct nm_filter_rule *r, unsigned proto)
{
    if (!r->proto_seen)
        return proto == PROTO_TCP || proto == PROTO_UDP || proto == PROTO_ICMP4 ||
            proto == PROTO_ICMP6;
    return bitset_test(r->proto, proto);
}
/* ICMP ignores protocol/ports; other portless protocols require all ports. */
static int rules_match(const struct filter *f, const struct packet *q, unsigned mode)
{
    if (filter_shields_up(f, &q->src) || !netmap_policy_rules_usable(f->config.map))
        return 0;
    const struct netmap *m = f->config.map;
    for (const struct nm_filter_group *group = netmap_first(m, netmap_state(m)->filters); group;
         group = netmap_next(m, group)) {
        for (const struct nm_filter_rule *r = netmap_first(m, group->rules); r;
             r = netmap_next(m, r)) {
            if (mode != MATCH_IPS && !proto_match(r, q->proto))
                continue;
            int src = 0, cap = 0, has_dst = 0;
            for (const struct nm_filter_addr *a = netmap_first(m, r->dsts); a;
                 a = netmap_next(m, a))
                if (!a->cap && (a->family == NETMAP_FILTER_ANY || a->family == q->dst.family))
                    has_dst = 1;
            if (!has_dst)
                continue; /* matchesFamily removes rules with no same-family destination. */
            for (const struct nm_filter_addr *a = netmap_first(m, r->srcs); a;
                 a = netmap_next(m, a)) {
                src |= netmap_policy_contains(a, &q->src);
                if (a->cap && mode != MATCH_ALL_PORTS && f->config.has_cap)
                    cap |= !!f->config.has_cap(m, &q->src, netmap_policy_cap(m, a));
            }
            if (mode == MATCH_IPS && cap)
                return 1; /* Go matchIPsOnly's capability pass ignores dst IP. */
            if (!src && !cap)
                continue;
            for (const struct nm_filter_addr *a = netmap_first(m, r->dsts); a;
                 a = netmap_next(m, a)) {
                if (!netmap_policy_contains(a, &q->dst))
                    continue;
                if (mode == MATCH_IPS ||
                    (mode == MATCH_ALL_PORTS && !a->first_port && a->last_port == 65535) ||
                    (mode == MATCH_PORTS && q->dst.port >= a->first_port &&
                     q->dst.port <= a->last_port))
                    return 1;
            }
        }
    }
    return 0;
}
static void canonical_ip(uint8_t out[16], const struct netaddr *a)
{
    memcpy(out, a->ip, 16);
    if (a->family == AF_INET) {
        memset(out, 0, 10);
        out[10] = out[11] = 255;
        memcpy(out + 12, a->ip, 4);
    }
}
static int same_flow(const struct filter_flow *a, const struct filter_flow *b)
{
    return a->proto == b->proto && a->sport == b->sport && a->dport == b->dport &&
        !memcmp(a->src, b->src, 16) && !memcmp(a->dst, b->dst, 16);
}
/* The bucket holding k's chain. Flows are not secret and a chain holds at most every entry,
 * so a fixed multiplicative hash is enough. Its top bits are the ones every input bit reaches. */
static uint16_t *bucket(struct filter_cache *s, const struct filter_flow *k)
{
    uint64_t h = (uint64_t)k->proto << 32 | (uint32_t)k->sport << 16 | k->dport;
    for (unsigned i = 0; i < 32; i += 8) {
        uint64_t word;
        memcpy(&word, i < 16 ? k->src + i : k->dst + (i - 16), 8);
        h = (h ^ word) * UINT64_C(0x9e3779b97f4a7c15);
    }
    return &s->buckets[h / (UINT64_MAX / FILTER_HASH_BUCKETS + 1)];
}
static void hash_unlink(struct filter_cache *s, uint16_t i)
{
    uint16_t *link = bucket(s, &s->entries[i]);
    while (*link != i + 1)
        link = &s->entries[*link - 1].hash_next;
    *link = s->entries[i].hash_next;
}
static void lru_unlink(struct filter_cache *s, uint16_t i)
{
    const struct filter_flow *v = &s->entries[i];
    if (v->newer)
        s->entries[v->newer - 1].older = v->older;
    else
        s->newest = v->older;
    if (v->older)
        s->entries[v->older - 1].newer = v->newer;
    else
        s->oldest = v->newer;
}
/* Exactly 512 slots, no time expiry, and both Add and Get move a flow to the front, as Go's
 * LRU does. */
static int track(struct filter_cache *s, const struct packet *q, int outbound)
{
    struct filter_flow key = {.proto = q->proto};
    const struct netaddr *src = outbound ? &q->dst : &q->src;
    const struct netaddr *dst = outbound ? &q->src : &q->dst;
    canonical_ip(key.src, src);
    canonical_ip(key.dst, dst);
    key.sport = src->port;
    key.dport = dst->port;
    uint16_t *head = bucket(s, &key);
    uint16_t i = *head;
    while (i && !same_flow(&s->entries[i - 1], &key))
        i = s->entries[i - 1].hash_next;
    int found = i != 0;
    if (!found && !outbound)
        return 0;
    if (found) {
        i--;
        lru_unlink(s, i);
        key.hash_next = s->entries[i].hash_next;
    } else {
        if (s->count < FILTER_STATE_ENTRIES) {
            i = s->count++;
        } else {
            i = (uint16_t)(s->oldest - 1);
            lru_unlink(s, i);
            hash_unlink(s, i);
        }
        key.hash_next = *head;
        *head = (uint16_t)(i + 1);
    }
    uint16_t slot = (uint16_t)(i + 1);
    key.older = s->newest;
    key.newer = 0;
    if (s->newest)
        s->entries[s->newest - 1].newer = slot;
    else
        s->oldest = slot;
    s->newest = slot;
    s->entries[i] = key;
    return found;
}
void filter_track_out(const struct filter *f, const struct packet *q)
{
    if (q->proto == PROTO_UDP || q->proto == PROTO_SCTP)
        track(jailed(f, &q->dst) ? &f->config.state->jailed : &f->config.state->normal, q, 1);
}
enum filter_verdict filter_check_out(const struct filter *f, const struct packet *q)
{
    if (!q->n)
        return FILTER_ACCEPT;
    if (!q->proto)
        return FILTER_DROP;
    int verdict = pre(q);
    if (verdict != FILTER_NO_VERDICT)
        return (enum filter_verdict)verdict;
    filter_track_out(f, q);
    return FILTER_ACCEPT;
}
enum filter_verdict filter_check_in(const struct filter *f, const struct packet *q)
{
    if (!q->n)
        return FILTER_ACCEPT;
    if (!q->proto)
        return FILTER_DROP;
    int verdict = pre(q);
    if (verdict != FILTER_NO_VERDICT)
        return (enum filter_verdict)verdict;
    if (!local_ip(f, &q->dst))
        return FILTER_DROP;
    if ((q->proto == PROTO_ICMP4 && q->dst.family == AF_INET) ||
        (q->proto == PROTO_ICMP6 && q->dst.family == AF_INET6)) {
        if (q->n - q->offset >= 8) {
            unsigned type = q->b[q->offset], code = q->b[q->offset + 1];
            if (q->proto == PROTO_ICMP4) {
                if ((type == PACKET_ICMP4_ECHO_REPLY && !code) || type == 3 || type == 11 ||
                    type == 0x12)
                    return FILTER_ACCEPT;
            } else if ((type == PACKET_ICMP6_ECHO_REPLY && !code) || (type >= 1 && type <= 4))
                return FILTER_ACCEPT;
        }
        return rules_match(f, q, MATCH_IPS) ? FILTER_ACCEPT : FILTER_DROP;
    }
    if (q->proto == PROTO_TCP &&
        (q->flags & (PACKET_TCP_FLAG_SYN | PACKET_TCP_FLAG_ACK)) != PACKET_TCP_FLAG_SYN)
        return FILTER_ACCEPT;
    if ((q->proto == PROTO_UDP || q->proto == PROTO_SCTP) &&
        track(jailed(f, &q->src) ? &f->config.state->jailed : &f->config.state->normal, q, 0))
        return FILTER_ACCEPT;
    if (q->proto == PROTO_TSMP)
        return FILTER_ACCEPT;
    unsigned mode = q->proto == PROTO_TCP || q->proto == PROTO_UDP || q->proto == PROTO_SCTP
        ? MATCH_PORTS
        : MATCH_ALL_PORTS;
    return rules_match(f, q, mode) ? FILTER_ACCEPT : FILTER_DROP;
}
