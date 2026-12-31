/* Masquerade NAT for peers that know this node by another address
 * (SelfNodeV4/V6MasqAddrForThisPeer, as WireGuard-only exit nodes do): after
 * Tailscale net/tstun's peerConfigTable snat/dnat and net/packet/checksum.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "engine/engine_masq.h"
#include "base/netaddr.h"
#include "engine/engine_routes.h"
#include "netmap/netmap.h"
#include "proto/packet.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

enum {
    MASQ4 = 1,
    MASQ6 = 2
};
/* Indexed by WireGuard slot; only masqueraded peers' entries are written, so
 * the address pages stay untouched in tailnets without them. */
static uint8_t masq_flags[NETMAP_MAX_PEERS], masq4[NETMAP_MAX_PEERS][4],
    masq6[NETMAP_MAX_PEERS][16];
static struct netaddr native4, native6; /* tsaddr.FirstTailscaleAddrs; family 0 if none */
static unsigned masq_peers;

void engine_masq_reset(const struct netmap *nm, const struct nm_node *self)
{
    memset(masq_flags, 0, sizeof masq_flags);
    masq_peers = 0;
    native4.family = native6.family = 0;
    for (const struct nm_prefix *a = self ? netmap_first(nm, self->addresses) : NULL; a;
         a = netmap_next(nm, a)) {
        const struct netprefix *p = &a->prefix;
        struct netaddr *native = p->family == AF_INET ? &native4 : &native6, ip = prefix_addr(p);
        if (native->family || !prefix_is_single(p) || !netaddr_is_tailscale(&ip))
            continue;
        native->family = p->family;
        memcpy(native->ip, p->ip, 16);
    }
}

static int parse_masq(const struct netmap *nm, struct nm_str text, int family, uint8_t *out)
{
    struct netaddr a;
    if (!text.len || netaddr_parse(&a, netmap_string(nm, text)) || a.family != family)
        return 0;
    memcpy(out, a.ip, netaddr_ip_len(family));
    return 1;
}

void engine_masq_add_peer(const struct netmap *nm, const struct nm_node *n, size_t slot)
{
    uint8_t flags = (uint8_t)(parse_masq(nm, n->masq4, AF_INET, masq4[slot]) * MASQ4 |
                              parse_masq(nm, n->masq6, AF_INET6, masq6[slot]) * MASQ6);
    masq_flags[slot] = flags;
    masq_peers += flags != 0;
}

static const uint8_t *masq_for(int slot, int family)
{
    if (slot < 0)
        return NULL;
    if (family == AF_INET)
        return masq_flags[slot] & MASQ4 ? masq4[slot] : NULL;
    return masq_flags[slot] & MASQ6 ? masq6[slot] : NULL;
}

void engine_masq_snat(uint8_t *ip, struct packet *q)
{
    const struct netaddr *native = q->src.family == AF_INET ? &native4 : &native6;
    size_t size = netaddr_ip_len(q->src.family);
    if (!masq_peers || !native->family || memcmp(q->src.ip, native->ip, size) != 0)
        return;
    const uint8_t *masq = masq_for(engine_routes_lookup(&q->dst), q->src.family);
    if (!masq)
        return;
    packet_nat_rewrite(ip, q, packet_src_offset(q->src.family), masq);
    memcpy(q->src.ip, masq, size);
}

const uint8_t *engine_masq_dnat(uint8_t *ip, struct packet *q)
{
    const struct netaddr *native = q->dst.family == AF_INET ? &native4 : &native6;
    if (!masq_peers || !native->family)
        return NULL;
    const uint8_t *masq = masq_for(engine_routes_lookup(&q->src), q->dst.family);
    if (!masq || memcmp(masq, q->dst.ip, netaddr_ip_len(q->dst.family)) != 0)
        return NULL;
    packet_nat_rewrite(ip, q, packet_dst_offset(q->dst.family), native->ip);
    memcpy(q->dst.ip, native->ip, sizeof q->dst.ip);
    return masq;
}
