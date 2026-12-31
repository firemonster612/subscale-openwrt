/* Index verified physical receive endpoints by UDP address and VNI.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "magic/magic_netlog.h"
#include "base/key.h"
#include "base/netaddr.h"
#include "magic/magic_internal.h"
#include "magic/magic_path.h"
#include "magic/magicsock.h"
#include "netlog/netlog.h"
#include "netmap/netmap.h"
#include "netmap/netmap_key.h"
#include <stddef.h>
#include <stdint.h>

enum {
    ENDPOINT_BUCKETS = 128,
    ENDPOINT_WAYS = 4
};
static struct netlog_endpoint {
    struct magic_addr addr;
    const struct path *owner;
} endpoints[ENDPOINT_BUCKETS * ENDPOINT_WAYS];
static unsigned replace_way;

static struct netlog_endpoint *bucket(const struct magic_addr *addr)
{
    uint32_t hash = netaddr_hash(addr->ap.family, addr->ap.ip);
    hash ^= addr->ap.port * UINT32_C(0x9e3779b9) ^ addr->vni * UINT32_C(0x85ebca6b);
    size_t index = (hash ^ (hash >> 16)) % ENDPOINT_BUCKETS;
    return endpoints + index * ENDPOINT_WAYS;
}

static struct netlog_endpoint *lookup(const struct magic_addr *addr)
{
    struct netlog_endpoint *b = bucket(addr);
    for (size_t i = 0; i < ENDPOINT_WAYS; i++)
        if (b[i].owner && magic_addr_equal(&b[i].addr, addr))
            return &b[i];
    return NULL;
}

void magic_netlog_bind(const struct path *p, const struct magic_addr *addr)
{
    struct netlog_endpoint *slot = lookup(addr);
    if (slot && slot->owner == p)
        return;
    if (addr->vni)
        for (size_t i = 0; i < sizeof endpoints / sizeof *endpoints; i++)
            if (endpoints[i].owner == p && endpoints[i].addr.vni)
                endpoints[i].owner = NULL;
    if (!slot) {
        struct netlog_endpoint *b = bucket(addr);
        for (size_t i = 0; i < ENDPOINT_WAYS && !slot; i++)
            if (!b[i].owner)
                slot = &b[i];
        if (!slot)
            slot = &b[replace_way++ % ENDPOINT_WAYS];
    }
    *slot = (struct netlog_endpoint){*addr, p};
}

void magic_netlog_forget(const struct path *p)
{
    for (size_t i = 0; i < sizeof endpoints / sizeof *endpoints; i++)
        if (endpoints[i].owner == p)
            endpoints[i].owner = NULL;
}

void magic_netlog_unbind(const struct path *p, const struct netaddr *addr)
{
    struct netlog_endpoint *slot = lookup(&(struct magic_addr){.ap = *addr});
    if (slot && slot->owner == p)
        slot->owner = NULL;
}

static const struct node_public *ping_owner(const struct disco_public *sender,
                                            const struct node_public *claimed)
{
    const struct path *p = magic_path_find(claimed);
    if (p && magic_path_has_disco(p, sender))
        return claimed;
    const struct nm_node *node = magic_netmap_peer(claimed);
    if (node && key_disco_equal(netmap_node_disco_key(node), sender))
        return claimed;
    const struct netmap *map = magic_netmap();
    const struct node_public *owner = NULL;
    for (const struct nm_node *n = netmap_first(map, netmap_state(map)->peers); n;
         n = netmap_next(map, n)) {
        const struct node_public *key = netmap_node_key(n);
        p = magic_path_find(key);
        if (!key_disco_equal(netmap_node_disco_key(n), sender) &&
            !(p && magic_path_has_disco(p, sender)))
            continue;
        if (owner)
            return NULL;
        owner = key;
    }
    return owner;
}

void magic_netlog_ping(const struct magic_src *src, const struct disco_public *sender,
                       const struct node_public *claimed)
{
    const struct node_public *owner = ping_owner(sender, claimed);
    const struct path *p = owner ? magic_path_get(owner) : NULL;
    if (p)
        magic_netlog_bind(p, &(struct magic_addr){.ap = src->addr});
}

void magic_netlog_receive(const struct magic_src *src, unsigned packets, size_t bytes)
{
    if (!netlog_active())
        return;
    const struct node_public *peer = src->derp_node;
    if (!peer) {
        const struct netlog_endpoint *slot = lookup(&(struct magic_addr){src->addr, src->vni});
        if (!slot)
            return;
        peer = &slot->owner->node;
    }
    netlog_physical(peer, &src->addr, packets, bytes, 1);
}
