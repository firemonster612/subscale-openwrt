/* Match exact addresses to nodes in the published netmap, including cap: ACL sources. */
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include "netmap/netmap_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* One index for the daemon's live netmap: each exact single address of self and the peers,
 * hashed with linear probing over the smallest power-of-two prefix of slots that is at least
 * twice the addresses. A slot holds the address's first owner; a probe asks that node for
 * the address. */
static struct {
    uintptr_t owner;
    size_t mask;
    nm_off slots[NETMAP_SOURCE_SLOTS];
} source_index;

static int owns(const struct netmap *map, nm_off node, int family, const uint8_t *ip)
{
    const struct nm_node *n = netmap_at_off(map, node);
    for (const struct nm_prefix *p = netmap_first(map, n->addresses); p; p = netmap_next(map, p))
        if (p->prefix.family == family && prefix_is_single(&p->prefix) &&
            !memcmp(p->prefix.ip, ip, netaddr_ip_len(family)))
            return 1;
    return 0;
}

/* The slot holding ip's owner, or the empty slot where it belongs. Entries ahead of the
 * owner's on its probe path came before it in self-then-peers order, so none owns ip. */
static nm_off *source_slot(const struct netmap *map, int family, const uint8_t *ip)
{
    size_t i = netaddr_hash(family, ip) & source_index.mask;
    while (source_index.slots[i] && !owns(map, source_index.slots[i], family, ip))
        i = (i + 1) & source_index.mask;
    return &source_index.slots[i];
}

static size_t single_addresses(const uint8_t *bank, const struct nm_state *state)
{
    size_t count = 0;
    for (nm_off node = state->self.off ? state->self.off : state->peers.first.off; node;) {
        const struct nm_node *n = (const void *)(bank + node);
        for (nm_off off = n->addresses.first.off; off;) {
            const struct nm_prefix *p = (const void *)(bank + off);
            count += prefix_is_single(&p->prefix);
            off = p->next.off;
        }
        node = node == state->self.off ? state->peers.first.off : n->next.off;
    }
    return count;
}

static void build_source_index(const struct netmap *m)
{
    const struct nm_state *state = netmap_state(m);
    /* Peers can share one address list, so the count can pass NETMAP_SOURCE_MAX. The cap
     * still leaves half the slots free: a repeated address reuses its first owner's slot,
     * and the bank stores at most NETMAP_SOURCE_MAX distinct nm_prefix entries. */
    size_t slots = 2;
    for (size_t count = single_addresses(m->bank[m->published], state);
         slots < 2 * count && slots < NETMAP_SOURCE_SLOTS;)
        slots *= 2;
    source_index.mask = slots - 1;
    memset(source_index.slots, 0, slots * sizeof source_index.slots[0]);
    for (nm_off node = state->self.off ? state->self.off : state->peers.first.off; node;) {
        const struct nm_node *n = netmap_at_off(m, node);
        for (const struct nm_prefix *p = netmap_first(m, n->addresses); p; p = netmap_next(m, p)) {
            nm_off *slot =
                prefix_is_single(&p->prefix) ? source_slot(m, p->prefix.family, p->prefix.ip) : 0;
            if (slot && !*slot)
                *slot = node;
        }
        node = node == state->self.off ? state->peers.first.off : n->next.off;
    }
    source_index.owner = (uintptr_t)m;
}

void netmap_source_publish(struct netmap *m)
{
    m->source_indexed = 0;
    netmap_filter_run(m);
    build_source_index(m);
    m->source_indexed = 1;
}

const struct nm_node *netmap_source_node(const struct netmap *map, const struct netaddr *addr)
{
    if (!map)
        return NULL;
    if (addr->family != AF_INET && addr->family != AF_INET6)
        return NULL;
    if (!map->source_indexed) {
        nm_off self = netmap_state(map)->self.off;
        return self && owns(map, self, addr->family, addr->ip) ? netmap_at_off(map, self) : NULL;
    }
    if (source_index.owner != (uintptr_t)map)
        build_source_index(map);
    return netmap_at_off(map, *source_slot(map, addr->family, addr->ip));
}
int netmap_source_has_cap(const struct netmap *map, const struct netaddr *src, const char *cap)
{
    const struct nm_node *node = netmap_source_node(map, src);
    /* srcIPHasCapForFilter (ipnlocal/local.go:9318-9334): unsigned peers hold no cap. */
    return node && !node->unsigned_peer_api_only && netmap_node_has_cap(map, node, cap);
}
