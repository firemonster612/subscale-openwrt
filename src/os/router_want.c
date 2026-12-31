/* The prefixes one reconcile wants, indexed for membership so that comparing them with the
 * retained set takes one pass over each instead of a scan per prefix. */
#include "base/netaddr.h"
#include "os/router_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Open addressing over the smallest power-of-two prefix of slots at least twice the
 * prefixes; a slot holds a one-based index of a prefix's first occurrence. */
static size_t slot_of(const struct router_want *index, const struct netprefix *p)
{
    size_t i = (netaddr_hash(p->family, p->ip) ^ p->bits * 0x9e3779b9u) & index->mask;
    while (index->slots[i] && !prefix_equal(&index->want[index->slots[i] - 1], p))
        i = (i + 1) & index->mask;
    return i;
}

void router_want_index(struct router_want *index, const struct netprefix *want, size_t count)
{
    size_t slots = 2;
    while (slots < 2 * count)
        slots *= 2;
    index->want = want;
    index->mask = slots - 1;
    memset(index->slots, 0, slots * sizeof index->slots[0]);
    for (size_t i = 0; i < count; i++) {
        router_want_slot *slot = &index->slots[slot_of(index, &want[i])];
        if (!*slot)
            *slot = (router_want_slot)(i + 1);
    }
}

long router_want_find(const struct router_want *index, const struct netprefix *p)
{
    return (long)index->slots[slot_of(index, p)] - 1;
}
