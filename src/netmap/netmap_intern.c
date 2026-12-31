/* Share equal immutable strings and prefix lists in a response's staging bank. */
#include "base/pages.h"
#include "netmap/netmap.h"
#include "netmap/netmap_internal.h"
#include "netmap/netmap_records.h"
#include <stdint.h>
#include <string.h>

enum {
    /* 8 KiB. Measured on peers-1k against 4,096 slots and a 16,384-entry chained table, it
     * gave the lowest peak RssAnon: a repeated item recurs before a miss evicts it. */
    NETMAP_INTERN_SLOTS = 1024,
    NETMAP_PREFIX_STRIDE = (sizeof(struct nm_prefix) + 7) & ~(size_t)7
};
/* A direct-mapped cache of the staging bank's strings and prefix lists: an item's hash picks
 * one slot, a hit shares the slot's copy, and a miss stores the item and takes the slot. */
struct nm_intern_slot {
    nm_off off;
    uint32_t len; /* bytes for a string, zero for a prefix list */
};
static _Alignas(PAGES_MIN_SIZE) struct nm_intern_slot netmap_intern[NETMAP_INTERN_SLOTS];
/* Whether a slot was stored since the last reset. A response that stores none, such as a
 * KeepAlive, then leaves the table's pages untouched. */
static int netmap_intern_dirty;

static void intern_store(struct nm_intern_slot *slot, nm_off off, uint32_t len)
{
    *slot = (struct nm_intern_slot){off, len};
    netmap_intern_dirty = 1;
}
void netmap_intern_reset(void)
{
    if (!netmap_intern_dirty)
        return;
    memset(netmap_intern, 0, sizeof netmap_intern);
    (void)pages_discard(netmap_intern, sizeof netmap_intern);
    netmap_intern_dirty = 0;
}
struct nm_str netmap_copy_string(struct netmap *m, const char *s, size_t n)
{
    if (!n)
        return (struct nm_str){0};
    struct nm_intern_slot *slot =
        &netmap_intern[netmap_fnv1a(NETMAP_FNV_OFFSET, s, n) % NETMAP_INTERN_SLOTS];
    if (slot->off && slot->len == n && !memcmp(netmap_stage(m, slot->off), s, n))
        return (struct nm_str){slot->off, slot->len};
    nm_off off = netmap_alloc(m, n + 1);
    if (!off)
        return (struct nm_str){0};
    memcpy(netmap_stage(m, off), s, n);
    intern_store(slot, off, (uint32_t)n);
    return (struct nm_str){off, (uint32_t)n};
}

static int match_prefixes(struct netmap *m, nm_off a, nm_off b)
{
    while (a && b) {
        const struct nm_prefix *x = netmap_stage(m, a), *y = netmap_stage(m, b);
        if (memcmp(&x->prefix, &y->prefix, sizeof x->prefix) != 0)
            return 0;
        a = x->next.off;
        b = y->next.off;
    }
    return a == b;
}
/* The slot for the staged prefix list at first; bytes gets the list's size. */
static struct nm_intern_slot *prefix_slot(struct netmap *m, nm_off first, size_t *bytes)
{
    uint64_t hash = NETMAP_FNV_OFFSET;
    *bytes = 0;
    for (nm_off off = first; off;) {
        const struct nm_prefix *p = netmap_stage(m, off);
        hash = netmap_fnv1a(hash, &p->prefix, sizeof p->prefix);
        *bytes += NETMAP_PREFIX_STRIDE;
        off = p->next.off;
    }
    return &netmap_intern[hash % NETMAP_INTERN_SLOTS];
}
static void record_prefixes(struct netmap *m, nm_off first)
{
    size_t bytes;
    if (first)
        intern_store(prefix_slot(m, first, &bytes), first, 0);
}
nm_off netmap_intern_staged_prefixes(struct netmap *m, nm_off first)
{
    if (!first || m->error)
        return 0;
    size_t bytes;
    struct nm_intern_slot *slot = prefix_slot(m, first, &bytes);
    if (slot->off && !slot->len && match_prefixes(m, slot->off, first)) {
        uint32_t *used = &m->bank_used[1 - m->published];
        if (first + bytes == *used)
            *used = first;
        return slot->off;
    }
    intern_store(slot, first, 0);
    return first;
}

static void index_peer_prefixes(struct netmap *m, const struct nm_node *peer)
{
    record_prefixes(m, peer->addresses.first.off);
    if (peer->allowed_ips.first.off != peer->addresses.first.off)
        record_prefixes(m, peer->allowed_ips.first.off);
    record_prefixes(m, peer->primary_routes.first.off);
}
void netmap_intern_existing_peers(struct netmap *m)
{
    unsigned bank = 1 - m->published;
    const struct nm_state *state = &m->state[bank];
    if (state->self.off)
        index_peer_prefixes(m, netmap_stage_at(m, state->self));
    const struct nm_node_list lists[] = {state->peers, m->hidden_peers[bank]};
    for (unsigned i = 0; i < sizeof lists / sizeof *lists; i++)
        for (struct nm_node_ref ref = lists[i].first; ref.off;) {
            const struct nm_node *peer = netmap_stage_at(m, ref);
            index_peer_prefixes(m, peer);
            ref = peer->next;
        }
}
