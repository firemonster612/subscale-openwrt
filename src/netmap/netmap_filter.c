/* Peer filtering: the published peer list without the peers a filter rejects, as
 * ipnlocal drops unsigned peers from a locked tailnet's netmap. Rejected peers wait on a
 * hidden list, sorted by ID like the peer list, so the next response still updates them. */
#include "base/bitset.h"
#include "netmap/netmap.h"
#include "netmap/netmap_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static nm_off *next_of(uint8_t *bank, nm_off node)
{
    return (nm_off *)(bank + node);
}
static int64_t id_of(const uint8_t *bank, nm_off node)
{
    return ((const struct nm_node *)(bank + node))->id;
}

/* Merges hidden peers back into s's peers, relinking nodes in bank. */
static void merge(uint8_t *bank, struct nm_state *s, struct nm_node_list *hidden)
{
    nm_off a = s->peers.first.off, b = hidden->first.off, head = 0, *tail = &head;
    if (!b)
        return;
    while (a || b) {
        nm_off *pick = !b || (a && id_of(bank, a) < id_of(bank, b)) ? &a : &b;
        *tail = *pick;
        tail = next_of(bank, *pick);
        *pick = *tail;
    }
    s->peers = (struct nm_node_list){.first.off = head, .nonnil = 1};
    *hidden = (struct nm_node_list){0};
}

void netmap_filter_unhide(struct netmap *m)
{
    unsigned staged = 1 - m->published;
    merge(m->bank[staged], &m->state[staged], &m->hidden_peers[staged]);
}

void netmap_filter_run(struct netmap *m)
{
    static uint8_t drop[NETMAP_FILTER_MAX / 8];
    uint8_t *bank = m->bank[m->published];
    struct nm_node_list *list = &m->hidden_peers[m->published];
    if (!m->peer_filter)
        return;
    memset(drop, 0, sizeof drop);
    int drop_rest = m->peer_filter(m, drop);
    nm_off *p = &m->state[m->published].peers.first.off, *hidden = &list->first.off;
    for (unsigned i = 0; *p; i++) {
        nm_off node = *p;
        if (!(i < NETMAP_FILTER_MAX ? bitset_test(drop, i) : drop_rest)) {
            p = next_of(bank, node);
            continue;
        }
        *p = *next_of(bank, node);
        *next_of(bank, node) = 0;
        *hidden = node;
        hidden = next_of(bank, node);
        list->nonnil = 1;
    }
}

void netmap_set_filter(struct netmap *m, netmap_filter_fn *f)
{
    m->peer_filter = f;
}

void netmap_refilter(struct netmap *m)
{
    merge(m->bank[m->published], &m->state[m->published], &m->hidden_peers[m->published]);
    netmap_source_publish(m);
    netmap_policy_publish(m);
    m->changes.what |= NETMAP_CHANGED_ALL;
}

const struct nm_node *netmap_hidden_peers(const struct netmap *m)
{
    return netmap_first(m, m->hidden_peers[m->published]);
}
