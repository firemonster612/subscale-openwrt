/* The netmap's tailnet lock state beside each bank: the session's last TKAInfo, read as
 * mapSession.netmap derives TKAEnabled and TKAHead, and the peers the filter hid. A
 * cleared map keeps the filter.
 * Ported from Tailscale control/controlclient/map.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/base32.h"
#include "base/key.h"
#include "netmap/netmap.h"
#include "netmap/netmap_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

int netmap_tka(const struct netmap *m, struct tka_hash *head)
{
    const struct nm_tka *t = netmap_at_off(m, m->tka_info[m->published]);
    size_t len;
    memset(head->b, 0, sizeof head->b);
    if (!t || !t->head.len)
        return t && !t->disabled;
    /* An unparseable head turns tailnet lock off, as mapSession.netmap does. */
    if (t->head.len != 52 ||
        base32_decode(head->b, sizeof head->b, netmap_string(m, t->head), 52, &len) ||
        len != sizeof head->b) {
        memset(head->b, 0, sizeof head->b);
        return 0;
    }
    return !t->disabled;
}

void netmap_lock_stage(struct netmap *m)
{
    unsigned staged = 1 - m->published;
    if (NETMAP_TKA)
        m->tka_info[staged] = m->new_session
            ? 0
            : netmap_schema_clone(m, m->tka_info[m->published], NETMAP_S_TKA_INFO);
    if (NETMAP_PEER_LISTS > 1)
        m->hidden_peers[staged] =
            m->new_session ? (struct nm_node_list){0} : m->hidden_peers[m->published];
}
#ifndef UTS_OMIT_CACHENETMAP
void netmap_clear(struct netmap *m)
{
    netmap_filter_fn *filter = m->peer_filter;
    netmap_init(m, m->bank[0], 2 * (size_t)m->bank_size);
    m->peer_filter = filter;
}
#endif
