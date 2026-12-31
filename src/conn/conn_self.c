/* Keep a service's listeners on self's single-IP addresses as the netmap changes.
 * The userspace port sharing follows ipn/ipnlocal/local.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/netaddr.h"
#include "conn/conn.h"
#include "netmap/netmap.h"
#include <stddef.h>

static int bind_entry(const struct conn_listener_set *set, struct conn_listener *l)
{
    if (conn_userspace())
        for (unsigned i = 0; i < set->count; i++)
            if (conn_listening(&set->listeners[i])) {
                l->addr.port = set->listeners[i].addr.port;
                l->mode = CONN_LISTEN_NETSTACK;
                l->accept = set->listeners[i].accept;
                l->unfiltered = set->listeners[i].unfiltered;
                return conn_listen(l);
            }
    return set->bind(l);
}
static int add(const struct conn_listener_set *set, const struct netprefix *p)
{
    struct conn_listener *free = NULL;
    for (unsigned i = 0; i < set->count; i++) {
        struct conn_listener *l = &set->listeners[i];
        if (!conn_listening(l))
            free = l;
        else if (prefix_contains(p, &l->addr))
            return 0;
    }
    if (!free)
        return 0;
    free->addr = prefix_addr(p);
    return bind_entry(set, free) ? CONN_LISTEN_FAILED : CONN_LISTEN_CHANGED;
}
int conn_listen_self(const struct conn_listener_set *set, const struct netmap *map)
{
    const struct nm_node *self = map ? netmap_self(map) : NULL;
    int result = 0;
    for (unsigned i = 0; i < set->count; i++) {
        struct conn_listener *l = &set->listeners[i];
        if (conn_listening(l) && (!self || netmap_source_node(map, &l->addr) != self)) {
            conn_unlisten(l);
            result = CONN_LISTEN_CHANGED;
        }
    }
    /* The first entry holds the wildcard socket the others share. */
    if (result && conn_userspace())
        for (unsigned i = 0; i < set->count; i++)
            conn_unlisten(&set->listeners[i]);
    for (const struct nm_prefix *p = self ? netmap_first(map, self->addresses) : NULL; p;
         p = netmap_next(map, p))
        if (prefix_is_single(&p->prefix))
            result |= add(set, &p->prefix);
    return result;
}
