/* A netmap node's keys as their kinds, and the peer a node key names. The records store
 * the key bytes; these views are where the netmap hands them on typed. */
#ifndef SUBSCALE_NETMAP_KEY_H
#define SUBSCALE_NETMAP_KEY_H
#include "base/key.h"
#include "netmap/netmap.h"

/* n's node key and disco key as their kinds; the record stores the bytes. */
static inline const struct node_public *netmap_node_key(const struct nm_node *n)
{
    return KEY_AT(struct node_public, n->key);
}
static inline const struct disco_public *netmap_node_disco_key(const struct nm_node *n)
{
    return KEY_AT(struct disco_public, n->disco_key);
}
/* The visible peer with node key key, or NULL. */
static inline const struct nm_node *netmap_peer(const struct netmap *m,
                                                const struct node_public *key)
{
    const struct nm_node *n = netmap_first(m, netmap_state(m)->peers);
    while (n && !key_node_equal(netmap_node_key(n), key))
        n = netmap_next(m, n);
    return n;
}
#endif
