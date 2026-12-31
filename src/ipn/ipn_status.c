/* The peers LocalAPI's status lists while no netmap is active: those the stopped engine kept. */
#include "base/key.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "magic/magicsock.h"
#include "netmap/netmap.h"
#include "netmap/netmap_key.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* A stopped wireguard-go device keeps peers it had used. Save the keys
 * magicsock reported active before its paths are cleared. */
static struct node_public ipn_retained_peers[NETMAP_MAX_PEERS];
static size_t ipn_retained_count;

void ipn_status_reset_peers(void)
{
    ipn_retained_count = 0;
}

const struct node_public *ipn_status_next_retained_peer(const struct node_public *after)
{
    const struct node_public *best = NULL;
    for (size_t i = 0; i < ipn_retained_count; i++) {
        const struct node_public *key = &ipn_retained_peers[i];
        if ((!after || memcmp(key->b, after->b, sizeof key->b) > 0) &&
            (!best || memcmp(key->b, best->b, sizeof key->b) < 0))
            best = key;
    }
    return best;
}

void ipn_status_retain_peers(void)
{
    const struct netmap *m = ipn_netmap();
    if (!m)
        return;
    for (const struct nm_node *n = netmap_first(m, netmap_state(m)->peers);
         n && ipn_retained_count < NETMAP_MAX_PEERS; n = netmap_next(m, n)) {
        const struct node_public *key = netmap_node_key(n);
        if (!magic_peer_active(key))
            continue;
        size_t i = 0;
        while (i < ipn_retained_count && !key_node_equal(key, &ipn_retained_peers[i]))
            i++;
        if (i == ipn_retained_count)
            ipn_retained_peers[ipn_retained_count++] = *key;
    }
}
