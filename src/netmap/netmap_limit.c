/* The netmap's capacity: the peer count every peer-indexed table is sized for, and which
 * limit the last rejected response hit, for control's retry, log and health warning. */
#include "netmap/netmap_limit.h"
#include "base/fmt.h"
#include "netmap/netmap.h"
#include "netmap/netmap_internal.h"
#include <stddef.h>

void netmap_limit_check(struct netmap *m)
{
    if (m->error)
        return;
    /* Staging merged the peers tailnet lock hid back into the list. */
    unsigned staging = 1 - m->published;
    if (netmap_list_count(m->bank[staging], m->state[staging].peers.first.off) > NETMAP_MAX_PEERS) {
        m->error = NETMAP_TOO_MANY_PEERS;
        m->limit_exceeded = NETMAP_LIMIT_PEERS;
    }
}

enum netmap_limit netmap_limit_exceeded(const struct netmap *m, const char **bound)
{
    static char text[64];
    if (m->limit_exceeded == NETMAP_LIMIT_PEERS)
        fmt(text, sizeof text, "peers (%u)", (unsigned)NETMAP_MAX_PEERS);
    else
        fmt(text, sizeof text, "network map memory (%u KiB)", (unsigned)(m->bank_size / 1024));
    *bound = text;
    return (enum netmap_limit)m->limit_exceeded;
}
