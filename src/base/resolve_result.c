/* The per-family address set a name lookup fills. */
#include "base/resolve_result.h"
#include "base/netaddr.h"
#include <string.h>
#include <sys/socket.h>

void resolve_result_add(struct resolve_result *r, const struct netaddr *a)
{
    unsigned *n = a->family == AF_INET ? &r->n4 : &r->n6;
    struct netaddr *v = a->family == AF_INET ? r->v4 : r->v6;
    for (unsigned i = 0; i < *n; i++)
        if (!memcmp(v[i].ip, a->ip, 16))
            return;
    if (*n < RESOLVE_ADDRS)
        v[(*n)++] = *a;
}
