/* The host's own networks, for exit-node routing and the filter. */
#ifndef SUBSCALE_ENGINE_LAN_H
#define SUBSCALE_ENGINE_LAN_H
#include "base/netaddr.h"
#include <stdbool.h>
#include <stddef.h>

/* engine_lan.c: the host's own networks, at most ENGINE_LAN_MAX of each kind.
 * internal (loopback) and external are canonical prefix sets; hosts holds the
 * addresses on them, as single-IP prefixes. */
enum {
    ENGINE_LAN_MAX = 32
};
struct engine_lan {
    struct netprefix internal[ENGINE_LAN_MAX], external[ENGINE_LAN_MAX], hosts[ENGINE_LAN_MAX];
    size_t ninternal, nexternal, nhosts;
    int error;
    bool hosts_overflow;
};
/* Every interface address, minus Tailscale's and single-IP ones. Returns 0 or
 * a positive errno; on error lists are empty and error blocks exit forwarding. */
int engine_lan_scan(struct engine_lan *lan);
/* shrinkDefaultRoute for family's /0: everything but the LANs (the host's own
 * addresses on them excepted), private, link-local, multicast and Tailscale
 * ranges, as at most cap prefixes in address order. Returns the count. */
size_t engine_lan_shrink_default(const struct engine_lan *lan, int family, struct netprefix *out,
                                 size_t cap);
#endif
