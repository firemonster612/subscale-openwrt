/* A peer's advertised services, read from its retained Hostinfo JSON: a service's port, and the
 * PeerAPI address built from it. */
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include "netmap/netmap_metadata.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* The port of the first service named proto that peer's Hostinfo.Services advertises with a
 * port in 1..65535, or 0 when it has none: a missing or malformed entry is no service. */
static unsigned service_port(const struct netmap *m, const struct nm_node *peer, const char *proto)
{
    size_t n, cursor = 0, len;
    const char *host = netmap_metadata(m, peer, NM_META_HOSTINFO, &n);
    const char *services = host ? json_value_member(host, n, "Services", &n) : NULL;
    const char *item;
    while (services && (item = json_value_item(services, n, &cursor, &len))) {
        size_t vn;
        char name[32];
        const char *v = json_value_member(item, len, "Proto", &vn);
        if (!v || json_value_string(v, vn, name, sizeof name) || strcmp(name, proto) != 0)
            continue;
        v = json_value_member(item, len, "Port", &vn);
        uint64_t port;
        if (v && !json_parse_u64(v, vn, &port) && port && port <= 65535)
            return (unsigned)port;
    }
    return 0;
}
int netmap_peerapi_family(const struct netmap *m, const struct nm_node *peer, int family,
                          struct netaddr *out)
{
    unsigned port = service_port(m, peer, family == AF_INET ? "peerapi4" : "peerapi6");
    for (const struct nm_prefix *p = netmap_first(m, peer->addresses); port && p;
         p = netmap_next(m, p)) {
        if (p->prefix.family != family || !prefix_is_single(&p->prefix))
            continue;
        *out = prefix_addr(&p->prefix);
        out->port = (uint16_t)port;
        return 1;
    }
    return 0;
}
int netmap_peerapi(const struct netmap *m, const struct nm_node *peer, struct netaddr *out)
{
    const struct nm_node *self = netmap_self(m);
    if (!self || !peer)
        return 0;
    static const int families[] = {AF_INET, AF_INET6};
    for (unsigned i = 0; i < 2; i++) {
        int family = families[i];
        for (const struct nm_prefix *p = netmap_first(m, self->addresses); p; p = netmap_next(m, p))
            if (p->prefix.family == family && prefix_is_single(&p->prefix)) {
                if (netmap_peerapi_family(m, peer, family, out))
                    return 1;
                break;
            }
    }
    return 0;
}
