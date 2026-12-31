/* Addresses the coordination server assigned to a node's hosted services. */
#ifndef SUBSCALE_NETMAP_VIP_H
#define SUBSCALE_NETMAP_VIP_H

#define NETMAP_VIP_MAX 192

struct netmap;
struct netaddr;
typedef void netmap_vip_visit(void *ctx, const char *service, const struct netaddr *ip);
#ifndef UTS_OMIT_SERVE
void netmap_vip_foreach(const struct netmap *map, netmap_vip_visit *visit, void *ctx);
#else
static inline void netmap_vip_foreach(const struct netmap *map, netmap_vip_visit *visit, void *ctx)
{
    (void)map;
    (void)visit;
    (void)ctx;
}
#endif
#endif
