/* Snapshot of routers sharing an exact AllowedIPs prefix. */
#ifndef SUBSCALE_NETMAP_ROUTECHECK_H
#define SUBSCALE_NETMAP_ROUTECHECK_H
#include "base/netaddr.h"
#include <stddef.h>
#include <stdint.h>

struct netmap;
#ifndef UTS_OMIT_ROUTECHECK
struct routecheck_peer {
    struct routecheck_peer *next;
    int64_t id, priority;
    uint64_t rank;
    struct netaddr addr;
    uint8_t online, wireguard_only, reachable;
    uint32_t len;
    char json[];
};

/* Hash the router set, including online status. */
uint64_t netmap_routecheck_routers(const struct netmap *map);
int netmap_routecheck_enabled(const struct netmap *map);
struct routecheck_snapshot {
    struct routecheck_peer *head;
    void *arena;
    size_t used;
};
/* Build a snapshot in descending traffic score order. Release even on -1. */
int netmap_routecheck_snapshot(const struct netmap *map, struct routecheck_snapshot *snapshot);
void netmap_routecheck_release(struct routecheck_snapshot *snapshot);
#endif
#endif
