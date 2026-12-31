/* Exit-node locations and DERP/geographic suggestion from a bounded netmap. */
#ifndef SUBSCALE_EXIT_NODE_H
#define SUBSCALE_EXIT_NODE_H
#include "netmap/netmap.h"

struct exit_location {
    char country[96], country_code[16], city[96], city_code[32];
    double latitude, longitude;
    int64_t priority;
};
/* Returns the Hostinfo.Location JSON slice, or NULL. Borrows the netmap. */
const char *exit_node_location(const struct netmap *m, const struct nm_node *n, size_t *len);
int exit_node_offered(const struct netmap *m, const struct nm_node *n);
struct exit_suggest {
    uint16_t preferred;
    const char *previous;
    /* Recent region latency in microseconds, zero if unmeasured. */
    uint32_t (*latency)(uint16_t region);
    /* Uniform integer in [0, bound), seeded from OS entropy in the daemon. */
    uint32_t (*random)(uint32_t bound);
    /* Optional managed suggestion allowlist; NULL permits every eligible node. */
    int (*allowed)(const char *id);
    int (*probe_reachable)(int64_t id);
    int routecheck_enabled;
};
/* NULL means no eligible peer, or an error reported through error. */
const struct nm_node *exit_node_suggest(const struct netmap *m, const struct exit_suggest *s,
                                        const char **error);
#endif
