/* App connector table capacities and the RouteInfo JSON they can produce. */
#ifndef SUBSCALE_APPC_LIMITS_H
#define SUBSCALE_APPC_LIMITS_H
#include "base/netaddr.h"

enum {
    APPC_DOMAINS_MAX = 1024,
    APPC_WILDCARDS_MAX = 512,
    APPC_NAME_POOL_MAX = 64 * 1024,
    APPC_LEARNED_MAX = 8192,
    APPC_CONTROL_MAX = 2048,
    APPC_STORE_MAX = 64 + 6 * APPC_NAME_POOL_MAX + (APPC_DOMAINS_MAX + APPC_WILDCARDS_MAX) * 8 +
        APPC_LEARNED_MAX * (NETADDR_TEXT_MAX + 2) + APPC_CONTROL_MAX * (NETADDR_PREFIX_TEXT_MAX + 2)
};
#endif
