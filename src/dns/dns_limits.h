/* DNS wire and configuration bounds shared by the daemon and its LocalAPI client. */
#ifndef SUBSCALE_DNS_LIMITS_H
#define SUBSCALE_DNS_LIMITS_H
#include "netmap/netmap_peers.h"

enum {
    DNS_MAX_ANSWER = 65535, /* The reference accepts the full TCP length field. */
    /* Each host can hold a maximal name and both addresses. The rest of the
     * arena holds extra records, routes, resolvers and search domains. */
    DNS_PEER_HOST_BYTES = 320,
    DNS_NETMAP_CAP = 32 * 1024 + NETMAP_MAX_PEERS * DNS_PEER_HOST_BYTES,
    /* Space beyond the policy snapshot for resolvers from the 4 KiB OS file. */
    DNS_OS_BASE_RESERVE = 8 * 1024
};
#endif
