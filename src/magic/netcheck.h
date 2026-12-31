/* Standalone STUN and port-mapping reports, sharing magicsock's probe engine. */
#ifndef SUBSCALE_NETCHECK_H
#define SUBSCALE_NETCHECK_H
#include "base/netaddr.h"
#include "proto/stun.h"
#include <stddef.h>
#include <stdint.h>
struct netmap;
struct portmap_probe;
enum {
    NETCHECK_REGIONS = 32,                 /* regions a round plans for and history keeps */
    NETCHECK_PROBES = NETCHECK_REGIONS * 6 /* a full plan tries each family three times */
};
/* One STUN request of a round's probe plan (makeProbePlan): node is the index of the node
 * in the region's list, at_ms when it is due after the round starts, phase the engine's.
 * The probes of one region and family form a set, which a reply to any of them ends;
 * done marks an ended set. */
struct netcheck_probe {
    uint8_t txid[STUN_TXID_SIZE];
    uint16_t at_ms;
    uint8_t node, phase;
    struct netaddr to, mapped;
    uint64_t sent_us;
    uint32_t latency_us;
    uint16_t region;
    uint8_t done, sent;
};
struct netcheck_result {
    const struct netcheck_probe *probes;
    size_t nprobes;
    struct netaddr portmapped, global[NETADDR_SLOTS]; /* global by family slot */
    uint8_t varies;                                   /* enum opt_bool: MappingVariesByDestIP */
    uint8_t reachable, can_send;                      /* bits indexed by enum netaddr_slot */
    uint8_t icmp_v4, captive;                         /* ICMP success, enum opt_bool */
    const struct portmap_probe *portmap;
    uint16_t home;
};
/* Fastest successful probe in microseconds; family 0 accepts either family. */
uint32_t magic_netcheck_latency(const struct netcheck_result *result, int64_t region, int family);
/* A standalone check's report: the result, borrowed for the call, and the caller's ctx. */
typedef void magic_check_done(const struct netcheck_result *result, void *ctx);
typedef void magic_check_log(const char *format, ...) __attribute__((format(printf, 1, 2)));
enum magic_check_round {
    MAGIC_CHECK_FULL,
    MAGIC_CHECK_INCREMENTAL
};
/* After loop_init, bind each standalone UDP socket once. Failure leaves that family
 * unbound and returns -1 with errno set. */
int magic_check_bind(const struct netaddr *addr, uint32_t scope);
/* done borrows the report and gets ctx. Close the sockets and mapper with magic_close. */
void magic_check_start(const struct netmap *map, enum magic_check_round round,
                       magic_check_done *done, void *ctx, magic_check_log *log);
/* Whether STUN has finished with a reply, independently of port mapping. */
int magic_check_stun_done(void);
/* Store the completed report, including fallback measurements, and set its preferred DERP. */
void magic_check_report(struct netcheck_result *result);
#endif
