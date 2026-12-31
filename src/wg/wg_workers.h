/* Inside WireGuard: wg_bulk.c's groups, the helpers that run them (wg_workers.c) and the
 * policy that sizes them (wg_workers_policy.c). */
#ifndef SUBSCALE_WG_WORKERS_H
#define SUBSCALE_WG_WORKERS_H
#include "wg/wg_bulk.h"
#include <stdint.h>
/* Policy, once per qualifying group. group starts the helpers this group runs with and
 * returns how many run, or 0 to go packet by packet; done takes the group's packets and the
 * share the loop did itself. sendable: whether a sealed group's UDP send goes to a helper. */
unsigned wg_policy_group(uint64_t now);
void wg_policy_group_done(unsigned count, unsigned own);
int wg_policy_sendable(void);
/* Mechanism. start brings the running helpers up to want (at most WG_CRYPTO_WORKERS), each
 * polling spins times before it parks, and returns how many run; live is that count. */
unsigned wg_workers_start(unsigned want, unsigned spins);
unsigned wg_workers_live(void);
/* One cipher group. WG_SEAL writes each job's transport header, counters from first, and
 * seals it; WG_OPEN checks each job's tag and sets ok. */
enum wg_crypt {
    WG_SEAL,
    WG_OPEN
};
struct wg_group {
    struct wg_work *jobs;
    unsigned count;
    enum wg_crypt dir;
    uint32_t receiver; /* WG_SEAL: the peer's index for us */
    uint64_t first;    /* WG_SEAL: the loop reserved [first, first + count) */
    const uint8_t *key;
};
/* Run g on the loop and every live helper; returns when all its packets are done, with the
 * number the loop did itself. */
unsigned wg_crypt_group(const struct wg_group *g);
#endif
