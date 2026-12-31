/* Run the pipeline between two test WireGuard devices: wg_pair_a sends numbered transport
 * packets through the send ring, and wg_pair_b receives them. */
#ifndef SUBSCALE_TEST_PIPE_FIXTURE_H
#define SUBSCALE_TEST_PIPE_FIXTURE_H
#include "../wg/wg_bulk_fixture.h"
#include "base/netaddr.h"
#include "magic/magicsock.h"
#include "pipe/pipe.h"
#include "wg/wg_bulk.h"
#include "wg/wg_lease.h"
#include <stdatomic.h>
#include <time.h>

enum {
    PIPE_FIXTURE_PACKETS = 8,
    PIPE_FIXTURE_BYTES = 640
};

static inline const struct wg_endpoint *pipe_fixture_endpoint(const struct netaddr *src)
{
    return wg_pair_endpoint(src->ip);
}
/* Hold a pipeline thread until flag is value. */
static inline void pipe_fixture_hold(const _Atomic int *flag, int value)
{
    const struct timespec pause = {.tv_nsec = 1000000};
    while (atomic_load(flag) != value)
        nanosleep(&pause, NULL);
}
/* Run the pipeline with two lanes per ring, receiving into wg_pair_b. */
static inline void pipe_fixture_configure(void)
{
    static const struct pipe_host host = {&wg_pair_b.wg, pipe_fixture_endpoint, NULL, NULL};
    pipe_configure(2, &host);
}
/* Queue group's packets, numbered from group * PIPE_FIXTURE_PACKETS, leaving the group being
 * filled open. Odd packets are written in place, as the engine reads TUN into pipe_tx_slot. */
static inline int pipe_fixture_stage(unsigned group, const struct magic_pipe_target *to)
{
    static uint8_t packet[PIPE_FIXTURE_PACKETS][WG_PACKET_SIZE];
    struct wg_work jobs[PIPE_FIXTURE_PACKETS];
    for (unsigned i = 0; i < PIPE_FIXTURE_PACKETS; i++) {
        uint8_t *slot = i % 2 ? pipe_tx_slot(i) : NULL;
        if (!slot)
            slot = packet[i];
        uint8_t *ip = slot + WG_HEADER_SIZE;
        ip[0] = 0x45;
        put_be16(ip + 2, PIPE_FIXTURE_BYTES);
        put_le32(ip + 20, group * PIPE_FIXTURE_PACKETS + i);
        jobs[i] = (struct wg_work){slot, PIPE_FIXTURE_BYTES, 0};
    }
    return pipe_send(&wg_pair_a.wg, wg_pair_a.peers, jobs, PIPE_FIXTURE_PACKETS, to);
}
/* Queue and publish group's packets. */
static inline int pipe_fixture_send(unsigned group, const struct magic_pipe_target *to)
{
    if (!pipe_fixture_stage(group, to))
        return 0;
    pipe_publish();
    return 1;
}
#endif
