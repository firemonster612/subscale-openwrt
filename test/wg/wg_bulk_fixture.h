/* Seal a batch between paired WireGuard devices for tests of the socket handoff. */
#ifndef SUBSCALE_TEST_WG_BULK_FIXTURE_H
#define SUBSCALE_TEST_WG_BULK_FIXTURE_H
#include "wg/wg_bulk.h"
#include "wg_pair.h"
static inline unsigned wg_bulk_seal_at(struct wg_work *jobs, unsigned count, uint64_t now)
{
    wg_tick(&wg_pair_a.wg, now);
    unsigned eligible = wg_send_run(&wg_pair_a.wg, wg_pair_a.peers, jobs, count);
    wg_pair_a.head = wg_pair_a.tail; /* caller sends the ciphertext out of the original slots */
    return eligible;
}
static inline void wg_bulk_received(const uint8_t *pkt, size_t n, unsigned size, unsigned tag)
{
    CHECK(!wg_pair_feed(&wg_pair_b, pkt, n));
    CHECK(wg_pair_b.plaintext_len == size && wg_pair_b.plaintext[size - 1] == tag);
}
static inline void wg_bulk_close(void)
{
    wg_workers_close();
    wg_close(&wg_pair_a.wg);
    wg_close(&wg_pair_b.wg);
}
#endif
