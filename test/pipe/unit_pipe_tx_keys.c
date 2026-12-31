/* Keep a sender and a seal lane parked while the loop abandons their send ring. */
#define _GNU_SOURCE
#include "../support/loop_drive.h"
#include "../support/wrap.h"
#include "base/bell.h"
#include "base/loop.h"
#include "base/sock.h"
#include "pipe/pipe_ring.h"
#include "pipe_fixture.h"
#include <openssl/types.h>
#include <stdatomic.h>
#include <string.h>
#include <unistd.h>

static struct pipe_tx_ring *ring;
static struct pipe_crew *crew;
static uint8_t key[WG_KEY_SIZE];
static uint64_t stall_counter;
static _Atomic int sealing, release_lane;
static _Thread_local const struct wg_lease *lane_lease;

static void *parked_sender(void *arg)
{
    pipe_fixture_hold(&ring->stop, 1);
    return pipe_tx_send(arg);
}
int __real_pipe_crew_start(struct pipe_crew *c, void *r, void *(*lane)(void *),
                           void *(*ordered)(void *));
int __wrap_pipe_crew_start(struct pipe_crew *c, void *r, void *(*lane)(void *),
                           void *(*ordered)(void *));
int __wrap_pipe_crew_start(struct pipe_crew *c, void *r, void *(*lane)(void *),
                           void *(*ordered)(void *))
{
    CHECK(ordered == pipe_tx_send);
    ring = r;
    crew = c;
    return __real_pipe_crew_start(c, r, lane, parked_sender);
}
WRAP_STUB(pipe_crew_start);
size_t __real_wg_lease_seal(EVP_CIPHER_CTX *ctx, const struct wg_lease *l, uint64_t i, uint8_t *pkt,
                            size_t len);
size_t __wrap_wg_lease_seal(EVP_CIPHER_CTX *ctx, const struct wg_lease *l, uint64_t i, uint8_t *pkt,
                            size_t len);
size_t __wrap_wg_lease_seal(EVP_CIPHER_CTX *ctx, const struct wg_lease *l, uint64_t i, uint8_t *pkt,
                            size_t len)
{
    lane_lease = l;
    if (l->counter == stall_counter && !i) {
        bell_ring(&sealing);
        bell_take(&release_lane);
    }
    return __real_wg_lease_seal(ctx, l, i, pkt, len);
}
WRAP_STUB(wg_lease_seal);
void __real_pipe_lane_exit(struct pipe_lane *lane);
void __wrap_pipe_lane_exit(struct pipe_lane *lane);
void __wrap_pipe_lane_exit(struct pipe_lane *lane)
{
    if (lane_lease)
        CHECK(!memmem(lane_lease, sizeof *lane_lease, key, sizeof key));
    __real_pipe_lane_exit(lane);
}
WRAP_STUB(pipe_lane_exit);

static int settled(void)
{
    return pipe_crew_settled(crew);
}
int main(void)
{
    CHECK(!loop_init());
    wg_pair_handshake();
    struct wg_send_offer offer;
    CHECK(wg_lease_offer(&wg_pair_a.wg, wg_pair_a.peers, 1, &offer));
    memcpy(key, offer.lease.key, sizeof key);
    stall_counter = offer.lease.counter + PIPE_FIXTURE_PACKETS;
    pipe_fixture_configure();
    int fd = sock_udp_bind(AF_INET, 0);
    CHECK(fd >= 0);
    struct magic_pipe_target to = {.fd = fd, .addr = {.family = AF_INET}};
    CHECK(pipe_fixture_send(0, &to));
    CHECK(bell_take_within(&ring->entry[0].sealed, 1000));
    CHECK(pipe_fixture_send(1, &to));
    CHECK(bell_take_within(&sealing, 1000));
    CHECK(pipe_fixture_send(2, &to));
    CHECK(pipe_fixture_send(3, &to));
    CHECK(!memcmp(ring->entry[3].lease.key, key, sizeof key));

    pipe_stop();
    CHECK(!memmem(ring->entry, sizeof ring->entry, key, sizeof key));
    bell_ring(&release_lane);
    loop_drive_until(settled, 1000);
    CHECK(!memmem(crew->lane, sizeof crew->lane, key, sizeof key));
    close(fd);
    wg_close(&wg_pair_a.wg);
    wg_close(&wg_pair_b.wg);
    return 0;
}
