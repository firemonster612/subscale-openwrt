/* A cipher lane that stops working must not stop the loop: the pipeline gives up on that ring
 * within its deadlines, the loop keeps serving, and the pipeline returns once the lane exits. */
#define _GNU_SOURCE
#include "../support/loop_drive.h"
#include "../support/wrap.h"
#include "base/sock.h"
#include "base/udp_batch.h"
#include "pipe/pipe_ring.h"
#include "pipe_fixture.h"
#include "wg/wg_lease.h"
#include <openssl/types.h>
#include <stdatomic.h>
#include <unistd.h>

static _Atomic int stall_seal, stall_open;
static struct loop_fd socket_watch;
static struct loop_timer tick;
static unsigned ticks;

size_t __real_wg_lease_seal(EVP_CIPHER_CTX *ctx, const struct wg_lease *l, uint64_t i, uint8_t *pkt,
                            size_t len);
size_t __wrap_wg_lease_seal(EVP_CIPHER_CTX *ctx, const struct wg_lease *l, uint64_t i, uint8_t *pkt,
                            size_t len);
size_t __wrap_wg_lease_seal(EVP_CIPHER_CTX *ctx, const struct wg_lease *l, uint64_t i, uint8_t *pkt,
                            size_t len)
{
    pipe_fixture_hold(&stall_seal, 0);
    return __real_wg_lease_seal(ctx, l, i, pkt, len);
}
WRAP_STUB(wg_lease_seal);
int __real_wg_lease_open(EVP_CIPHER_CTX *ctx, const struct wg_lease *l, uint8_t *pkt, size_t n);
int __wrap_wg_lease_open(EVP_CIPHER_CTX *ctx, const struct wg_lease *l, uint8_t *pkt, size_t n);
int __wrap_wg_lease_open(EVP_CIPHER_CTX *ctx, const struct wg_lease *l, uint8_t *pkt, size_t n)
{
    pipe_fixture_hold(&stall_open, 0);
    return __real_wg_lease_open(ctx, l, pkt, n);
}
WRAP_STUB(wg_lease_open);

/* magicsock, as the pipeline sees it: the test's socket is the peer's direct path. */
struct loop_fd *__wrap_magic_pipe_watch(const struct netaddr *addr)
{
    (void)addr;
    return &socket_watch;
}
WRAP_STUB(magic_pipe_watch);
int __wrap_magic_pipe_lend(struct loop_fd *socket)
{
    (void)socket;
    return 0;
}
WRAP_STUB(magic_pipe_lend);
void __wrap_magic_pipe_give_back(struct loop_fd *socket)
{
    (void)socket;
}
WRAP_STUB(magic_pipe_give_back);
int __wrap_magic_pipe_direct(const struct wg_peer *p, const struct netaddr *src)
{
    return p == wg_pair_b.peers && src->port;
}
WRAP_STUB(magic_pipe_direct);

/* The loop's other work: a timer that fires every millisecond. */
static void serve(struct loop_timer *t)
{
    ticks++;
    loop_timer_set(t, 1);
}
static uint64_t now_ms(void)
{
    return loop_now_ns() / 1000000;
}
/* Sealing stalls: filling the send ring gives up on it within its deadlines, and sends go
 * without the pipeline until the lanes exit. */
static void stalled_seal(const struct magic_pipe_target *to)
{
    atomic_store(&stall_seal, 1);
    uint64_t start = now_ms();
    unsigned group = 0;
    while (pipe_fixture_send(group, to))
        CHECK(++group <= PIPE_TX_DEPTH);
    CHECK(now_ms() - start < 4 * PIPE_GROUP_MS + 4 * PIPE_JOIN_MS);
    CHECK(!pipe_sending() && !pipe_fixture_send(group, to));
    CHECK(wg_lease_send_ready(&to->peer, NULL)); /* no queued sends after abandonment */
    ticks = 0;
    loop_drive(50);
    CHECK(ticks >= 25);
    atomic_store(&stall_seal, 0);
    for (unsigned i = 0; i < 100 && !pipe_fixture_send(group, to); i++)
        loop_drive(5);
    CHECK(pipe_sending());
    CHECK(wg_lease_send_ready(&to->peer, NULL));
}
/* Opening stalls: the idle stream ends within its deadlines, handing the socket back, and the
 * next stream starts once the lanes exit. */
static void stalled_open(int fd, const struct magic_pipe_target *to)
{
    static uint8_t train[UDP_BATCH_TRAIN];
    struct netaddr from;
    size_t stride;
    CHECK(pipe_fixture_send(100, to));
    CHECK(wg_lease_send_ready(&to->peer, NULL));
    ssize_t n = udp_batch_recv(fd, train, sizeof train, &from, &stride, NULL);
    CHECK(n > 0);
    atomic_store(&stall_open, 1);
    CHECK(pipe_receive(&from, train, (size_t)n, stride));
    ticks = 0;
    loop_drive(PIPE_IDLE_MS + 4 * PIPE_GROUP_MS + 4 * PIPE_JOIN_MS);
    CHECK(!wg_lease_holds(fd));
    CHECK(ticks >= PIPE_IDLE_MS / 2);
    CHECK(!pipe_receive(&from, train, (size_t)n, stride));
    atomic_store(&stall_open, 0);
    loop_drive(20);
    CHECK(pipe_receive(&from, train, (size_t)n, stride));
}
int main(void)
{
    CHECK(!loop_init());
    wg_pair_handshake();
    uint16_t port;
    int fd = sock_udp_open(AF_INET, 0, &port);
    CHECK(fd >= 0 && !udp_batch_gro_enable(fd, 1));
    socket_watch.fd = fd;
    struct magic_pipe_target to = {
        .fd = fd, .gso = 1, .addr = {.family = AF_INET, .port = port, .ip = {127, 0, 0, 1}}};
    pipe_fixture_configure();
    tick.cb = serve;
    loop_timer_set(&tick, 1);
    stalled_seal(&to);
    stalled_open(fd, &to);
    loop_timer_stop(&tick);
    pipe_stop();
    wg_workers_close();
    wg_close(&wg_pair_a.wg);
    wg_close(&wg_pair_b.wg);
    close(fd);
    return 0;
}
