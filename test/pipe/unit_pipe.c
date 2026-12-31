/* Exercise both pipeline rings through wraps and live key, peer and shutdown changes: only a
 * wiped key or a stop ends the stream, and nothing but a stop drains the send ring. */
#define _GNU_SOURCE
#include "../support/loop_drive.h"
#include "../support/wrap.h"
#include "base/loop.h"
#include "base/sock.h"
#include "base/udp_batch.h"
#include "pipe_fixture.h"
#include <unistd.h>
enum {
    GROUPS = 25
};
static unsigned delivered, sent, counted;
static struct loop_fd socket_watch; /* the test's socket, which no loop watches */

/* magicsock, as the pipeline sees it: the test's socket is the peer's direct path. */
struct loop_fd *__wrap_magic_pipe_watch(const struct netaddr *addr)
{
    (void)addr;
    return &socket_watch;
}
WRAP_STUB(magic_pipe_watch);
int __wrap_magic_pipe_lend(struct loop_fd *socket)
{
    CHECK(socket == &socket_watch);
    return 0;
}
WRAP_STUB(magic_pipe_lend);
void __wrap_magic_pipe_give_back(struct loop_fd *socket)
{
    CHECK(socket == &socket_watch);
}
WRAP_STUB(magic_pipe_give_back);
int __wrap_magic_pipe_direct(const struct wg_peer *p, const struct netaddr *src)
{
    return p == wg_pair_b.peers && src->port;
}
WRAP_STUB(magic_pipe_direct);
void __wrap_magic_pipe_sent(const struct magic_pipe_target *to, unsigned count, unsigned success,
                            unsigned bytes, int error)
{
    (void)to;
    CHECK(!error && count % PIPE_FIXTURE_PACKETS == 0 && success == count &&
          bytes == count * (PIPE_FIXTURE_BYTES + WG_TRANSPORT_SIZE));
    sent += count;
}
WRAP_STUB(magic_pipe_sent);
static void count(const struct netaddr *src, unsigned n, size_t bytes)
{
    CHECK(src->port && bytes == n * (PIPE_FIXTURE_BYTES + WG_TRANSPORT_SIZE));
    counted += n;
}
void __wrap_magic_pipe_count(const struct netaddr *src, unsigned n, size_t bytes)
{
    count(src, n, bytes);
}
WRAP_STUB(magic_pipe_count);
void __wrap_magic_pipe_fallback(const struct netaddr *addr, uint8_t *buf, size_t n, size_t stride)
{
    (void)addr;
    (void)buf;
    (void)n;
    (void)stride;
    CHECK(0);
}
WRAP_STUB(magic_pipe_fallback);

static void deliver(void *ctx, struct wg_peer *p, uint8_t *buf, size_t n)
{
    (void)ctx;
    CHECK(p == wg_pair_b.peers && n == PIPE_FIXTURE_BYTES && le32(buf + 20) == delivered++);
}
static int all_delivered(void)
{
    return delivered == sent;
}
enum mutation {
    REKEY,
    REMOVE,
    STOP
};
static void run(enum mutation action)
{
    delivered = sent = counted = 0;
    wg_pair_handshake();
    struct wg_cb cb = wg_pair_cb;
    cb.deliver = deliver;
    wg_pair_b.wg.cb = &cb;
    uint16_t port = 0;
    int fd = sock_udp_open(AF_INET, 0, &port);
    CHECK(fd >= 0 && port && !udp_batch_gro_enable(fd, 1));
    socket_watch.fd = fd;
    struct magic_pipe_target to = {
        .fd = fd, .gso = 1, .addr = {.family = AF_INET, .port = port, .ip = {127, 0, 0, 1}}};
    pipe_fixture_configure();
    CHECK(pipe_fixture_send(0, &to));
    CHECK(wg_lease_send_ready(&to.peer, NULL));
    CHECK(sent == PIPE_FIXTURE_PACKETS);
    CHECK(pipe_tx_slot(1)); /* the groups below stage packets in place, not only copies */
    static uint8_t train[UDP_BATCH_TRAIN];
    struct netaddr from;
    size_t stride;
    ssize_t n = udp_batch_recv(fd, train, sizeof train, &from, &stride, NULL);
    CHECK(n > 0 && (size_t)n / stride >= PIPE_FIXTURE_PACKETS);
    count(&from, (unsigned)((size_t)n / stride), (size_t)n); /* as magicsock does */
    CHECK(pipe_receive(&from, train, (size_t)n, stride) && !delivered);
    memset(train, 0, (size_t)n); /* The input buffer belongs to the loop again. */
    for (unsigned i = 1; i < GROUPS; i++) {
        /* Every third group stays open, so the next one continues its entry in place. */
        CHECK(i % 3 ? pipe_fixture_send(i, &to) : pipe_fixture_stage(i, &to));
        if (i % 4 == 0)
            loop_drive(1);
    }
    CHECK(wg_lease_send_ready(&to.peer, NULL));
    CHECK(sent == GROUPS * PIPE_FIXTURE_PACKETS);
    loop_drive_until(all_delivered, 3000);
    CHECK(counted == sent);

    CHECK(pipe_fixture_send(GROUPS, &to));
    CHECK(pipe_sending());
    CHECK(wg_lease_send_ready(&to.peer, NULL));
    CHECK(wg_lease_holds(fd)); /* the receive stream's socket */
    if (action == REKEY) {
        wg_pair_rekey(&wg_pair_b, 456, 789);
        CHECK(wg_lease_holds(fd)); /* the stream's key is the previous one now */
        wg_pair_rekey(&wg_pair_b, 457, 790);
    } else if (action == REMOVE) {
        wg_remove(&wg_pair_b.wg, wg_pair_b.peers);
        CHECK(!wg_lookup(&wg_pair_b.wg, &wg_pair_a.wg.public_key));
    } else {
        pipe_stop();
        CHECK(!pipe_sending());
    }
    CHECK(!wg_lease_holds(fd));
    CHECK(sent == (GROUPS + 1) * PIPE_FIXTURE_PACKETS);
    pipe_stop();
    wg_workers_close();
    wg_close(&wg_pair_a.wg);
    wg_close(&wg_pair_b.wg);
    close(fd);
}
int main(void)
{
    CHECK(!loop_init());
    run(REKEY);
    run(REMOVE);
    run(STOP);
    return 0;
}
