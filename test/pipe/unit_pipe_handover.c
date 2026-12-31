/* A stream that ends while the loop hands its packets over still hands over the rest of what its
 * lanes opened, and WireGuard checks each of them: a drain loses none, and a wiped key rejects
 * every one that follows. */
#define _GNU_SOURCE
#include "../support/loop_drive.h"
#include "../support/wrap.h"
#include "base/sock.h"
#include "base/udp_batch.h"
#include "pipe/pipe_ring.h"
#include "pipe_fixture.h"
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>
enum {
    GROUPS = PIPE_RX_DEPTH < 6 ? PIPE_RX_DEPTH : 6
};
enum change {
    DRAIN,
    REKEY
};
static enum change change;
static unsigned delivered, sent, inputs, rejected, changed_at;
static int changed;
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
void __wrap_magic_pipe_sent(const struct magic_pipe_target *to, unsigned count, unsigned success,
                            unsigned bytes, int error)
{
    (void)to;
    (void)bytes;
    CHECK(!error && success == count);
    sent += count;
}
WRAP_STUB(magic_pipe_sent);
/* The loop is about to hand over a train the reader took: change the stream's state there, the
 * first time, with the rest of the trains queued behind it. */
void __wrap_magic_pipe_count(const struct netaddr *src, unsigned n, size_t bytes)
{
    (void)src;
    (void)n;
    (void)bytes;
    if (changed++)
        return;
    changed_at = delivered;
    if (change == DRAIN) {
        pipe_drain();
    } else {
        wg_pair_rekey(&wg_pair_b, 456, 789);
        wg_pair_rekey(&wg_pair_b, 457, 790); /* wipes the stream's keypair */
    }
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
int __real_wg_lease_input(struct wg *w, const struct wg_lease *l, uint8_t *pkt, size_t n,
                          const struct wg_endpoint *src);
int __wrap_wg_lease_input(struct wg *w, const struct wg_lease *l, uint8_t *pkt, size_t n,
                          const struct wg_endpoint *src);
int __wrap_wg_lease_input(struct wg *w, const struct wg_lease *l, uint8_t *pkt, size_t n,
                          const struct wg_endpoint *src)
{
    int rc = __real_wg_lease_input(w, l, pkt, n, src);
    inputs++;
    rejected += rc != 0;
    return rc;
}
WRAP_STUB(wg_lease_input);

static void deliver(void *ctx, struct wg_peer *p, uint8_t *buf, size_t n)
{
    (void)ctx;
    CHECK(p == wg_pair_b.peers && n == PIPE_FIXTURE_BYTES && le32(buf + 20) == delivered++);
}
static int all_checked(void)
{
    return inputs == sent;
}
/* Wait until the reader took every datagram from fd. */
static void wait_read(int fd)
{
    const struct timespec pause = {.tv_nsec = 1000000};
    int pending = 1;
    for (unsigned i = 0; i < 1000 && pending; i++) {
        CHECK(!ioctl(fd, FIONREAD, &pending));
        if (pending)
            nanosleep(&pause, NULL);
    }
    CHECK(!pending);
}
static void run(enum change which)
{
    change = which;
    delivered = sent = inputs = rejected = 0;
    changed = 0;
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
    static uint8_t train[UDP_BATCH_TRAIN];
    struct netaddr from;
    size_t stride;
    ssize_t n = udp_batch_recv(fd, train, sizeof train, &from, &stride, NULL);
    CHECK(n > 0 && (size_t)n / stride == PIPE_FIXTURE_PACKETS);
    CHECK(pipe_receive(&from, train, (size_t)n, stride));
    for (unsigned i = 1; i < GROUPS; i++)
        CHECK(pipe_fixture_send(i, &to));
    CHECK(wg_lease_send_ready(&to.peer, NULL));
    wait_read(fd);
    loop_drive_until(all_checked, 3000);
    CHECK(changed && changed_at == PIPE_FIXTURE_PACKETS);
    CHECK_INT(inputs, GROUPS * PIPE_FIXTURE_PACKETS);
    if (which == DRAIN) {
        CHECK_INT(delivered, inputs);
    } else {
        CHECK_INT(delivered, changed_at);
        CHECK_INT(rejected, inputs - changed_at);
    }
    CHECK(!wg_lease_holds(fd));
    pipe_stop();
    wg_workers_close();
    wg_close(&wg_pair_a.wg);
    wg_close(&wg_pair_b.wg);
    close(fd);
}
int main(void)
{
    CHECK(!loop_init());
    run(DRAIN);
    run(REKEY);
    return 0;
}
