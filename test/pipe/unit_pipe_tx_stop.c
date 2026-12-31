/* Stop the pipeline while the ordered sender is waiting for socket space. */
#define _GNU_SOURCE
#include "../support/loop_drive.h"
#include "../support/wrap.h"
#include "base/bell.h"
#include "base/loop.h"
#include "base/netlink.h"
#include "base/sock.h"
#include "base/udp_batch.h"
#include "magic/magicsock.h"
#include "pipe/pipe_ring.h"
#include "pipe_fixture.h"
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __GLIBC__
#include <sys/poll.h>
#else
#include <poll.h>
#endif

static int sender;
static _Atomic int polling, interrupted, sending, strand, send_fd;

int __wrap_udp_batch_send(int fd, struct udp_batch *batch, unsigned start);
int __wrap_udp_batch_send(int fd, struct udp_batch *batch, unsigned start)
{
    (void)batch;
    (void)start;
    struct stat original, copy;
    CHECK(!fstat(sender, &original) && !fstat(fd, &copy) && original.st_ino == copy.st_ino);
    atomic_store(&send_fd, fd);
    bell_ring(&sending);
    pipe_fixture_hold(&strand, 0);
    errno = EAGAIN;
    return -1;
}
WRAP_STUB(udp_batch_send);

int __real_poll(struct pollfd *fds, nfds_t n, int timeout);
int __wrap_poll(struct pollfd *fds, nfds_t n, int timeout);
int __wrap_poll(struct pollfd *fds, nfds_t n, int timeout)
{
    if (!n || fds[0].fd != atomic_load(&send_fd) || fds[0].events != POLLOUT)
        return __real_poll(fds, n, timeout);
    CHECK_INT(n, 2);
    /* Keep the socket unwritable while the real poll waits for the eventfd. */
    fds[0].fd = -1;
    bell_ring(&polling);
    int rc = __real_poll(fds, n, 1000);
    atomic_store(&interrupted, rc > 0 && (fds[1].revents & POLLIN));
    return rc;
}
WRAP_STUB(poll);

static int send_fd_closed(void)
{
    return fcntl(atomic_load(&send_fd), F_GETFD) < 0 && errno == EBADF;
}
static void rebind_while_stranded(void)
{
    static const struct magic_cb callbacks;
    CHECK(!magic_init(0, &callbacks));
    struct magic_pipe_target to = {.addr = {.family = AF_INET}};
    struct loop_fd *watch = magic_pipe_watch(&to.addr);
    to.fd = sender = watch->fd;
    struct stat before, after;
    CHECK(!fstat(sender, &before));
    atomic_store(&sending, 0);
    atomic_store(&strand, 1);
    pipe_fixture_configure();
    CHECK(pipe_fixture_send(2, &to));
    CHECK(bell_take_within(&sending, 1000));
    magic_network_change(&(struct netlink_change){.any_up = 1, .rebind = 1});
    CHECK(!fstat(watch->fd, &after) && before.st_ino != after.st_ino);
    CHECK(!fstat(atomic_load(&send_fd), &after) && before.st_ino == after.st_ino);
    atomic_store(&strand, 0);
    loop_drive_until(send_fd_closed, 500);
    pipe_stop();
    magic_close();
}
int main(void)
{
    CHECK(!loop_init());
    wg_pair_handshake();
    pipe_fixture_configure();
    sender = sock_udp_bind(AF_INET, 0);
    CHECK(sender >= 0);
    struct magic_pipe_target to = {.fd = sender, .addr = {.family = AF_INET}};
    CHECK(pipe_fixture_send(0, &to));
    CHECK(bell_take_within(&polling, 1000));
    pipe_drain();
    CHECK(atomic_load(&interrupted) && pipe_sending() && !wg_lease_holds(sender));

    atomic_store(&interrupted, 0);
    CHECK(pipe_fixture_send(1, &to));
    CHECK(bell_take_within(&polling, 1000));
    uint64_t start = loop_now_ns();
    pipe_stop();
    CHECK(loop_now_ns() - start < (uint64_t)PIPE_JOIN_MS * 1000000);
    CHECK(atomic_load(&interrupted) && !wg_lease_holds(sender));
    close(sender);
    rebind_while_stranded();
    wg_close(&wg_pair_a.wg);
    wg_close(&wg_pair_b.wg);
    return 0;
}
