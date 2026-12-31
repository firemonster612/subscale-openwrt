/* Force a partial send and EAGAIN while a slow UDP peer counts the accepted datagrams. */
#define _GNU_SOURCE
#include "../support/loop_drive.h"
#include "../support/syscall_wrap.h"
#include "../support/wrap.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/sock.h"
#include "magic/magicsock.h"
#include "pipe_fixture.h"
#include <errno.h>
#include <pthread.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>
#ifdef __GLIBC__
#include <sys/poll.h>
#else
#include <poll.h>
#endif

enum {
    GROUPS = 24,
    EXPECTED = GROUPS * PIPE_FIXTURE_PACKETS
};
static unsigned sends, polls, retired, abandoned, ticks;
static uint64_t last_tick;

static long test_syscall(long number, const long a[6])
{
    if (number != SYS_sendmmsg || a[2] == 1)
        return test_syscall_real(number, a);
    if (++sends == 2) {
        errno = EAGAIN;
        return -1;
    }
    return __real_syscall(number, a[0], a[1], 1u, a[3]);
}
int __real_poll(struct pollfd *fds, nfds_t n, int timeout);
int __wrap_poll(struct pollfd *fds, nfds_t n, int timeout)
{
    if (n != 2 || fds[0].events != POLLOUT || timeout >= 0)
        return __real_poll(fds, n, timeout);
    /* A loopback UDP receiver cannot cause EAGAIN in the sender. Pace socket readiness
     * here, leaving the real interrupt fd active. */
    int rc = __real_poll(fds + 1, 1, ++polls == 1 ? 80 : 16);
    fds[0].revents = rc ? 0 : POLLOUT;
    return rc ? rc : 1;
}
WRAP_STUB(poll);
static void timer_tick(struct loop_timer *t)
{
    uint64_t now = loop_now();
    CHECK(now - last_tick < 65);
    last_tick = now;
    ticks++;
    loop_timer_set(t, 3);
}
static void keep_log(const char *line, size_t n)
{
    static const char prefix[] = "pipeline: a send group";
    abandoned += n >= sizeof prefix - 1 && !memcmp(line, prefix, sizeof prefix - 1);
}
struct receiver {
    int fd;
    unsigned count;
    uint64_t counter;
};
static void *read_slowly(void *arg)
{
    struct receiver *peer = arg;
    const struct timespec pause = {.tv_nsec = 10000000};
    uint8_t packet[WG_PACKET_SIZE];
    while (peer->count < EXPECTED) {
        ssize_t n = recv(peer->fd, packet, sizeof packet, 0);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            break;
        CHECK(n == PIPE_FIXTURE_BYTES + WG_TRANSPORT_SIZE);
        CHECK(le32(packet) == WG_MSG_TRANSPORT);
        CHECK_INT(le64(packet + WG_TRANSPORT_COUNTER), peer->counter++);
        peer->count++;
        nanosleep(&pause, NULL);
    }
    return NULL;
}
void __wrap_magic_pipe_sent(const struct magic_pipe_target *to, unsigned count, unsigned success,
                            unsigned bytes, int error)
{
    (void)to;
    CHECK(!error && success == count && bytes == count * (PIPE_FIXTURE_BYTES + WG_TRANSPORT_SIZE));
    retired++;
}
WRAP_STUB(magic_pipe_sent);
static void backpressure(void)
{
    CHECK(!loop_init());
    wg_pair_handshake();
    pipe_fixture_configure();
    static const struct magic_cb callbacks;
    CHECK(!magic_init(0, &callbacks));
    int sender = magic_pipe_watch(&(struct netaddr){.family = AF_INET})->fd;
    log_printf_tap(keep_log);
    int sndbuf = 2048;
    CHECK(sender >= 0 && !setsockopt(sender, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof sndbuf));

    struct receiver peer = {.fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)};
    struct timeval deadline = {.tv_sec = 4};
    int rcvbuf = 1024 * 1024;
    CHECK(peer.fd >= 0);
    CHECK(!setsockopt(peer.fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf));
    CHECK(!setsockopt(peer.fd, SOL_SOCKET, SO_RCVTIMEO, &deadline, sizeof deadline));
    struct sockaddr_in addr = {.sin_family = AF_INET,
                               .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)}};
    socklen_t len = sizeof addr;
    CHECK(!bind(peer.fd, (struct sockaddr *)&addr, len));
    CHECK(!getsockname(peer.fd, (struct sockaddr *)&addr, &len));

    struct wg_send_offer offer;
    CHECK(wg_lease_offer(&wg_pair_a.wg, wg_pair_a.peers, 1, &offer));
    peer.counter = offer.lease.counter;
    pthread_t reader;
    CHECK(!pthread_create(&reader, NULL, read_slowly, &peer));
    struct magic_pipe_target to = {
        .fd = sender,
        .addr = {.family = AF_INET, .port = ntohs(addr.sin_port), .ip = {127, 0, 0, 1}}};
    struct loop_timer timer = {.cb = timer_tick};
    last_tick = loop_now();
    loop_timer_set(&timer, 3);
    int backpressured = 0;
    for (unsigned i = 0; i < GROUPS;) {
        if (pipe_fixture_send(i, &to)) {
            i++;
            continue;
        }
        CHECK(pipe_sending());
        if (!backpressured) {
            uint16_t port;
            int fd = sock_udp_open(AF_INET, 0, &port);
            CHECK(fd >= 0);
            struct magic_src other = {.addr = to.addr};
            other.addr.port = port;
            uint64_t now = loop_now_ns();
            magic_reply(&other, (const uint8_t *)"x", 1);
            CHECK(loop_now_ns() - now < 10000000);
            char byte;
            CHECK(recv(fd, &byte, 1, 0) == 1 && byte == 'x');
            close(fd);
            errno = 0;
            magic_reply(&(struct magic_src){.addr = to.addr}, (const uint8_t *)"x", 1);
            CHECK_INT(errno, EAGAIN);
            backpressured = 1;
        }
        loop_drive(1);
    }
    for (uint64_t end = loop_now() + 4000; retired != GROUPS && loop_now() < end;) {
        (void)wg_lease_send_ready(&to.peer, NULL);
        loop_drive(1);
    }
    CHECK(!pthread_join(reader, NULL));
    loop_timer_stop(&timer);
    CHECK(backpressured && ticks >= 100);
    CHECK_INT(abandoned, 0);
    CHECK_INT(retired, GROUPS);
    CHECK_INT(peer.count, EXPECTED);
    log_printf_tap(NULL);
    pipe_stop();
    wg_workers_close();
    wg_close(&wg_pair_a.wg);
    wg_close(&wg_pair_b.wg);
    close(peer.fd);
    magic_close();
}
int main(void)
{
    backpressure();
    return 0;
}
