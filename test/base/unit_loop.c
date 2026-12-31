/* Exercise timer ordering and callback-safe fd dispatch through the loop. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/loop_drive.h"
#include "base/loop.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

/* What the signalfd below does once it has checked that SIGTERM and SIGINT are blocked. */
static enum signalfd_probe {
    SIGNALFD_REAL,         /* nothing: the kernel's signalfd, unchecked */
    SIGNALFD_EMFILE,       /* fail with EMFILE */
    SIGNALFD_NOT_POLLABLE, /* a regular fd, which epoll registration refuses with EPERM */
    SIGNALFD_RAISE_SIGTERM /* SIGTERM at fd creation, inside the old registration race */
} signalfd_probe;
int signalfd(int fd, const sigset_t *mask, int flags)
{
    if (signalfd_probe != SIGNALFD_REAL) {
        sigset_t current;
        CHECK(sigprocmask(SIG_SETMASK, NULL, &current) == 0);
        CHECK(sigismember(&current, SIGTERM) == 1);
        CHECK(sigismember(&current, SIGINT) == 1);
    }
    if (signalfd_probe == SIGNALFD_EMFILE) {
        errno = EMFILE;
        return -1;
    }
    if (signalfd_probe == SIGNALFD_NOT_POLLABLE)
        return open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (signalfd_probe == SIGNALFD_RAISE_SIGTERM)
        CHECK(kill(getpid(), SIGTERM) == 0);
    return (int)syscall(SYS_signalfd4, fd, mask, _NSIG / 8, flags);
}
static int order[8], count, between;
static struct loop_timer a, b, c;
static void expired(struct loop_timer *t)
{
    order[count++] = t == &a ? 1 : 2;
    if (count == 2)
        loop_stop();
}
static void self_timer(struct loop_timer *t)
{
    if (++count < 3)
        loop_timer_set(t, 0);
    else
        loop_stop();
}
static void timer_test(void)
{
    CHECK(loop_init() == 0);
    a.cb = b.cb = c.cb = expired;
    loop_timer_set(&a, 30);
    loop_timer_set(&b, 10);
    loop_timer_set(&a, 0);
    loop_timer_set(&c, 0);
    loop_timer_stop(&c);
    CHECK(!c.when);
    loop_drive_run(2000);
    CHECK(count == 2 && order[0] == 1 && order[1] == 2);
    count = 0;
    a.cb = self_timer;
    loop_timer_set(&a, 0);
    loop_drive_run(2000);
    CHECK_INT(count, 3);
}

static struct loop_fd peers[2];
static void next_turn(struct loop_timer *t)
{
    (void)t;
    between = 1;
}
static int pairs[2][2], late[2], reads;
static void added_ready(struct loop_fd *f, uint32_t events)
{
    CHECK(events & EPOLLIN);
    CHECK(between);
    char ch;
    CHECK(read(f->fd, &ch, 1) == 1 && ch == 'z');
    loop_del(f);
    loop_stop();
}
static void peer_ready(struct loop_fd *f, uint32_t events)
{
    CHECK(events & EPOLLIN);
    char ch;
    CHECK(read(f->fd, &ch, 1) == 1 && ch == 'x');
    CHECK(++reads == 1);
    loop_del(&peers[0]);
    loop_del(&peers[1]);
    /* Both were returned by epoll. Release the other handle and re-add it:
     * its old event must not invoke the replacement callback. */
    peers[1] = (struct loop_fd){.fd = late[0], .events = EPOLLIN, .cb = added_ready};
    CHECK(loop_add(&peers[1]) == 0);
    CHECK(loop_mod(&peers[1], EPOLLIN | EPOLLRDHUP) == 0);
    c.cb = next_turn;
    loop_timer_set(&c, 0);
    CHECK(write(late[1], "z", 1) == 1);
}
static void signal_registration_test(void)
{
    CHECK(loop_init() == 0);
    sigset_t before, after;
    CHECK(sigprocmask(SIG_SETMASK, NULL, &before) == 0);
    static const struct {
        enum signalfd_probe probe;
        int error;
    } failures[] = {{SIGNALFD_EMFILE, EMFILE}, {SIGNALFD_NOT_POLLABLE, EPERM}};
    for (size_t f = 0; f < sizeof failures / sizeof failures[0]; f++) {
        signalfd_probe = failures[f].probe;
        CHECK(loop_stop_on_shutdown() < 0);
        CHECK_INT(errno, failures[f].error);
        CHECK(sigprocmask(SIG_SETMASK, NULL, &after) == 0);
        for (int i = 1; i < _NSIG; i++)
            CHECK(sigismember(&before, i) == sigismember(&after, i));
    }
    /* The signal raised while registering still stops the loop. */
    signalfd_probe = SIGNALFD_RAISE_SIGTERM;
    CHECK(loop_stop_on_shutdown() == 0);
    signalfd_probe = SIGNALFD_REAL;
    loop_drive_run(2000);
    CHECK(loop_init() == 0);
    CHECK(sigprocmask(SIG_SETMASK, NULL, &after) == 0);
    for (int i = 1; i < _NSIG; i++)
        CHECK(sigismember(&before, i) == sigismember(&after, i));
    CHECK(loop_stop_on_shutdown() == 0 && kill(getpid(), SIGINT) == 0);
    loop_drive_run(2000);
    CHECK(loop_init() == 0);
}
static void fd_test(void)
{
    CHECK(loop_init() == 0);
    for (unsigned i = 0; i < 2; i++) {
        CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pairs[i]) == 0);
        peers[i] = (struct loop_fd){.fd = pairs[i][0], .events = EPOLLIN, .cb = peer_ready};
        CHECK(loop_add(&peers[i]) == 0);
        CHECK(write(pairs[i][1], "x", 1) == 1);
    }
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, late) == 0);
    loop_drive_run(2000);
    CHECK_INT(reads, 1);
    for (unsigned i = 0; i < 2; i++) {
        close(pairs[i][0]);
        close(pairs[i][1]);
    }
    close(late[0]);
    close(late[1]);
    CHECK(loop_init() == 0);
}
static unsigned pings;
static void ping(struct loop_fd *fd, uint32_t events)
{
    CHECK(events & EPOLLIN);
    char c;
    CHECK(read(fd->fd, &c, 1) == 1 && c == 'p');
    if (++pings == 10) {
        loop_del(fd);
        loop_stop();
        return;
    }
    CHECK(write(fd->fd, "p", 1) == 1);
}
static void socket_test(void)
{
    CHECK(loop_init() == 0);
    int pair[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair) == 0);
    struct loop_fd fds[2] = {{.fd = pair[0], .events = EPOLLIN, .cb = ping},
                             {.fd = pair[1], .events = EPOLLIN, .cb = ping}};
    CHECK(loop_add(&fds[0]) == 0 && loop_add(&fds[1]) == 0);
    CHECK(write(pair[0], "p", 1) == 1);
    loop_drive_run(2000);
    CHECK_INT(pings, 10);
    loop_close(&fds[0]);
    loop_close(&fds[1]);
    CHECK(fds[0].fd == -1 && fds[1].fd == -1);
    CHECK(fcntl(pair[0], F_GETFD) < 0 && fcntl(pair[1], F_GETFD) < 0);
    loop_close(&fds[0]); /* already closed: nothing to do */
}
int main(void)
{
    timer_test();
    signal_registration_test();
    fd_test();
    socket_test();
    return 0;
}
