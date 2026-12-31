/* Dispatch embedded fd handles and a sorted list of caller-owned timers. */
#define _GNU_SOURCE
#include "base/loop.h"
#include "base/random.h"
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <time.h>
#include <unistd.h>
/* glibc declares poll in sys/poll.h. musl requires poll.h. */
#ifdef __GLIBC__
#include <sys/poll.h>
#else
#include <poll.h>
#endif

static int epfd = -1; /* epoll instance, or -1 when closed */
static int stopped;   /* loop_stop requested an exit */
static int pending;   /* number of events in the current batch */
enum {
    BATCH_SIZE = 16,
    /* Go blocks the sending goroutine until writable. Our single thread waits briefly. */
    WRITE_WAIT_MS = 10
};
static struct epoll_event batch[BATCH_SIZE];
static struct loop_timer *timers;
static struct loop_fd sigfd = {.fd = -1};
static sigset_t restore; // NOLINT(misc-include-cleaner) -- musl defines it for <signal.h>

int loop_init(void)
{
    if (epfd >= 0)
        close(epfd);
    if (sigfd.fd >= 0) {
        close(sigfd.fd);
        sigfd.fd = -1;
    }
    sigprocmask(SIG_UNBLOCK, &restore, NULL);
    sigemptyset(&restore);
    timers = NULL;
    pending = 0;
    epfd = epoll_create1(EPOLL_CLOEXEC);
    return epfd < 0 ? -1 : 0;
}

static int change(int op, struct loop_fd *f, uint32_t events)
{
    struct epoll_event ev = {.events = events, .data.ptr = f};
    return epoll_ctl(epfd, op, f->fd, &ev);
}
int loop_add(struct loop_fd *f)
{
    return change(EPOLL_CTL_ADD, f, f->events);
}
int loop_mod(struct loop_fd *f, uint32_t events)
{
    int rc = change(EPOLL_CTL_MOD, f, events);
    if (!rc)
        f->events = events;
    return rc;
}
void loop_close(struct loop_fd *f)
{
    if (f->fd < 0)
        return;
    loop_del(f);
    close(f->fd);
    f->fd = -1;
}
void loop_del(struct loop_fd *f)
{
    epoll_ctl(epfd, EPOLL_CTL_DEL, f->fd, NULL);
    /* A callback may release its peer immediately. Never dereference that peer
     * again, even if the same handle or fd is re-added during this batch. */
    for (int i = 0; i < pending; i++)
        if (batch[i].data.ptr == f)
            batch[i].data.ptr = NULL;
}
uint64_t loop_now_ns(void)
{
    struct timespec ts;
    /* Linux cannot fail CLOCK_MONOTONIC given a valid pointer. */
    // NOLINTNEXTLINE(misc-include-cleaner) -- musl defines CLOCK_MONOTONIC for <time.h>
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000 + (uint64_t)ts.tv_nsec;
}
uint64_t loop_now(void)
{
    return loop_now_ns() / 1000000;
}
uint64_t loop_now_us(void)
{
    return loop_now_ns() / 1000;
}
struct timespec loop_wall_clock(void)
{
    struct timespec ts;
    /* Linux cannot fail CLOCK_REALTIME given a valid pointer. */
    // NOLINTNEXTLINE(misc-include-cleaner) -- musl defines CLOCK_REALTIME for <time.h>
    (void)clock_gettime(CLOCK_REALTIME, &ts);
    return ts;
}
struct timespec loop_wall_at(uint64_t when_ms)
{
    uint64_t now = loop_now(), elapsed = now > when_ms ? now - when_ms : 0;
    struct timespec t = loop_wall_clock();
    t.tv_sec -= (time_t)(elapsed / 1000);
    t.tv_nsec -= (long)(elapsed % 1000) * 1000000;
    if (t.tv_nsec < 0) {
        t.tv_sec--;
        t.tv_nsec += 1000000000;
    }
    return t;
}
int loop_poll_until(struct pollfd *fds, unsigned count, uint64_t deadline)
{
    for (uint64_t now = loop_now(); now < deadline; now = loop_now()) {
        int rc = poll(fds, count, (int)(deadline - now));
        if (rc > 0)
            return rc;
        if (!rc)
            break;
        if (errno != EINTR)
            return -1;
    }
    errno = ETIMEDOUT;
    return -1;
}
int loop_wait_writable(int fd, uint64_t *deadline)
{
    struct pollfd socket = {.fd = fd, .events = POLLOUT};
    if (!*deadline)
        *deadline = loop_now() + WRITE_WAIT_MS;
    return loop_poll_until(&socket, 1, *deadline) > 0 && (socket.revents & POLLOUT);
}
uint64_t loop_backoff(unsigned *failures, uint64_t max_ms)
{
    if (*failures < LOOP_BACKOFF_SATURATED)
        ++*failures;
    uint64_t d = (uint64_t)*failures * *failures * 10u;
    if (d > max_ms)
        d = max_ms;
    uint32_t r;
    random_bytes(&r, sizeof r);
    return d / 2 + (d * r >> 32);
}
void loop_timer_stop(struct loop_timer *t)
{
    struct loop_timer **p = &timers;
    while (*p && *p != t)
        p = &(*p)->next;
    if (*p)
        *p = t->next;
    t->next = NULL;
    t->when = 0;
}
void loop_timer_set(struct loop_timer *t, uint64_t delay_ms)
{
    loop_timer_stop(t);
    uint64_t now = loop_now();
    t->when = delay_ms > UINT64_MAX - now ? UINT64_MAX : now + delay_ms;
    struct loop_timer **p = &timers;
    while (*p && (*p)->when <= t->when)
        p = &(*p)->next;
    t->next = *p;
    *p = t;
}
void loop_stop(void)
{
    stopped = 1;
}
int loop_run(void)
{
    stopped = 0;
    while (!stopped) {
        uint64_t now = loop_now();
        if (timers && timers->when <= now) {
            struct loop_timer *t = timers;
            timers = t->next;
            t->next = NULL;
            t->cb(t);
            continue;
        }
        uint64_t delay = timers ? timers->when - now : INT_MAX;
        int n = epoll_wait(epfd, batch, BATCH_SIZE, delay > INT_MAX ? INT_MAX : (int)delay);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        pending = n;
        for (int i = 0; i < n && !stopped; i++) {
            struct loop_fd *f = batch[i].data.ptr;
            batch[i].data.ptr = NULL;
            if (f)
                f->cb(f, batch[i].events);
        }
        pending = 0;
    }
    return 0;
}
static void signal_ready(struct loop_fd *f, uint32_t events)
{
    (void)events;
    struct signalfd_siginfo info;
    if (read(f->fd, &info, sizeof info) == sizeof info)
        loop_stop();
}
static int stop_on_signal(int include_term)
{
    if (sigfd.fd >= 0)
        return 0;
    sigset_t old, mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    if (include_term)
        sigaddset(&mask, SIGTERM);
    /* Block before fd creation so a signal cannot take its default action. */
    if (sigprocmask(SIG_BLOCK, &mask, &old) < 0)
        return -1;
    int fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    if (fd >= 0) {
        sigfd = (struct loop_fd){.fd = fd, .events = EPOLLIN, .cb = signal_ready};
        if (!loop_add(&sigfd)) {
            if (!sigismember(&old, SIGINT))
                sigaddset(&restore, SIGINT);
            if (include_term && !sigismember(&old, SIGTERM))
                sigaddset(&restore, SIGTERM);
            return 0;
        }
    }
    int error = errno;
    if (fd >= 0)
        close(fd);
    sigfd.fd = -1;
    sigprocmask(SIG_SETMASK, &old, NULL);
    errno = error;
    return -1;
}

int loop_stop_on_shutdown(void)
{
    return stop_on_signal(1);
}

int loop_stop_on_interrupt(void)
{
    return stop_on_signal(0);
}
