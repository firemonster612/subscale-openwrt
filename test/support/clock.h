/* Virtual time for one unit-test binary. Including this header replaces libc's clock_gettime
 * and epoll in the binary: CLOCK_MONOTONIC and CLOCK_REALTIME stand still until the test
 * moves them, and an event-loop wait that finds nothing ready returns at once with the
 * clock moved by its timeout. So loop_drive(ms) fires every timer due within ms, each at
 * its own deadline, without sleeping. Product timers read loop_now, which reads this
 * CLOCK_MONOTONIC; wall-clock reads see it through clock_gettime(CLOCK_REALTIME), while
 * time() and timespec_get stay real. Include it from the test's one .c file, and only when
 * every peer the test waits on runs in-process: a forked child cannot answer within a
 * virtual timeout. */
#ifndef SUBSCALE_TEST_CLOCK_H
#define SUBSCALE_TEST_CLOCK_H
#ifndef _GNU_SOURCE
#error "Define _GNU_SOURCE before the first include: the clock needs syscall and CLOCK_MONOTONIC."
#endif
#include "check.h"
#include "loop_drive.h"
#include <limits.h>
#include <stdint.h>
#include <sys/epoll.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static struct {
    int64_t monotonic_ns, realtime_ns; /* the real clocks when the test first read one */
    uint64_t elapsed_ns;               /* virtual time since then, on both clocks */
    int64_t wall_jump_ns;              /* CLOCK_REALTIME only, as when NTP steps it */
} test_clock;

/* Reset to INT_MAX before measuring the loop's requested timeouts. */
static int test_clock_shortest_wait_ms = INT_MAX;

#ifdef SYS_clock_gettime64
/* On 32-bit musl, struct timespec uses the kernel's time64 ABI. */
#define TEST_CLOCK_GETTIME SYS_clock_gettime64
#else
#define TEST_CLOCK_GETTIME SYS_clock_gettime
#endif

static inline int64_t test_clock_real_ns(clockid_t id)
{
    struct timespec ts;
    CHECK(!syscall(TEST_CLOCK_GETTIME, id, &ts));
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}
int clock_gettime(clockid_t id, struct timespec *ts)
{
    if (id != CLOCK_MONOTONIC && id != CLOCK_REALTIME)
        return (int)syscall(TEST_CLOCK_GETTIME, id, ts);
    if (!test_clock.monotonic_ns) {
        test_clock.monotonic_ns = test_clock_real_ns(CLOCK_MONOTONIC);
        test_clock.realtime_ns = test_clock_real_ns(CLOCK_REALTIME);
    }
    int64_t ns = (int64_t)test_clock.elapsed_ns;
    ns += id == CLOCK_MONOTONIC ? test_clock.monotonic_ns
                                : test_clock.realtime_ns + test_clock.wall_jump_ns;
    ts->tv_sec = (time_t)(ns / 1000000000);
    ts->tv_nsec = (long)(ns % 1000000000);
    return 0;
}
/* Move both clocks forward without running the loop, as if the process had been stopped. */
static inline void test_clock_skip(uint64_t ms)
{
    test_clock.elapsed_ns += ms * 1000000;
}
/* Step CLOCK_REALTIME alone, forward or back; CLOCK_MONOTONIC does not move. */
static inline void test_clock_jump_wall(int64_t ms)
{
    test_clock.wall_jump_ns += ms * 1000000;
}

/* Static musl keeps all epoll calls in one object, so replacing epoll_wait means replacing
 * the calls the loop makes beside it. aarch64 has only epoll_pwait; a NULL mask makes it
 * epoll_wait. */
int epoll_create1(int flags)
{
    return (int)syscall(SYS_epoll_create1, flags);
}
int epoll_ctl(int fd, int op, int target, struct epoll_event *event)
{
    return (int)syscall(SYS_epoll_ctl, fd, op, target, event);
}
int epoll_wait(int fd, struct epoll_event *events, int count, int timeout)
{
    if (timeout < test_clock_shortest_wait_ms)
        test_clock_shortest_wait_ms = timeout;
    int ready = (int)syscall(SYS_epoll_pwait, fd, events, count, 0, NULL, 0);
    if (!ready && timeout > 0)
        test_clock_skip((uint64_t)timeout);
    return ready;
}
#endif
