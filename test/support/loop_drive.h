/* Run the event loop from a test: for a time, until a callback stops it, until a condition
 * holds, or until bytes arrive. */
#ifndef SUBSCALE_TEST_LOOP_DRIVE_H
#define SUBSCALE_TEST_LOOP_DRIVE_H
#include "base/loop.h"
#include "check.h"
#include <errno.h>
#include <stdint.h>
#include <sys/socket.h>

static inline void loop_drive_stop(struct loop_timer *t)
{
    (void)t;
    loop_stop();
}
static inline void loop_drive(uint64_t ms)
{
    struct loop_timer t = {.cb = loop_drive_stop};
    loop_timer_set(&t, ms);
    CHECK(!loop_run());
}
struct loop_drive_watchdog {
    struct loop_timer timer;
    struct check_site caller;
};
static inline void loop_drive_stalled(struct loop_timer *t)
{
    check_fail(container_of(t, struct loop_drive_watchdog, timer)->caller, "");
}
static inline void loop_drive_run_at(struct check_site caller, uint64_t limit_ms)
{
    struct loop_drive_watchdog watchdog = {.timer.cb = loop_drive_stalled, .caller = caller};
    loop_timer_set(&watchdog.timer, limit_ms);
    if (loop_run())
        check_fail(caller, "\n  loop_run failed");
    loop_timer_stop(&watchdog.timer);
}
/* Run the event loop until a callback calls loop_stop, as loop_run does, and fail the calling
 * case if that takes longer than limit_ms. Use it when the test's own callbacks decide when
 * the work is done; loop_drive_until suits a condition the test polls instead. */
#define loop_drive_run(limit_ms) \
    loop_drive_run_at(CHECK_SITE("loop_run stopped within " #limit_ms " ms"), limit_ms)
static inline void loop_drive_until_at(struct check_site caller, int (*done)(void),
                                       uint64_t limit_ms)
{
    uint64_t deadline = loop_now() + limit_ms;
    while (!done()) {
        if (loop_now() >= deadline)
            check_fail(caller, "");
        loop_drive(1);
    }
}
/* Run the event loop until done() holds, checking every millisecond; fail the calling case
 * after limit_ms. */
#define loop_drive_until(done, limit_ms) \
    loop_drive_until_at(CHECK_SITE(#done "() held within " #limit_ms " ms"), done, limit_ms)
static inline size_t loop_drive_recv_at(struct check_site caller, int fd, void *buf, size_t n)
{
    size_t got = 0;
    for (unsigned pass = 0; pass < 2000 && got < n; pass++) {
        ssize_t r = recv(fd, (char *)buf + got, n - got, MSG_DONTWAIT);
        if (!r)
            break;
        if (r > 0) {
            got += (size_t)r;
            continue;
        }
        if (errno != EAGAIN && errno != EINTR)
            check_fail(caller, "");
        loop_drive(1);
    }
    return got;
}
/* Run the event loop until fd delivers n bytes or EOF, for at least two seconds of passes,
 * so a slow machine still passes. Returns bytes read; fails the calling case when recv
 * fails other than for want of data. */
#define loop_drive_recv(fd, buf, n) \
    loop_drive_recv_at(CHECK_SITE("recv from " #fd " failed only with EAGAIN or EINTR"), fd, buf, n)
#endif
