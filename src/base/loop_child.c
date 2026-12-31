/* Child supervision on the event loop: a pidfd handle when the kernel has pidfd_open, a polling
 * timer otherwise, and synchronous waits and kills for children nobody watches. */
#define _GNU_SOURCE
#include "base/loop_child.h"
#include "base/loop.h"
#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/resource.h> // IWYU pragma: keep (struct rusage on glibc)
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
/* glibc declares poll in sys/poll.h. musl requires poll.h. */
#ifdef __GLIBC__
#include <sys/poll.h>
#else
#include <poll.h>
#endif

enum {
    CHILD_WATCH_MS = 20,
    CHILD_WAIT_MS = 10
};

static int reap(pid_t pid, struct rusage *usage)
{
    int status;
    pid_t result;
    do {
        result = wait4(pid, &status, 0, usage);
    } while (result < 0 && errno == EINTR);
    return result < 0 ? -errno : status;
}
int loop_child_reap(pid_t pid)
{
    return reap(pid, NULL);
}
void loop_child_kill(pid_t pid)
{
    int error = errno;
    pid_t leader = pid > 0 ? pid : -pid;
    if (pid == leader || kill(pid, SIGKILL))
        (void)kill(leader, SIGKILL);
    (void)loop_child_reap(leader);
    errno = error;
}
static int child_exited(pid_t pid)
{
    // NOLINTBEGIN(misc-include-cleaner) -- musl exposes these in <signal.h> and <sys/wait.h>.
    siginfo_t info = {0};
    if (syscall(SYS_waitid, P_PID, pid, &info, WEXITED | WNOHANG | WNOWAIT, NULL) < 0)
        return errno == ECHILD;
    return info.si_pid == pid;
    // NOLINTEND(misc-include-cleaner) -- keep the musl public headers.
}
int loop_child_check(struct loop_child *c)
{
    pid_t pid = loop_child_pid(c);
    if (!pid)
        return 0;
    if (c->readiness.fd < 0) {
        if (!child_exited(pid))
            return 0;
    } else {
        struct pollfd child = {.fd = c->readiness.fd, .events = POLLIN};
        int ready;
        do {
            ready = poll(&child, 1, 0);
        } while (ready < 0 && errno == EINTR);
        if (ready <= 0)
            return 0;
    }
    c->readiness.cb(&c->readiness, EPOLLIN);
    return 1;
}
int loop_child_expire(struct loop_child *c)
{
    if (loop_child_check(c))
        return 1;
    pid_t pid = loop_child_pid(c);
    if (pid)
        (void)kill(pid, SIGKILL);
    return 0;
}
static void child_tick(struct loop_timer *tick)
{
    struct loop_child *c = container_of(tick, struct loop_child, tick);
    if (!loop_child_check(c))
        loop_timer_set(tick, CHILD_WATCH_MS);
}
static int child_open(pid_t pid)
{
    /* pidfd_open (Linux 5.3) has no musl wrapper; its fd is always close-on-exec. */
    return (int)syscall(SYS_pidfd_open, pid, 0);
}
int loop_child_wait(pid_t pid, uint64_t deadline)
{
    int fd = child_open(pid);
    if (fd >= 0) {
        struct pollfd child = {.fd = fd, .events = POLLIN};
        int ready = loop_poll_until(&child, 1, deadline);
        close(fd);
        if (ready > 0)
            return loop_child_reap(pid);
    }
    for (;;) {
        int status;
        pid_t result;
        do {
            result = wait4(pid, &status, WNOHANG, NULL);
        } while (result < 0 && errno == EINTR);
        if (result)
            return result < 0 ? -errno : status;
        uint64_t now = loop_now();
        if (now >= deadline)
            return -ETIMEDOUT;
        uint64_t left = deadline - now;
        (void)poll(NULL, 0, left < CHILD_WAIT_MS ? (int)left : CHILD_WAIT_MS);
    }
}
void loop_child_watch(struct loop_child *c, pid_t pid, void (*ready)(struct loop_fd *, uint32_t))
{
    int fd = child_open(pid);
    c->readiness = (struct loop_fd){.fd = fd, .events = EPOLLIN, .cb = ready};
    c->pid = pid;
    if (fd >= 0) {
        if (!loop_add(&c->readiness))
            return;
        close(fd);
        c->readiness.fd = -1;
    }
    c->tick.cb = child_tick;
    loop_timer_set(&c->tick, CHILD_WATCH_MS);
}
static void loop_child_stop(struct loop_child *c)
{
    if (!loop_child_pid(c))
        return;
    if (c->readiness.fd < 0)
        loop_timer_stop(&c->tick);
    else
        loop_close(&c->readiness);
    c->pid = 0;
}
void loop_child_cancel(struct loop_child *c)
{
    pid_t pid = loop_child_pid(c);
    if (pid) {
        loop_child_stop(c);
        loop_child_kill(pid);
    }
}
int loop_child_reap_watch(struct loop_child *c, struct rusage *usage)
{
    pid_t pid = loop_child_pid(c);
    loop_child_stop(c);
    return reap(pid, usage);
}
