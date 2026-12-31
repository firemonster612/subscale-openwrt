/* Exercise child exit, cancellation and deadlines with and without pidfds. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/loop_drive.h"
#include "../support/syscall_wrap.h"
#include "../support/wrap.h"
#include "base/loop.h"
#include "base/loop_child.h"
#include <errno.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

enum {
    EXIT_CODE = 3,
    EXIT_TIMEOUT_MS = 2000
};
static int no_pidfd, reject_add, waitid_error, callbacks;

int __real_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event);
int __wrap_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event)
{
    if (reject_add && op == EPOLL_CTL_ADD) {
        reject_add = 0;
        errno = ENOSPC;
        return -1;
    }
    return __real_epoll_ctl(epfd, op, fd, event);
}
WRAP_STUB(epoll_ctl);

static long test_syscall(long number, const long a[6])
{
    if (number == SYS_pidfd_open) {
        if (no_pidfd) {
            errno = ENOSYS;
            return -1;
        }
        long fd = test_syscall_real(number, a);
        if (fd < 0 && reject_add) {
            /* Exercise registration failure even when QEMU lacks pidfd_open. */
            fd = eventfd(0, EFD_CLOEXEC);
            CHECK(fd >= 0);
        }
        return fd;
    }
    if (number == SYS_waitid && waitid_error) {
        errno = waitid_error;
        return -1;
    }
    return test_syscall_real(number, a);
}

static pid_t start_child(int *release)
{
    int gate[2];
    CHECK(!pipe(gate));
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        close(gate[1]);
        char byte;
        _exit(read(gate[0], &byte, 1) == 0 ? EXIT_CODE : 1);
    }
    close(gate[0]);
    *release = gate[1];
    return pid;
}

static void await_exit(pid_t pid)
{
    siginfo_t info;
    CHECK(!waitid(P_PID, pid, &info, WEXITED | WNOWAIT));
    CHECK(info.si_pid == pid && info.si_code == CLD_EXITED);
}

static void assert_exit(int status)
{
    CHECK(status >= 0 && WIFEXITED(status) && WEXITSTATUS(status) == EXIT_CODE);
}

static void assert_reaped(pid_t pid)
{
    CHECK(waitpid(pid, NULL, WNOHANG) == -1 && errno == ECHILD);
}

static void child_ready(struct loop_fd *f, uint32_t events)
{
    CHECK(events & EPOLLIN);
    struct loop_child *child = container_of(f, struct loop_child, readiness);
    assert_exit(loop_child_reap_watch(child, NULL));
    CHECK(!loop_child_pid(child));
    CHECK(++callbacks == 1);
}

static void child_already_reaped(struct loop_fd *f, uint32_t events)
{
    CHECK(events & EPOLLIN);
    struct loop_child *child = container_of(f, struct loop_child, readiness);
    CHECK(loop_child_reap_watch(child, NULL) == -ECHILD);
    CHECK(!loop_child_pid(child));
    CHECK(++callbacks == 1);
}

static int delivered(void)
{
    return callbacks;
}

static void watch_test(void)
{
    int release;
    pid_t pid = start_child(&release);
    struct loop_child child = {0};
    loop_child_watch(&child, pid, child_ready);
    CHECK(loop_child_pid(&child) == pid);
    loop_drive(50);
    CHECK(!callbacks);
    close(release);
    loop_drive_until(delivered, EXIT_TIMEOUT_MS);
    assert_reaped(pid);
}

static void reaped_test(void)
{
    int release, status;
    pid_t pid = start_child(&release);
    struct loop_child child = {0};
    loop_child_watch(&child, pid, child_already_reaped);
    close(release);
    CHECK(waitpid(pid, &status, 0) == pid);
    assert_exit(status);
    loop_drive_until(delivered, EXIT_TIMEOUT_MS);

    /* Only ECHILD means reaped elsewhere: another waitid failure leaves a live child
     * watched, and the alarm ends the test if its callback blocks the loop in wait4. */
    callbacks = 0;
    pid = start_child(&release);
    loop_child_watch(&child, pid, child_ready);
    waitid_error = EPERM;
    alarm(EXIT_TIMEOUT_MS / 1000);
    loop_drive(50);
    CHECK(!loop_child_check(&child) && !callbacks);
    alarm(0);
    waitid_error = 0;
    close(release);
    loop_drive_until(delivered, EXIT_TIMEOUT_MS);
    assert_reaped(pid);
}

static void stale_tick(struct loop_timer *tick)
{
    (void)tick;
    callbacks++;
}

static void assert_disarmed(struct loop_child *child)
{
    int before = callbacks;
    child->tick.cb = stale_tick;
    loop_drive(50);
    CHECK(callbacks == before);
}

static void check_test(void)
{
    int release;
    pid_t pid = start_child(&release);
    struct loop_child child = {0};
    loop_child_watch(&child, pid, child_ready);
    CHECK(!loop_child_check(&child) && !callbacks);
    close(release);
    await_exit(pid);
    CHECK(loop_child_check(&child) == 1 && callbacks == 1);
    assert_reaped(pid);
    assert_disarmed(&child);
}

static void cancel_test(void)
{
    int release;
    pid_t pid = start_child(&release);
    struct loop_child child = {0};
    loop_child_watch(&child, pid, child_ready);
    loop_child_cancel(&child);
    CHECK(!loop_child_pid(&child) && !callbacks);
    assert_reaped(pid);
    close(release);
    assert_disarmed(&child);
}

static void wait_test(void)
{
    int release;
    pid_t pid = start_child(&release);
    close(release);
    assert_exit(loop_child_wait(pid, loop_now() + EXIT_TIMEOUT_MS));

    pid = start_child(&release);
    CHECK(loop_child_wait(pid, loop_now() + 30) == -ETIMEDOUT);
    CHECK(waitpid(pid, NULL, WNOHANG) == 0);
    loop_child_kill(pid);
    close(release);

    pid = start_child(&release);
    close(release);
    await_exit(pid);
    assert_exit(loop_child_wait(pid, loop_now()));
}

int main(void)
{
    CHECK(!loop_init());
    reject_add = 1;
    watch_test();
    CHECK(!reject_add);
    for (no_pidfd = 0; no_pidfd <= 1; no_pidfd++) {
        callbacks = 0;
        watch_test();
        callbacks = 0;
        reaped_test();
        callbacks = 0;
        check_test();
        callbacks = 0;
        cancel_test();
        wait_test();
    }
    return 0;
}
