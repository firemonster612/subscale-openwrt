/* Watch, wait for, kill and reap child processes from the event loop, with a pidfd or a timer.
 * Every call that reaps returns the child's wait status (>= 0), or -errno when it cannot. */
#ifndef SUBSCALE_LOOP_CHILD_H
#define SUBSCALE_LOOP_CHILD_H
#include "base/loop.h"
#include <stdint.h>
#include <sys/types.h>
struct rusage;
/* A pidfd or loop timer watches the child. */
struct loop_child {
    struct loop_fd readiness;
    struct loop_timer tick;
    pid_t pid; /* the watched child, or 0 */
};
static inline pid_t loop_child_pid(const struct loop_child *c)
{
    return c->pid;
}
/* Use a timer if pidfd setup fails. On exit, ready receives the watch handle.
 * Reap with loop_child_reap_watch. */
void loop_child_watch(struct loop_child *c, pid_t pid, void (*ready)(struct loop_fd *, uint32_t));
/* Stop and reap a watched child. Pass NULL if the resource usage is not needed. */
int loop_child_reap_watch(struct loop_child *c, struct rusage *usage);
/* Deliver an exit already available at a deadline or before reusing a slot.
 * Returns 1 if it called cb, which may have released c. */
int loop_child_check(struct loop_child *c);
/* At a deadline: if the child has exited, run its callback and return 1 (which may release c).
 * Otherwise SIGKILL it and return 0; the callback runs once it is reaped. */
int loop_child_expire(struct loop_child *c);
/* Stop, kill and reap a watched child without running its callback. */
void loop_child_cancel(struct loop_child *c);
/* Reap an unwatched child synchronously. */
int loop_child_reap(pid_t pid);
/* Wait for a child until an absolute loop_now deadline, with or without pidfd_open; -ETIMEDOUT
 * when it is still running then. After any negative return, the caller owns the child. */
int loop_child_wait(pid_t pid, uint64_t deadline);
/* Kill and reap an unwatched child, preserving errno. A negative pid first signals the
 * child's process group, as with kill, then reaps the group leader. */
void loop_child_kill(pid_t pid);
#endif
