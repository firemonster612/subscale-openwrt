/* Serialize resolver changes in a forked worker and retry missing base DNS.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/feature.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/loop_child.h"
#include "base/proc.h"
#include "dns/dns.h"
#include "dns/dns_os.h"
#include "dns/dns_os_internal.h"
#include "dns/dns_os_resolved.h"
#include "netmap/netmap.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

enum {
    BASE_RETRY_MS = 1000,
    BASE_RETRIES = 6,
    JOB_LINES_MAX = 32 /* worker log lines the loop relays per transaction */
};
enum {
    CLOSE_REQUESTED = 1,
    CLOSE_RUNNING
};
static struct loop_fd job;
static struct loop_child worker;
static int queued, closing;
static int resync;
static const struct netmap *pending_netmap;
static unsigned job_lines;
static struct loop_timer retry;
static unsigned retries;
static void start_job(void);

static void queue_job(void)
{
    queued = 1;
    if (!loop_child_pid(&worker))
        start_job();
}

static void reapply_resolved(int restarted)
{
    if (pending_netmap) {
        resync = restarted;
        queue_job();
    }
}

static void reset_retry(void)
{
    loop_timer_stop(&retry);
    retries = 0;
}
int dns_os_queue_reapply(void)
{
    if (!pending_netmap)
        return 0;
    queue_job();
    return 1;
}

static void retry_base(struct loop_timer *t)
{
    t->when = 0;
    if (pending_netmap)
        queue_job();
}

/* The worker's messages, in order: its log lines, at most JOB_LINES_MAX of at most
 * LOG_LINE_MAX bytes each handed to logtail, then its bounded state snapshot. */
_Static_assert(sizeof(struct dns_os_state) > LOG_LINE_MAX, "a state is never a line");
static void drain_job(void)
{
    struct dns_os_state m;
    ssize_t n;
    while ((n = recv(job.fd, &m, sizeof m, MSG_DONTWAIT)) > 0) {
        if (n == sizeof m)
            dns_os_publish(&m);
        else if (n <= LOG_LINE_MAX && job_lines < JOB_LINES_MAX) {
            job_lines++;
            log_printf_relay((const char *)&m, (size_t)n);
        }
    }
}
/* Serialize isolated DNS transactions. */
static void finish_job(int status)
{
    drain_job();
    loop_close(&job);
    if (status < 0 || !WIFEXITED(status) || WEXITSTATUS(status))
        log_printf("dns: helper transaction failed");
    if (closing == CLOSE_RUNNING) {
        closing = 0;
        loop_stop();
        return;
    }
    dns_os_watch_resume();
    dns_os_start_watch();
    int error = dns_os_apply_error();
    if (!error)
        reset_retry();
    else if (!queued && !closing && pending_netmap && (error == ENODATA || retries) &&
             retries < BASE_RETRIES && !retry.when) {
        retry.cb = retry_base;
        loop_timer_set(&retry, (uint64_t)BASE_RETRY_MS << retries++);
    }
    if (UTS_HAS_RESOLVED && !closing && dns_os_is_resolved()) {
        dns_resolved_watch(reapply_resolved);
        if (loop_child_pid(&worker))
            return;
    }
    if (queued || closing)
        start_job();
}
static void job_ready(struct loop_fd *f, uint32_t events)
{
    drain_job();
    if (events & EPOLLHUP)
        loop_del(f);
}
static void worker_exited(struct loop_fd *f, uint32_t events)
{
    (void)f;
    (void)events;
    finish_job(loop_child_reap_watch(&worker, NULL));
}
static void start_job(void)
{
    if (!closing && pending_netmap && dns_resolved_waiting())
        return;
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) {
        log_printf("dns: start helper transaction: %s", go_errno_text(errno));
        return;
    }
    dns_os_watch_pause();
    queued = 0;
    if (closing)
        closing = CLOSE_RUNNING;
    int restart = UTS_HAS_RESOLVED && resync && pending_netmap;
    if (UTS_HAS_RESOLVED)
        resync = 0;
    job_lines = 0;
    pid_t pid = fork();
    if (!pid) {
        close(pair[0]);
        proc_close_inherited(pair[1]);
        if (pair[1] != STDIN_FILENO)
            close(STDIN_FILENO);
        if (pair[1] != STDOUT_FILENO)
            close(STDOUT_FILENO);
        log_printf_forward(pair[1]); /* lines logged here are uploaded by the loop */
        enum dns_os_action action = restart ? DNS_OS_RESYNC : DNS_OS_APPLY;
        if (closing)
            action = DNS_OS_RESTORE;
        const struct dns_os_state *result = dns_os_job_apply(pending_netmap, action);
        ssize_t n = send(pair[1], result, sizeof *result, MSG_NOSIGNAL);
        _exit(n == sizeof *result ? 0 : 1);
    }
    close(pair[1]);
    if (pid < 0) {
        close(pair[0]);
        dns_os_watch_resume();
        return;
    }
    job = (struct loop_fd){.fd = pair[0], .events = EPOLLIN, .cb = job_ready};
    loop_child_watch(&worker, pid, worker_exited);
    if (loop_add(&job))
        log_printf("dns: watch helper transaction: %s", go_errno_text(errno));
}
static void join_worker(void)
{
    finish_job(loop_child_reap_watch(&worker, NULL));
}
void dns_os_reconfig(const struct netmap *nm, enum dns_accept accept)
{
    if (UTS_HAS_RESOLVED)
        resync = 0;
    pending_netmap = accept != DNS_ACCEPT_OFF ? nm : NULL;
    if (!loop_child_pid(&worker) && !retry.when)
        retries = 0;
    if (!pending_netmap)
        reset_retry();
    /* Without DNS the transaction compiles nothing, which set_compiled finds settled when the
     * last one left nothing installed: skip forking a helper to learn that. */
    if (!pending_netmap && !loop_child_pid(&worker) && !closing && dns_os_settled())
        return;
    queue_job();
    if (!pending_netmap && !(UTS_HAS_RESOLVED && dns_os_is_resolved()))
        while (loop_child_pid(&worker))
            join_worker();
}
void dns_os_close(void)
{
    dns_resolved_unwatch();
    dns_os_watch_close();
    pending_netmap = NULL;
    reset_retry();
    closing = CLOSE_REQUESTED;
    if (!loop_child_pid(&worker))
        start_job();
    /* After the main loop, dispatch events until the ordered restore completes. */
    while (loop_child_pid(&worker))
        if (loop_run() < 0 && loop_child_pid(&worker))
            join_worker();
}
