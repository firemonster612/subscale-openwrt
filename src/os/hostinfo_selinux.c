/* Read SELinux enforcement as Tailscale's Linux hostinfo does.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/loop.h"
#include "base/loop_child.h"
#include "base/proc.h"
#include "os/hostinfo.h"
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

enum {
    SELINUX_TIMEOUT_MS = 3000,
    SELINUX_OUTPUT_SIZE = 64
};
static char *const argv[] = {"getenforce", NULL};

static int enforcing(char *text)
{
    static const char spaces[] = " \t\r\n\f\v";
    size_t n = strlen(text);
    while (n && strchr(spaces, text[n - 1]))
        text[--n] = 0;
    return !strcmp(text + strspn(text, spaces), "Enforcing");
}

int hostinfo_selinux_enforcing(void)
{
    char text[SELINUX_OUTPUT_SIZE] = "";
    const struct proc_command cmd = {.argv = argv};
    return proc_command_run(&cmd, text, sizeof text) >= 0 && enforcing(text);
}

static struct {
    struct loop_child child;
    struct loop_timer timer;
    void (*done)(int);
    int output;
} selinux_job;

static void exited(struct loop_fd *io, uint32_t events)
{
    (void)io;
    (void)events;
    int status = loop_child_reap_watch(&selinux_job.child, NULL);
    loop_timer_stop(&selinux_job.timer);
    char text[SELINUX_OUTPUT_SIZE];
    ssize_t n = read(selinux_job.output, text, sizeof text);
    close(selinux_job.output);
    int result = 0;
    if (status >= 0 && WIFEXITED(status) && n > 0 && (size_t)n < sizeof text) {
        text[n] = 0;
        result = enforcing(text);
    }
    if (selinux_job.done)
        selinux_job.done(result);
}

static void expire(struct loop_timer *timer)
{
    (void)timer;
    (void)loop_child_expire(&selinux_job.child);
}

void hostinfo_selinux_probe(void (*done)(int))
{
    selinux_job.done = done;
    if (!done) {
        (void)loop_child_expire(&selinux_job.child);
        return;
    }
    if (loop_child_pid(&selinux_job.child))
        return;
    int input;
    const struct proc_command cmd = {.argv = argv};
    pid_t pid = proc_command_spawn(&cmd, O_NONBLOCK, &input, &selinux_job.output);
    if (pid < 0) {
        done(0);
        return;
    }
    close(input);
    selinux_job.timer.cb = expire;
    loop_child_watch(&selinux_job.child, pid, exited);
    loop_timer_set(&selinux_job.timer, SELINUX_TIMEOUT_MS);
}
