/* Run a short child command and consume its output without growing a buffer.
 * Ported from Tailscale net/dns, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/loop.h"
#include "base/loop_child.h"
#include "base/proc.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h> // IWYU pragma: keep (wait status macros on musl)
#include <unistd.h>
#ifdef __GLIBC__
#include <sys/poll.h>
#else
#include <poll.h>
#endif

enum {
    PROC_LINE_CAP = 4096
};

static ssize_t read_output(int fd, void *out, size_t cap, uint64_t deadline)
{
    struct pollfd output = {.fd = fd, .events = POLLIN};
    if (deadline && loop_poll_until(&output, 1, deadline) < 0)
        return -1;
    return read(fd, out, cap);
}

int proc_command_read_lines(int fd, proc_line_fn visit, void *ctx, uint64_t deadline)
{
    char chunk[512], line[PROC_LINE_CAP];
    size_t used = 0;
    for (;;) {
        ssize_t n = read_output(fd, chunk, sizeof chunk, deadline);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return -1;
        if (!n)
            break;
        for (ssize_t i = 0; i < n; i++) {
            if (chunk[i] != '\n') {
                if (used < sizeof line)
                    line[used++] = chunk[i];
                continue;
            }
            if (used < sizeof line) {
                line[used] = 0;
                int r = visit(ctx, line, 1);
                if (r)
                    return r < 0 ? -1 : 0;
            }
            used = 0;
        }
    }
    if (used && used < sizeof line) {
        line[used] = 0;
        if (visit(ctx, line, 0) < 0)
            return -1;
    }
    return 0;
}

/* The analyzer reports the dup2 targets 0, 1 and 2 as leaked on the setup-failure
 * path. They are deliberate: execvp hands them to the command, and _exit closes them. */
#pragma GCC diagnostic push
/* Clang has no analyzer warnings and rejects their names. */
#ifndef __clang__
#pragma GCC diagnostic ignored "-Wanalyzer-fd-leak"
#endif
static _Noreturn void exec_child(const struct proc_command *cmd, const int in[2],
                                 const int output[2])
{
    if (cmd->timeout && setpgid(0, 0))
        _exit(126);
    if (dup2(in[0], STDIN_FILENO) < 0 ||
        (in[0] == STDIN_FILENO && fcntl(STDIN_FILENO, F_SETFD, 0) < 0) ||
        dup2(output[1], STDOUT_FILENO) < 0 || (cmd->combined && dup2(output[1], STDERR_FILENO) < 0))
        _exit(126);
    if (!cmd->combined &&
        (in[0] == STDERR_FILENO || in[1] == STDERR_FILENO || output[0] == STDERR_FILENO))
        close(STDERR_FILENO);
    proc_close_inherited(-1);
    if (cmd->cwd && chdir(cmd->cwd))
        _exit(126);
    sigset_t mask; // NOLINT(misc-include-cleaner) -- musl defines it for <signal.h>
    sigemptyset(&mask);
    sigprocmask(SIG_SETMASK, &mask, NULL);
    proc_strip_systemd_env();
    execvp(cmd->argv[0], cmd->argv);
    _exit(errno == ENOENT ? 127 : 126);
}
#pragma GCC diagnostic pop

/* The input socket suppresses SIGPIPE if the child exits before reading it all. */
static int send_input(int fd, const char *input, size_t len)
{
    for (size_t sent = 0; sent < len;) {
        ssize_t n = send(fd, input + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        sent += (size_t)n;
    }
    return 0;
}

/* Drain all output even past cap so a verbose command cannot deadlock its parent. */
static int drain_output(int fd, char *out, size_t cap, uint64_t deadline)
{
    size_t used = 0, room = cap ? cap - 1 : 0;
    int error = 0;
    char discard[256];
    for (;;) {
        ssize_t n = read_output(fd, used < room ? out + used : discard,
                                used < room ? room - used : sizeof discard, deadline);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            if (n < 0)
                error = errno;
            break;
        }
        if (used < room)
            used += (size_t)n;
        else
            error = EOVERFLOW;
    }
    if (cap)
        out[used] = 0;
    return error;
}

pid_t proc_command_spawn(const struct proc_command *cmd, int pipe_flags, int *in_fd, int *out_fd)
{
    int in[2], output[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, in))
        return -1;
    if (pipe2(output, O_CLOEXEC | pipe_flags)) {
        close(in[0]);
        close(in[1]);
        return -1;
    }
    pid_t pid = fork();
    if (!pid)
        exec_child(cmd, in, output);
    close(in[0]);
    close(output[1]);
    if (pid < 0) {
        close(in[1]);
        close(output[0]);
        return -1;
    }
    *in_fd = in[1];
    *out_fd = output[0];
    return pid;
}

int proc_command_run(const struct proc_command *cmd, char *out, size_t cap)
{
    int input, output;
    uint64_t deadline = cmd->timeout ? loop_now() + (uint64_t)cmd->timeout * 1000 : 0;
    pid_t pid = proc_command_spawn(cmd, 0, &input, &output);
    if (pid < 0)
        return -1;
    int failed = send_input(input, cmd->input, cmd->input_len);
    close(input);
    int read_error;
    if (cmd->visit)
        read_error =
            proc_command_read_lines(output, cmd->visit, cmd->visit_ctx, deadline) ? errno : 0;
    else
        read_error = drain_output(output, out, cap, deadline);
    close(output);
    int status = -ETIMEDOUT;
    if (read_error != ETIMEDOUT)
        status = deadline ? loop_child_wait(pid, deadline) : loop_child_reap(pid);
    if (status < 0) {
        if (status == -ETIMEDOUT)
            loop_child_kill(-pid);
        errno = -status;
        return -1;
    }
    if (failed || read_error) {
        errno = read_error ? read_error : EOVERFLOW;
        return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128;
}
