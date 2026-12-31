/* Clean up a forked child's inherited descriptors and systemd service environment. */
#define _GNU_SOURCE // NOLINT(cert-dcl37-c) -- a feature-test macro, reserved for this use
#include "base/proc.h"
#include "base/parse.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <spawn.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

extern char **environ;

int proc_spawn(const char *path, const char *const args[], int out, int err, pid_t *pid)
{
    posix_spawn_file_actions_t actions;
    int error = posix_spawn_file_actions_init(&actions);
    if (error)
        return error;
    error = posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDWR, 0);
    if (!error)
        error = posix_spawn_file_actions_adddup2(&actions, out < 0 ? 0 : out, 1);
    if (!error)
        error = posix_spawn_file_actions_adddup2(&actions, err < 0 ? 0 : err, 2);
    if (!error)
        error = posix_spawnp(pid, path, &actions, NULL, (char *const *)args, environ);
    posix_spawn_file_actions_destroy(&actions);
    return error;
}

#ifndef UTS_OMIT_DRIVE
/* GCC 14's analyzer treats the child's stdio as leaked at execve or _exit. */
#ifndef __clang__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wanalyzer-fd-leak"
#endif
int proc_spawn_group(const char *path, const char *const args[], int out, int err,
                     char *const env[], pid_t *pid)
{
    *pid = fork();
    if (*pid < 0)
        return errno;
    if (*pid) {
        (void)setpgid(*pid, *pid);
        return 0;
    }
    int null = open("/dev/null", O_RDWR);
    if (null < 0 || setpgid(0, 0) || dup2(null, STDIN_FILENO) < 0 ||
        dup2(out < 0 ? STDIN_FILENO : out, STDOUT_FILENO) < 0 ||
        dup2(err < 0 ? STDIN_FILENO : err, STDERR_FILENO) < 0)
        _exit(127);
    proc_close_inherited(-1);
    execve(path, (char *const *)args, env);
    _exit(127);
}
#ifndef __clang__
#pragma GCC diagnostic pop
#endif
#endif

#ifdef SYS_close_range
/* Closes [first, last]; 0 or -1 when the kernel lacks close_range. */
static int close_span(unsigned first, unsigned last)
{
    return first > last ? 0 : (int)syscall(SYS_close_range, first, last, 0u);
}
#endif

void proc_close_inherited(int keep)
{
#ifdef SYS_close_range
    if (keep < 3 ? !close_span(3, ~0u)
                 : !close_span(3, (unsigned)keep - 1) && !close_span((unsigned)keep + 1, ~0u))
        return;
#endif
    int dir = open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0)
        _exit(1);
    /* Linux getdents64 places the filename after two 64-bit fields, a short and a byte. */
    _Static_assert(offsetof(struct dirent, d_name) == 19, "getdents64 record layout");
    _Alignas(struct dirent) char entries[1024];
    long n;
    while ((n = syscall(SYS_getdents64, dir, entries, sizeof entries)) > 0) {
        for (long i = 0; i < n;) {
            const struct dirent *entry = (const void *)(entries + i);
            uint64_t fd;
            if (!parse_u64(entry->d_name, strlen(entry->d_name), 10, &fd) && fd > 2 &&
                fd <= INT_MAX && (int)fd != dir && (int)fd != keep)
                close((int)fd);
            i += entry->d_reclen;
        }
    }
    if (n < 0)
        _exit(1);
    close(dir);
}

void proc_strip_systemd_env(void)
{
    static const char *const vars[] = {"NOTIFY_SOCKET", "WATCHDOG_PID",  "WATCHDOG_USEC",
                                       "LISTEN_FDS",    "LISTEN_PID",    "LISTEN_FDNAMES",
                                       "INVOCATION_ID", "JOURNAL_STREAM"};
    for (size_t i = 0; i < sizeof vars / sizeof *vars; i++)
        unsetenv(vars[i]);
}
