/* Run firewall tools without a shell, heap or stdio; stream their output. */
#define _GNU_SOURCE
#include "base/log.h"
#include "base/loop.h"
#include "base/loop_child.h"
#include "os/netfilter_internal.h"
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __GLIBC__
#include <sys/poll.h>
#else
#include <poll.h>
#endif

enum {
    COMMAND_TIMEOUT_MS = 30000
};
static int wait_command(pid_t pid, const char *name, uint64_t deadline, int error);

/* Start argv[0] from PATH in its own process group, stdin from /dev/null and stdout and
 * stderr on the pipes' write ends. Returns 0, or the errno a caller sees: ENOENT for a
 * missing tool, EAGAIN or ENOMEM when no process could be made, otherwise EACCES, as
 * exit codes 127 and 126 report a failed exec. */
static int spawn(const char *const *argv, int out, int err, pid_t *pid)
{
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    int error = posix_spawn_file_actions_init(&actions);
    if (error)
        return error;
    error = posix_spawnattr_init(&attr);
    if (error) {
        posix_spawn_file_actions_destroy(&actions);
        return error;
    }
    error = posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0);
    if (!error)
        error = posix_spawn_file_actions_adddup2(&actions, out, 1);
    if (!error)
        error = posix_spawn_file_actions_adddup2(&actions, err, 2);
    if (!error)
        error = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
    if (!error)
        error = posix_spawnp(pid, argv[0], &actions, &attr, (char *const *)argv, environ);
    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&actions);
    return !error || error == ENOENT || error == EAGAIN || error == ENOMEM ? error : EACCES;
}

int netfilter_exec(const char *const *argv, void (*visit)(const char *, bool, void *), void *ctx)
{
    int output[2], errors[2];
    if (pipe2(output, O_CLOEXEC))
        return -errno;
    if (pipe2(errors, O_CLOEXEC)) {
        int error = errno;
        close(output[0]);
        close(output[1]);
        return -error;
    }
    pid_t pid;
    int spawned = spawn(argv, output[1], errors[1], &pid);
    if (spawned) {
        close(output[0]);
        close(output[1]);
        close(errors[0]);
        close(errors[1]);
        return -spawned;
    }
    close(output[1]);
    close(errors[1]);
    struct pollfd streams[] = {{.fd = output[0], .events = POLLIN},
                               {.fd = errors[0], .events = POLLIN}};
    char chunk[256], lines[2][512];
    size_t used[2] = {0};
    int error = 0;
    uint64_t deadline = loop_now() + COMMAND_TIMEOUT_MS;
    while (!error && (streams[0].fd >= 0 || streams[1].fd >= 0)) {
        if (loop_poll_until(streams, 2, deadline) < 0) {
            error = -errno;
            break;
        }
        for (unsigned i = 0; i < 2; i++) {
            if (!streams[i].revents)
                continue;
            ssize_t n = read(streams[i].fd, chunk, sizeof chunk);
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0) {
                error = -errno;
                break;
            }
            if (!n) {
                if (used[i] && visit) {
                    lines[i][used[i]] = 0;
                    visit(lines[i], i == 1, ctx);
                }
                streams[i].fd = -1;
            }
            for (ssize_t j = 0; j < n; j++) {
                if (chunk[j] == '\n') {
                    lines[i][used[i]] = 0;
                    if (visit)
                        visit(lines[i], i == 1, ctx);
                    used[i] = 0;
                } else if (used[i] < sizeof lines[i] - 1)
                    lines[i][used[i]++] = chunk[j];
            }
        }
    }
    close(output[0]);
    close(errors[0]);
    return wait_command(pid, argv[0], deadline, error);
}

static int wait_command(pid_t pid, const char *name, uint64_t deadline, int error)
{
    int status = error ? error : loop_child_wait(pid, deadline);
    if (!error && status == -ECHILD)
        return status;
    if (status < 0) {
        loop_child_kill(-pid);
        if (status == -ETIMEDOUT)
            log_printf("netfilter: %s timed out after %u seconds", name,
                       (unsigned)COMMAND_TIMEOUT_MS / 1000);
        return status;
    }
    if (!WIFEXITED(status))
        return -EINTR;
    int code = WEXITSTATUS(status);
    if (code == 127)
        return -ENOENT;
    if (code == 126)
        return -EACCES;
    return code;
}
