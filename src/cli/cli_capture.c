/* Capture with stdout, a file, or the pinned Wireshark dissector on stdin.
 * After cmd/tailscale/cli/debug-capture.go, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/loop_child.h"
#include "cli/cli.h"
#include "cli/cli_capture_lua.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_poll.h"
#include "proto/http1.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h> // IWYU pragma: keep -- musl declares the wait status macros here.
#include <unistd.h>

struct capture_output {
    struct http1 parser;
    const char *name;
    int fd;
    pid_t wireshark;
    char lua[PATH_MAX];
    char error[256];
    size_t error_len;
};

static int capture_dissector(char path[PATH_MAX])
{
    const char *tmp = getenv("TMPDIR");
    if (fmt(path, PATH_MAX, "%s/ts-dissectorXXXXXX", tmp && *tmp ? tmp : "/tmp") >= PATH_MAX) {
        path[0] = '\0';
        return ENAMETOOLONG;
    }
    int fd = mkostemp(path, O_CLOEXEC);
    if (fd < 0) {
        path[0] = '\0';
        return errno;
    }
    int error = write_all(fd, cli_capture_lua, sizeof cli_capture_lua - 1) ? errno : 0;
    if (close(fd) && !error)
        error = errno;
    return error;
}

static void exec_wireshark(int input, int failure, char *script)
{
    int stdin_fd = input == STDIN_FILENO ? input : dup2(input, STDIN_FILENO);
    int error = errno;
    if (stdin_fd >= 0) {
        if (input == STDIN_FILENO)
            (void)fcntl(input, F_SETFD, 0);
        (void)signal(SIGPIPE, SIG_DFL);
        char *argv[] = {"wireshark", "-X", script, "-k", "-i", "-", NULL};
        execvp(argv[0], argv);
        error = errno;
        close(stdin_fd);
    }
    (void)write_all(failure, &error, sizeof error);
    _exit(1);
}

static int capture_wireshark(struct capture_output *out)
{
    int error = capture_dissector(out->lua);
    if (error)
        return cli_fail("create capture dissector: %s", go_errno_text(error));
    char script[PATH_MAX + sizeof "lua_script:"];
    fmt(script, sizeof script, "lua_script:%s", out->lua);
    int channel[2], failure[2];
    if (pipe2(channel, O_CLOEXEC))
        return cli_fail("pipe: %s", go_errno_text(errno));
    if (pipe2(failure, O_CLOEXEC)) {
        error = errno;
        close(channel[0]);
        close(channel[1]);
        return cli_fail("pipe: %s", go_errno_text(error));
    }
    pid_t pid = fork();
    if (!pid)
        exec_wireshark(channel[0], failure[1], script);
    error = pid < 0 ? errno : 0;
    close(failure[1]);
    close(channel[0]);
    if (pid > 0) {
        out->wireshark = pid;
        ssize_t n;
        do {
            n = read(failure[0], &error, sizeof error);
        } while (n < 0 && errno == EINTR);
        if (n < 0)
            error = errno;
    }
    close(failure[0]);
    if (error) {
        close(channel[1]);
        if (error == ENOENT)
            return cli_fail("exec: \"wireshark\": executable file not found in $PATH");
        return cli_fail("exec wireshark: %s", go_errno_text(error));
    }
    out->fd = channel[1];
    return 0;
}

static int capture_start(void *ctx)
{
    struct capture_output *out = ctx;
    if (out->parser.status != 200)
        return 0;
    if (!*out->name)
        return capture_wireshark(out);
    out->fd = !strcmp(out->name, "-")
        ? STDOUT_FILENO
        : open(out->name, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (out->fd < 0)
        return cli_fail("open %s: %s", out->name, go_errno_text(errno));
    fd_printf(2, "Press Ctrl-C to stop the capture.\n");
    return 0;
}

static int capture_copy(void *ctx, const uint8_t *p, size_t n)
{
    struct capture_output *out = ctx;
    if (out->parser.status != 200) {
        size_t free = sizeof out->error - out->error_len - 1;
        if (n > free)
            n = free;
        memcpy(out->error + out->error_len, p, n);
        out->error_len += n;
        return 0;
    }
    if (!write_all(out->fd, p, n) || (out->wireshark && errno == EPIPE))
        return 0;
    return cli_fail("write %s: %s", out->name, go_errno_text(errno));
}

static int capture_read(struct capture_output *out, int fd)
{
    uint8_t buf[4096];
    int state = HTTP1_MORE;
    while (state == HTTP1_MORE) {
        struct pollfd wait[] = {{fd, POLLIN, 0}, {out->wireshark ? out->fd : -1, 0, 0}};
        if (poll(wait, 2, -1) < 0) {
            if (errno == EINTR)
                continue;
            return cli_fail("read capture: %s", go_errno_text(errno));
        }
        if (wait[1].revents)
            return 0;
        ssize_t n = read(fd, buf, sizeof buf);
        size_t used;
        if (n < 0)
            return cli_fail("read capture: %s", go_errno_text(errno));
        state = http1_feed(&out->parser, buf, (size_t)n, &used);
        if (state == HTTP1_ERROR || (!n && state == HTTP1_MORE))
            return *cli_error_text() ? 1 : cli_fail("unexpected EOF");
    }
    unsigned status = out->parser.status;
    if (status == 403 || status == 412)
        return lc_check_status(&(struct lc_response){status, out->error_len, out->error}, 200);
    return status == 200 ? 0 : cli_fail("%u %s", status, http1_reason(status));
}

static int capture_finish(struct capture_output *out, int result)
{
    if (out->fd >= 0 && out->fd != STDOUT_FILENO)
        close(out->fd);
    if (out->wireshark) {
        int status = loop_child_reap(out->wireshark);
        if (!result && status < 0)
            result = cli_fail("wait for wireshark: %s", go_errno_text(-status));
        else if (!result && WIFSIGNALED(status))
            result = cli_fail("signal: %s", strsignal(WTERMSIG(status)));
        else if (!result && WIFEXITED(status) && WEXITSTATUS(status))
            result = cli_fail("exit status %d", WEXITSTATUS(status));
    }
    if (*out->lua)
        unlink(out->lua);
    return result;
}

int cli_capture(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    int fd;
    const struct lc_request request = {.method = "POST", .path = "/localapi/v0/debug-capture"};
    if (lc_open(&request, &fd) != CLI_LC_OK)
        return 1;
    struct capture_output out = {.name = cli_flag_str("o", ""), .fd = -1};
    http1_init(&out.parser, NULL, capture_copy, &out);
    out.parser.headers_done = capture_start;
    void (*sigpipe)(int) = signal(SIGPIPE, SIG_IGN);
    int result = capture_read(&out, fd);
    close(fd);
    (void)signal(SIGPIPE, sigpipe);
    return capture_finish(&out, result);
}
