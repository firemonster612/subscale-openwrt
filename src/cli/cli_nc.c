/* tailscale nc upgrades a LocalAPI connection and copies stdin/stdout.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/go_errno.h"
#include "base/parse.h"
#include "base/stream.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_dial.h"
#include "cli/cli_http.h"
#include "cli/cli_poll.h"
#include "cli/cli_status.h"
#include "cli/cli_target.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

static int nc_copy(int fd)
{
    struct stream_buffer b[2] = {0};
    int old = fcntl(1, F_GETFL);
    if (old < 0 || fcntl(fd, F_SETFL, O_NONBLOCK) || fcntl(1, F_SETFL, old | O_NONBLOCK))
        return cli_fail("nonblocking I/O: %s", go_errno_text(errno));
    void (*handler)(int) = signal(SIGPIPE, SIG_IGN);
    int result = 0, broken_stdout = 0;
    const char *standard_io = NULL;
    for (;;) {
        struct pollfd p[] = {{fd, (short)((b[0].used ? 0 : POLLIN) | (b[1].used ? POLLOUT : 0)), 0},
                             {b[1].used ? -1 : 0, POLLIN, 0},
                             {b[0].used ? 1 : -1, POLLOUT, 0}};
        if (!p[0].events)
            p[0].fd = -1;
        if (poll(p, 3, -1) < 0) {
            if (errno == EINTR)
                continue;
            result = -1;
            break;
        }
        uint32_t from_socket = (p[0].revents & (POLLIN | POLLHUP | POLLERR) ? STREAM_READ : 0) |
            (p[2].revents ? STREAM_WRITE : 0);
        uint32_t from_stdin =
            (p[1].revents ? STREAM_READ : 0) | (p[0].revents & POLLOUT ? STREAM_WRITE : 0);
        result = stream_copy(&b[0], fd, 1, from_socket);
        if (result < 0 && b[0].used) {
            standard_io = "write /dev/stdout";
            broken_stdout = errno == EPIPE;
        }
        if (!result) {
            result = stream_copy(&b[1], 0, fd, from_stdin);
            if (result < 0 && !b[1].used)
                standard_io = "read /dev/stdin";
        }
        if (result)
            break;
    }
    int error = errno;
    fcntl(1, F_SETFL, old);
    (void)signal(SIGPIPE, handler);
    if (broken_stdout) {
        (void)raise(SIGPIPE);
        return cli_fail("write /dev/stdout: broken pipe");
    }
    if (result < 0 && standard_io)
        return cli_fail("%s: %s", standard_io, go_errno_text(error));
    return result < 0 ? cli_fail("copy: %s", go_errno_text(error)) : 0;
}

int cli_nc(int argc, char **argv)
{
    const struct cli_status *st = cli_get_status(CLI_STATUS_WITH_PEERS);
    if (!st)
        return lc_fix_connect_error(1);
    if (!cli_running(st))
        return 1;
    if (argc != 2)
        return cli_fail("usage: tailscale nc <hostname-or-IP> <port>");
    uint64_t port;
    if (parse_u64(argv[1], strlen(argv[1]), 10, &port) || port > 65535)
        return cli_fail("invalid port number \"%s\"", argv[1]);
    int fd;
    if (cli_dial_tcp(argv[0], (unsigned)port, &fd))
        return cli_fail("Dial(\"%s\", %u): %s", argv[0], (unsigned)port, cli_error_text());
    int code = nc_copy(fd);
    close(fd);
    return code;
}
