/* A partial response must not restart the public API request deadline. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/clock.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "cli/cli.h"
#include "cli/cli_https.h"
#include "cli/cli_poll.h"
#include <sys/socket.h>
#include <unistd.h>

static int peer, reads;

int __wrap_cli_tcp_connect(const struct netaddr *addr, int timeout_ms, int *fd)
{
    (void)addr;
    (void)timeout_ms;
    int sockets[2];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, sockets));
    *fd = sockets[0];
    peer = sockets[1];
    return 0;
}
WRAP_STUB(cli_tcp_connect);

int __wrap_poll(struct pollfd *fds, nfds_t count, int timeout)
{
    CHECK(count == 1 && fds[0].events == POLLIN);
    if (timeout < 6000)
        return 0;
    test_clock_skip(6000);
    if (reads++ == 0)
        CHECK(!write_all(peer, LIT("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na")));
    else
        CHECK(!write_all(peer, LIT("b")));
    fds[0].revents = POLLIN;
    return 1;
}
WRAP_STUB(poll);

int main(void)
{
    struct cli_remote_request q = {.method = "GET",
                                   .url = "http://127.0.0.1/",
                                   .description = "test body",
                                   .timeout_ms = 10000};
    struct cli_remote_response r;
    CHECK(!cli_remote_request(&q, &r));
    CHECK_STR(r.body, "ab");
    CHECK(reads == 2);
    close(peer);

    reads = 0;
    q.total_timeout_ms = 10000;
    CHECK(cli_remote_request(&q, &r));
    CHECK(reads == 1);
    close(peer);
    return 0;
}
