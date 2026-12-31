/* wait --timeout ends with Go's "context deadline exceeded" when it runs out, wherever the
 * wait is: retrying a missing daemon, connecting to a daemon whose accept backlog is full,
 * on a daemon that never answers, or on a watch that never reports Running. */
#define _GNU_SOURCE
#include "../support/fake_localapi.h"
#include "cli_child.h"
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

static int64_t now_ms(void)
{
    struct timespec t;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &t));
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
/* Accepts the next connection and keeps it open without answering. */
static int accept_silently(struct fake_localapi *api)
{
    struct pollfd p = {api->server, POLLIN, 0};
    CHECK(poll(&p, 1, 2000) == 1);
    int fd = accept(api->server, NULL, NULL);
    CHECK(fd >= 0);
    return fd;
}
/* Runs wait with a 300 ms timeout; answered says how many requests get a reply before the
 * daemon goes quiet (-1: no daemon at all). */
static void expect_deadline(int answered)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "cli-wait");
    if (answered < 0)
        fake_localapi_close(&api);
    char *args[] = {"tailscale", api.flag, "wait", "--timeout=300ms"};
    int64_t start = now_ms();
    struct cli_child cli;
    cli_child_start(&cli, 4, args, CLI_STDOUT | CLI_STDERR);
    int quiet = -1;
    if (answered >= 0) {
        static const char status[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        for (int i = 0; i < answered; i++)
            CHECK(fake_localapi_answer(&api, "GET /localapi/v0/status?peers=false ", status));
        quiet = accept_silently(&api);
    }
    char out[256];
    CHECK(cli_child_finish(&cli, out, sizeof out) == 1);
    int64_t elapsed = now_ms() - start;
    CHECK_STR(out, "context deadline exceeded\n");
    CHECK(elapsed >= 300 && elapsed < 2000);
    if (quiet >= 0) {
        close(quiet);
        fake_localapi_close(&api);
    }
}

/* A daemon that never accepts, its backlog filled by queued connections: the CLI's connect
 * blocks until the deadline. */
static void full_backlog(void)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "cli-wait-backlog");
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    memcpy(addr.sun_path, api.path, sizeof api.path);
    int queued[16], n = 0;
    for (;; n++) {
        CHECK(n < 16);
        queued[n] = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        CHECK(queued[n] >= 0);
        if (connect(queued[n], (struct sockaddr *)&addr, sizeof addr))
            break;
    }
    CHECK(errno == EAGAIN && !close(queued[n]));
    char *args[] = {"tailscale", api.flag, "wait", "--timeout=300ms"}, out[256];
    int64_t start = now_ms();
    CHECK(cli_run(4, args, CLI_STDOUT | CLI_STDERR, out, sizeof out) == 1);
    int64_t elapsed = now_ms() - start;
    CHECK_STR(out, "context deadline exceeded\n");
    CHECK(elapsed >= 300 && elapsed < 2000);
    while (n--)
        CHECK(!close(queued[n]));
    fake_localapi_close(&api);
}

int main(void)
{
    expect_deadline(-1); /* retrying the connect */
    full_backlog();
    expect_deadline(0); /* the status request never answered */
    expect_deadline(1); /* the watch never answered */
    return 0;
}
