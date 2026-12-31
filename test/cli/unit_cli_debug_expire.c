/* Check fractional expiry durations through the CLI's real HTTP request. */
#define _GNU_SOURCE
#include "../support/fake_localapi.h"
#include "cli_child.h"
#include <time.h>

/* libc's declarations also redirect these definitions on musl's time64 ABI. */
time_t time(time_t *out)
{
    if (out)
        *out = 100;
    return 100;
}
int timespec_get(struct timespec *out, int base)
{
    CHECK(base == TIME_UTC);
    *out = (struct timespec){100, 750000000};
    return TIME_UTC;
}

static void expiry(const char *duration, const char *expected)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "cli-expiry");
    char duration_flag[64], request[128], out[64];
    fmt(duration_flag, sizeof duration_flag, "--in=%s", duration);
    char *args[] = {"tailscale", api.flag, "debug", "set-expire", duration_flag};
    struct cli_child cli;
    cli_child_start(&cli, 5, args, 0);
    fmt(request, sizeof request, "POST /localapi/v0/set-expiry-sooner?expiry=%s HTTP/1.1\r\n",
        expected);
    CHECK(fake_localapi_answer(
        &api, request, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\ndone\n"));
    CHECK(cli_child_finish(&cli, out, sizeof out) == 0);
    fake_localapi_close(&api);
}

int main(void)
{
    expiry("1500ms", "102");
    expiry("-900ms", "99");
    return 0;
}
