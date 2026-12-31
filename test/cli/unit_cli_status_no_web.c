/* A build with UTS_NO_STATUS_WEB (the router profile) refuses status --web after reading
 * status, and --json still wins over --web. mk/unit.mk compiles cli_status.c with the flag. */
#define _GNU_SOURCE
#include "../support/fake_localapi.h"
#include "cli_child.h"
#include <string.h>

static int status_web(const char *extra, char *out, size_t cap)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "cli-status-no-web");
    struct cli_child cli;
    char *argv[] = {"tailscale", api.flag, "status", "--web", (char *)extra};
    cli_child_start(&cli, extra ? 5 : 4, argv, CLI_STDOUT | CLI_STDERR);
    fake_localapi_reply(&api, NULL, "200 OK", "{\"BackendState\":\"Running\"}");
    int code = cli_child_finish(&cli, out, cap);
    fake_localapi_close(&api);
    return code;
}

int main(void)
{
    char out[256];
    CHECK(status_web(NULL, out, sizeof out) == 1);
    CHECK_STR(out, "tailscale status --web is not supported\n");
    CHECK(status_web("--json", out, sizeof out) == 0);
    CHECK(strstr(out, "Running") && !strstr(out, "not supported"));
    return 0;
}
