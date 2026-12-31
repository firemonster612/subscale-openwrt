/* tailscale lock tskey-wrap against a fake daemon whose wrapped key is longer than the CLI
 * carries: it fails as the reference words a wrapping failure, and prints no cut key. */
#define _GNU_SOURCE
#include "../support/fake_localapi.h"
#include "cli_child.h"
#include <string.h>

int main(void)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "cli-lock-wrap");
    char *argv[] = {"tailscale", api.flag, "lock", "tskey-wrap", "tskey-auth-k-s"}, out[512];
    static char wrapped[1100];
    memset(wrapped, 'w', sizeof wrapped - 1);
    struct cli_child cli;
    cli_child_start(&cli, 5, argv, CLI_STDOUT | CLI_STDERR);
    fake_localapi_reply(&api, "GET /localapi/v0/status?peers=false ", "200 OK",
                        "{\"Self\":{\"ID\":\"n1\"}}");
    fake_localapi_reply(&api, "POST /localapi/v0/tka/wrap-preauth-key ", "200 OK", wrapped);
    fake_localapi_close(&api); /* nothing more to ask */
    CHECK(cli_child_finish(&cli, out, sizeof out) == 1);
    CHECK_STR(out, "wrapping failed: wrapped key exceeds 1023 bytes\n");
    return 0;
}
