/* CLI replies for diagnostics that depend on the reference runtime.
 * After Tailscale v1.104.7. Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/flag_quote.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_debug_ts2021.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_out.h"
#include "proto/http1.h"
#include <stdint.h>
#include <string.h>

static int print_debug_response(const char *path)
{
    struct lc_response response;
    if (lc_get(path, &response))
        return 1;
    cli_out(response.body, response.len);
    return 0;
}

int cli_debug_goroutines(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    return print_debug_response("/localapi/v0/goroutines");
}

int cli_debug_bus_graph(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    return print_debug_response("/localapi/v0/debug-bus-graph");
}

int cli_debug_bus_queues(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    return print_debug_response("/localapi/v0/debug-bus-queues");
}

int cli_debug_bus_events(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    const struct lc_request req = {.method = "GET", .path = "/localapi/v0/debug-bus-events"};
    struct lc_response response;
    if (lc_send(&req, &response) != CLI_LC_OK)
        return 1;
    if (response.status == 403)
        return lc_check_status(&response, 200);
    if (response.status == 200)
        return 0;
    return cli_fail("%u %s", response.status, http1_reason(response.status));
}

int cli_debug_go_buildinfo(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    return cli_fail("no Go build info");
}

int cli_debug_ts2021(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    const char *port = cli_flag_str("force-port", "");
    if (*port && strcmp(port, "80") != 0 && strcmp(port, "443") != 0) {
        char quoted[512];
        flag_quote(quoted, sizeof quoted, port);
        return cli_fail("invalid --force-port value %s; must be \"80\" or \"443\"", quoted);
    }
    uint16_t dial_port = 0;
    if (*port)
        dial_port = port[0] == '8' ? 80 : 443;
    return cli_debug_ts2021_run(dial_port);
}
