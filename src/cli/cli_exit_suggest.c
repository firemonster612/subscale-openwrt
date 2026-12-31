/* Print the daemon's suggested exit node, after Tailscale v1.104.7 exitnode.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/fmt.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"

int cli_exit_suggest(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    int probe = UTS_HAS_ROUTECHECK && cli_flag_bool("force-probe", 0);
    const struct lc_request q = {.method = probe ? "POST" : "GET",
                                 .path = probe ? "/localapi/v0/suggest-exit-node?probe=true"
                                               : "/localapi/v0/suggest-exit-node"};
    struct lc_response r;
    if (lc_expect(&q, 200, &r))
        return cli_fail("suggest exit node: %s", cli_error_text());
    char id[64], name[256];
    cli_json_text(lc_json(&r), "ID", id, sizeof id);
    cli_json_text(lc_json(&r), "Name", name, sizeof name);
    if (!*id) {
        fd_printf_stdout("No exit node suggestion is available.\n");
        return 0;
    }
    /* Control supplies DNS names, all of whose bytes are shell-safe. */
    fd_printf_stdout(
        "Suggested exit node: %s\nTo accept this suggestion, use `tailscale set --exit-node=%s`.\n",
        name, name);
    return 0;
}
