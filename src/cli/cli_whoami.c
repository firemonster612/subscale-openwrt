/* tailscale whoami, after cmd/tailscale/cli/whoami.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_status.h"
#include "cli/cli_whois.h"
#include "proto/json_value.h"
#include <string.h>

int cli_whoami(int argc, char **argv)
{
    (void)argv;
    enum cli_whois_format format = cli_flag_bool("json", 0) ? CLI_WHOIS_JSON : CLI_WHOIS_TEXT;
    if (argc)
        return cli_fail("too many arguments, expected none");
    struct lc_response r;
    if (lc_get(cli_status_path(CLI_STATUS_WITHOUT_PEERS), &r))
        return 1;
    size_t cursor = 0;
    struct cli_json_view status = lc_json(&r);
    struct cli_json_view first = cli_json_item(cli_json_get(status, "TailscaleIPs"), &cursor);
    char addr[64], state[32], tailnet[CLI_TAILNET_JSON_MAX];
    if (!first.json || json_value_string(first.json, first.len, addr, sizeof addr)) {
        struct cli_json_view v = cli_json_get(status, "BackendState");
        if (!v.json || json_value_string(v.json, v.len, state, sizeof state))
            return cli_fail("invalid JSON from /localapi/v0/status");
        return cli_fail("no current Tailscale IP address; state: %s", state);
    }
    /* whois's request reuses the shared response, so the tailnet is copied out first. */
    struct cli_json_view v = cli_json_get(status, "CurrentTailnet");
    tailnet[0] = 0;
    if (v.json && *v.json == '{') {
        if (v.len >= sizeof tailnet)
            return cli_fail("CurrentTailnet from /localapi/v0/status is too large");
        memcpy(tailnet, v.json, v.len);
        tailnet[v.len] = 0;
    }
    return cli_whois_show(addr, "", format, *tailnet ? tailnet : NULL);
}
