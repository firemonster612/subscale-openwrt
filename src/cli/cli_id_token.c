/* Request a Tailscale identity token through LocalAPI.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/flag.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/url.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_out.h"
#include <stdlib.h>
#include <string.h>

int cli_id_token(int argc, char **argv)
{
    const char *wip = getenv("TAILSCALE_USE_WIP_CODE");
    int enabled = 0;
    if (!wip || flag_parse_bool(wip, &enabled) || !enabled)
        return cli_fail(
            "tailscale id-token: works-in-progress require TAILSCALE_USE_WIP_CODE=1 envvar");
    if (argc != 1)
        return cli_fail("usage: tailscale id-token <aud>");
    char audience[768], path[800];
    if (url_escape(audience, sizeof audience, argv[0]))
        return cli_fail("audience too long");
    fmt(path, sizeof path, "/localapi/v0/id-token?aud=%s", audience);
    struct lc_response r;
    if (lc_get(path, &r))
        return 1;
    char token[4096];
    cli_json_text(lc_json(&r), "id_token", token, sizeof token);
    cli_out(token, strlen(token));
    cli_out(LIT("\n"));
    return 0;
}
