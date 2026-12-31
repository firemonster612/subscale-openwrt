/* Version reporting uses the pinned build metadata and the daemon's live status. */
/* After cmd/tailscale/cli, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/lit.h"
#include "base/version.h"
#include "cli/cli.h"
#include "cli/cli_catalog.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_https.h"
#include "cli/cli_json.h"
#include "cli/cli_out.h"
#include "cli/cli_status.h"
#include "proto/http1.h"
#include "proto/json_write.h"
#include "tailcfg/tailcfg.h"
#include <string.h>

int cli_upstream_version(const char *track, char version[128])
{
    if (strspn(track, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") !=
        strlen(track))
        return cli_fail("invalid release track: %s", track);
    char path[256];
    if (fmt(path, sizeof path, "/%s/?mode=json&os=linux", *track ? track : "stable") >= sizeof path)
        return cli_fail("invalid release track: %s", track);
    struct lc_response response = {0};
    if (cli_https("pkgs.tailscale.com", path, "latest tailscale version", &response))
        return 1;
    if (response.status != 200)
        return cli_fail("decoding JSON: %u %s: json: cannot unmarshal number into Go value of type "
                        "clientupdate.TrackPackages",
                        response.status, http1_reason(response.status));
    cli_json_text(lc_json(&response), "TarballsVersion", version, 128);
    if (*version)
        return 0;
    return cli_fail("no latest version found for OS \"linux\" on \"%s\" track",
                    *track ? track : "stable");
}
int cli_version(int argc, char **argv)
{
    int as_json = cli_flag_bool("json", 0), daemon = cli_flag_bool("daemon", 0),
        upstream = cli_flag_bool("upstream", 0);
    if (cli_reject_args(argc, argv))
        return 1;
    const char *version = "";
    if (daemon) {
        const struct cli_status *st = cli_get_status(CLI_STATUS_WITHOUT_PEERS);
        if (!st)
            return 1;
        version = st->version;
    }
    char latest[128] = "";
    if (upstream && cli_upstream_version(cli_flag_str("track", ""), latest))
        return 1;
    if (as_json) {
        /* Each input byte can become six JSON escape bytes. Metadata and
         * indentation have their own allowance; source and output never overlap. */
        char body[6 * (CLI_VERSION_MAX + sizeof latest) + 256], pretty[sizeof body + 64];
        struct json_w w;
        json_w_init(&w, body, sizeof body);
        json_obj(&w);
        json_key(&w, "majorMinorPatch");
        json_str(&w, TS_VERSION_SHORT, strcspn(TS_VERSION_SHORT, "-"));
        json_key_str(&w, "short", TS_VERSION_SHORT);
        json_key_str(&w, "long", TS_VERSION_LONG);
        if (*version)
            json_key_str(&w, "daemonLong", version);
        json_key(&w, "cap");
        json_raw(&w, TS_CAP_VERSION, sizeof TS_CAP_VERSION - 1);
        if (*latest)
            json_key_str(&w, "upstream", latest);
        json_obj_end(&w);
        if (w.overflow)
            return cli_fail("version JSON exceeds output buffer");
        size_t n = json_indent(pretty, sizeof pretty, body, w.len, "\t");
        if (n == (size_t)-1)
            return cli_fail("version JSON exceeds output buffer");
        cli_out(pretty, n);
        cli_out(LIT("\n"));
    } else if (daemon) {
        fd_printf_stdout("Client: ");
        cli_catalog_version();
        fd_printf_stdout("Daemon: %s\n", version);
        if (*latest)
            fd_printf_stdout("Upstream: %s\n", latest);
    } else {
        cli_catalog_version();
        if (*latest)
            fd_printf_stdout("  upstream: %s\n", latest);
    }
    return 0;
}
