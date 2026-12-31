/* Inspect available updates without invoking a package manager or replacing the binary.
 * After clientupdate and util/cmpver. Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/flag_env.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/version.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_https.h"
#include <stddef.h>
#include <string.h>
#include <unistd.h>

#define DIGITS "0123456789"

/* Compare alternating text and decimal runs. Strip leading zeroes before comparing numbers. */
static int compare_versions(const char *a, const char *b)
{
    while (*a || *b) {
        size_t an = strcspn(a, DIGITS), bn = strcspn(b, DIGITS);
        size_t common = an < bn ? an : bn;
        int order = memcmp(a, b, common);
        if (order)
            return order;
        if (an != bn)
            return an < bn ? -1 : 1;
        a += an;
        b += bn;
        a += strspn(a, "0");
        b += strspn(b, "0");
        an = strspn(a, DIGITS);
        bn = strspn(b, DIGITS);
        if (an != bn)
            return an < bn ? -1 : 1;
        order = memcmp(a, b, an);
        if (order)
            return order;
        a += an;
        b += bn;
    }
    return 0;
}

static const char *version_track(const char *version)
{
    const char *minor = strchr(version, '.');
    if (!minor)
        return NULL;
    minor++;
    if (*minor == '+' || *minor == '-')
        minor++;
    size_t len = strspn(minor, DIGITS);
    if (!len || minor[len] != '.')
        return NULL;
    return (minor[len - 1] - '0') % 2 ? "unstable" : "stable";
}

int cli_update(int argc, char **argv)
{
    if (argc)
        return cli_usage(argc, argv);
    const char *track = cli_flag_str("track", ""), *version = cli_flag_str("version", "");
    const char *current = version_track(TS_VERSION_SHORT);
    if (!current)
        current = "stable";
    if (*version && *track)
        return cli_fail("cannot specify both --version and --track");
    if (*track && strcmp(track, "stable") != 0 && strcmp(track, "unstable") != 0 &&
        strcmp(track, "release-candidate") != 0) {
        char quoted[512];
        flag_quote(quoted, sizeof quoted, track);
        return cli_fail("unsupported track %s", quoted);
    }
    if (!*track)
        track = *version ? version_track(version) : current;
    if (!track) {
        char quoted[512];
        flag_quote(quoted, sizeof quoted, version);
        return cli_fail("malformed version %s", quoted);
    }
    if (geteuid())
        return cli_fail("must be root; use sudo");
    char latest[128] = "";
    if (!*version) {
        if (cli_upstream_version(track, latest))
            return 1;
        version = latest;
    }
    if (flag_env_bool("TS_UPDATE_SKIP_VERSION_CHECK"))
        fd_printf_stdout("current version: %s, latest version %s; forcing an update due to "
                         "TS_UPDATE_SKIP_VERSION_CHECK\n",
                         TS_VERSION_SHORT, version);
    else if (!strcmp(track, current)) {
        int order = compare_versions(TS_VERSION_SHORT, version);
        if (!order) {
            fd_printf_stdout("already running %s version %s; no update needed\n", track, version);
            return 0;
        }
        if (order > 0) {
            fd_printf_stdout("installed %s version %s is newer than the latest available version "
                             "%s; no update needed\n",
                             track, TS_VERSION_SHORT, version);
            return 0;
        }
    }
    if (cli_flag_bool("dry-run", 0)) {
        fd_printf_stdout("Current: %s, Latest: %s\n", TS_VERSION_SHORT, version);
        return 0;
    }
    return cli_fail("The 'update' command is not supported on this platform; see "
                    "https://tailscale.com/s/client-updates");
}
