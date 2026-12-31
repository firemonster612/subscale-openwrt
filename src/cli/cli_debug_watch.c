/* Print bounded IPN notifications and live daemon logs using the LocalAPI stream client.
 * daemon-logs after cmd/tailscale/cli/debug.go, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_out.h"
#include "cli/cli_watch.h"
#include "ipn/ipn_notify.h"
#include "proto/json.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct watch_output {
    int64_t seen, count;
    int error, connected;
};

static void watch_connected(struct watch_output *out)
{
    if (!out->connected) {
        out->connected = 1;
        fd_printf(2, "Connected.\n");
    }
}

static void notification(void *ctx, const char *s, size_t n)
{
    struct watch_output *o = ctx;
    if (o->count && o->seen >= o->count)
        return;
    watch_connected(o);
    o->error |= cli_out_json(s, n, "\t", "");
    cli_out(LIT("\n"));
    o->seen++;
}
/* "Connected." once the bus is open, then watching until --count or an output error. */
static int64_t watch_next(void *ctx)
{
    struct watch_output *o = ctx;
    watch_connected(o);
    return o->error || (o->count && o->seen >= o->count) ? CLI_WATCH_STOP : 0;
}

int cli_debug_watch(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    static const struct {
        const char *name;
        unsigned mask;
    } flags[] = {{"engine-updates", IPN_NOTIFY_ENGINE},
                 {"initial-drive-shares", IPN_NOTIFY_INITIAL_DRIVE},
                 {"initial-outgoing-files", IPN_NOTIFY_INITIAL_FILES},
                 {"initial-health", IPN_NOTIFY_INITIAL_HEALTH},
                 {"health-actions", IPN_NOTIFY_HEALTH_ACTIONS},
                 {"initial-suggested-exit-node", IPN_NOTIFY_INITIAL_EXIT},
                 {"initial-client-version", IPN_NOTIFY_INITIAL_VERSION},
                 {"peer-changes", IPN_NOTIFY_PEERS},
                 {"initial-status", IPN_NOTIFY_INITIAL_STATUS},
                 {"peer-patches", IPN_NOTIFY_PATCHES},
                 {"peer-wireguard-state", IPN_NOTIFY_WIREGUARD}};
    struct watch_output out = {.count = cli_flag_int("count", 0)};
    struct cli_watch w = {.mask = IPN_NOTIFY_NO_NETMAP,
                          .line_buffer = lc_response_buffer(),
                          .line = notification,
                          .next = watch_next,
                          .ctx = &out};
    if (cli_flag_bool("initial", 0))
        w.mask |= IPN_NOTIFY_INITIAL_STATE | IPN_NOTIFY_INITIAL_PREFS;
    for (unsigned i = 0; i < sizeof flags / sizeof flags[0]; i++)
        if (cli_flag_bool(flags[i].name,
                          flags[i].mask == IPN_NOTIFY_PEERS || flags[i].mask == IPN_NOTIFY_PATCHES))
            w.mask |= flags[i].mask;
    if (cli_watch(&w) != CLI_LC_OK)
        return 1;
    return out.error ? 1 : 0;
}

struct logs_output {
    int64_t verbose;
    int time;
};

/* runDaemonLogs: each entry's text without surrounding white space, unless it is empty or
 * more verbose than --verbose, after its client time with --time. */
static void log_entry(void *ctx, const char *s, size_t n)
{
    const struct logs_output *o = ctx;
    static char line[CLI_WATCH_LINE_MAX + 1];
    struct cli_json_view entry = {s, n};
    size_t at = 0;
    int64_t v = 0;
    if (o->time) {
        cli_json_text(cli_json_get(entry, "logtail"), "client_time", line, 64);
        at = strlen(line);
        if (at)
            line[at++] = ' ';
    }
    struct cli_json_view level = cli_json_get(entry, "v");
    if (level.json)
        (void)json_parse_i64(level.json, level.len, &v);
    cli_json_text(entry, "text", line + at, sizeof line - at - 1);
    const char *start = line + at;
    size_t len = ascii_trim_space(&start, strlen(start));
    if (!len || v > o->verbose)
        return;
    size_t skip = (size_t)(start - (line + at));
    memmove(line + at, line + at + skip, len);
    line[at + len] = '\n';
    cli_out(line, at + len + 1);
}

static int64_t keep_watching(void *ctx)
{
    (void)ctx;
    return 0;
}

int cli_debug_daemon_logs(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    struct logs_output out = {.verbose = cli_flag_int("verbose", 0),
                              .time = cli_flag_bool("time", 0)};
    const struct cli_watch w = {.path = "/localapi/v0/logtap",
                                .line = log_entry,
                                .next = keep_watching,
                                .ctx = &out,
                                .skip_oversized = 1};
    cli_watch(&w);
    return 1; /* the reference's json.Decoder error, "EOF" when the daemon goes away */
}
