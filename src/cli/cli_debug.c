/* Debug actions and JSON snapshots through the pinned LocalAPI.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_debug.h"
#include "base/feature.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/lit.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_out.h"
#include "proto/json.h"
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int debug_profile(const char *path, const char *out, const char *kind)
{
    struct lc_response r;
    if (lc_get(path, &r))
        return 1;
    if (!UTS_HAS_DEBUG)
        return cli_fail("not implemented on this platform");
    int stdout_profile = !strcmp(out, "-");
    int fd = stdout_profile ? STDOUT_FILENO : open(out, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return cli_fail("open %s: %s", out, go_errno_text(errno));
    int err = write_all(fd, r.body, r.len) ? errno : 0;
    if (!stdout_profile && close(fd) && !err)
        err = errno;
    if (err)
        return cli_fail("write %s: %s", out, go_errno_text(err));
    cli_log_time();
    fd_printf(2, "%s profile written to %s\n", kind, stdout_profile ? "stdout" : out);
    return 0;
}

int cli_debug(int argc, char **argv)
{
    if (argc)
        return cli_fail("tailscale debug: unknown subcommand: %s", argv[0]);
    const char *cpu = cli_flag_str("cpu-profile", ""), *mem = cli_flag_str("mem-profile", "");
    if (*cpu) {
        int64_t sec = cli_flag_int("profile-seconds", 15);
        cli_log_time();
        fd_printf(2, "Capturing CPU profile for %lld seconds ...\n", (long long)sec);
        if (sec < 0 || sec > 300)
            return cli_fail("duration out of range");
        char path[64];
        fmt(path, sizeof path, "/localapi/v0/pprof?name=profile&seconds=%d", (int)sec);
        if (debug_profile(path, cpu, "CPU"))
            return 1;
    }
    if (*mem) {
        cli_log_time();
        fd_printf(2, "Capturing memory profile ...\n");
        if (debug_profile("/localapi/v0/pprof?name=heap&seconds=", mem, "Memory"))
            return 1;
    }
    if (*cli_flag_str("file", ""))
        return cli_debug_file(cli_flag_str("file", ""));
    return *cpu || *mem ? 0 : cli_fail("tailscale debug: subcommand or flag required");
}

int cli_debug_test_risk(int argc, char **argv)
{
    (void)argv;
    if (argc)
        return cli_fail("unexpected arguments");
    const char *risk = cli_flag_str("accept-risk", "");
    for (;;) {
        size_t len = strcspn(risk, ",");
        if (IS_LIT(risk, len, "all") || IS_LIT(risk, len, "test-risk"))
            break;
        if (!risk[len]) {
            cli_out(LIT("This is a test risky action.\n"
                        "To skip this warning, use --accept-risk=test-risk\n"));
            if (!cli_yes_no("Continue?", 0))
                return cli_fail("aborted, no changes made");
            break;
        }
        risk += len + 1;
    }
    cli_out(LIT("did-test-risky-action\n"));
    return 0;
}

static int cli_debug_call(const char *action, const char *body, struct lc_response *r)
{
    char path[128];
    fmt(path, sizeof path, "/localapi/v0/debug?action=%s", action);
    if (!lc_post(path, body, body ? strlen(body) : 0, 200, r))
        return 0;
    return cli_fail("error %s: ", cli_error_text());
}

int cli_debug_print_json(const struct lc_response *r, const char *indent)
{
    if (cli_out_json(r->body, r->len, indent, ""))
        return cli_fail("debug JSON exceeds output buffer");
    cli_out(LIT("\n"));
    return 0;
}

static int action(int argc, const char *name)
{
    struct lc_response r;
    return argc ? cli_fail("unexpected arguments") : cli_debug_call(name, NULL, &r);
}

#define DEBUG_ACTION(name, wire) \
    int cli_debug_##name(int argc, char **argv) \
    { \
        (void)argv; \
        return action(argc, wire); \
    }
DEBUG_ACTION(restun, "restun")
DEBUG_ACTION(rebind, "rebind")
DEBUG_ACTION(rotate_disco_key, "rotate-disco-key")
DEBUG_ACTION(derp_set, "derp-set-homeless")
DEBUG_ACTION(derp_unset, "derp-unset-homeless")
DEBUG_ACTION(break_tcp, "break-tcp-conns")
DEBUG_ACTION(break_derp, "break-derp-conns")
DEBUG_ACTION(pick_derp, "pick-new-derp")
DEBUG_ACTION(force_netmap, "force-netmap-update")
#undef DEBUG_ACTION

int cli_debug_clear_cache(int argc, char **argv)
{
    (void)argv;
    return action(argc, "clear-netmap-cache");
}

int cli_debug_prefer_derp(int argc, char **argv)
{
    int64_t id;
    if (argc != 1)
        return cli_fail("expected exactly one integer argument");
    if (json_parse_i64(argv[0], strlen(argv[0]), &id)) {
        char quoted[512];
        flag_quote(quoted, sizeof quoted, argv[0]);
        return cli_fail(
            "expected exactly one integer argument: strconv.Atoi: parsing %s: invalid syntax",
            quoted);
    }
    struct lc_response r;
    if (!cli_debug_call("force-prefer-derp", argv[0], &r))
        return 0;
    return cli_fail("failed to force preferred DERP: %s", cli_error_text());
}

int cli_debug_knobs(int argc, char **argv)
{
    (void)argv;
    struct lc_response r;
    if (argc)
        return cli_fail("unexpected arguments");
    return cli_debug_call("control-knobs", NULL, &r) || cli_debug_print_sorted(&r, "  ");
}

int cli_debug_relay_servers(int argc, char **argv)
{
    (void)argv;
    struct lc_response r;
    if (argc)
        return cli_fail("unexpected arguments");
    return cli_debug_call("peer-relay-servers", NULL, &r) || cli_debug_print_json(&r, "  ");
}

int cli_debug_netmap(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    struct lc_response r;
    return cli_debug_call("current-netmap", NULL, &r) || cli_debug_print_sorted(&r, "\t");
}

int cli_debug_derp_map(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    struct lc_response r;
    if (lc_get("/localapi/v0/derpmap", &r))
        return cli_fail("failed to get local derp map, instead `curl "
                        "https://controlplane.tailscale.com/derpmap/default`: %s",
                        cli_error_text());
    return cli_debug_print_json(&r, "\t");
}

int cli_debug_prefs(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    struct lc_response r;
    if (cli_flag_bool("pretty", 0))
        return cli_debug_pretty_prefs();
    return lc_get("/localapi/v0/prefs", &r) || cli_debug_print_json(&r, "\t");
}

int cli_debug_statedir(int argc, char **argv)
{
    (void)argv;
    struct lc_response r;
    if (argc)
        return cli_fail("unexpected arguments");
    return cli_debug_call("statedir", NULL, &r) || cli_debug_print_statedir(&r);
}

int cli_reload_config(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    struct lc_response r;
    if (lc_post("/localapi/v0/reload-config", NULL, 0, 200, &r))
        return 1;
    struct cli_json_view v = cli_json_get(lc_json(&r), "Reloaded");
    if (!v.json)
        return cli_fail("unexpected end of JSON input");
    if (IS_LIT(v.json, v.len, "true"))
        cli_out(LIT("config reloaded\n"));
    else {
        cli_out(LIT("config mode not in use\n"));
        return 1;
    }
    return 0;
}

int cli_set_expire(int argc, char **argv)
{
    (void)argv;
    if (argc)
        return cli_fail("usage: tailscale debug set-expire --in=<duration>");
    int64_t duration = cli_flag_int("in", 0);
    if (!duration)
        return cli_fail("usage: tailscale debug set-expire --in=<duration>");
    char path[128];
    struct timespec now;
    if (timespec_get(&now, TIME_UTC) != TIME_UTC)
        return cli_fail("reading current time");
    int64_t expiry = (int64_t)now.tv_sec + duration / 1000000000;
    int64_t fraction = now.tv_nsec + duration % 1000000000;
    if (fraction >= 1000000000)
        expiry++;
    else if (fraction < 0)
        expiry--;
    fmt(path, sizeof path, "/localapi/v0/set-expiry-sooner?expiry=%lld", (long long)expiry);
    struct lc_response r;
    return lc_post(path, NULL, 0, 200, &r);
}
