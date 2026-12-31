/* The standalone netcheck command: the DERP map, the bind address and the checks, whose
 * report cli_netcheck_report.c prints.
 * After cmd/tailscale/cli/netcheck.go, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/feature.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/lit.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/opt_bool.h"
#include "base/sock.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_https.h"
#include "cli/cli_json.h"
#include "cli/cli_netcheck_bind.h"
#include "cli/cli_netcheck_fallback.h"
#include "cli/cli_netcheck_portal.h"
#include "cli/cli_netcheck_report.h"
#include "cli/cli_out.h"
#include "cli/cli_scratch.h"
#include "magic/magicsock.h"
#include "magic/netcheck.h"
#include "netmap/netmap.h"
#include "portmap/portmap.h"
#include "proto/http1.h"
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* The JSON report, the DERP map's arena and the indented report, in the scratch buffer
 * for the whole check. */
enum {
    CHECK_MEMORY = 65536,
    CHECK_JSON = 16384
};
struct check_scratch {
    char report[CHECK_JSON], arena[CHECK_MEMORY],
        pretty[CLI_SCRATCH_MAX - CHECK_JSON - CHECK_MEMORY];
};
_Static_assert(sizeof(struct check_scratch) == CLI_SCRATCH_MAX,
               "netcheck's regions fill the scratch");
/* --format: a report format, or one the reference rejects once the check has run. */
enum check_format {
    CHECK_TEXT = CLI_NETCHECK_TEXT,
    CHECK_JSON_INDENTED = CLI_NETCHECK_JSON_INDENTED,
    CHECK_JSON_LINE = CLI_NETCHECK_JSON_LINE,
    CHECK_UNKNOWN,
    CHECK_UNKNOWN_JSON
};
/* One netcheck: the DERP map, the report's settings and the flags read once. */
struct check_run {
    struct netmap map;
    struct cli_netcheck_report report;
    struct netcheck_result result;
    const char *format_name;
    enum check_format format;
    enum magic_check_round round;
    int error;
    int64_t every, started;
    uint64_t full_at;
    uint16_t preferred;
    struct netaddr gateway, self;
};

static enum check_format output_format(const char *name)
{
    if (!*name)
        return CHECK_TEXT;
    if (!strcmp(name, "json"))
        return CHECK_JSON_INDENTED;
    if (!strcmp(name, "json-line"))
        return CHECK_JSON_LINE;
    return !strncmp(name, LIT("json")) ? CHECK_UNKNOWN_JSON : CHECK_UNKNOWN;
}
static void completed(const struct netcheck_result *r, void *ctx)
{
    struct check_run *run = ctx;
    uint16_t previous_home = run->result.home;
    run->result = *r;
    run->result.home = previous_home;
    loop_stop();
}

static void check_log(const char *format, ...)
{
    char text[512];
    va_list args;
    va_start(args, format);
    vfmt(text, sizeof text, format, args);
    va_end(args);
    cli_log_time();
    fd_printf(2, "netcheck: %s\n", text);
}

static void log_gateway(struct check_run *run)
{
    struct netaddr gateway, self;
    if (portmap_probe_gateway(&gateway, &self) &&
        (!netaddr_equal(&run->gateway, &gateway) || !netaddr_equal(&run->self, &self))) {
        char gw[NETADDR_TEXT_MAX], ip[NETADDR_TEXT_MAX];
        netaddr_format(&gateway, gw, sizeof gw);
        netaddr_format(&self, ip, sizeof ip);
        run->gateway = gateway;
        run->self = self;
        cli_log_time();
        fd_printf(2, "portmap: monitor: gateway and self IP changed: gw=%s self=%s\n", gw, ip);
    }
}

static void print_report(struct check_run *run)
{
    struct netcheck_result *r = &run->result;
    uint64_t start = (uint64_t)(run->started / 1000000);
    log_gateway(run);
    if (run->report.verbose && UTS_HAS_PORTMAPPER)
        check_log("portMap done");
    magic_check_log *log = run->report.verbose ? check_log : NULL;
    cli_netcheck_fallback(&run->map, r, start + 5000, log);
    if (run->round == MAGIC_CHECK_FULL)
        r->captive = cli_netcheck_portal_wait();
    magic_check_report(r);
    run->preferred = r->home;
    struct timespec ts;
    if (timespec_get(&ts, TIME_UTC) != TIME_UTC) {
        run->error = cli_fail("netcheck: clock failed");
        return;
    }
    char now[64];
    struct tm local;
    int offset = run->format == CHECK_TEXT && localtime_r(&ts.tv_sec, &local)
        ? (int)(local.tm_gmtoff / 60)
        : 0;
    fmt_time(now, sizeof now, ts.tv_sec, (uint32_t)ts.tv_nsec, offset);
    if (run->report.verbose) {
        cli_netcheck_log_report(&run->report, r);
        char elapsed[FMT_DURATION_MAX];
        int64_t ns = lc_now() - run->started;
        fmt_duration(elapsed, sizeof elapsed, ((ns + 500000) / 1000000) * 1000000);
        check_log("GetReport took %s; err=<nil>", elapsed);
    }
    if (run->format < CHECK_UNKNOWN) {
        run->error = cli_netcheck_print(&run->report, r, now);
    } else {
        char quote[512];
        flag_quote(quote, sizeof quote, run->format_name);
        run->error = cli_fail("unknown output format %s", quote);
    }
}

static int os_has_ipv6(void)
{
    int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return 0;
    struct netaddr addr = {.family = AF_INET6, .ip = {[15] = 1}};
    union sockaddr_inet sa;
    socklen_t len = netaddr_sockaddr(&addr, &sa);
    int available = !bind(fd, &sa.sa, len);
    close(fd);
    return available;
}
/* Reads the DERP map into held's arena and runs the checks, reporting through held. */
static int run_checks(struct check_run *run, const struct lc_response *response,
                      struct check_scratch *held)
{
    run->report.map = &run->map;
    run->report.json = held->report;
    run->report.json_cap = sizeof held->report;
    run->report.pretty = held->pretty;
    run->report.pretty_cap = sizeof held->pretty;
    netmap_init(&run->map, held->arena, CHECK_MEMORY);
    const char prefix[] = "{\"Node\":{},\"DERPMap\":";
    if (netmap_feed(&run->map, (const uint8_t *)prefix, sizeof prefix - 1) ||
        netmap_feed(&run->map, (const uint8_t *)response->body, response->len) ||
        netmap_feed(&run->map, (const uint8_t *)LIT("}")) || netmap_end(&run->map) < 0)
        return cli_fail("netcheck: invalid DERP map");
    run->report.os_has_ipv6 = os_has_ipv6();
    for (;;) {
        run->started = lc_now();
        uint64_t start = (uint64_t)(run->started / 1000000);
        int captive = run->result.captive == OPT_TRUE && !run->result.global[NETADDR_V4].family &&
            !run->result.global[NETADDR_V6].family;
        run->round = MAGIC_CHECK_INCREMENTAL;
        if (!run->full_at || start - run->full_at > 300000 || captive) {
            run->round = MAGIC_CHECK_FULL;
            run->full_at = start;
        }
        magic_check_log *log = run->report.verbose ? check_log : NULL;
        if (run->round == MAGIC_CHECK_FULL)
            cli_netcheck_portal_arm(&run->map, start + 5000, run->preferred, log);
        magic_check_start(&run->map, run->round, completed, run, log);
        if (loop_run()) {
            run->error = cli_fail("netcheck: %s", go_errno_text(errno));
            cli_netcheck_portal_cancel();
            break;
        }
        print_report(run);
        if (run->error || !run->every)
            break;
        if (run->every > 0) {
            struct timespec delay = {run->every / 1000000000, run->every % 1000000000};
            while (nanosleep(&delay, &delay) && errno == EINTR) {
            }
        }
    }
    magic_close();
    return run->error;
}

/* The daemon's DERP map, or the default one from the control server when the daemon
 * has no regions. Returns 0 or cli_fail's 1. */
static int fetch_derp_map(struct lc_response *response)
{
    size_t cursor = 0;
    if (!lc_get("/localapi/v0/derpmap", response)) {
        if (cli_json_item(cli_json_get(lc_json(response), "Regions"), &cursor).json)
            return 0;
        cli_log_time();
        fd_printf(2, "No DERP map from tailscaled; using default.\n");
    }
    cli_log_time();
    fd_printf(2, "attempting to fetch a DERPMap from https://controlplane.tailscale.com\n");
    if (cli_https("controlplane.tailscale.com", "/derpmap/default", "DERP map", response)) {
        cli_log_time();
        fd_printf(2,
                  "Failed to fetch a DERP map, so netcheck cannot continue. Check your Internet "
                  "connection.\n");
        return 1;
    }
    if (response->status != 200)
        return cli_fail("fetch prodDERPMap: %u %s: %s", response->status,
                        http1_reason(response->status), response->body);
    return 0;
}

int cli_netcheck(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    struct check_run run = {.format_name = cli_flag_str("format", ""),
                            .report.verbose = cli_flag_bool("verbose", 0),
                            .every = cli_flag_int("every", 0)};
    run.format = output_format(run.format_name);
    if (run.format < CHECK_UNKNOWN)
        run.report.format = (enum cli_netcheck_format)run.format;
    if (run.format != CHECK_TEXT && run.format != CHECK_UNKNOWN)
        fd_printf(2, "# Warning: this JSON format is not yet considered a stable interface\n");
    /* Bind before fetching the DERP map, as the reference does. */
    if (cli_netcheck_bind(run.report.verbose))
        return 1;
    struct lc_response response = {0};
    if (fetch_derp_map(&response))
        return 1;
    struct check_scratch *held = cli_scratch_take();
    int code = run_checks(&run, &response, held);
    cli_scratch_give();
    return code;
}
