/* tailscale ping: resolve a target, call LocalAPI, and print the route.
 * Ported from Tailscale cmd/tailscale/cli/ping.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/flag_duration.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_out.h"
#include "cli/cli_status.h"
#include "cli/cli_target.h"
#include "proto/json.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

struct ping_reply {
    struct json_path path;
    char name[256], ip[NETADDR_TEXT_MAX], err[512], endpoint[96], relay[96], code[64], url[128];
    int64_t latency_ns;
    uint64_t region, port;
    int local;
};
static int reply_field(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    struct ping_reply *r = ctx;
    json_path_token(&r->path, t, s, n);
    if (truncated)
        return -1;
    if (r->path.depth != 1)
        return 0;
    const char *k = r->path.key[1];
    if (t == JSON_STR) {
        char *dst = NULL;
        size_t cap = 0;
#define FIELD(key, member) \
    if (!strcmp(k, key)) { \
        dst = r->member; \
        cap = sizeof r->member; \
    }
        FIELD("NodeName", name);
        FIELD("NodeIP", ip);
        FIELD("Err", err);
        FIELD("Endpoint", endpoint);
        FIELD("PeerRelay", relay);
        FIELD("DERPRegionCode", code);
        FIELD("PeerAPIURL", url);
#undef FIELD
        if (dst)
            fmt(dst, cap, "%.*s", (int)n, s);
    } else if (t == JSON_NUM) {
        /* Go writes sub-microsecond latencies with an exponent; they print as 0s either way. */
        char value[64];
        fmt(value, sizeof value, "%.*ss", (int)n, s);
        if (!strcmp(k, "LatencySeconds") && flag_duration_parse(value, &r->latency_ns))
            r->latency_ns = 0;
        if (!strcmp(k, "DERPRegionID") && json_parse_u64(s, n, &r->region))
            r->region = 0;
        if (!strcmp(k, "PeerAPIPort") && json_parse_u64(s, n, &r->port))
            r->port = 0;
    } else if (!strcmp(k, "IsLocalIP"))
        r->local = t == JSON_TRUE;
    return 0;
}
int cli_ping(int argc, char **argv)
{
    int verbose = cli_flag_bool("verbose", 0), until_direct = cli_flag_bool("until-direct", 1),
        tsmp = cli_flag_bool("tsmp", 0), icmp = cli_flag_bool("icmp", 0),
        peerapi = cli_flag_bool("peerapi", 0);
    int64_t count = cli_flag_int("c", 10), size = cli_flag_int("size", 0),
            timeout = cli_flag_int("timeout", 5000000000);
    const struct cli_status *st = cli_get_status(CLI_STATUS_WITH_PEERS);
    if (!st)
        return lc_fix_connect_error(1);
    if (!cli_running(st))
        return 1;
    if (argc != 1 || !*argv[0])
        return cli_fail("usage: tailscale ping <hostname-or-IP>");
    char ip[NETADDR_TEXT_MAX];
    int self = 0;
    if (cli_target_ip(st, argv[0], ip, &self))
        return 1;
    if (self) {
        fd_printf_stdout("%s is local Tailscale IP\n", ip);
        return 0;
    }
    if (verbose && strcmp(ip, argv[0]) != 0) {
        cli_log_time();
        fd_printf(2, "lookup \"%s\" => \"%s\"\n", argv[0], ip);
    }
    const char *type;
    if (tsmp)
        type = "TSMP";
    else if (icmp)
        type = "ICMP";
    else if (peerapi)
        type = "peerapi";
    else
        type = "disco";
    int any_pong = 0;
    for (int64_t n = 1;; n++) {
        char path[256];
        fmt(path, sizeof path, "/localapi/v0/ping?ip=%s&size=%lld&type=%s", ip, (long long)size,
            type);
        struct lc_response response;
        enum lc_result sent = lc_ping_call(path, timeout, &response);
        if (sent == CLI_LC_DEADLINE) {
            fd_printf_stdout("ping \"%s\" timed out\n", ip);
            if (n == count)
                return any_pong ? 0 : cli_fail("no reply");
            continue;
        }
        if (sent != CLI_LC_OK)
            return 1;
        struct ping_reply r = {0};
        struct json_parser parser;
        char scratch[1024];
        json_init(&parser, scratch, sizeof scratch, reply_field, &r);
        if (json_feed(&parser, (const uint8_t *)response.body, response.len) < 0 ||
            json_feed(&parser, NULL, 0) != JSON_DONE)
            return cli_fail("invalid ping response");
        if (*r.err) {
            if (r.local) {
                fd_printf_stdout("%s\n", r.err);
                return 0;
            }
            return cli_fail("%s", r.err);
        }
        /* The latency rounded to whole milliseconds, as time.Duration.Round does. */
        uint64_t ms = r.latency_ns > 0 ? ((uint64_t)r.latency_ns + 500000) / 1000000 : 0;
        char latency[FMT_DURATION_MAX], via[128], extra[24] = "";
        fmt_duration(latency, sizeof latency, (int64_t)(ms * 1000000));
        if (*r.relay)
            fmt(via, sizeof via, "peer-relay(%s)", r.relay);
        else if (r.region)
            fmt(via, sizeof via, "DERP(%s)", r.code);
        else
            fmt_copy(via, sizeof via, *r.endpoint ? r.endpoint : type);
        if (peerapi) {
            fd_printf_stdout("hit peerapi of %s (%s) at %s in %s\n", r.ip, r.name, r.url, latency);
            return 0;
        }
        if (r.port)
            fmt(extra, sizeof extra, ", %llu", (unsigned long long)r.port);
        fd_printf_stdout("pong from %s (%s%s) via %s in %s\n", r.name, r.ip, extra, via, latency);
        any_pong = 1;
        if (tsmp || icmp || (*r.endpoint && until_direct))
            return 0;
        struct timespec delay = {1, 0};
        while (nanosleep(&delay, &delay) && errno == EINTR) {
        }
        if (n == count)
            return until_direct ? cli_fail("direct connection not established") : 0;
    }
}
