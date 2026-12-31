/* Taildrop peer names, addresses and send eligibility.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_file_status.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/gotime.h"
#include "base/netaddr.h"
#include "cli/cli.h"
#include "cli/cli_http.h"
#include "cli/cli_status.h"
#include "cli/cli_target.h"
#include "proto/json.h"
#include "taildrop/taildrop.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

static void target_last_seen(const char *seen)
{
    char duration[48];
    struct gotime t;
    struct timespec now;
    if (gotime_parse(&t, seen, strlen(seen)) || timespec_get(&now, TIME_UTC) != TIME_UTC)
        return;
    const int64_t minute = INT64_C(60000000000);
    int64_t seconds = now.tv_sec - (t.sec - GO_UNIX_OFFSET);
    if (seconds >= INT64_MAX / 1000000000)
        seconds = INT64_MAX / 1000000000 - 60;
    if (seconds <= INT64_MIN / 1000000000)
        seconds = INT64_MIN / 1000000000 + 60;
    int64_t age = seconds * 1000000000 + now.tv_nsec - t.nsec;
    int64_t rounded = age / minute * minute;
    int64_t remainder = age % minute;
    if (remainder >= minute / 2 && rounded <= INT64_MAX - minute)
        rounded += minute;
    if (remainder <= -minute / 2 && rounded >= INT64_MIN + minute)
        rounded -= minute;
    fmt_duration(duration, sizeof duration, rounded);
    fd_printf_stdout("; last seen %s ago", duration);
}

struct target_list {
    struct json_path path;
    char ip[80], name[256], seen[48];
    bool first_addr;
    enum json_tok online;
};

static void print_target(struct target_list *list)
{
    if (!list->ip[0])
        return;
    char *slash = strchr(list->ip, '/');
    if (slash)
        *slash = 0;
    fd_printf_stdout("%s\t%s", list->ip, list->name);
    if (list->online != JSON_TRUE) {
        fd_printf_stdout(list->online == JSON_NULL ? "\tunknown-status" : "\toffline");
        target_last_seen(list->seen);
    }
    fd_printf_stdout("\n");
}

static int target_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    struct target_list *list = ctx;
    struct json_path *path = &list->path;
    if (!path->depth && t != JSON_ARR && t != JSON_NULL)
        return -1;
    json_path_token(path, t, s, n);
    int depth = path->depth;
    if (t == JSON_OBJ && depth == 2) {
        list->ip[0] = list->name[0] = list->seen[0] = 0;
        list->first_addr = true;
        list->online = JSON_NULL;
    } else if (t == JSON_OBJ_END && depth == 1) {
        print_target(list);
    } else if (depth == 3 && !strcmp(path->key[2], "Node")) {
        if (!strcmp(path->key[3], "Online"))
            list->online = t;
        else if (t == JSON_STR && !truncated) {
            if (!strcmp(path->key[3], "ComputedName") && n < sizeof list->name)
                fmt(list->name, sizeof list->name, "%.*s", (int)n, s);
            else if (!strcmp(path->key[3], "LastSeen") && n < sizeof list->seen)
                fmt(list->seen, sizeof list->seen, "%.*s", (int)n, s);
        }
    } else if (depth == 4 && t != JSON_ARR && list->first_addr && !strcmp(path->key[2], "Node") &&
               !strcmp(path->key[3], "Addresses")) {
        if (t == JSON_STR && !truncated && n < sizeof list->ip)
            fmt(list->ip, sizeof list->ip, "%.*s", (int)n, s);
        list->first_addr = false;
    }
    return 0;
}

int cli_file_targets_list(void)
{
    struct target_list list = {0};
    struct json_parser parser;
    char scratch[sizeof list.name];
    json_init(&parser, scratch, sizeof scratch, target_token, &list);
    return lc_get_json("/localapi/v0/file-targets", &parser);
}

void cli_file_status_presence(struct cli_status *st, bool self)
{
    st->have_status = 1;
    st->have_self |= self;
}

static const char *target_error(int64_t status)
{
    switch (status) {
    case TAILDROP_TARGET_AVAILABLE:
    case TAILDROP_TARGET_OFFLINE:
        return NULL;
    case TAILDROP_TARGET_NO_NETMAP:
        return "cannot send files: no netmap available on this node";
    case TAILDROP_TARGET_IPN_NOT_RUNNING:
        return "cannot send files: local Tailscale is not connected to the tailnet";
    case TAILDROP_TARGET_MISSING_CAP:
        return "cannot send files: missing required Taildrop capability";
    case TAILDROP_TARGET_NO_PEER_INFO:
        return "cannot send files: invalid or unrecognized peer";
    case TAILDROP_TARGET_UNSUPPORTED_OS:
        return "cannot send files: target's OS does not support Taildrop";
    case TAILDROP_TARGET_NO_PEERAPI:
        return "cannot send files: target is not advertising a file sharing API";
    case TAILDROP_TARGET_OWNED_BY_OTHER_USER:
        return "cannot send files: peer is owned by a different user";
    default:
        return "cannot send files: unknown or indeterminate reason";
    }
}

static int identify_target(struct cli_file_target *t)
{
    const struct cli_status *st = cli_get_status(CLI_STATUS_WITH_PEERS);
    if (!st)
        return cli_fail("failed to get local status: %s", cli_error_text());
    if (!st->have_status)
        return cli_fail("no status available");
    if (!st->have_self)
        return cli_fail("local node is not configured or missing Self information");
    struct netaddr ip;
    const char *zone;
    if (netaddr_parse_zone(&ip, t->ip, &zone))
        return cli_fail("invalid IP address %s", t->ip);
    for (size_t i = 0; !zone && i < st->npeers; i++) {
        const struct cli_peer *p = &st->peers[i];
        for (unsigned j = 0; j < p->nips; j++) {
            if (cli_netaddr_compare(&ip, &p->ips[j]))
                continue;
            const char *error = target_error(p->taildrop_target);
            if (error)
                return cli_fail("%s", error);
            fmt_copy(t->id, sizeof t->id, p->id);
            t->offline = !p->online;
            return 0;
        }
    }
    struct netaddr unmapped = ip;
    netaddr_unmap(&unmapped);
    if ((!zone || unmapped.family == AF_INET) && netaddr_is_tailscale(&unmapped))
        return cli_fail("unknown target; not in your Tailnet");
    char canonical[NETADDR_TEXT_MAX];
    (void)netaddr_format(&ip, canonical, sizeof canonical);
    return cli_fail("unknown target; %s%s%s is not a Tailscale IP address", canonical,
                    zone ? "%" : "", zone ? zone : "");
}

int cli_file_target_resolve(struct cli_file_target *t, const char *arg)
{
    size_t len = strlen(arg);
    if (!len || arg[len - 1] != ':')
        return cli_fail("final argument to 'tailscale file cp' must end in colon");
    len--;
    bool brackets = len >= 2 && *arg == '[' && arg[len - 1] == ']';
    if (brackets) {
        arg++;
        len -= 2;
    }
    if (len >= sizeof t->name)
        return cli_fail("invalid target");
    char *target = t->name;
    memcpy(target, arg, len);
    target[len] = 0;
    struct netaddr ip;
    const char *zone;
    if (!netaddr_parse_zone(&ip, target, &zone)) {
        if (ip.family == AF_INET6 && !brackets) {
            char canonical[NETADDR_TEXT_MAX];
            (void)netaddr_format(&ip, canonical, sizeof canonical);
            return cli_fail("an IPv6 literal must be written as [%s%s%s]", canonical,
                            zone ? "%" : "", zone ? zone : "");
        }
        if (brackets && ip.family != AF_INET6)
            return cli_fail("unexpected brackets around target");
        if (zone && !cli_get_status(CLI_STATUS_WITH_PEERS))
            return 1; /* net.ParseIP needs the resolver path for scoped literals */
        fmt_copy(t->ip, sizeof t->ip, target);
    } else {
        if (brackets)
            return cli_fail("unexpected brackets around target");
        const struct cli_status *st = cli_get_status(CLI_STATUS_WITH_PEERS);
        if (!st)
            return 1;
        if (!*target || strpbrk(target, " \t\r\n/")) {
            char quoted[1024];
            flag_quote(quoted, sizeof quoted, target);
            return cli_fail("error looking up IP of %s: lookup %s: no such host", quoted, target);
        }
        int self = 0;
        if (cli_target_ip(st, target, t->ip, &self))
            return 1;
    }
    if (identify_target(t))
        return cli_fail("can't send to %s: %s", target, cli_error_text());
    return 0;
}
