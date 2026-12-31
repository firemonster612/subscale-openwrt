#define _GNU_SOURCE
/* tailscale wait, after cmd/tailscale/cli/wait.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/flag_quote.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_status.h"
#include "cli/cli_watch.h"
#include "ipn/ipn_notify.h"
#include "ipn/ipn_state.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include <stdint.h>
#include <string.h>
#include <time.h>

struct wait_address {
    const struct netaddr *ip;
    int found;
};
static int address_message(struct nlmsghdr *h, void *ctx)
{
    struct wait_address *w = ctx;
    struct netlink_address a;
    if (netlink_ifaddr(h, &a) && a.prefix.family == w->ip->family &&
        !memcmp(a.prefix.ip, w->ip->ip, netaddr_ip_len(a.prefix.family)))
        w->found = 1;
    return 0;
}
static int has_address(const struct netaddr *ip)
{
    struct wait_address w = {ip, 0};
    return !netlink_dump(RTM_GETADDR, sizeof(struct ifaddrmsg), address_message, &w) && w.found;
}
/* What wait learns from the bus and decides between waits. */
struct wait_watch {
    int64_t deadline;
    int running, rc;
};
static void state_line(void *ctx, const char *s, size_t n)
{
    int *running = &((struct wait_watch *)ctx)->running;
    struct cli_json_view v = cli_json_get((struct cli_json_view){s, n}, "State");
    int64_t state;
    if (v.json && !json_parse_i64(v.json, v.len, &state) && state == IPN_RUNNING)
        *running = 1;
}
/* StatusWithoutPeers under the wait's deadline; CLI_LC_FAILED records why. */
static enum lc_result status_without_peers(int64_t deadline, struct lc_response *r)
{
    const struct lc_request q = {
        .method = "GET", .path = cli_status_path(CLI_STATUS_WITHOUT_PEERS), .deadline = deadline};
    enum lc_result rc = lc_send(&q, r);
    return rc == CLI_LC_OK && lc_check_status(r, 200) ? CLI_LC_FAILED : rc;
}
static int ready_interface(int64_t deadline)
{
    struct lc_response r;
    if (status_without_peers(deadline, &r) != CLI_LC_OK)
        return -1;
    size_t cursor = 0;
    struct cli_json_view first = cli_json_item(cli_json_get(lc_json(&r), "TailscaleIPs"), &cursor);
    char text[64];
    struct netaddr ip;
    if (!first.json || json_value_string(first.json, first.len, text, sizeof text) ||
        netaddr_parse(&ip, text))
        return 0;
    struct cli_json_view tun = cli_json_get(lc_json(&r), "TUN");
    return (tun.json && IS_LIT(tun.json, tun.len, "false")) || has_address(&ip);
}
static int deadline_exceeded(void)
{
    return cli_fail("context deadline exceeded");
}
/* Sleeps for the retry interval, or until the deadline when that comes first. */
static void pause_until(int64_t deadline)
{
    int64_t ns = 50000000;
    if (deadline && deadline - lc_now() < ns)
        ns = deadline - lc_now();
    if (ns > 0)
        nanosleep(&(struct timespec){0, (long)ns}, NULL);
}
/* Once the backend runs, whether the interface is ready; else another 50 ms of the bus. */
static int64_t wait_next(void *ctx)
{
    struct wait_watch *w = ctx;
    int ready = w->running ? ready_interface(w->deadline) : 0;
    if (ready) {
        w->rc = ready < 0;
        return CLI_WATCH_STOP;
    }
    return lc_deadline(50000000); /* 50 ms */
}
static int wait_ready(int64_t deadline)
{
    struct lc_response r;
    while (!lc_expired(deadline) && status_without_peers(deadline, &r) != CLI_LC_OK)
        pause_until(deadline);
    if (lc_expired(deadline))
        return deadline_exceeded();
    struct wait_watch w = {.deadline = deadline};
    const struct cli_watch watch = {.mask = IPN_NOTIFY_INITIAL_STATE,
                                    .deadline = deadline,
                                    .line = state_line,
                                    .next = wait_next,
                                    .ctx = &w};
    enum lc_result rc = cli_watch(&watch);
    if (lc_expired(deadline))
        return deadline_exceeded();
    return rc == CLI_LC_FAILED ? 1 : w.rc;
}
int cli_wait(int argc, char **argv)
{
    int64_t timeout = cli_flag_int("timeout", 0);
    if (argc) {
        char quoted[512];
        flag_quote_args(quoted, sizeof quoted, argc, argv);
        return cli_fail("unexpected arguments: %s", quoted);
    }
    int rc = wait_ready(timeout > 0 ? lc_deadline(timeout) : 0);
    if (!rc)
        cli_clear_error();
    return rc;
}
