/* Exit nodes and advertised routes in the CLI: up's --exit-node and --advertise-*
 * flags and forwarding warnings. After cmd/tailscale/cli/up.go and
 * exitnode.go, ipn/prefs.go's exitNodeIPOfArg and net/netutil's CalcAdvertiseRoutes.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "cli/cli_exit.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "cli/cli.h"
#include "cli/cli_http.h"
#include "cli/cli_status.h"
#include "cli/cli_target.h"
#include "ipn/ipn_state.h"
#include "prefs/ipn_prefs.h"
#include "prefs/ipn_prefs_routes.h"
#include "proto/json.h"
#include <stdint.h>
#include <string.h>
#include <strings.h>

static int route_parse_error(enum ipn_route_error error, const char *text,
                             const struct netprefix *p)
{
    if (error == IPN_ROUTE_INVALID)
        return cli_fail("\"%s\" is not a valid IP address or CIDR prefix", text);
    if (error == IPN_ROUTE_FULL)
        return cli_fail("too many routes to advertise, the limit is %d", IPN_MAX_ROUTES);
    char have[NETADDR_PREFIX_TEXT_MAX], want[NETADDR_PREFIX_TEXT_MAX];
    (void)prefix_format(p, have, sizeof have);
    struct netprefix masked = prefix_masked(p);
    (void)prefix_format(&masked, want, sizeof want);
    return cli_fail("%s has non-address bits set; expected %s", have, want);
}

static int advertise_routes(struct ipn_prefs *p, const char *list, int advertise_exit)
{
    static struct netprefix routes[IPN_MAX_ROUTES];
    struct ipn_route_list edit = {.items = routes};
    for (const char *s = list; *list;) {
        const char *end = strchr(s, ',');
        size_t len = end ? (size_t)(end - s) : strlen(s);
        char text[64];
        struct netprefix r;
        fmt(text, sizeof text, "%.*s", (int)len, s);
        const enum ipn_route_error error = ipn_prefs_routes_parse(&edit, &r, text);
        if (error)
            return route_parse_error(error, text, &r);
        if (!end)
            break;
        s = end + 1;
    }
    const enum ipn_route_error error = ipn_prefs_routes_write(&edit, p, advertise_exit);
    if (error == IPN_ROUTE_MISSING_V6)
        return cli_fail("0.0.0.0/0 advertised without its IPv6 counterpart, please also "
                        "advertise ::/0");
    if (error == IPN_ROUTE_MISSING_V4)
        return cli_fail("::/0 advertised without its IPv4 counterpart, please also "
                        "advertise 0.0.0.0/0");
    if (error)
        return cli_fail("too many routes to advertise, the limit is %d", IPN_MAX_ROUTES);
    return 0;
}

static int has_ip(const struct netaddr *ips, size_t n, const struct netaddr *ip)
{
    for (size_t i = 0; i < n; i++)
        if (netaddr_equal(&ips[i], ip))
            return 1;
    return 0;
}

static int local_ip_error(const char *arg)
{
    return cli_fail("cannot use %s as an exit node as it is a local IP address to this machine; "
                    "did you mean --advertise-exit-node?",
                    arg);
}

/* exitNodeIPOfArg for an IP: never one of ours, and once running, a peer's
 * that offers an exit node. arg is ip's text. */
static int exit_node_by_ip(const struct cli_status *st, const struct netaddr *ip, const char *arg)
{
    if (has_ip(st->ips, st->nips, ip))
        return local_ip_error(arg);
    if (st->state != IPN_RUNNING)
        return 0;
    for (size_t i = 0; i < st->npeers; i++) {
        const struct cli_peer *ps = &st->peers[i];
        if (!has_ip(ps->ips, ps->nips, ip))
            continue;
        return ps->exit_node_option ? 0 : cli_fail("node %s is not advertising an exit node", arg);
    }
    return cli_fail("no node found in netmap with IP %s", arg);
}

/* exitNodeIPOfArg for a name: a peer's base name, FQDN, or FQDN without its dot. */
static int exit_node_by_name(const struct cli_status *st, const char *arg, struct netaddr *ip)
{
    if (!st->npeers)
        return cli_fail("cannot resolve exit node by hostname while Tailscale is starting up; "
                        "please use its Tailscale IP address instead");
    int matches = 0;
    for (size_t i = 0; i < st->npeers; i++) {
        const struct cli_peer *ps = &st->peers[i];
        char base[256];
        size_t n = strlen(ps->dns_name);
        cli_display_name(base, sizeof base, st, ps);
        int fqdn_sans_dot = n && ps->dns_name[n - 1] == '.' && strlen(arg) == n - 1 &&
            !strncasecmp(arg, ps->dns_name, n - 1);
        if (strcasecmp(arg, base) != 0 && strcasecmp(arg, ps->dns_name) != 0 && !fqdn_sans_dot)
            continue;
        matches++;
        if (!ps->nips)
            return cli_fail("node \"%s\" has no Tailscale IP?", arg);
        if (!ps->exit_node_option)
            return cli_fail("node \"%s\" is not advertising an exit node", arg);
        *ip = ps->ips[0];
    }
    if (!matches)
        return cli_fail("invalid value \"%s\" for --exit-node; must be IP or peer hostname", arg);
    if (matches > 1)
        return cli_fail("ambiguous exit node name \"%s\"", arg);
    return has_ip(st->ips, st->nips, ip) ? local_ip_error(arg) : 0;
}

/* A forwarding check's {"Warning"} text. */
struct warning_field {
    struct json_path path;
    char text[1024];
};
static int warning_cb(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    struct warning_field *f = ctx;
    const char *k = f->path.key[1];
    (void)truncated;
    json_path_token(&f->path, t, s, n);
    if (t == JSON_STR && f->path.depth == 1 && !strcmp(k, "Warning"))
        fmt(f->text, sizeof f->text, "%.*s", (int)n, s);
    return 0;
}

/* Prints the warning a forwarding check endpoint reports, if any. */
static void forwarding_warning(const char *path)
{
    struct lc_response r;
    if (lc_get(path, &r)) {
        cli_warn_failure();
        return;
    }
    struct warning_field f = {0};
    struct json_parser jp;
    char scratch[1024];
    json_init(&jp, scratch, sizeof scratch, warning_cb, &f);
    if (json_feed(&jp, (const uint8_t *)r.body, r.len) < 0 || json_feed(&jp, NULL, 0) != JSON_DONE)
        f.text[0] = 0;
    if (f.text[0])
        fd_printf_stdout("Warning: %s\n", f.text);
}

/* Each reason to check counts only in a build with its feature. Without advertised routes
 * (ts_omit_advertiseroutes) the reference's client also skips the IP forwarding request,
 * but still asks for UDP GRO, which the daemon then lacks. */
void cli_warn_on_advertise_routes(const struct ipn_prefs *p)
{
    int routes = UTS_HAS_ADVERTISEROUTES, connector = UTS_HAS_APPCONNECTORS;
    if (!(routes && ipn_prefs_count(p, IPF_ADVERTISE_ROUTES)) &&
        !(connector && p->app_connector.advertise))
        return;
    if (routes)
        forwarding_warning("/localapi/v0/check-ip-forwarding");
    forwarding_warning("/localapi/v0/check-udp-gro-forwarding");
}

int cli_route_prefs(struct ipn_prefs *p, const struct cli_route_flags *f,
                    const struct cli_status *st)
{
    if (advertise_routes(p, f->advertise_routes, f->advertise_exit))
        return 1;
    if (!strncmp(f->exit_node, LIT("auto:")) && f->exit_node[5])
        fmt_copy(p->auto_exit_node, sizeof p->auto_exit_node, f->exit_node + 5);
    else if (*f->exit_node) {
        struct netaddr a;
        char ip[NETADDR_TEXT_MAX];
        if (!netaddr_parse(&a, f->exit_node)) {
            (void)netaddr_format(&a, ip, sizeof ip);
            if (exit_node_by_ip(st, &a, ip))
                return 1;
        } else if (exit_node_by_name(st, f->exit_node, &a))
            return 1;
        (void)netaddr_format(&a, p->exit_node_ip, sizeof p->exit_node_ip);
    }
    return 0;
}

void cli_warn_snat(const struct ipn_prefs *p)
{
    if (p->no_snat && ipn_prefs_advertises_exit(p))
        fd_printf_stdout("Warning: --snat-subnet-routes=false is set with --advertise-exit-node; "
                         "internet traffic through this exit node may not work as expected\n");
}
