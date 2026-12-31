/* Resolve peer arguments and report why the backend cannot reach them. */
/* Ported from Tailscale cmd/tailscale/cli/ping.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "cli/cli_target.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/resolve.h"
#include "cli/cli.h"
#include "cli/cli_status.h"
#include "ipn/ipn_state.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>

size_t cli_dns_base_len(const char *name, const char *suffix)
{
    size_t n = strlen(name), sn = strlen(suffix);
    if (n && name[n - 1] == '.')
        n--;
    if (sn && suffix[sn - 1] == '.')
        sn--;
    if (sn && *suffix == '.') {
        suffix++;
        sn--;
    }
    if (sn && n > sn && name[n - sn - 1] == '.' && !memcmp(name + n - sn, suffix, sn))
        n -= sn + 1;
    return n;
}

void cli_display_name(char *out, size_t cap, const struct cli_status *st, const struct cli_peer *p)
{
    size_t n = cli_dns_base_len(p->dns_name, st->magic_dns_suffix);
    if (n)
        fmt(out, cap, "%.*s", (int)n, p->dns_name);
    else
        fmt(out, cap, "(\"%s\")", p->host_name);
}

bool cli_running(const struct cli_status *st)
{
    if (cli_backend_usable(st->state))
        return true;
    if (st->state == IPN_STOPPED)
        fd_printf_stdout("Tailscale is stopped.\n");
    else if (st->state == IPN_NEEDS_LOGIN)
        fd_printf_stdout(*st->auth_url ? "Logged out.\nLog in at: %s\n" : "Logged out.\n",
                         st->auth_url);
    else if (st->state == IPN_NEEDS_MACHINE_AUTH)
        fd_printf_stdout("Machine is not yet approved by tailnet admin.\n");
    else
        fd_printf_stdout("unexpected state: %s\n", st->backend_state);
    return false;
}
struct target_lookup {
    struct netaddr ip;
    int done, error;
};
static void lookup_done(void *ctx, int error, const struct resolve_result *r)
{
    struct target_lookup *lookup = ctx;
    lookup->done = 1;
    lookup->error = error;
    if (!error && (r->n4 || r->n6))
        lookup->ip = r->n4 ? r->v4[0] : r->v6[0];
    else if (!error)
        lookup->error = ENOENT;
    loop_stop();
}

static void lookup_timeout(struct loop_timer *timer)
{
    (void)timer;
    loop_stop();
}

int cli_resolve_host_until(const char *host, struct netaddr *address, uint64_t deadline)
{
    struct target_lookup lookup = {0};
    if (loop_init() || resolve_start(host, lookup_done, &lookup))
        return errno;
    if (UTS_HAS_IDENTITYFEDERATION && deadline && !lookup.done) {
        struct loop_timer timer = {.cb = lookup_timeout};
        uint64_t now = loop_now();
        loop_timer_set(&timer, deadline > now ? deadline - now : 0);
        int failed = loop_run(), error = errno;
        loop_timer_stop(&timer);
        resolve_cancel(&lookup);
        if (!lookup.done)
            return failed ? error : ETIMEDOUT;
    } else if (!lookup.done && loop_run())
        return errno;
    *address = lookup.ip;
    return lookup.error;
}

int cli_resolve_host(const char *host, struct netaddr *address)
{
    return cli_resolve_host_until(host, address, 0);
}
static const char *lookup_error_text(int error)
{
    if (error == ENOENT || error == EINVAL)
        return "no such host";
    if (error == ETIMEDOUT)
        return "i/o timeout";
    return "server misbehaving";
}

/* Peer names use the same display name as status, including the DNS suffix. */
int cli_target_ip(const struct cli_status *st, const char *target, char ip[NETADDR_TEXT_MAX],
                  int *self)
{
    struct netaddr a;
    if (!netaddr_parse(&a, target)) {
        /* Only Go's own spelling of a self IP is answered here; the daemon answers others. */
        for (unsigned i = 0; i < st->self.nips; i++) {
            (void)netaddr_format(&st->self.ips[i], ip, NETADDR_TEXT_MAX);
            if (!strcmp(ip, target))
                *self = 1;
        }
        fmt_copy(ip, NETADDR_TEXT_MAX, target);
        return 0;
    }
    for (size_t i = 0; i <= st->npeers; i++) {
        const struct cli_peer *p = i == st->npeers ? &st->self : &st->peers[i];
        char name[512];
        cli_display_name(name, sizeof name, st, p);
        if (strcasecmp(name, target) != 0 && strcmp(p->dns_name, target) != 0)
            continue;
        if (!p->nips)
            return cli_fail("node found but lacks an IP");
        *self = i == st->npeers;
        return netaddr_format(&p->ips[0], ip, NETADDR_TEXT_MAX);
    }
    int error = cli_resolve_host(target, &a);
    if (error)
        return cli_fail("error looking up IP of \"%s\": lookup %s: %s", target, target,
                        lookup_error_text(error));
    return netaddr_format(&a, ip, NETADDR_TEXT_MAX);
}

int cli_netaddr_compare(const struct netaddr *a, const struct netaddr *b)
{
    if (a->family != b->family)
        return a->family == AF_INET ? -1 : 1;
    int c = memcmp(a->ip, b->ip, netaddr_ip_len(a->family));
    if (c)
        return c;
    if (a->port < b->port)
        return -1;
    return a->port > b->port;
}
