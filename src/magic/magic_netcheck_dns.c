/* Lookups for netcheck probes to DERP nodes listed by HostName alone: nodeAddrPort's DNS
 * path, through the bounded resolver, at most RESOLVE_QUERIES of a round's at once.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/flag_quote.h"
#include "base/netaddr.h"
#include "base/resolve.h"
#include "magic/magic_internal.h"
#include "magic/magic_net_internal.h"
#include "magic/netcheck.h"
#include "netmap/netmap.h"
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/socket.h>

static struct {
    struct netcheck_probe *probes;
    size_t n;
    unsigned jobs;
    bool starting;
} lookups;

void magic_check_no_address(const struct netcheck_probe *p, int error, const struct netaddr *server,
                            magic_check_log *log)
{
    if (!log)
        return;
    const struct netmap *m = magic_netmap();
    const struct nm_derp_node *n = magic_check_node(m, p);
    if (!n)
        return;
    char name[256];
    flag_quote(name, sizeof name, netmap_string(m, n->name));
    if (error) {
        char host[256], detail[384];
        const char *hostname = netmap_string(m, n->hostname);
        flag_quote(host, sizeof host, hostname);
        resolve_format_error(detail, sizeof detail, hostname, error, server);
        log("netcheck: DNS lookup error for %s (node %s region %lld): %s", host, name,
            (long long)n->region_id, detail);
    }
    log("netcheck.runProbe: named node %s has no v%u address", name,
        p->to.family == AF_INET ? 4u : 6u);
}

static void resolved(void *ctx, int error, const struct resolve_result *result)
{
    struct netcheck_probe *p = ctx;
    int v6 = p->to.family == AF_INET6;
    lookups.jobs--;
    p->phase = MAGIC_PROBE_FIRED;
    /* The first address of the probe's family, as nodeAddrPort takes. */
    const struct netaddr *a = NULL;
    if (!error && result && (v6 ? result->n6 : result->n4))
        a = v6 ? &result->v6[0] : &result->v4[0];
    magic_check_resolved(p, a, error, result ? &result->error_server : NULL);
    magic_check_lookups(lookups.probes, lookups.n);
}

void magic_check_lookups(struct netcheck_probe *probes, size_t n)
{
    lookups.probes = probes;
    lookups.n = n;
    if (lookups.starting)
        return;
    lookups.starting = true;
    for (size_t i = 0; i < n && lookups.jobs < RESOLVE_QUERIES; i++) {
        struct netcheck_probe *p = &probes[i];
        const char *host = NULL;
        if (p->phase != MAGIC_PROBE_QUEUED)
            continue;
        p->phase = MAGIC_PROBE_RESOLVING;
        lookups.jobs++;
        if (magic_check_target(magic_netmap(), p, &host) != 1)
            resolved(p, ENOENT, NULL);
        else if (resolve_start(host, resolved, p))
            resolved(p, errno, NULL);
    }
    lookups.starting = false;
}

void magic_check_lookup_cancel(struct netcheck_probe *p)
{
    if (p->phase == MAGIC_PROBE_RESOLVING) {
        resolve_cancel(p);
        lookups.jobs--;
    }
    if (p->phase == MAGIC_PROBE_RESOLVING || p->phase == MAGIC_PROBE_QUEUED)
        p->phase = MAGIC_PROBE_FIRED;
}
