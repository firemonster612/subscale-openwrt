/* Report DNS queries whose deadline elapsed before any upstream finished.
 * After Tailscale net/dns/resolver/forwarder.go. Copyright (c) Tailscale Inc &
 * contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _DEFAULT_SOURCE
#include "base/feature.h"
#include "base/fmt.h"
#include "dns/dns.h"
#include "dns/dns_fwd.h"
#include "dns/dns_fwd_internal.h"
#include "dns/dns_os.h"
#include "dns/dns_os_internal.h"
#include "health/health.h"
#include "health/health_ids.h"
#include <stddef.h>
#include <sys/mman.h>

void dns_fwd_health_clear(void)
{
    health_clear(HEALTH_DNS_FORWARD);
}

static void format_servers(const struct forward_query *q, char *out, size_t cap)
{
    const struct dns_config *c = q->health_config;
    const struct dns_resolver *r = dns_at(c, q->health_resolvers);
    size_t used = 0;
    *out = 0;
    for (unsigned i = 0; i < DNS_FWD_UPSTREAMS && r && used < cap; i++) {
        used += fmt(out + used, cap - used, "%s%s", i ? "," : "", dns_str(c, r->addr));
        r = dns_at(c, r->next);
    }
}

void dns_fwd_health_snapshot(struct forward_query *q)
{
    if (!UTS_HAS_HEALTH || !q->health_config)
        return;
    size_t cap = HEALTH_DNS_SERVERS_MAX + 1;
    char *servers = mmap(NULL, cap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (servers != MAP_FAILED) {
        format_servers(q, servers, cap);
        q->health_servers = servers;
    }
    q->health_config = NULL;
}

void dns_fwd_health_start(struct forward_query *q, const struct dns_config *c,
                          const struct dns_forward *route)
{
    if (!UTS_HAS_HEALTH)
        return;
    if (route->route && route->resolvers.off)
        dns_fwd_health_clear();
    if (c->accept_dns == DNS_ACCEPT_OFF || !route->resolvers.off)
        return;
    q->health_config = c;
    q->health_resolvers = route->resolvers;
    if (c != dns_os_config() && c != dns_os_policy())
        dns_fwd_health_snapshot(q);
}

void dns_fwd_health_release(struct forward_query *q)
{
    if (!UTS_HAS_HEALTH)
        return;
    if (q->health_servers)
        munmap(q->health_servers, HEALTH_DNS_SERVERS_MAX + 1);
    q->health_servers = NULL;
    q->health_config = NULL;
}

void dns_fwd_health_timeout(const struct forward_query *q)
{
    if (!UTS_HAS_HEALTH || !q->count || (!q->health_config && !q->health_servers))
        return;
    for (unsigned i = 0; i < q->count; i++) {
        const struct upstream *s = &q->servers[i];
        if (s->state == DNS_FWD_DOH_DONE || (s->tcp_done && s->state == DNS_FWD_UDP_DONE))
            return;
    }
    char servers[HEALTH_DNS_SERVERS_MAX + 1];
    const char *text = q->health_servers;
    if (q->health_config) {
        format_servers(q, servers, sizeof servers);
        text = servers;
    }
    if (*text)
        health_set(HEALTH_DNS_FORWARD, text);
}
