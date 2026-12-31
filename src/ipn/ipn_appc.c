/* Run one app connector for the current profile, on the event loop.
 * Follows Tailscale appc/appconnector.go and ipn/ipnlocal/local.go.
 * Copyright Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "ipn/ipn_appc.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "ipn/ipn.h"
#include "ipn/ipn_appc_internal.h"
#include "ipn/ipn_internal.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "tailcfg/appc_limits.h"
#include <stdint.h>
#include <string.h>

static struct {
    struct appc_routes routes[2];
    char profile[IPN_PROFILE_KEY_MAX];
    unsigned current;
    int active, storing, observing;
} ipn_appc;

static uint64_t period_start, period_writes;

static void count_route_update(const struct appc_routes *routes)
{
    if (!UTS_HAS_CLIENTMETRICS)
        return;
    enum {
        ROUTE_UPDATE_PERIOD_MS = 60 * 1000
    };
    uint64_t now = loop_now(), elapsed = now - period_start;
    if (elapsed > ROUTE_UPDATE_PERIOD_MS) {
        if (period_writes)
            metrics_appc_sample(period_writes, routes->config.nroutes + routes->nlearned);
        period_writes = 0;
        period_start = now - elapsed % ROUTE_UPDATE_PERIOD_MS;
    }
    period_writes++;
}

static void reconfigure(struct loop_timer *timer)
{
    (void)timer;
    ipn_reconfig();
}
static struct loop_timer ipn_appc_timer = {.cb = reconfigure};

static struct appc_routes *current_routes(void)
{
    return &ipn_appc.routes[ipn_appc.current];
}

static struct appc_routes *pending_routes(void)
{
    return &ipn_appc.routes[ipn_appc.current ^ 1];
}

static void clear_routes(struct appc_routes *routes)
{
    routes->config.ndomains = routes->config.nwildcards = routes->config.nroutes = 0;
    routes->config.names_used = 0;
    routes->nlearned = 0;
}

void ipn_appc_reset(void)
{
    loop_timer_stop(&ipn_appc_timer);
    if (UTS_HAS_CLIENTMETRICS) {
        period_start = loop_now();
        period_writes = 0;
    }
    clear_routes(current_routes());
    ipn_appc.profile[0] = 0;
    ipn_appc.active = ipn_appc.storing = ipn_appc.observing = 0;
}

int ipn_appc_offering(void)
{
    return ipn_appc.active;
}

struct appc_routes *ipn_appc_active_routes(void)
{
    return ipn_appc.active ? current_routes() : NULL;
}

static int same_control(const struct appc_config *a, const struct appc_config *b)
{
    return a->nroutes == b->nroutes &&
        !memcmp(a->routes, b->routes, a->nroutes * sizeof *a->routes);
}

static void remove_old_control(const struct appc_config *a, const struct appc_config *b)
{
    for (size_t i = 0; i < a->nroutes; i++) {
        size_t j = 0;
        while (j < b->nroutes && !prefix_equal(&a->routes[i], &b->routes[j]))
            j++;
        if (j == b->nroutes)
            ipn_appc_prefs_unadvertise(&a->routes[i]);
    }
}

static int control_covers(const struct appc_config *cfg, const struct netprefix *host)
{
    struct netaddr ip = prefix_addr(host);
    for (size_t i = 0; i < cfg->nroutes; i++)
        if (!prefix_equal(&cfg->routes[i], host) && prefix_contains(&cfg->routes[i], &ip))
            return 1;
    return 0;
}

static int update_control(const struct appc_routes *old, const struct appc_config *next)
{
    if (ipn_appc_prefs_advertise_policy(next->routes, next->nroutes))
        return -1;
    if (ipn_appc.storing)
        remove_old_control(&old->config, next);
    for (size_t i = 0; i < old->nlearned; i++)
        if (control_covers(next, &old->learned[i].host))
            ipn_appc_prefs_unadvertise(&old->learned[i].host);
    return 0;
}

static int keep_domain(struct appc_config *next, const char *name)
{
    int i = ipn_appc_domain_find(next, name);
    if (i < 0 && ipn_appc_wildcard_matches(next, name))
        return ipn_appc_domain_add(next, name);
    return i;
}

static void update_domains(const struct appc_routes *old, struct appc_routes *next)
{
    const struct appc_config *cfg = &old->config;
    static int domain[APPC_DOMAINS_MAX];
    for (size_t i = 0; i < cfg->ndomains; i++)
        domain[i] = keep_domain(&next->config, ipn_appc_name(cfg, cfg->domains[i]));
    next->nlearned = 0;
    for (size_t i = 0; i < old->nlearned; i++) {
        struct appc_address a = old->learned[i];
        int index = domain[a.domain];
        if (index >= 0) {
            a.domain = (uint16_t)index;
            next->learned[next->nlearned++] = a;
        } else if (ipn_appc.storing)
            ipn_appc_prefs_unadvertise(&a.host);
    }
}

void ipn_appc_reconfig(const struct netmap *map)
{
    if (!ipn_current_prefs()->app_connector.advertise) {
        ipn_appc_reset();
        return;
    }
    if (!map || !netmap_self(map) || ipn_engine_blocked())
        return;
    int storing = netmap_node_has_cap(map, netmap_self(map), "store-appc-routes");
    struct appc_routes *routes = current_routes();
    if (!ipn_appc.active || storing != ipn_appc.storing ||
        strcmp(ipn_appc.profile, ipn_b.profile_key) != 0) {
        ipn_appc_reset();
        if (ipn_appc_restore(routes, ipn_b.profile_key))
            return;
        ipn_appc.active = 1;
        ipn_appc.storing = storing;
        fmt_copy(ipn_appc.profile, sizeof ipn_appc.profile, ipn_b.profile_key);
    }
    struct appc_routes *next = pending_routes();
    if (ipn_appc_config_parse(&next->config, map))
        return;
    ipn_appc_prefs_begin();
    int control_changed = !same_control(&routes->config, &next->config);
    if (control_changed && update_control(routes, &next->config))
        return;
    update_domains(routes, next);
    for (size_t i = 0; i < next->nlearned; i++)
        if (ipn_appc_prefs_advertise(&next->learned[i].host))
            return;
    int publish = control_changed || routes->nlearned != next->nlearned;
    if (publish)
        count_route_update(next);
    if (ipn_appc_prefs_commit(publish && ipn_appc.storing ? next : NULL) >= 0)
        ipn_appc.current ^= 1;
}

void ipn_appc_clear_routes(void)
{
    if (!ipn_appc.active)
        return;
    struct appc_routes *next = pending_routes();
    clear_routes(next);
    count_route_update(next);
    if (!ipn_appc.storing || !ipn_appc_store(next, ipn_appc.profile, NULL))
        ipn_appc.current ^= 1;
}

static void begin_learning(const struct appc_routes *routes)
{
    struct appc_routes *before = pending_routes();
    before->nlearned = routes->nlearned;
    memcpy(before->learned, routes->learned, routes->nlearned * sizeof *routes->learned);
    ipn_appc_prefs_begin();
    ipn_appc.observing = 1;
}

static int add_address(struct appc_routes *routes, uint16_t domain, const struct netprefix *host,
                       int advertise)
{
    size_t i = 0;
    for (; i < routes->nlearned; i++) {
        const struct appc_address *a = &routes->learned[i];
        if (a->domain == domain && prefix_equal(&a->host, host))
            return 0;
        if (a->host.family > host->family ||
            (a->host.family == host->family && memcmp(a->host.ip, host->ip, sizeof host->ip) > 0))
            break;
    }
    if (routes->nlearned == APPC_LEARNED_MAX) {
        static int logged;
        if (!logged) {
            log_printf("appc: learned address limit reached (%d)", APPC_LEARNED_MAX);
            logged = 1;
        }
        return -1;
    }
    if (advertise) {
        if (!ipn_appc.observing)
            begin_learning(routes);
        if (ipn_appc_prefs_advertise(host))
            return -1;
    }
    memmove(routes->learned + i + 1, routes->learned + i,
            (routes->nlearned - i) * sizeof *routes->learned);
    routes->learned[i] = (struct appc_address){.host = *host, .domain = domain};
    routes->nlearned++;
    return 1;
}

int ipn_appc_address_add(struct appc_routes *routes, uint16_t domain, const struct netprefix *host)
{
    return add_address(routes, domain, host, 0);
}

void ipn_appc_learn_address(struct appc_routes *routes, uint16_t domain,
                            const struct netprefix *host, int covered)
{
    (void)add_address(routes, domain, host, !covered);
}

void ipn_appc_learned_changed(void)
{
    if (!ipn_appc.observing)
        return;
    ipn_appc.observing = 0;
    struct appc_routes *routes = current_routes();
    count_route_update(routes);
    int changed = ipn_appc_prefs_commit(ipn_appc.storing ? routes : NULL);
    if (changed > 0)
        loop_timer_set(&ipn_appc_timer, 0);
    else if (changed < 0) {
        const struct appc_routes *before = pending_routes();
        routes->nlearned = before->nlearned;
        memcpy(routes->learned, before->learned, before->nlearned * sizeof *routes->learned);
    }
}
