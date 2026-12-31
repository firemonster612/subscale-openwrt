/* Which routes the engine uses and the OS gets: routemanager's eligibility for each peer's
 * AllowedIPs, and the OS route set after Tailscale net/routemanager and ipnlocal's
 * routerConfigLocked, including the exit node's default routes and its LAN exclusions.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "engine/engine_routes.h"
#include "base/feature.h"
#include "base/netaddr.h"
#include "conn25/conn25.h"
#include "engine/engine_internal.h"
#include "engine/engine_lan.h"
#include "netlog/netlog.h"
#include "netmap/netmap.h"
#include "netmap/netmap_vip.h"
#include "netstack/netstack.h"
#include "os/router.h"
#include "prefs/ipn_prefs.h"
#include "tailcfg/tailcfg.h"
#include "wg/wg.h"
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

static int is_self_prefix(const struct netmap *nm, const struct nm_node *n,
                          const struct netprefix *p)
{
    struct netaddr ip = prefix_addr(p);
    if (prefix_is_single(p) && netaddr_is_tailscale(&ip))
        return 1;
    for (const struct nm_prefix *a = netmap_first(nm, n->addresses); a; a = netmap_next(nm, a))
        if (prefix_equal(&a->prefix, p))
            return 1;
    return 0;
}

int engine_exit_selected(const struct ipn_prefs *prefs)
{
    return prefs->exit_node_id[0] || prefs->exit_node_ip[0];
}

/* Whether n is the exit node prefs choose. */
static int is_exit(const struct netmap *nm, const struct nm_node *n, const struct ipn_prefs *prefs)
{
    return prefs->exit_node_id[0] && !strcmp(netmap_string(nm, n->stable_id), prefs->exit_node_id);
}

/* routemanager's eligible: a default route only from the chosen exit, other subnets
 * when accepted. */
static enum engine_route_use route_use(const struct netmap *nm, const struct nm_node *n,
                                       const struct netprefix *p, const struct ipn_prefs *prefs)
{
    if (is_self_prefix(nm, n, p))
        return ENGINE_ROUTE_SELF;
    if (!p->bits)
        return is_exit(nm, n, prefs) ? ENGINE_ROUTE_EXIT : ENGINE_ROUTE_NONE;
    return prefs->route_all ? ENGINE_ROUTE_SUBNET : ENGINE_ROUTE_NONE;
}

bool engine_routes_peer_eligible(const struct netmap *nm, const struct nm_node *n,
                                 const struct ipn_prefs *prefs)
{
    for (const struct nm_prefix *a = netmap_first(nm, n->allowed_ips); a; a = netmap_next(nm, a))
        if (route_use(nm, n, &a->prefix, prefs) != ENGINE_ROUTE_NONE)
            return true;
    return false;
}

size_t engine_routes_add(const struct netmap *nm, const struct nm_node *n, size_t slot,
                         const struct ipn_prefs *prefs, enum engine_route_use use)
{
    size_t dropped = 0;
    for (const struct nm_prefix *a = netmap_first(nm, n->allowed_ips); a; a = netmap_next(nm, a))
        if (route_use(nm, n, &a->prefix, prefs) == use)
            dropped += engine_route_table_add(&a->prefix, slot, n->id);
    return dropped;
}

/* The OS route set, built in place after the outbound table's own routes. */
struct os_routes {
    struct netprefix *p;
    size_t n, cap;
};
static struct {
    const struct netprefix *p;
    size_t n;
} netlog_routes;

static void append_os_route(void *ctx, const struct netprefix *p)
{
    struct os_routes *os = ctx;
    for (size_t i = 0; i < os->n; i++)
        if (prefix_equal(&os->p[i], p))
            return;
    if (os->n < os->cap)
        os->p[os->n++] = *p;
}

#ifndef UTS_OMIT_CONN25
static void add_transit_route(const struct node_public *peer, const struct netaddr *transit)
{
    const struct wg_peer *p = wg_lookup(&engine_wg, peer);
    if (p)
        engine_route_table_add_transit(transit, engine_wg_slot(p));
}

void engine_routes_transit_changed(void)
{
    engine_route_table_clear_transit();
    conn25_transit_routes(add_transit_route);
}
#endif

struct os_vip_routes {
    struct os_routes *routes;
    unsigned families;
};

static void add_vip_route(void *ctx, const char *name, const struct netaddr *ip)
{
    (void)name;
    struct os_vip_routes *v = ctx;
    if (!(v->families & (1u << (ip->family == AF_INET6))) || !netstack_vip_flags(ip))
        return;
    const struct netprefix prefix = prefix_host(ip);
    append_os_route(v->routes, &prefix);
}

static const struct netprefix cgnat_range = NETADDR_CGNAT_RANGE,
                              ula_range = NETADDR_TAILSCALE_ULA_RANGE;

static int is_ula_address(const struct netprefix *p)
{
    struct netaddr ip = prefix_addr(p);
    return p->family == AF_INET6 && p->bits == 128 && netaddr_is_tailscale(&ip);
}

static int is_cgnat_address(const struct netprefix *p)
{
    struct netaddr ip = prefix_addr(p);
    return p->family == AF_INET && p->bits == 32 && prefix_contains(&cgnat_range, &ip);
}

/* Whether the table's routes [start, end) hold more than limit distinct prefixes. */
static bool distinct_over(size_t start, size_t end, size_t limit)
{
    if (end - start <= limit)
        return false;
    size_t cap;
    const struct netprefix *route = engine_route_table_from(0, &cap);
    size_t distinct = 0;
    for (size_t i = start; i < end; i++) {
        size_t j = start;
        while (j < i && !prefix_equal(&route[j], &route[i]))
            j++;
        if (j == i && ++distinct > limit)
            return true;
    }
    return false;
}

/* routemanager's OS classes: peers' Tailscale IPv6 addresses always share one
 * OS /48 route, and their CGNAT IPv4 addresses share 100.64.0.0/10 once there
 * are more than cgnat_limit of them. Move both before the OS route set,
 * retaining them in outbound lookups. */
static struct os_routes os_routes_begin(size_t cgnat_limit)
{
    size_t ula = engine_route_table_group(0, is_ula_address);
    size_t cgnat = engine_route_table_group(ula, is_cgnat_address);
    bool coarse = distinct_over(ula, cgnat, cgnat_limit);
    size_t first = coarse ? cgnat : ula;
    struct os_routes os = {.n = engine_route_table_count() - first};
    os.p = engine_route_table_from(first, &os.cap);
    if (ula)
        append_os_route(&os, &ula_range);
    if (coarse)
        append_os_route(&os, &cgnat_range);
    return os;
}

/* shouldUseOneCGNATRoute off macOS and Android: only the node attribute
 * one-cgnat?v=true lowers routemanager's cgnatThreshold of 10,000 to one. */
static size_t cgnat_limit(const struct netmap *nm, const struct nm_node *self)
{
    return netmap_node_has_cap(nm, self, "one-cgnat?v=true") ? 1 : 10000;
}

/* routerConfigLocked's exit node additions: both default routes, which
 * blackhole internet traffic while the exit node is unresolved; guest networks
 * (loopback here) always bypass the tunnel, and the LAN too with
 * ExitNodeAllowLANAccess, else the LAN is routed into the tunnel as well. */
static void add_exit_routes(struct os_routes *os, struct engine_exit_config exit,
                            const struct engine_lan *lan, struct netprefix *local, size_t *nlocal)
{
    static const struct netprefix defaults[ENGINE_OS_ROUTES_EXIT] = {{.family = AF_INET},
                                                                     {.family = AF_INET6}};
    for (unsigned i = 0; i < ENGINE_OS_ROUTES_EXIT; i++)
        append_os_route(os, &defaults[i]);
    memcpy(local, lan->internal, lan->ninternal * sizeof *local);
    *nlocal = lan->ninternal;
    for (size_t i = 0; i < lan->nexternal; i++)
        if (exit.allow_lan)
            local[(*nlocal)++] = lan->external[i];
        else
            append_os_route(os, &lan->external[i]);
}

enum os_route_target {
    OS_ROUTE_INSTALL,
    OS_ROUTE_AUDIT
};

static void os_routes_configure(const struct netmap *nm, const struct nm_node *self,
                                struct engine_exit_config exit, const struct engine_lan *lan,
                                enum os_route_target target)
{
    struct netprefix addrs[ROUTER_MAX_ADDRS], local[2 * ENGINE_LAN_MAX];
    size_t naddrs = 0, nlocal = 0;
    for (const struct nm_prefix *a = netmap_first(nm, self->addresses);
         a && naddrs < ROUTER_MAX_ADDRS; a = netmap_next(nm, a))
        addrs[naddrs++] = a->prefix;
    struct os_routes os = os_routes_begin(cgnat_limit(nm, self));
    if (exit.selected)
        add_exit_routes(&os, exit, lan, local, &nlocal);
    /* Quad100 terminates locally and has no WireGuard route owner. */
    static const struct netprefix quad100[ENGINE_OS_ROUTES_QUAD100] = {
        {.family = AF_INET, .bits = 32, .ip = TAILCFG_SERVICE_IP4},
        {.family = AF_INET6, .bits = 128, .ip = TAILCFG_SERVICE_IP6}};
    for (unsigned i = 0; i < ENGINE_OS_ROUTES_QUAD100; i++)
        append_os_route(&os, &quad100[i]);
    if (UTS_HAS_CONN25)
        conn25_magic_routes(append_os_route, &os);
    if (UTS_HAS_SERVE) {
        struct os_vip_routes vip = {.routes = &os};
        for (size_t i = 0; i < naddrs; i++)
            vip.families |= 1u << (addrs[i].family == AF_INET6);
        netmap_vip_foreach(nm, add_vip_route, &vip);
    }
    struct router_config config = {.local_addrs = addrs,
                                   .local_addr_count = naddrs,
                                   .routes = os.p,
                                   .route_count = os.n,
                                   .local_routes = local,
                                   .local_route_count = nlocal};
    if (UTS_HAS_NETLOG) {
        netlog_routes.p = os.p;
        netlog_routes.n = os.n;
    }
    if (target == OS_ROUTE_INSTALL)
        (void)router_set(&config);
}

void engine_routes_apply(const struct netmap *nm, const struct nm_node *self,
                         struct engine_exit_config exit, const struct engine_lan *lan)
{
    os_routes_configure(nm, self, exit, lan, OS_ROUTE_INSTALL);
}

#ifndef UTS_OMIT_NETLOG
void engine_routes_prepare_audit(const struct netmap *nm, const struct nm_node *self,
                                 struct engine_exit_config exit, const struct engine_lan *lan)
{
    if (netlog_active())
        os_routes_configure(nm, self, exit, lan, OS_ROUTE_AUDIT);
}

int engine_routes_netlog_subnet(const struct netaddr *addr)
{
    const struct netmap *nm = engine.nm;
    const struct nm_node *self = netmap_self(nm);
    for (const struct nm_prefix *a = netmap_first(nm, self->addresses); a; a = netmap_next(nm, a))
        if (a->prefix.bits && prefix_contains(&a->prefix, addr))
            return 1;
    for (size_t i = 0; i < netlog_routes.n; i++)
        if (netlog_routes.p[i].bits && prefix_contains(&netlog_routes.p[i], addr))
            return 1;
    struct netprefix advertised;
    size_t cursor = 0;
    while (UTS_HAS_ADVERTISEROUTES && ipn_prefs_next_route(engine.prefs, &cursor, &advertised))
        if (advertised.bits && prefix_contains(&advertised, addr))
            return 1;
    return 0;
}
#endif
