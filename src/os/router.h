/* Reconcile one Linux TUN's addresses, policy rules and table-52 routes. A call that can fail
 * logs the failure and returns 0 or a positive errno. */
#ifndef SUBSCALE_ROUTER_H
#define SUBSCALE_ROUTER_H
#include "base/feature.h"
#include "base/netaddr.h"
#include "conn25/conn25.h"
#include "netmap/netmap_peers.h"
#include "netmap/netmap_vip.h"
#include "os/netfilter.h"
#include "tailcfg/tailcfg.h"
#include <stddef.h>
#include <stdint.h>
#define ROUTER_MAX_ADDRS TAILCFG_MAX_LOCAL_ADDRS
/* Budget two addresses and eight subnet routes per peer, plus 96 for OS routes.
 * Small peer builds still need space for all the local VIPs. */
#define ROUTER_MAX_ROUTES \
    (96 + UTS_HAS_CONN25 * CONN25_MAGIC_ROUTES_MAX + \
     (10 * NETMAP_MAX_PEERS < UTS_HAS_SERVE * NETMAP_VIP_MAX ? NETMAP_VIP_MAX \
                                                             : 10 * NETMAP_MAX_PEERS))
#define ROUTER_MAX_LOCAL_ROUTES 128
/* Tailscale's policy routing table; netmon ignores changes to it, which are our own. */
enum {
    ROUTER_TABLE = 52
};
/* Route host bits are masked; local address host bits are preserved. */
struct router_config {
    const struct netprefix *local_addrs, *routes, *local_routes;
    size_t local_addr_count, route_count, local_route_count;
    /* SubnetRoutes is ignored by the reference Linux router, so only its flags are here. */
    struct netfilter_prefs firewall;
};
#ifndef UTS_OMIT_OSROUTER
/* Singleton, one netlink socket. NULL selects TUN_DEFAULT_NAME. Brings the interface
 * up and installs policy rules. */
int router_init(const char *name);
/* Copies the desired prefixes; caller storage can be reused on return. NULL
 * removes the configured prefixes. Adds precede deletes unless the route cleanup
 * queue fills. Successful changes survive partial failure and subsequent calls
 * retry the remaining diff. */
int router_set(const struct router_config *config);
/* The most recent router_set result, or zero before the first call. */
int router_reconcile_error(void);
/* A destination in the last successful TUN configuration, after local bypasses.
 * Failed set operations and Close make every destination caller-owned. */
int router_uses_tun(const struct netaddr *address);
/* Firewall prefs that replace the firewall of subsequent non-NULL router configurations.
 * NULL removes the override, for direct router callers. */
void router_netfilter_prefs(const struct netfilter_prefs *prefs);
/* Like reference Close: down the link, remove policy rules and throw routes.
 * Addresses and link-bound routes retain Linux's interface-down behavior until
 * the caller closes the TUN. Safe to call again. */
int router_close(void);
/* router.CleanUp, before the daemon starts or for tailscaled --cleanup: remove the firewall
 * chains and the Tailscale addresses on tun that an earlier daemon left. Logs failures. */
void router_cleanup(const char *tun);
#else
#include "base/log.h"
#include <errno.h>
/* Without the OS router (ts_omit_osrouter) src/os/router* is not built and a TUN cannot be
 * configured, as router.New reports; only userspace networking runs. */
static inline int router_init(const char *name)
{
    (void)name;
    log_printf("router: tailscaled was built without OSRouter support");
    return ENOTSUP;
}
static inline int router_set(const struct router_config *config)
{
    (void)config;
    return 0;
}
static inline int router_reconcile_error(void)
{
    return 0;
}
static inline int router_uses_tun(const struct netaddr *address)
{
    (void)address;
    return 0;
}
static inline void router_netfilter_prefs(const struct netfilter_prefs *prefs)
{
    (void)prefs;
}
static inline int router_close(void)
{
    return 0;
}
static inline void router_cleanup(const char *tun)
{
    (void)tun;
}
#endif
#endif
