/* Linux routing through bounded rtnetlink messages and retained prefix sets.
 * Reconciler and policy rules ported from Tailscale wgengine/router/osrouter.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "os/router.h"
#include "base/bitset.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "base/pages.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "os/netfilter.h"
#include "os/os_change_internal.h"
#include "os/router_internal.h"
#include "os/router_rules_internal.h"
#include "os/tun.h"
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

/* State. */

/* One set's installed prefixes, and the queue of prefixes it no longer wants, oldest first, whose
 * delete waits until the adds succeed or failed and is retried. Successful adds stay installed
 * when a later add fails, so no failed operation is silently committed to our state. */
struct prefix_set {
    struct netprefix *installed, *cleanup;
    size_t n, queued, cap;
};
/* Each set's storage, which its struct prefix_set points into. */
static struct {
    struct netprefix installed[ROUTER_MAX_ADDRS], cleanup[ROUTER_MAX_ADDRS];
} addresses;
/* Keep the installed routes of a small tailnet on one page as the conn25 reserve grows. */
static _Alignas(UTS_HAS_CONN25 ? PAGES_MIN_SIZE : 0) struct {
    struct netprefix installed[ROUTER_MAX_ROUTES], cleanup[ROUTER_MAX_ROUTES];
} routes;
static struct {
    struct netprefix installed[ROUTER_MAX_LOCAL_ROUTES], cleanup[ROUTER_MAX_LOCAL_ROUTES];
} throws;

/* The router singleton: its netlink socket, its interface and what it installed there. */
static struct {
    struct router_link link;
    int reconcile_error;
    bool v6global, scanned, dial_routes_ready, have_firewall_prefs;
    char ifname[IFNAMSIZ];
    struct netfilter_prefs firewall_prefs;
    struct prefix_set sets[ROUTER_SETS];
} router = {
    .link.nl = -1,
    .sets = {[ROUTER_ADDRS] = {addresses.installed, addresses.cleanup, 0, 0, ROUTER_MAX_ADDRS},
             [ROUTER_ROUTES] = {routes.installed, routes.cleanup, 0, 0, ROUTER_MAX_ROUTES},
             [ROUTER_THROWS] = {throws.installed, throws.cleanup, 0, 0, ROUTER_MAX_LOCAL_ROUTES}}};

/* The interface. */

static int failure(const char *what, int err)
{
    log_printf("router: %s: %s", what, go_errno_text(err));
    return err;
}

/* Whether the disable_* sysctl at path is not set to 1; if_missing when it does not exist. */
static bool not_disabled(const char *path, bool if_missing)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? if_missing : true;
    char value[8];
    ssize_t n = read(fd, value, sizeof value);
    close(fd);
    return n <= 0 || value[0] != '1';
}

static bool ipv6(void)
{
    char path[96];
    fmt(path, sizeof path, "/proc/sys/net/ipv6/conf/%s/disable_ipv6", router.ifname);
    return router.v6global && not_disabled(path, false);
}

/* Set the interface's IFF_UP flag to flags: IFF_UP or 0. */
static int set_link_flags(unsigned flags)
{
    struct nlmsghdr *h = netlink_message(RTM_NEWLINK, NLM_F_ACK, sizeof(struct ifinfomsg));
    struct ifinfomsg *link = NLMSG_DATA(h);
    link->ifi_index = router.link.ifindex;
    link->ifi_change = IFF_UP;
    link->ifi_flags = flags;
    return netlink_exchange(router.link.nl, NULL, NULL);
}

/* Prefix sets. */

/* Queue p, an installed prefix s no longer wants, for deletion after the adds. With the queue
 * full, a route is deleted at once and an address displaces the oldest queued one. Returns 0 once
 * p is queued or deleted, or the failed delete's error with p still installed. */
static int retire(enum router_set kind, struct prefix_set *s, const struct netprefix *p)
{
    if (s->queued == s->cap && kind != ROUTER_ADDRS) {
        int err = router_prefix_change(&router.link, kind, OS_DELETE, p);
        return err ? router_prefix_error(kind, OS_DELETE, p, err) : 0;
    }
    if (s->queued == s->cap) {
        failure("dropping oldest failed cleanup prefix", ENOSPC);
        memmove(s->cleanup, s->cleanup + 1, (--s->queued) * sizeof *s->cleanup);
    }
    s->cleanup[s->queued++] = *p;
    return 0;
}

/* Keep the installed prefixes the indexed want still holds, marking each in installed_want by its
 * first index in want, and retire the rest. Returns the first failed delete's error. */
static int retire_unwanted(enum router_set kind, struct prefix_set *s,
                           const struct router_want *index, uint8_t *installed_want)
{
    size_t kept = 0;
    int result = 0;
    for (size_t i = 0; i < s->n; i++) {
        long w = router_want_find(index, s->installed + i);
        if (w >= 0) {
            bitset_set(installed_want, (size_t)w);
            s->installed[kept++] = s->installed[i];
            continue;
        }
        int err = retire(kind, s, s->installed + i);
        if (!err)
            continue;
        s->installed[kept++] = s->installed[i];
        if (!result)
            result = err;
    }
    s->n = kept;
    return result;
}

static int reconcile(enum router_set kind, const struct netprefix *want, size_t count)
{
    enum {
        MAX_PREFIXES = ROUTER_MAX_ROUTES > ROUTER_MAX_LOCAL_ROUTES ? ROUTER_MAX_ROUTES
                                                                   : ROUTER_MAX_LOCAL_ROUTES
    };
    static uint8_t installed_want[BITSET_BYTES(MAX_PREFIXES)];
    _Static_assert(sizeof installed_want * 8 >= ROUTER_MAX_ADDRS &&
                       sizeof installed_want * 8 >= ROUTER_MAX_ROUTES &&
                       sizeof installed_want * 8 >= ROUTER_MAX_LOCAL_ROUTES,
                   "the bitmap covers every set's capacity");
    static struct router_want index;
    struct prefix_set *s = router.sets + kind;
    router_want_index(&index, want, count);
    memset(installed_want, 0, BITSET_BYTES(count));
    int result = retire_unwanted(kind, s, &index, installed_want);
    if (result)
        return result;
    for (size_t i = 0; i < count; i++) {
        if (bitset_test(installed_want, i) || router_want_find(&index, want + i) != (long)i)
            continue; /* retained, or a repeat */
        int err = router_prefix_change(&router.link, kind, OS_ADD, want + i);
        if (err) {
            router_prefix_error(kind, OS_ADD, want + i, err);
            if (!result)
                result = err;
        } else
            s->installed[s->n++] = want[i];
    }
    if (result)
        return result;
    size_t failed = 0;
    for (size_t i = 0; i < s->queued; i++) {
        const struct netprefix *p = s->cleanup + i;
        int err = router_want_find(&index, p) >= 0
            ? 0
            : router_prefix_change(&router.link, kind, OS_DELETE, p);
        if (!err)
            continue;
        router_prefix_error(kind, OS_DELETE, p, err);
        if (!result)
            result = err;
        s->cleanup[failed++] = *p;
    }
    s->queued = failed;
    return result;
}

/* Lifecycle. */

/* Find the TUN and open the netlink socket for it. */
static int open_link(const char *name)
{
    if (!name)
        name = TUN_DEFAULT_NAME;
    if (!tun_name_valid(name))
        return failure("initializing router", EINVAL);
    memcpy(router.ifname, name, strlen(name) + 1);
    router.link.ifindex = (int)if_nametoindex(name);
    if (!router.link.ifindex)
        return failure("failed to look up link", errno ? errno : ENODEV);
    int err = netlink_open(&router.link.nl);
    return err ? failure("opening netlink socket", err) : 0;
}

static void close_link(void)
{
    close(router.link.nl);
    router.link.nl = -1;
}

/* Whether the kernel routes by policy, and at which priorities, and whether IPv6 is on. */
static void detect_rules(void)
{
    struct router_rules *rules = &router.link.rules;
    rules->base = ROUTER_RULE_BASE;
    rules->ubnt = access("/usr/bin/ubnt-device-info", F_OK) == 0;
    int err = router_rules_query(router.link.nl, rules, AF_INET);
    rules->policy = !err;
    if (err) {
        failure("querying IP rules (does kernel have IP_MULTIPLE_TABLES?)", err);
        log_printf("router: warning: running without policy routing");
    }
    router.v6global = not_disabled("/proc/sys/net/ipv6/conf/all/disable_ipv6", false) &&
        not_disabled("/proc/sys/net/ipv6/conf/all/disable_policy", true);
    if (router.v6global) {
        err = router_rules_query(router.link.nl, rules, AF_INET6);
        if (err) {
            failure("disabling tunneled IPv6 after querying policy rules", err);
            router.v6global = false;
        }
    }
}

/* Install the policy rules, bring the link up and restore rules others delete. */
static int install(void)
{
    struct router_rules *rules = &router.link.rules;
    int err = router_rules_change(router.link.nl, rules, OS_DELETE);
    if (!err)
        err = router_rules_change(router.link.nl, rules, OS_ADD);
    if (err)
        return failure("adding IP rules", err);
    err = set_link_flags(IFF_UP);
    if (err)
        return failure("bringing interface up", err);
    return router_rules_monitor(router.link.nl, rules);
}

int router_init(const char *name)
{
    if (router.link.nl >= 0)
        return failure("initializing router", EALREADY);
    int err = open_link(name);
    if (err)
        return err;
    detect_rules();
    err = netfilter_init(router.ifname, router.v6global);
    if (err) {
        char text[NETFILTER_ERROR_TEXT_MAX];
        log_printf("router.Up: setting netfilter mode: could not create new netfilter: %s",
                   netfilter_error_text(err, text));
        close_link(); /* nothing is installed yet */
        return err;
    }
    router.link.rules.v6 = netfilter_ipv6_available() && ipv6();
    router.scanned = false;
    err = install();
    if (err)
        router_close();
    return err;
}

int router_close(void)
{
    router.dial_routes_ready = false;
    if (router.link.nl < 0)
        return 0;
    router_rules_stop();
    int result = set_link_flags(0);
    if (result)
        failure("bringing interface down", result);
    int err = router_rules_change(router.link.nl, &router.link.rules, OS_DELETE);
    if (err) {
        failure("deleting IP rules", err);
        if (!result)
            result = err;
    }
    err = netfilter_close();
    if (err && !result)
        result = failure("closing netfilter", err);
    err = reconcile(ROUTER_THROWS, NULL, 0);
    if (err && !result)
        result = err;
    close_link();
    for (enum router_set k = 0; k < ROUTER_SETS; k++)
        router.sets[k].n = router.sets[k].queued = 0;
    return result;
}

/* Configuration. */

void router_netfilter_prefs(const struct netfilter_prefs *prefs)
{
    router.have_firewall_prefs = prefs != NULL;
    if (prefs)
        router.firewall_prefs = *prefs;
}

static int reconcile_config(const struct router_config *config)
{
    router.dial_routes_ready = false;
    static const struct router_config empty = {0};
    struct router_config configured;
    if (router.link.nl < 0)
        return failure("setting router configuration", EBADF);
    if (config && router.have_firewall_prefs) {
        configured = *config;
        configured.firewall = router.firewall_prefs;
        config = &configured;
    }
    if (!config)
        config = &empty;
    if (config->route_count > ROUTER_MAX_ROUTES) {
        log_printf("router: route count %zu exceeds limit %u", config->route_count,
                   (unsigned)ROUTER_MAX_ROUTES);
        return E2BIG;
    }
    const struct netprefix *want[ROUTER_SETS] = {[ROUTER_ADDRS] = config->local_addrs,
                                                 [ROUTER_ROUTES] = config->routes,
                                                 [ROUTER_THROWS] = config->local_routes};
    const size_t counts[ROUTER_SETS] = {[ROUTER_ADDRS] = config->local_addr_count,
                                        [ROUTER_ROUTES] = config->route_count,
                                        [ROUTER_THROWS] = config->local_route_count};
    for (enum router_set k = 0; k < ROUTER_SETS; k++) {
        if (counts[k] > router.sets[k].cap || (counts[k] && !want[k]))
            return failure("setting router configuration", EINVAL);
        for (size_t i = 0; i < counts[k]; i++) {
            const struct netprefix *p = want[k] + i;
            if ((p->family != AF_INET && p->family != AF_INET6) ||
                p->bits > netaddr_bit_len(p->family))
                return failure("setting router configuration", EINVAL);
        }
    }
    const struct prefix_set *addrs = &router.sets[ROUTER_ADDRS];
    bool changed = !router.scanned || addrs->n != counts[ROUTER_ADDRS];
    for (size_t i = 0; !changed && i < counts[ROUTER_ADDRS]; i++)
        changed = !router_prefix_listed(addrs->installed, addrs->n, want[ROUTER_ADDRS] + i);
    int result = netfilter_set(&config->firewall, want[ROUTER_ADDRS], counts[ROUTER_ADDRS]);
    router.link.rules.v6 = netfilter_ipv6_available() && ipv6();
    if (result)
        failure("setting netfilter", result);
    /* Match reference ordering: local exclusions, routes, addresses. */
    static const enum router_set order[] = {ROUTER_THROWS, ROUTER_ROUTES, ROUTER_ADDRS};
    for (size_t i = 0; i < ROUTER_SETS; i++) {
        enum router_set k = order[i];
        int err = reconcile(k, want[k], counts[k]);
        if (err && !result)
            result = err;
    }
    if (changed) {
        struct router_kept kept = {want[ROUTER_ADDRS],   addrs->installed, addrs->cleanup,
                                   counts[ROUTER_ADDRS], addrs->n,         addrs->queued};
        int err = router_cleanup_orphans(&router.link, router.ifname, &kept, &router.scanned);
        if (err && !result)
            result = err;
    }
    router.dial_routes_ready = result == 0;
    return result;
}

int router_set(const struct router_config *config)
{
    router.reconcile_error = reconcile_config(config);
    /* SetRouterHealth, from wgengine's Reconfig. */
    health_update(HEALTH_ROUTER,
                  router.reconcile_error ? go_errno_text(router.reconcile_error) : NULL);
    return router.reconcile_error;
}

int router_reconcile_error(void)
{
    return router.reconcile_error;
}

int router_uses_tun(const struct netaddr *address)
{
    if (!router.dial_routes_ready)
        return 0;
    const struct prefix_set *addrs = &router.sets[ROUTER_ADDRS];
    for (size_t i = 0; i < addrs->n; i++) {
        const struct netprefix *p = &addrs->installed[i];
        if (p->family == address->family && !memcmp(p->ip, address->ip, netaddr_ip_len(p->family)))
            return 1;
    }
    int best = -1, via = 0;
    for (enum router_set kind = ROUTER_ROUTES; kind <= ROUTER_THROWS; kind++)
        for (size_t i = 0; i < router.sets[kind].n; i++) {
            const struct netprefix *p = &router.sets[kind].installed[i];
            if (p->bits >= best && prefix_contains(p, address)) {
                best = p->bits;
                via = kind == ROUTER_ROUTES;
            }
        }
    return via;
}
