/* Apply app connector advertisements to the profile's existing advertised routes.
 * Follows Tailscale ipn/ipnlocal/local.go. Copyright Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/log.h"
#include "base/netaddr.h"
#include "ipn/ipn.h"
#include "ipn/ipn_appc_internal.h"
#include "ipn/ipn_internal.h"
#include "prefs/ipn_prefs.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* The routes being edited, in ipn_routes_parse's array: an edit begins and commits within
 * one event, before Hostinfo next parses into it. */
static struct {
    struct netprefix *routes;
    size_t count;
    int changed;
} appc_prefs;

void ipn_appc_prefs_begin(void)
{
    appc_prefs.routes = ipn_routes_parse(ipn_current_prefs(), &appc_prefs.count);
    appc_prefs.changed = 0;
}

static int allowed(const struct netprefix *route)
{
    static const struct netprefix blocked[] = {
        {AF_INET, 8, {127}}, {AF_INET, 4, {224}}, {AF_INET6, 8, {255}}};
    struct netaddr first = prefix_addr(route);
    if (netaddr_is_unspecified(&first) || netaddr_is_loopback(&first))
        return 0;
    for (size_t i = 0; i < sizeof blocked / sizeof *blocked; i++) {
        struct netaddr base = prefix_addr(&blocked[i]);
        if (prefix_contains(&blocked[i], &first) || prefix_contains(route, &base))
            return 0;
    }
    return 1;
}

int ipn_appc_prefs_advertise(const struct netprefix *route)
{
    struct netprefix masked = prefix_masked(route);
    if (!prefix_equal(&masked, route) || !allowed(route))
        return 0;
    struct netaddr first = prefix_addr(route);
    for (size_t i = 0; i < appc_prefs.count; i++) {
        const struct netprefix *p = &appc_prefs.routes[i];
        if (p->bits && p->bits <= route->bits && prefix_contains(p, &first))
            return 0;
    }
    if (appc_prefs.count == IPN_MAX_ROUTES) {
        static int logged;
        if (!logged) {
            log_printf("appc: advertised route limit reached (%d)", IPN_MAX_ROUTES);
            logged = 1;
        }
        return -1;
    }
    appc_prefs.routes[appc_prefs.count++] = *route;
    appc_prefs.changed = 1;
    return 0;
}

int ipn_appc_prefs_advertise_policy(const struct netprefix *routes, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        struct netprefix masked = prefix_masked(&routes[i]);
        if (!prefix_equal(&masked, &routes[i])) {
            char text[NETADDR_PREFIX_TEXT_MAX];
            if (!prefix_format(&routes[i], text, sizeof text))
                log_printf("appc: route %s has non-address bits set", text);
            return 0;
        }
    }
    for (size_t i = 0; i < count; i++)
        if (ipn_appc_prefs_advertise(&routes[i]))
            return -1;
    return 0;
}

void ipn_appc_prefs_unadvertise(const struct netprefix *route)
{
    size_t n = 0;
    for (size_t i = 0; i < appc_prefs.count; i++)
        if (!prefix_equal(&appc_prefs.routes[i], route))
            appc_prefs.routes[n++] = appc_prefs.routes[i];
    appc_prefs.changed |= n != appc_prefs.count;
    appc_prefs.count = n;
}

int ipn_appc_prefs_commit(const struct appc_routes *snapshot)
{
    if (!appc_prefs.changed)
        return snapshot ? ipn_appc_store(snapshot, ipn_b.profile_key, NULL) : 0;
    struct ipn_prefs candidate;
    ipn_prefs_clone(&candidate, ipn_current_prefs(), IPN_ROUTES_STAGED);
    struct ipn_prefs_list list;
    ipn_prefs_list_start(&list, &candidate, IPF_ADVERTISE_ROUTES);
    for (size_t i = 0; i < appc_prefs.count; i++) {
        char text[NETADDR_PREFIX_TEXT_MAX];
        if (!prefix_format(&appc_prefs.routes[i], text, sizeof text))
            ipn_prefs_list_add(&list, text, strlen(text));
    }
    uint8_t mask[IPF_COUNT] = {[IPF_ADVERTISE_ROUTES] = 1};
    if (ipn_prefs_list_finish(&list) || ipn_prepare_prefs(&candidate, mask, NULL, IPN_EDIT_CLIENT))
        return -1;
    if (snapshot ? ipn_appc_store(snapshot, ipn_b.profile_key, &candidate)
                 : ipn_save_prefs(ipn_b.profile_key, &candidate))
        return -1;
    ipn_prefs_clone(&ipn_b.prefs, &candidate, IPN_ROUTES_COMMITTED);
    ipn_hostinfo_changed();
    ipn_notify_prefs(NULL);
    return 1;
}
