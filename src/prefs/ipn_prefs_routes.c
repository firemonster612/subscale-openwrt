/* Validate, order and serialize route edits as netutil.CalcAdvertiseRoutes does.
 * After Tailscale v1.104.7 net/netutil/routes.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "prefs/ipn_prefs_routes.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "prefs/ipn_prefs.h"
#include <string.h>
#include <sys/socket.h>

static int route_compare(const struct netprefix *a, const struct netprefix *b)
{
    if (a->bits != b->bits)
        return a->bits - b->bits;
    if (a->family != b->family)
        return a->family - b->family;
    return memcmp(a->ip, b->ip, sizeof a->ip);
}

enum ipn_route_error ipn_prefs_routes_insert(struct ipn_route_list *list, const struct netprefix *p)
{
    struct netprefix *routes = list->items;
    size_t i = 0;
    for (; i < list->count; i++) {
        const int order = route_compare(&routes[i], p);
        if (!order)
            return IPN_ROUTE_OK;
        if (order > 0)
            break;
    }
    if (list->count == IPN_MAX_ROUTES)
        return IPN_ROUTE_FULL;
    memmove(routes + i + 1, routes + i, (list->count - i) * sizeof *p);
    routes[i] = *p;
    list->count++;
    return IPN_ROUTE_OK;
}

enum ipn_route_error ipn_prefs_routes_parse(struct ipn_route_list *list, struct netprefix *p,
                                            const char *text)
{
    if (prefix_parse(p, text))
        return IPN_ROUTE_INVALID;
    struct netprefix masked = prefix_masked(p);
    if (memcmp(masked.ip, p->ip, sizeof masked.ip) != 0)
        return IPN_ROUTE_HOST_BITS;
    return ipn_prefs_routes_insert(list, p);
}

enum ipn_route_error ipn_prefs_routes_check_via(const struct netprefix *p)
{
    const struct netaddr addr = prefix_addr(p);
    if (netaddr_is_via(&addr)) {
        if (p->bits < 96)
            return IPN_ROUTE_VIA_BITS;
        if (p->ip[8] || p->ip[9])
            return IPN_ROUTE_VIA_SITE;
    }
    return IPN_ROUTE_OK;
}

enum ipn_route_error ipn_prefs_routes_write(const struct ipn_route_list *list,
                                            struct ipn_prefs *prefs, int advertise_exit)
{
    const struct netprefix *items = list->items;
    const int has_default = list->count && !items[0].bits;
    const int add_default = !has_default && advertise_exit;
    if (has_default && (list->count == 1 || items[1].bits))
        return items[0].family == AF_INET ? IPN_ROUTE_MISSING_V6 : IPN_ROUTE_MISSING_V4;
    if (add_default && list->count > IPN_MAX_ROUTES - 2)
        return IPN_ROUTE_FULL;
    struct ipn_prefs_list output;
    ipn_prefs_list_start(&output, prefs, IPF_ADVERTISE_ROUTES);
    if (add_default) {
        ipn_prefs_list_add(&output, LIT("0.0.0.0/0"));
        ipn_prefs_list_add(&output, LIT("::/0"));
    }
    for (size_t i = 0; i < list->count; i++) {
        char text[NETADDR_PREFIX_TEXT_MAX];
        (void)prefix_format(&items[i], text, sizeof text);
        ipn_prefs_list_add(&output, text, strlen(text));
    }
    return ipn_prefs_list_finish(&output) ? IPN_ROUTE_FULL : IPN_ROUTE_OK;
}
