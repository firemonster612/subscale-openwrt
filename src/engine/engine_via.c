/* Match advertised 4via6 routes and check their embedded IPv4 targets.
 * After Tailscale v1.104.7 ipn/ipnlocal viaTargetAllowed.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/log.h"
#include "base/netaddr.h"
#include "base/utf8.h"
#include "engine/engine_internal.h"
#include "metrics/metrics.h"
#include "prefs/ipn_prefs.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

static const char via_override_name[] = "TS_4VIA6_ALLOW_LOCAL";
static const char *via_overrides;
static int via_overrides_read;
static struct netprefix via_routes[IPN_MAX_ROUTES];
static size_t via_routes_count;

static size_t trim_space(const char **text, size_t n)
{
    size_t first = n, end = n;
    for (size_t i = 0; i < n;) {
        uint32_t cp;
        unsigned width = utf8_decode((const uint8_t *)*text + i, n - i, &cp);
        if (!width)
            width = 1;
        if (!utf8_is_space(cp)) {
            if (first == n)
                first = i;
            end = i + width;
        }
        i += width;
    }
    *text += first;
    return end - first;
}

static int override_contains(char *entry, const struct netaddr *ip)
{
    struct netaddr lo, hi;
    char *dash = strchr(entry, '-');
    if (dash) {
        *dash = 0;
        if (netaddr_parse(&lo, entry) || netaddr_parse(&hi, dash + 1) || lo.family != AF_INET ||
            hi.family != AF_INET || memcmp(lo.ip, hi.ip, 4) > 0)
            return -1;
        return ip && memcmp(lo.ip, ip->ip, 4) <= 0 && memcmp(ip->ip, hi.ip, 4) <= 0;
    }
    if (strchr(entry, '/')) {
        struct netprefix p;
        if (prefix_parse(&p, entry) || p.family != AF_INET)
            return -1;
        return ip && prefix_contains(&p, ip);
    }
    if (netaddr_parse(&lo, entry) || lo.family != AF_INET)
        return -1;
    return ip && netaddr_ip_equal(&lo, ip);
}

/* Scan the startup environment in place so even long lists need no per-entry storage.
 * Without an IP, validate once and report malformed entries. */
static int scan_overrides(const struct netaddr *ip)
{
    for (const char *p = via_overrides; p && *p;) {
        const char *entry = p;
        size_t n = strcspn(p, ",");
        p += n + (p[n] == ',');
        n = trim_space(&entry, n);
        if (!n)
            continue;
        char text[2 * NETADDR_TEXT_MAX];
        int match = -1;
        if (n < sizeof text) {
            memcpy(text, entry, n);
            text[n] = 0;
            match = override_contains(text, ip);
        }
        if (match > 0)
            return 1;
        if (match < 0 && !ip)
            log_printf("rejecting %s entry %.*s: expected an IPv4 range, prefix or address",
                       via_override_name, (int)(n < sizeof text ? n : sizeof text), entry);
    }
    return 0;
}

/* The ACL sees only the outer IPv6 address. Check the embedded target separately. */
int engine_via_target_allowed(const struct netaddr *via)
{
    if (!via_overrides_read) {
        via_overrides_read = 1;
        via_overrides = getenv(via_override_name);
        if (via_overrides && trim_space(&via_overrides, strlen(via_overrides))) {
            metric_gauge(VIA_ALLOW_LOCAL, 1);
            (void)scan_overrides(NULL);
        }
    }
    struct netaddr ip = netaddr_unmap_via(via);
    const struct netaddr broadcast = {.family = AF_INET, .ip = {255, 255, 255, 255}};
    if ((!netaddr_is_loopback(&ip) && !netaddr_is_multicast(&ip) && !netaddr_is_unspecified(&ip) &&
         !netaddr_ip_equal(&ip, &broadcast) && !netaddr_is_tailscale(&ip) &&
         !netaddr_is_link_local_unicast(&ip)) ||
        scan_overrides(&ip))
        return 1;
    metric_inc(VIA_HOST_SCOPED_DROP);
    return 0;
}

void engine_via_reconfig(const struct ipn_prefs *prefs)
{
    via_routes_count = 0;
    if (!UTS_HAS_ADVERTISEROUTES || !prefs)
        return;
    size_t cursor = 0;
    struct netprefix route;
    while (via_routes_count < IPN_MAX_ROUTES && ipn_prefs_next_route(prefs, &cursor, &route)) {
        struct netaddr addr = prefix_addr(&route);
        if (netaddr_is_via(&addr))
            via_routes[via_routes_count++] = route;
    }
}
int engine_via_advertised(const struct netaddr *via)
{
    for (size_t i = 0; i < via_routes_count; i++)
        if (prefix_contains(&via_routes[i], via))
            return 1;
    return 0;
}
