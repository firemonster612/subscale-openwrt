/* The IP forwarding check for LocalAPI and health.
 * After net/netutil/ip_forward.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "metrics/metrics.h"
#include "os/netfilter.h"
#include "prefs/ipn_prefs.h"
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#define KB_LINK "\nSee https://tailscale.com/s/ip-forwarding"

/* A forwarding sysctl under /proc/sys: 1 or 2 is on; a missing key is off. */
static int sysctl_on(const char *key)
{
    char path[128], value[16];
    fmt(path, sizeof path, "/proc/sys/%s", key);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? 0 : -1;
    ssize_t n = read(fd, value, sizeof value - 1);
    close(fd);
    if (n <= 0 || value[0] < '0' || value[0] > '2' || (n > 1 && value[1] != '\n'))
        return -1;
    return value[0] != '0';
}

struct forwarding_scan {
    char *out;
    size_t n, cap;
    int any, partial;
};

/* One interface's IPv4 forwarding, as the per-interface check reads it. */
static int link_forwarding(struct nlmsghdr *h, void *ctx)
{
    struct forwarding_scan *s = ctx;
    if (h->nlmsg_type != RTM_NEWLINK || h->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg)))
        return 0;
    size_t left;
    char name[IF_NAMESIZE] = "", key[96];
    for (const struct rtattr *a = netlink_attrs(h, sizeof(struct ifinfomsg), &left);
         RTA_OK(a, left); a = RTA_NEXT(a, left))
        if (a->rta_type == IFLA_IFNAME) {
            const char *text = RTA_DATA(a);
            fmt(name, sizeof name, "%.*s", (int)RTA_PAYLOAD(a), text);
        }
    if (!name[0] || !strcmp(name, "lo"))
        return 0;
    fmt(key, sizeof key, "net/ipv4/conf/%s/forwarding", name);
    int enabled = sysctl_on(key);
    if (enabled < 0)
        return EIO;
    if (enabled) {
        s->any = 1;
        return 0;
    }
    s->partial = 1;
    char dotted[IF_NAMESIZE]; /* Go's sysctl key spells name dots as slashes */
    fmt_copy(dotted, sizeof dotted, name);
    for (char *c = strchr(dotted, '.'); c; c = strchr(c, '.'))
        *c = '/';
    if (s->n < s->cap)
        s->n += fmt(
            s->out + s->n, s->cap - s->n,
            "%sTraffic received on %s won't be forwarded (net.ipv4.conf.%s.forwarding disabled)",
            s->n ? "\n" : "", name, dotted);
    return 0;
}

/* IPv4 can forward per interface. IPv6 requires the global setting. The
 * health check uses the same verdict without formatting the CLI diagnostic. */
static int forwarding_warning(int want_v6, char *out, size_t cap)
{
    int v4 = sysctl_on("net/ipv4/ip_forward");
    int v6 = sysctl_on("net/ipv6/conf/all/forwarding");
    struct forwarding_scan s = {.out = out, .cap = cap};
    if (v4 < 0 || v6 < 0)
        return -1;
    if (v4 && v6)
        return 0;
    if (want_v6 && !v6) {
        s.partial = 1;
        if (cap)
            s.n = fmt(out, cap, "IPv6 forwarding is disabled.");
    }
    if (netlink_dump(RTM_GETLINK, sizeof(struct ifinfomsg), link_forwarding, &s)) {
        if (cap)
            out[0] = 0;
        return -1;
    }
    if (cap) {
        if (!s.any)
            fmt(out, cap,
                "IP forwarding is disabled, subnet routing/exit nodes will not work." KB_LINK);
        else if (s.n && s.n < cap)
            fmt(out + s.n, cap - s.n,
                "\nSubnet routes and exit nodes may not work correctly." KB_LINK);
    }
    return !s.any || s.partial;
}

void ipn_check_ip_forwarding(char *out, size_t cap)
{
    out[0] = 0;
    if (ipn_tun())
        (void)forwarding_warning(1, out, cap);
}

#ifdef IPN_FORWARDING_WARNABLE
/* Check an advertised host route against actual interface addresses. Ending
 * the dump early keeps storage constant even on routers with many addresses. */
static int match_local_address(struct nlmsghdr *h, void *ctx)
{
    const struct netprefix *prefix = ctx; /* a single address */
    struct netlink_address a;
    if (!netlink_ifaddr(h, &a))
        return 0;
    struct netaddr ip = prefix_addr(&a.prefix);
    return prefix_contains(prefix, &ip) ? EEXIST : 0;
}

int ipn_forwarding_broken(void)
{
    const struct ipn_prefs *prefs = ipn_current_prefs();
    size_t cursor = 0;
    struct netprefix prefix;
    int v4 = 0, v6 = 0;
    if (!ipn_tun())
        return 0;
    while (!(v4 && v6) && ipn_prefs_next_route(prefs, &cursor, &prefix)) {
        int *required = prefix.family == AF_INET ? &v4 : &v6;
        if (*required)
            continue;
        if (prefix_is_single(&prefix)) {
            int result =
                netlink_dump(RTM_GETADDR, sizeof(struct ifaddrmsg), match_local_address, &prefix);
            if (result == EEXIST)
                continue;
            if (result) {
                metric_inc(FORWARDING_CHECK_ERROR);
                return 0;
            }
        }
        *required = 1;
    }
    /* CheckIPForwarding reports disabled forwarding on IPv6-only routes as an error.
     * The tracker only displays warnings, never errors checking forwarding. */
    int warning = v4 ? forwarding_warning(v6, NULL, 0) : 0;
    if (warning < 0)
        metric_inc(FORWARDING_CHECK_ERROR);
    return warning > 0;
}
#endif
