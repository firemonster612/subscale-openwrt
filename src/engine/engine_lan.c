/* The host's own networks for exit-node routing and the exit-node filter:
 * ipnlocal's internalAndExternalInterfaces, interfaceRoutes and shrinkDefaultRoute.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "engine/engine_lan.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include <errno.h>
#include <net/if.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

struct lan_scan {
    struct engine_lan *lan;
    int ctl;
};

static int covers(const struct netprefix *outer, const struct netprefix *inner);

static int append(struct netprefix *list, size_t *n, const struct netprefix *prefix)
{
    struct netprefix p = prefix_masked(prefix);
    /* Deduplicate before spending capacity, including prefixes covered by
     * a larger network already in the set. */
    for (size_t i = 0; i < *n; i++)
        if (covers(&list[i], &p))
            return 0;
    for (size_t i = 0; i < *n;)
        if (covers(&p, &list[i]))
            list[i] = list[--*n];
        else
            i++;
    if (*n == ENGINE_LAN_MAX)
        return ENOSPC;
    list[(*n)++] = p;
    return 0;
}

/* One interface address: loopback networks are internal, the rest external.
 * Tailscale's own addresses and single-IP prefixes are not networks. */
static int lan_address(struct nlmsghdr *h, void *ctx)
{
    struct lan_scan *scan = ctx;
    struct netlink_address address;
    if (!netlink_ifaddr(h, &address))
        return 0;
    struct netprefix p = address.prefix;
    struct netaddr ip = prefix_addr(&p);
    /* netlink_ifaddr bounds bits by the family, so >= is ==. */
    if (prefix_is_single(&p) || netaddr_is_tailscale(&ip))
        return 0;
    struct engine_lan *lan = scan->lan;
    struct netprefix host = prefix_host(&ip);
    if (append(lan->hosts, &lan->nhosts, &host))
        lan->hosts_overflow = true;
    struct ifreq ifr = {0};
    int loopback = if_indextoname(address.index, ifr.ifr_name) && scan->ctl >= 0 &&
        !ioctl(scan->ctl, SIOCGIFFLAGS, &ifr) && (ifr.ifr_flags & IFF_LOOPBACK);
    return loopback ? append(lan->internal, &lan->ninternal, &p)
                    : append(lan->external, &lan->nexternal, &p);
}

static int covers(const struct netprefix *outer, const struct netprefix *inner)
{
    struct netaddr ip = prefix_addr(inner);
    return outer->bits <= inner->bits && prefix_contains(outer, &ip);
}

static int before(const struct netprefix *a, const struct netprefix *b)
{
    if (a->family != b->family)
        return a->family < b->family;
    int c = memcmp(a->ip, b->ip, 16);
    if (c)
        return c < 0;
    return a->bits < b->bits;
}

/* Merge sibling halves into their parent, as an IPSet does; 1 if any merged. */
static int merge_siblings(struct netprefix *p, size_t *n)
{
    for (size_t i = 0; i < *n; i++)
        for (size_t j = 0; j < *n; j++) {
            if (i == j || !p[i].bits || p[i].family != p[j].family || p[i].bits != p[j].bits)
                continue;
            struct netprefix parent = p[i];
            parent.bits--;
            if (!covers(&parent, &p[j]))
                continue;
            p[i] = prefix_masked(&parent);
            p[j] = p[--*n];
            return 1;
        }
    return 0;
}

/* netipx.IPSet's Prefixes(): masked, without duplicates or covered prefixes,
 * siblings merged, sorted by address with IPv4 first. Returns the new count. */
static size_t canonicalize(struct netprefix *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        p[i] = prefix_masked(&p[i]);
    do {
        /* Drop every prefix inside another; of equal ones, all but the first. */
        uint8_t drop[ENGINE_LAN_MAX] = {0};
        for (size_t i = 0; i < n; i++)
            for (size_t j = 0; j < n && !drop[i]; j++)
                drop[i] = j != i && covers(&p[j], &p[i]) && (p[j].bits < p[i].bits || j < i);
        size_t kept = 0;
        for (size_t i = 0; i < n; i++)
            if (!drop[i])
                p[kept++] = p[i];
        n = kept;
    } while (merge_siblings(p, &n));
    for (size_t i = 1; i < n; i++)
        for (size_t j = i; j && before(&p[j], &p[j - 1]); j--) {
            struct netprefix t = p[j];
            p[j] = p[j - 1];
            p[j - 1] = t;
        }
    return n;
}

int engine_lan_scan(struct engine_lan *lan)
{
    memset(lan, 0, sizeof *lan);
    struct lan_scan scan = {lan, socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)};
    int err = netlink_dump(RTM_GETADDR, sizeof(struct ifaddrmsg), lan_address, &scan);
    if (scan.ctl >= 0)
        close(scan.ctl);
    if (err) {
        /* A partial scan cannot authorize LAN bypass or advertised exit traffic. */
        memset(lan, 0, sizeof *lan);
        lan->error = err;
        return err;
    }
    lan->ninternal = canonicalize(lan->internal, lan->ninternal);
    lan->nexternal = canonicalize(lan->external, lan->nexternal);
    return err;
}

/* removeFromDefaultRoute: never reachable through an advertised exit node. */
static const struct netprefix never_exit[] = {
    {AF_INET, 16, {192, 168}},    {AF_INET, 12, {172, 16}}, {AF_INET, 8, {10}},
    {AF_INET, 16, {169, 254}},    {AF_INET, 4, {224}},      NETADDR_CGNAT_RANGE,
    {AF_INET6, 10, {0xfe, 0x80}}, {AF_INET6, 8, {0xff}},    NETADDR_TAILSCALE_ULA_RANGE,
};

struct shrink {
    const struct engine_lan *lan;
    struct netprefix *out;
    size_t n, cap;
};

static int any_overlap(const struct netprefix *list, size_t n, const struct netprefix *p,
                       int *covered)
{
    int overlap = 0;
    for (size_t i = 0; i < n; i++) {
        if (covers(&list[i], p))
            *covered = 1;
        overlap |= covers(&list[i], p) || covers(p, &list[i]);
    }
    return overlap;
}

/* Emit the part of p inside the shrunk default route, splitting p where it
 * straddles a boundary. Output is in address order; overflow drops the rest,
 * which only narrows what the exit node accepts. */
static void shrink(struct shrink *s, const struct netprefix *p)
{
    const struct engine_lan *lan = s->lan;
    int removed = 0, in_lan = 0, unused = 0;
    int hits_removed =
        any_overlap(never_exit, sizeof never_exit / sizeof never_exit[0], p, &removed);
    int hits_lan = any_overlap(lan->internal, lan->ninternal, p, &in_lan) |
        any_overlap(lan->external, lan->nexternal, p, &in_lan);
    int has_host = any_overlap(lan->hosts, lan->nhosts, p, &unused);
    if (removed || (in_lan && !has_host))
        return;
    if ((!hits_removed && !hits_lan) || prefix_is_single(p)) {
        if (s->n < s->cap)
            s->out[s->n++] = *p;
        return;
    }
    struct netprefix half = *p;
    half.bits++;
    shrink(s, &half);
    half.ip[p->bits / 8] |= (uint8_t)(0x80 >> p->bits % 8);
    shrink(s, &half);
}

size_t engine_lan_shrink_default(const struct engine_lan *lan, int family, struct netprefix *out,
                                 size_t cap)
{
    if (lan->error || lan->hosts_overflow)
        return 0;
    struct shrink s = {lan, out, 0, cap};
    const struct netprefix all = {.family = (uint8_t)family};
    shrink(&s, &all);
    return s.n;
}
