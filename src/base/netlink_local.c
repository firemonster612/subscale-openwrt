/* netmon.LocalAddresses over an RTM_GETADDR dump, shared by magicsock's endpoints and
 * the peer relay server's candidates. After Tailscale net/netmon/state.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/flag_env.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include <errno.h>
#include <net/if.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

struct local_scan {
    struct netaddr regular[NETLINK_LOCAL_MAX], fallback[NETLINK_LOCAL_MAX];
    struct netlink_address subnets[NETLINK_LOCAL_MAX];
    size_t nr, nf;
};
struct local_visitor {
    netlink_local_visit_fn *visit;
    void *ctx;
    int ctl;
};
/* LocalAddresses groups regular IPv6 by interface and masked IP, regardless of mask length.
 * Record only retained addresses: a third match cannot affect a later admission. */
static bool keep_v6(struct local_scan *scan, const struct netlink_address *address)
{
    if (flag_env_bool("TS_DEBUG_FORCE_ALL_IPV6_ENDPOINTS"))
        return true;
    struct netprefix subnet = prefix_masked(&address->prefix);
    unsigned matches = 0;
    for (size_t i = 0; i < scan->nr; i++)
        if (scan->subnets[i].index == address->index &&
            !memcmp(scan->subnets[i].prefix.ip, subnet.ip, sizeof subnet.ip) && ++matches == 2)
            return false;
    scan->subnets[scan->nr] = (struct netlink_address){.prefix = subnet, .index = address->index};
    return true;
}

static void keep(struct local_scan *scan, const struct netaddr *a,
                 const struct netlink_address *address)
{
    int v6 = a->family == AF_INET6, link_local = netaddr_is_link_local_unicast(a);
    if (netaddr_is_tailscale(a) || netaddr_is_loopback(a) || (v6 && link_local))
        return;
    if (link_local || (v6 && netaddr_is_private(a))) {
        if (scan->nf < NETLINK_LOCAL_MAX)
            scan->fallback[scan->nf++] = *a;
    } else if (scan->nr < NETLINK_LOCAL_MAX && (a->family != AF_INET6 || keep_v6(scan, address)))
        scan->regular[scan->nr++] = *a;
}
static int local_address(struct nlmsghdr *h, void *ctx)
{
    struct local_visitor *v = ctx;
    struct netlink_address address;
    struct ifreq ifr = {0};
    if (netlink_ifaddr(h, &address) && if_indextoname(address.index, ifr.ifr_name) &&
        !ioctl(v->ctl, SIOCGIFFLAGS, &ifr) && (ifr.ifr_flags & IFF_UP) &&
        !(ifr.ifr_flags & IFF_LOOPBACK))
        v->visit(v->ctx, ifr.ifr_name, &address);
    return 0;
}
int netlink_local_visit(netlink_local_visit_fn *visit, void *ctx)
{
    struct local_visitor v = {visit, ctx, socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)};
    if (v.ctl < 0)
        return errno;
    int error = netlink_dump(RTM_GETADDR, sizeof(struct ifaddrmsg), local_address, &v);
    close(v.ctl);
    return error;
}
static void visit_local(void *ctx, const char *name, const struct netlink_address *address)
{
    if (!strncmp(name, LIT("zt")) || !strcmp(name, "wt0"))
        return;
    struct netaddr a = prefix_addr(&address->prefix);
    netaddr_unmap(&a);
    keep(ctx, &a, address);
}
int netlink_local_addresses(struct netaddr *out, size_t cap, size_t *count)
{
    struct local_scan scan = {0};
    *count = 0;
    int error = netlink_local_visit(visit_local, &scan);
    if (error)
        return error;
    const struct netaddr *src = scan.nr ? scan.regular : scan.fallback;
    size_t n = scan.nr ? scan.nr : scan.nf;
    if (n > cap)
        n = cap;
    for (size_t i = 0; i < n; i++) {
        size_t j = i;
        while (j &&
               (out[j - 1].family > src[i].family ||
                (out[j - 1].family == src[i].family && memcmp(out[j - 1].ip, src[i].ip, 16) > 0))) {
            out[j] = out[j - 1];
            j--;
        }
        out[j] = src[i];
    }
    *count = n;
    return 0;
}
