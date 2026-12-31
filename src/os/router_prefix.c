/* The netlink request that installs or removes one TUN address or route, and its failure log.
 * Ported from Tailscale wgengine/router/osrouter.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/go_errno.h"
#include "base/log.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "os/os_change_internal.h"
#include "os/router.h"
#include "os/router_internal.h"
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

void router_prefix_address_message(int index, enum os_change change, const struct netprefix *p)
{
    bool add = change == OS_ADD;
    size_t size = netaddr_ip_len(p->family);
    struct nlmsghdr *h = netlink_message(add ? RTM_NEWADDR : RTM_DELADDR,
                                         NLM_F_ACK | (add ? NLM_F_CREATE | NLM_F_REPLACE : 0),
                                         sizeof(struct ifaddrmsg));
    struct ifaddrmsg *a = NLMSG_DATA(h);
    a->ifa_family = p->family;
    a->ifa_prefixlen = p->bits;
    a->ifa_index = (uint32_t)index;
    netlink_attr(IFA_LOCAL, p->ip, size);
    netlink_attr(IFA_ADDRESS, p->ip, size);
    if (p->family == AF_INET && p->bits < 31) {
        uint8_t broadcast[4];
        for (unsigned i = 0; i < 4; i++) {
            unsigned bits = p->bits > i * 8 ? p->bits - i * 8 : 0;
            broadcast[i] = p->ip[i] | (uint8_t)(bits >= 8 ? 0 : 255u >> bits);
        }
        netlink_attr(IFA_BROADCAST, broadcast, sizeof broadcast);
    }
}

static void route_message(const struct router_link *link, enum router_set kind,
                          enum os_change change, const struct netprefix *p)
{
    bool add = change == OS_ADD;
    size_t size = netaddr_ip_len(p->family);
    struct nlmsghdr *h =
        netlink_message(add ? RTM_NEWROUTE : RTM_DELROUTE,
                        NLM_F_ACK | (add ? NLM_F_CREATE | NLM_F_REPLACE : 0), sizeof(struct rtmsg));
    struct rtmsg *r = NLMSG_DATA(h);
    r->rtm_family = p->family;
    r->rtm_dst_len = p->bits;
    r->rtm_table = link->rules.policy ? ROUTER_TABLE : RT_TABLE_MAIN;
    r->rtm_protocol = add ? RTPROT_BOOT : RTPROT_UNSPEC;
    if (kind == ROUTER_THROWS)
        r->rtm_type = RTN_THROW;
    else
        r->rtm_type = add ? RTN_UNICAST : RTN_UNSPEC;
    uint8_t masked[16];
    prefix_mask(masked, p->bits);
    for (unsigned i = 0; i < size; i++)
        masked[i] &= p->ip[i];
    netlink_attr(RTA_DST, masked, size);
    if (kind == ROUTER_ROUTES)
        router_attr_u32(RTA_OIF, (uint32_t)link->ifindex);
}

int router_prefix_change(const struct router_link *link, enum router_set kind,
                         enum os_change change, const struct netprefix *p)
{
    bool add = change == OS_ADD;
    /* Reference skips unavailable v6 adds/routes, but address deletion is raw. */
    if (p->family == AF_INET6 && !link->rules.v6 && (kind != ROUTER_ADDRS || add))
        return 0;
    if (kind == ROUTER_THROWS && !link->rules.policy)
        return 0;
    if (kind == ROUTER_ADDRS)
        router_prefix_address_message(link->ifindex, change, p);
    else
        route_message(link, kind, change, p);
    int err = netlink_exchange(link->nl, NULL, NULL);
    if (kind != ROUTER_ADDRS && !add && err == ESRCH)
        return 0;
    return err;
}

bool router_prefix_listed(const struct netprefix *list, size_t n, const struct netprefix *p)
{
    for (size_t i = 0; i < n; i++)
        if (prefix_equal(list + i, p))
            return true;
    return false;
}

int router_prefix_error(enum router_set kind, enum os_change change, const struct netprefix *p,
                        int err)
{
    static const char *const kinds[ROUTER_SETS] = {
        [ROUTER_ADDRS] = "addr", [ROUTER_ROUTES] = "route", [ROUTER_THROWS] = "localRoute"};
    bool add = change == OS_ADD;
    char text[NETADDR_PREFIX_TEXT_MAX];
    (void)prefix_format(p, text, sizeof text);
    if (kind == ROUTER_ADDRS) {
        log_printf("router: addr %s failed: %s address %s from tunnel interface: %s",
                   add ? "add" : "del", add ? "adding" : "deleting", text, go_errno_text(err));
        return err;
    }
    if (kind == ROUTER_THROWS && add)
        log_printf("router: THROW ERROR adding %s: %s", text, go_errno_text(err));
    log_printf("router: %s %s failed: %s", kinds[kind], add ? "add" : "del", go_errno_text(err));
    return err;
}
