/* netmon's snapshot: the default route, links and addresses from three rtnetlink dumps,
 * bounded by keeping the links that matter most when the tables fill.
 * After Tailscale net/netmon. Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/lit.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "os/netmon_internal.h"
#include "os/router.h"
#include <errno.h>
#include <net/if.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>

/* One snapshot in progress, as each dump callback's context. */
struct scan {
    struct netmon_state *s;
    const char *tun;
};

const struct netmon_link *netmon_snapshot_link(const struct netmon_state *s, uint32_t index)
{
    for (size_t i = 0; i < s->link_count; i++)
        if (s->links[i].index == index)
            return s->links + i;
    return NULL;
}
bool netmon_snapshot_tunnel(const char *tun, const char *name)
{
    return !strcmp(name, tun) || !strncmp(name, LIT("tailscale"));
}
static unsigned link_priority(const struct scan *c, const struct netmon_link *l)
{
    if (!l) /* an address's link is always in the snapshot, but rank none lowest */
        return 0;
    if (l->index == c->s->default_index)
        return 3;
    if (netmon_snapshot_tunnel(c->tun, l->name))
        return 0;
    return (l->flags & IFF_UP) ? 2 : 1;
}
static const struct netmon_link *link_at(const struct scan *c, size_t i)
{
    return c->s->links + i;
}
static const struct netmon_link *address_link_at(const struct scan *c, size_t i)
{
    return netmon_snapshot_link(c->s, c->s->addresses[i].index);
}
/* In a full table, the first of the lowest-ranked entries if it ranks below newcomer, or
 * count when nothing does and the newcomer is the one left out. */
static size_t weakest_slot(const struct scan *c, unsigned newcomer, size_t count,
                           const struct netmon_link *(*link)(const struct scan *, size_t))
{
    unsigned weakest = newcomer;
    size_t slot = count;
    for (size_t j = 0; weakest && j < count; j++) {
        unsigned priority = link_priority(c, link(c, j));
        if (priority < weakest) {
            weakest = priority;
            slot = j;
        }
    }
    return slot;
}
bool netmon_snapshot_usable(const struct netprefix *p)
{
    struct netaddr a = prefix_addr(p);
    if (p->family == AF_INET)
        return !netaddr_is_loopback(&a) && !netaddr_is_link_local_unicast(&a) &&
            !(p->ip[0] == 224 && p->ip[1] == 0 && p->ip[2] == 0);
    return p->family == AF_INET6 &&
        ((p->ip[0] & 0xe0) == 0x20 || (netaddr_is_private(&a) && !netaddr_is_tailscale(&a)));
}
static int read_link(struct nlmsghdr *h, void *ctx)
{
    struct scan *c = ctx;
    struct netmon_state *s = c->s;
    if (h->nlmsg_type != RTM_NEWLINK || h->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg)))
        return EPROTO;
    const struct ifinfomsg *i = NLMSG_DATA(h);
    struct netmon_link entry = {.index = (uint32_t)i->ifi_index, .flags = i->ifi_flags};
    struct netmon_link *l = &entry;
    size_t n;
    for (const struct rtattr *a = netlink_attrs(h, sizeof *i, &n); RTA_OK(a, n);
         a = RTA_NEXT(a, n)) {
        size_t len = RTA_PAYLOAD(a);
        const uint8_t *value = RTA_DATA(a);
        if (a->rta_type == IFLA_IFNAME && len && len <= sizeof l->name && value[len - 1] == 0)
            memcpy(l->name, RTA_DATA(a), len);
        if (a->rta_type == IFLA_MTU && len == sizeof l->mtu)
            memcpy(&l->mtu, RTA_DATA(a), len);
        if (a->rta_type == IFLA_ADDRESS && len <= sizeof l->mac) {
            memcpy(l->mac, RTA_DATA(a), len);
            l->mac_len = (uint8_t)len;
        }
    }
    if (n || !l->name[0])
        return EPROTO;
    if (s->link_count < NETMON_MAX_LINKS) {
        s->links[s->link_count++] = entry;
        return 0;
    }
    s->omitted_links++;
    size_t slot = weakest_slot(c, link_priority(c, l), NETMON_MAX_LINKS, link_at);
    if (slot < NETMON_MAX_LINKS)
        s->links[slot] = entry;
    return 0;
}
static int read_address(struct nlmsghdr *h, void *ctx)
{
    struct scan *c = ctx;
    struct netmon_state *s = c->s;
    if (h->nlmsg_type != RTM_NEWADDR || h->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifaddrmsg)))
        return EPROTO;
    const struct ifaddrmsg *i = NLMSG_DATA(h);
    if (i->ifa_family != AF_INET && i->ifa_family != AF_INET6)
        return 0;
    const struct netmon_link *l = netmon_snapshot_link(s, i->ifa_index);
    if (!l) {
        if (!s->omitted_links)
            return EAGAIN; /* The link and address dumps raced; retry later. */
        s->omitted_addresses++;
        return 0;
    }
    struct netlink_address entry;
    if (!netlink_ifaddr(h, &entry))
        return EPROTO;
    if (!netmon_snapshot_tunnel(c->tun, l->name) && (l->flags & IFF_UP) &&
        netmon_snapshot_usable(&entry.prefix)) {
        s->v4 |= i->ifa_family == AF_INET;
        s->v6 |= i->ifa_family == AF_INET6;
    }
    if (s->address_count < NETMON_MAX_ADDRESSES) {
        s->addresses[s->address_count++] = entry;
        return 0;
    }
    s->omitted_addresses++;
    size_t slot = weakest_slot(c, link_priority(c, l), NETMON_MAX_ADDRESSES, address_link_at);
    if (slot < NETMON_MAX_ADDRESSES)
        s->addresses[slot] = entry;
    return 0;
}
static int read_route(struct nlmsghdr *h, void *ctx)
{
    struct scan *c = ctx;
    struct netmon_state *s = c->s;
    if (h->nlmsg_type != RTM_NEWROUTE || h->nlmsg_len < NLMSG_LENGTH(sizeof(struct rtmsg)))
        return EPROTO;
    const struct rtmsg *r = NLMSG_DATA(h);
    if (r->rtm_dst_len || r->rtm_table == ROUTER_TABLE || r->rtm_type != RTN_UNICAST)
        return 0;
    uint32_t index = 0;
    size_t n;
    bool gateway = false;
    for (const struct rtattr *a = netlink_attrs(h, sizeof *r, &n); RTA_OK(a, n);
         a = RTA_NEXT(a, n)) {
        if (a->rta_type == RTA_OIF && RTA_PAYLOAD(a) == sizeof index)
            memcpy(&index, RTA_DATA(a), sizeof index);
        gateway |= a->rta_type == RTA_GATEWAY;
    }
    if (n)
        return EPROTO;
    bool main = r->rtm_family == AF_INET && r->rtm_table == RT_TABLE_MAIN;
    if (!index || s->main_default || (!main && (!gateway || s->default_index)))
        return 0;
    char name[IFNAMSIZ];
    if (!if_indextoname(index, name) || netmon_snapshot_tunnel(c->tun, name))
        return 0;
    main = main && strncmp(name, LIT("wg")) != 0;
    /* Prefer /proc/net/route's IPv4 main table order; otherwise the first
     * gateway route, as netmon's netlink fallback does. */
    if (main || (!s->default_index && gateway)) {
        s->default_index = index;
        s->main_default = main;
    }
    return 0;
}
int netmon_snapshot(struct netmon_state *s, const char *tun)
{
    memset(s, 0, sizeof *s);
    struct scan c = {s, tun};
    int error = netlink_dump(RTM_GETROUTE, sizeof(struct rtmsg), read_route, &c);
    if (!error)
        error = netlink_dump(RTM_GETLINK, sizeof(struct ifinfomsg), read_link, &c);
    if (!error) {
        if (!netmon_snapshot_link(s, s->default_index))
            s->default_index = 0;
        error = netlink_dump(RTM_GETADDR, sizeof(struct ifaddrmsg), read_address, &c);
    }
    return error;
}

bool netmon_snapshot_captive_link(const struct netmon_state *s)
{
    static const char *const excluded[] = {"tailscale", "tun", "tap",  "docker",
                                           "kube",      "wg",  "ipsec"};
    for (size_t i = 0; i < s->address_count; i++) {
        const struct netmon_link *l = netmon_snapshot_link(s, s->addresses[i].index);
        if (!l || !(l->flags & IFF_UP) || (l->flags & IFF_LOOPBACK))
            continue;
        bool skip = false;
        for (size_t j = 0; j < sizeof excluded / sizeof *excluded; j++)
            skip |= !strncasecmp(l->name, excluded[j], strlen(excluded[j]));
        if (!skip)
            return true;
    }
    return false;
}
