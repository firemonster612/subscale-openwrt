/* Linux network monitoring: snapshot comparisons, rtnetlink events and debounce.
 * After Tailscale net/netmon. Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "os/netmon.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "metrics/metrics.h"
#include "os/netmon_internal.h"
#include "os/router.h"
#include "os/tun.h"
#include <errno.h>
#include <net/if.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

enum {
    MAX_CALLBACKS = 2 + UTS_HAS_ROUTECHECK,
    DEBOUNCE_MS = 1000
};
static struct {
    struct loop_timer timer, wall_timer;
    struct netmon_state states[2];
    struct netlink_address seen_addresses[NETMON_MAX_ADDRESSES];
    netmon_cb callbacks[MAX_CALLBACKS];
    netmon_rule_cb rule_callback;
    char tun[IFNAMSIZ];
    unsigned current, seen_count;
    uint64_t last_wall_ms, jump_ms;
    bool pending, cooling;
} netmon;
static struct loop_fd netmon_io = {.fd = -1};

bool netmon_own_tunnel(const char *name)
{
    return netmon_snapshot_tunnel(netmon.tun, name);
}

static void log_omissions(const struct netmon_state *old, const struct netmon_state *next)
{
    if ((next->omitted_links || next->omitted_addresses) &&
        (!old || old->omitted_links != next->omitted_links ||
         old->omitted_addresses != next->omitted_addresses))
        log_printf("netmon: snapshot omitted %u interfaces and %u addresses", next->omitted_links,
                   next->omitted_addresses);
}
static bool has_address(const struct netmon_state *s, const struct netmon_link *l,
                        const struct netprefix *p)
{
    if (!l)
        return false;
    for (size_t i = 0; i < s->address_count; i++) {
        const struct netlink_address *a = s->addresses + i;
        const struct netmon_link *other = netmon_snapshot_link(s, a->index);
        if (other && !strcmp(other->name, l->name) && !memcmp(&a->prefix, p, sizeof *p) &&
            ((other->flags ^ l->flags) & IFF_UP) == 0)
            return true;
    }
    return false;
}
static bool addresses_changed(const struct netmon_state *a, const struct netmon_state *b)
{
    for (size_t i = 0; i < a->address_count; i++) {
        const struct netlink_address *addr = a->addresses + i;
        const struct netmon_link *l = netmon_snapshot_link(a, addr->index);
        if (l && !netmon_own_tunnel(l->name) && netmon_snapshot_usable(&addr->prefix) &&
            !has_address(b, l, &addr->prefix))
            return true;
    }
    return false;
}
static bool same_link(const struct netmon_link *a, const struct netmon_link *b)
{
    return a && b && a->index == b->index && a->flags == b->flags && a->mtu == b->mtu &&
        a->mac_len == b->mac_len && !strcmp(a->name, b->name) &&
        !memcmp(a->mac, b->mac, a->mac_len);
}
static bool contains_state(const struct netmon_state *a, const struct netmon_state *b)
{
    if (a->default_index != b->default_index || a->v4 != b->v4 || a->v6 != b->v6)
        return false;
    for (size_t i = 0; i < a->link_count; i++) {
        const struct netmon_link *l = netmon_snapshot_link(b, a->links[i].index);
        if (!netmon_own_tunnel(a->links[i].name) && !same_link(l, a->links + i))
            return false;
    }
    for (size_t i = 0; i < a->address_count; i++) {
        const struct netlink_address *addr = a->addresses + i;
        const struct netmon_link *l = netmon_snapshot_link(a, addr->index);
        if (l && !netmon_own_tunnel(l->name) && !has_address(b, l, &addr->prefix))
            return false;
    }
    return true;
}
static void notify(const struct netlink_change *change)
{
    for (size_t i = 0; i < MAX_CALLBACKS; i++)
        if (netmon.callbacks[i])
            netmon.callbacks[i](change);
}
/* The reference also treats long suspend/resume gaps as a major change:
 * interface addresses can still be identical while NAT/DHCP leases expired. */
static void check_wall_time(void)
{
    struct timespec ts = loop_wall_clock();
    uint64_t now = (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
    if (netmon.last_wall_ms && now > netmon.last_wall_ms + 22500)
        netmon.jump_ms = now - netmon.last_wall_ms;
    netmon.last_wall_ms = now;
}
/* Whether the active monitor found no usable IPv4 or IPv6 interfaces. */
static int network_down(void)
{
    const struct netmon_state *s = netmon.states + netmon.current;
    return netmon_io.fd >= 0 && !s->v4 && !s->v6;
}
static void publish_change(const struct netmon_state *old, const struct netmon_state *next)
{
    const struct netmon_link *before = old ? netmon_snapshot_link(old, old->default_index) : NULL;
    const struct netmon_link *after = netmon_snapshot_link(next, next->default_index);
    struct netlink_change change = {
        .addresses = next->addresses,
        .address_count = next->address_count,
        .jump_ms = netmon.jump_ms,
        .default_index = next->default_index,
        .any_up = next->v4 || next->v6,
        .default_changed = strcmp(before ? before->name : "", after ? after->name : "") != 0,
        .ips_changed = !old || addresses_changed(old, next) || addresses_changed(next, old),
        .protocols_changed = old && (old->v4 != next->v4 || old->v6 != next->v6),
        .initial = old == NULL};
    change.rebind = after && !netmon_own_tunnel(after->name) && (after->flags & IFF_UP) &&
        (!old || change.default_changed || change.ips_changed || change.protocols_changed ||
         netmon.jump_ms >= 600000);
    if (old) {
        metric_inc(NETMON_LINK_CHANGE);
        metric_change(NETMON_LINK_MAJOR, change.rebind);
        metric_change(NETMON_TIME_JUMP, change.jump_ms != 0);
    }
    notify(&change);
    netmon.jump_ms = 0;
    health_set_if(HEALTH_NETWORK, network_down());
}
static void refresh(struct loop_timer *timer)
{
    if (!netmon.pending) {
        netmon.cooling = false;
        return;
    }
    netmon.pending = false;
    check_wall_time();
    struct netmon_state *old = netmon.states + netmon.current,
                        *next = netmon.states + !netmon.current;
    int error = netmon_snapshot(next, netmon.tun);
    if (error) {
        log_printf("netmon: snapshot: %s", go_errno_text(error));
        netmon.pending = true;
    } else {
        log_omissions(old, next);
        netmon.current = !netmon.current;
        if (netmon.jump_ms || !contains_state(old, next) || !contains_state(next, old))
            publish_change(old, next);
        else
            metric_inc(NETMON_LINK_EQUAL);
    }
    netmon.cooling = true;
    loop_timer_set(timer, DEBOUNCE_MS);
}
static void poll_later(void)
{
    netmon.pending = true;
    if (!netmon.cooling)
        loop_timer_set(&netmon.timer, 0);
}
static void wall_tick(struct loop_timer *timer)
{
    check_wall_time();
    if (netmon.jump_ms)
        poll_later();
    loop_timer_set(timer, 15000);
}
/* Tailscale's Linux monitor remembers addresses seen in notifications, not in dumps. */
static bool address_ignored(const struct nlmsghdr *h)
{
    const struct ifaddrmsg *msg = NLMSG_DATA(h);
    if (h->nlmsg_len < NLMSG_LENGTH(sizeof *msg))
        return false;
    struct netaddr ip = {.family = msg->ifa_family};
    size_t left, len = netaddr_ip_len(ip.family);
    if (msg->ifa_family != AF_INET && msg->ifa_family != AF_INET6)
        return false;
    for (const struct rtattr *a = netlink_attrs(h, sizeof *msg, &left); RTA_OK(a, left);
         a = RTA_NEXT(a, left)) {
        if (a->rta_type != IFA_ADDRESS || RTA_PAYLOAD(a) != len)
            continue;
        memcpy(ip.ip, RTA_DATA(a), len);
        for (unsigned i = 0; i < netmon.seen_count; i++) {
            struct netlink_address *seen = netmon.seen_addresses + i;
            struct netaddr known = prefix_addr(&seen->prefix);
            if (seen->index != msg->ifa_index || !netaddr_ip_equal(&known, &ip))
                continue;
            if (h->nlmsg_type == RTM_NEWADDR)
                return true;
            *seen = netmon.seen_addresses[--netmon.seen_count];
            return netaddr_is_tailscale(&ip);
        }
        if (h->nlmsg_type == RTM_NEWADDR && netmon.seen_count < NETMON_MAX_ADDRESSES)
            netmon.seen_addresses[netmon.seen_count++] =
                (struct netlink_address){.index = msg->ifa_index, .prefix = prefix_host(&ip)};
        return netaddr_is_tailscale(&ip);
    }
    return false;
}

static bool route_ignored(const struct nlmsghdr *h)
{
    const struct rtmsg *route = NLMSG_DATA(h);
    if (h->nlmsg_len < NLMSG_LENGTH(sizeof *route))
        return false;
    if (route->rtm_table == ROUTER_TABLE)
        return true;
    struct netaddr dst = {.family = route->rtm_family};
    size_t left, len = netaddr_ip_len(dst.family);
    if (route->rtm_family != AF_INET && route->rtm_family != AF_INET6)
        return false;
    for (const struct rtattr *a = netlink_attrs(h, sizeof *route, &left); RTA_OK(a, left);
         a = RTA_NEXT(a, left))
        if (a->rta_type == RTA_DST && RTA_PAYLOAD(a) == len)
            memcpy(dst.ip, RTA_DATA(a), len);
    return netaddr_is_tailscale(&dst) ||
        ((route->rtm_table == RT_TABLE_MAIN || route->rtm_table == RT_TABLE_LOCAL) &&
         (netaddr_is_multicast(&dst) || netaddr_is_link_local_unicast(&dst)));
}

static void event(struct nlmsghdr *h)
{
    if (h->nlmsg_type == RTM_NEWRULE)
        return;
    if (h->nlmsg_type == RTM_DELRULE) {
        if (h->nlmsg_len < NLMSG_LENGTH(sizeof(struct fib_rule_hdr)))
            return;
        uint32_t priority = 0;
        size_t n = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct fib_rule_hdr));
        const uint8_t *payload = NLMSG_DATA(h);
        for (struct rtattr *a = (void *)(payload + sizeof(struct fib_rule_hdr)); RTA_OK(a, n);
             a = RTA_NEXT(a, n))
            if (a->rta_type == FRA_PRIORITY && RTA_PAYLOAD(a) == sizeof priority)
                memcpy(&priority, RTA_DATA(a), sizeof priority);
        if (!n && netmon.rule_callback)
            netmon.rule_callback(priority);
        return;
    }
    if ((h->nlmsg_type == RTM_NEWADDR || h->nlmsg_type == RTM_DELADDR) && address_ignored(h))
        return;
    if (h->nlmsg_type == RTM_NEWROUTE && route_ignored(h))
        return;
    poll_later();
}
static void ready(struct loop_fd *io, uint32_t events)
{
    (void)events;
    union {
        struct nlmsghdr alignment;
        uint8_t data[2048];
    } buffer;
    for (unsigned batch = 0; batch < 64; batch++) {
        struct sockaddr_nl from = {0};
        socklen_t len = sizeof from;
        ssize_t n =
            recvfrom(io->fd, buffer.data, sizeof buffer.data, MSG_TRUNC, (void *)&from, &len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            int error = errno;
            if (error == EAGAIN || error == EWOULDBLOCK)
                return;
            log_printf("monitor: error from link monitor: netlink receive: recvmsg: %s",
                       go_errno_text(error));
            if (error == ENOBUFS && netmon.rule_callback)
                netmon.rule_callback(0); /* Unknown priority: reconcile all owned rules. */
            poll_later();
            return;
        }
        if (len != sizeof from || from.nl_pid)
            continue;
        if ((size_t)n > sizeof buffer.data) {
            poll_later();
            continue;
        }
        size_t left = (size_t)n;
        for (struct nlmsghdr *h = (void *)buffer.data; NLMSG_OK(h, left); h = NLMSG_NEXT(h, left))
            event(h);
        if (left)
            poll_later();
    }
}
int netmon_watch(netmon_cb cb)
{
    for (size_t i = 0; i < MAX_CALLBACKS; i++)
        if (netmon.callbacks[i] == cb)
            return 0;
    for (size_t i = 0; i < MAX_CALLBACKS; i++)
        if (!netmon.callbacks[i]) {
            netmon.callbacks[i] = cb;
            return 0;
        }
    return ENOSPC;
}
void netmon_unwatch(netmon_cb cb)
{
    for (size_t i = 0; i < MAX_CALLBACKS; i++)
        if (netmon.callbacks[i] == cb)
            netmon.callbacks[i] = NULL;
}
int netmon_watch_rules(netmon_rule_cb cb)
{
    if (netmon.rule_callback && netmon.rule_callback != cb)
        return EBUSY;
    netmon.rule_callback = cb;
    return 0;
}
void netmon_unwatch_rules(netmon_rule_cb cb)
{
    if (netmon.rule_callback == cb)
        netmon.rule_callback = NULL;
}
int netmon_start(const char *tun)
{
    if (netmon_io.fd >= 0)
        return EALREADY;
    if (tun && strlen(tun) >= sizeof netmon.tun)
        return ENAMETOOLONG;
    const char *name = tun ? tun : TUN_DEFAULT_NAME;
    memcpy(netmon.tun, name, strlen(name) + 1);
    netmon_io = (struct loop_fd){
        .fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE),
        .events = EPOLLIN,
        .cb = ready};
    if (netmon_io.fd < 0)
        return errno;
    /* LINK plus the reference's IPv4/IPv6 address and route groups and IPv4
     * rules. Linux has no legacy RTMGRP_IPV6_RULE mask. */
    struct sockaddr_nl addr = {.nl_family = AF_NETLINK,
                               .nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR |
                                   RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE | RTMGRP_IPV4_RULE};
    int error = bind(netmon_io.fd, (void *)&addr, sizeof addr) < 0 ? errno : 0;
    if (!error && loop_add(&netmon_io))
        error = errno;
    if (!error)
        error = netmon_snapshot(netmon.states + netmon.current, netmon.tun);
    if (error)
        netmon_close();
    netmon.timer.cb = refresh;
    if (!error) {
        netmon.last_wall_ms = 0;
        netmon.jump_ms = 0;
        check_wall_time();
        netmon.wall_timer.cb = wall_tick;
        loop_timer_set(&netmon.wall_timer, 15000);
        log_omissions(NULL, netmon.states + netmon.current);
        publish_change(NULL, netmon.states + netmon.current);
    }
    return error;
}
void netmon_close(void)
{
    loop_timer_stop(&netmon.timer);
    loop_timer_stop(&netmon.wall_timer);
    if (netmon_io.fd >= 0) {
        loop_del(&netmon_io);
        close(netmon_io.fd);
        netmon_io.fd = -1;
    }
    netmon.pending = netmon.cooling = false;
    netmon.seen_count = 0;
    health_clear(HEALTH_NETWORK);
}
const char *netmon_default_interface(void)
{
    const struct netmon_state *s = netmon.states + netmon.current;
    const struct netmon_link *l = netmon_snapshot_link(s, s->default_index);
    return l ? l->name : "";
}

int netmon_can_probe_captive(void)
{
    return !network_down() && netmon_snapshot_captive_link(netmon.states + netmon.current);
}

static int summary_keeps(const struct netmon_state *s, const struct netmon_link *l)
{
    if (l->index == s->default_index)
        return 1;
    for (size_t i = 0; i < s->address_count; i++) {
        const struct netlink_address *a = &s->addresses[i];
        if (a->index != l->index)
            continue;
        struct netaddr ip = prefix_addr(&a->prefix);
        if (!netaddr_is_link_local_unicast(&ip) && !netaddr_is_loopback(&ip) &&
            ((l->flags & IFF_UP) || (!netaddr_is_multicast(&ip) && !netaddr_is_unspecified(&ip))))
            return 1;
    }
    return 0;
}

static size_t summary_link(const struct netmon_state *s, const struct netmon_link *l, char *out,
                           size_t cap)
{
    if (!(l->flags & IFF_UP))
        return fmt(out, cap, "%s:down", l->name);
    size_t n = fmt(out, cap, "%s:[", l->name);
    int space = 0;
    for (size_t i = 0; i < s->address_count && n < cap; i++) {
        const struct netlink_address *a = &s->addresses[i];
        if (a->index != l->index)
            continue;
        struct netaddr ip = prefix_addr(&a->prefix);
        if (netaddr_is_multicast(&ip))
            continue;
        char address[NETADDR_PREFIX_TEXT_MAX];
        const char *kind = NULL;
        if (netaddr_is_loopback(&ip))
            kind = "lo";
        else if (netaddr_is_link_local_unicast(&ip))
            kind = "llu";
        if (kind)
            fmt(address, sizeof address, "%s%c", kind, ip.family == AF_INET ? '4' : '6');
        else
            prefix_format(&a->prefix, address, sizeof address);
        n += fmt(out + n, cap - n, "%s%s", space ? " " : "", address);
        space = 1;
    }
    return n < cap ? n + fmt_copy(out + n, cap - n, "]") : n;
}

static int summary_order(const struct netmon_link *a, const struct netmon_link *b)
{
    if ((a->flags ^ b->flags) & IFF_UP)
        return a->flags & IFF_UP ? -1 : 1;
    return strcmp(a->name, b->name);
}

static const struct netmon_link *summary_next(const struct netmon_state *s,
                                              const struct netmon_link *after)
{
    const struct netmon_link *next = NULL;
    for (size_t i = 0; i < s->link_count; i++) {
        const struct netmon_link *l = &s->links[i];
        if ((!after || summary_order(l, after) > 0) && (!next || summary_order(l, next) < 0) &&
            summary_keeps(s, l))
            next = l;
    }
    return next;
}

const struct netmon_state *netmon_current_state(void)
{
    return netmon_io.fd < 0 ? NULL : netmon.states + netmon.current;
}

const struct netmon_state *netmon_fresh_state(void)
{
    /* The spare slot is free between refreshes, so the fresh snapshot needs no stack copy. */
    struct netmon_state *spare = netmon.states + !netmon.current;
    return netmon_snapshot(spare, netmon.tun) ? NULL : spare;
}

void netmon_format_state(char *out, size_t cap)
{
    const struct netmon_state *s = netmon_fresh_state();
    if (!s)
        s = netmon.states + netmon.current;
    const struct netmon_link *route = netmon_snapshot_link(s, s->default_index);
    size_t n = fmt(out, cap, "interfaces.State{defaultRoute=%s ifs={", route ? route->name : "");
    int space = 0;
    for (const struct netmon_link *l = summary_next(s, NULL); l && n + 1 < cap;
         l = summary_next(s, l)) {
        if (space)
            out[n++] = ' ';
        n += summary_link(s, l, out + n, cap - n);
        space = 1;
    }
    if (n < cap)
        fmt(out + n, cap - n, "} v4=%s v6=%s}", s->v4 ? "true" : "false", s->v6 ? "true" : "false");
}
