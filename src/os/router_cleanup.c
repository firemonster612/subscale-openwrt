/* The Tailscale addresses an earlier daemon left on the TUN: removed by router.CleanUp at startup
 * and for --cleanup, and as orphans on the router's first configuration. Ported from Tailscale wgengine/router/osrouter (router_linux.go).
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "os/netfilter.h"
#include "os/os_change_internal.h"
#include "os/router.h"
#include "os/router_internal.h"
#include <errno.h>
#include <net/if.h>
#include <stddef.h>
#include <sys/socket.h>
#include <unistd.h>

/* A daemon installs at most ROUTER_MAX_ADDRS; twice that covers two instances' leftovers. */
struct leftovers {
    int index;
    size_t n;
    struct netprefix addrs[2 * ROUTER_MAX_ADDRS];
};

static int collect(struct nlmsghdr *h, void *ctx)
{
    struct leftovers *l = ctx;
    struct netlink_address a;
    if (l->n >= sizeof l->addrs / sizeof *l->addrs || !netlink_ifaddr(h, &a) ||
        a.index != (unsigned)l->index)
        return 0;
    struct netaddr ip = prefix_addr(&a.prefix);
    if (netaddr_is_tailscale(&ip))
        l->addrs[l->n++] = a.prefix;
    return 0;
}

/* removeOrphanedAddrsForCleanup: with no daemon running, every Tailscale-range address on the
 * interface, IPv6 included, is an orphan. Best effort; failures are logged. */
static void remove_addresses(const char *tun)
{
    struct leftovers l = {.index = (int)if_nametoindex(tun)};
    int err = l.index ? netlink_dump(RTM_GETADDR, sizeof(struct ifaddrmsg), collect, &l) : errno;
    if (err == ENODEV) {
        log_printf("router: enumerating %s addresses for cleanup failed: failed to look up link "
                   "\"%s\": Link not found",
                   tun, tun);
        return;
    }
    if (err) {
        log_printf("router: enumerating %s addresses for cleanup failed: %s", tun,
                   go_errno_text(err));
        return;
    }
    int fd = -1;
    int open_error = l.n ? netlink_open(&fd) : 0;
    char removed[sizeof l.addrs / sizeof *l.addrs * 51];
    size_t len = 0, count = 0;
    for (size_t i = 0; i < l.n; i++) {
        char text[50];
        prefix_format(l.addrs + i, text, sizeof text);
        router_prefix_address_message(l.index, OS_DELETE, l.addrs + i);
        err = fd < 0 ? open_error : netlink_exchange(fd, NULL, NULL);
        if (err) {
            log_printf("router: removing stale address %s from %s during cleanup failed: deleting "
                       "address %s from tunnel interface: %s",
                       text, tun, text, go_errno_text(err));
            continue;
        }
        len += fmt(removed + len, sizeof removed - len, "%s%s", count++ ? " " : "", text);
    }
    if (fd >= 0)
        close(fd);
    if (count)
        log_printf("router: removed %u stale Tailscale address(es) from %s during cleanup: [%s]",
                   (unsigned)count, tun, removed);
}

struct orphan_scan {
    const struct router_link *link;
    const struct router_kept *kept;
    struct netprefix stale;
    bool found;
};
static int find_orphan(struct nlmsghdr *h, void *ctx)
{
    struct orphan_scan *scan = ctx;
    const struct router_kept *kept = scan->kept;
    struct netlink_address a;
    if (scan->found || !netlink_ifaddr(h, &a) || a.index != (unsigned)scan->link->ifindex)
        return 0;
    struct netprefix p = a.prefix;
    struct netaddr ip = prefix_addr(&p);
    bool tailscale = netaddr_is_tailscale(&ip) && (p.family == AF_INET || scan->link->rules.v6);
    if (tailscale && !router_prefix_listed(kept->want, kept->nwant, &p) &&
        !router_prefix_listed(kept->installed, kept->ninstalled, &p) &&
        !router_prefix_listed(kept->queued, kept->nqueued, &p)) {
        scan->stale = p;
        scan->found = true;
    }
    return 0;
}

/* removeOrphanedAddrs. One line names every address removed, as Go prints a []netip.Prefix. */
int router_cleanup_orphans(const struct router_link *link, const char *ifname,
                           const struct router_kept *kept, bool *complete)
{
    char removed[LOG_LINE_MAX];
    size_t len = 0;
    unsigned n = 0;
    int err;
    for (;;) {
        struct orphan_scan scan = {.link = link, .kept = kept};
        netlink_message(RTM_GETADDR, NLM_F_DUMP, sizeof(struct ifaddrmsg));
        err = netlink_exchange(link->nl, find_orphan, &scan);
        /* The reference's messages repeat "router: " under its logger's own prefix. */
        if (err) {
            log_printf("router: %s: %s",
                       "router: enumerating interface addresses failed, skipping orphan cleanup",
                       go_errno_text(err));
            err = 0;
            break;
        }
        if (!scan.found) {
            *complete = true;
            break;
        }
        char text[NETADDR_PREFIX_TEXT_MAX];
        (void)prefix_format(&scan.stale, text, sizeof text);
        err = router_prefix_change(link, ROUTER_ADDRS, OS_DELETE, &scan.stale);
        if (err) {
            log_printf("router: router: removing stale address %s from %s failed: deleting address "
                       "%s from tunnel interface: %s",
                       text, ifname, text, go_errno_text(err));
            break;
        }
        if (len < sizeof removed)
            len += fmt(removed + len, sizeof removed - len, n ? " %s" : "%s", text);
        n++;
    }
    if (n)
        log_printf("router: router: removed %u stale Tailscale address(es) from %s left by a "
                   "previous instance: [%s]",
                   n, ifname, removed);
    return err;
}

void router_cleanup(const char *tun)
{
    netfilter_cleanup();
    remove_addresses(tun);
}
