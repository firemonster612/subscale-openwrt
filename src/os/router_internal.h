/* Prefix change requests and attribute helpers shared by the router, its rules and its startup
 * cleanup, and the index of the prefixes a reconcile wants. */
#ifndef SUBSCALE_ROUTER_INTERNAL_H
#define SUBSCALE_ROUTER_INTERNAL_H
#include "base/netaddr.h"
#include "base/netlink.h"
#include "os/os_change_internal.h"
#include "os/router.h"
#include "os/router_rules_internal.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
/* What a prefix set holds: TUN addresses, routes via the TUN, or local routes that throw
 * traffic back to the main table. */
enum router_set {
    ROUTER_ADDRS,
    ROUTER_ROUTES,
    ROUTER_THROWS,
    ROUTER_SETS
};
/* Start an RTM_NEWADDR or RTM_DELADDR request for p on interface index in the shared
 * netlink buffer, as vishvananda/netlink's AddrReplace and AddrDel build it. */
void router_prefix_address_message(int index, enum os_change change, const struct netprefix *p);
/* Where a prefix change goes: the netlink socket, the TUN's index and the policy routing and
 * tunneled IPv6 found there. */
struct router_link {
    int nl, ifindex;
    struct router_rules rules;
};
/* Install or remove p as one of kind on link, skipping what the reference skips when IPv6 or
 * policy routing is unavailable. A route already gone counts as removed. Returns 0 or a
 * positive errno. */
int router_prefix_change(const struct router_link *link, enum router_set kind,
                         enum os_change change, const struct netprefix *p);
/* Whether p is one of the n prefixes at list. */
bool router_prefix_listed(const struct netprefix *list, size_t n, const struct netprefix *p);
/* The prefixes that keep an address on the TUN from counting as an earlier instance's: those a
 * reconcile wants, those installed and those queued for deletion. */
struct router_kept {
    const struct netprefix *want, *installed, *queued;
    size_t nwant, ninstalled, nqueued;
};
/* router_cleanup.c: delete each Tailscale address on link's interface that kept does not hold,
 * IPv6 ones only where IPv6 is tunneled, one per address dump so the single netlink buffer never
 * nests transactions, and log every address removed in one line. Sets *complete once a dump
 * finds none left. Returns 0 or the failed delete's errno; a failed dump is logged and skipped. */
int router_cleanup_orphans(const struct router_link *link, const char *ifname,
                           const struct router_kept *kept, bool *complete);
/* Log that change's failure in the reference's words and return err. */
int router_prefix_error(enum router_set kind, enum os_change change, const struct netprefix *p,
                        int err);
/* Append a host-order u32 attribute to the shared netlink request. */
static inline void router_attr_u32(unsigned type, uint32_t value)
{
    netlink_attr(type, &value, sizeof value);
}
/* router_want.c: an index of the prefixes one reconcile wants, at most ROUTER_MAX_ROUTES. It
 * borrows want, which must stay unchanged while the index is used. */
#if ROUTER_MAX_ROUTES < UINT16_MAX
typedef uint16_t router_want_slot;
#else
typedef uint32_t router_want_slot;
#endif
struct router_want {
    const struct netprefix *want;
    size_t mask;
    router_want_slot slots[4 * ROUTER_MAX_ROUTES];
};
void router_want_index(struct router_want *index, const struct netprefix *want, size_t count);
/* The index in want of p's first occurrence, or -1. */
long router_want_find(const struct router_want *index, const struct netprefix *p);
#endif
