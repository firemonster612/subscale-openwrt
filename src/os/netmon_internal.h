/* netmon's interface snapshot, decoded from rtnetlink dumps by netmon_snapshot.c and
 * compared and published by netmon.c. */
#ifndef SUBSCALE_NETMON_INTERNAL_H
#define SUBSCALE_NETMON_INTERNAL_H
#include "base/netaddr.h"
#include "base/netlink.h"
#include <net/if.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
enum {
    NETMON_MAX_LINKS = 64,
    NETMON_MAX_ADDRESSES = 128
};
struct netmon_link {
    uint32_t index, flags, mtu;
    char name[IF_NAMESIZE];
    uint8_t mac[32], mac_len;
};
/* A bounded snapshot; omitted_* count what did not fit. */
struct netmon_state {
    struct netmon_link links[NETMON_MAX_LINKS];
    struct netlink_address addresses[NETMON_MAX_ADDRESSES];
    size_t link_count, address_count;
    uint32_t default_index;
    unsigned omitted_links, omitted_addresses;
    bool v4, v6, main_default;
};
/* Borrow the current snapshot, or the spare slot refreshed from the kernel. */
const struct netmon_state *netmon_current_state(void);
const struct netmon_state *netmon_fresh_state(void);
bool netmon_own_tunnel(const char *name);
/* Replace s with the kernel's routes, links and addresses. tun names our own tunnel, which
 * never carries the default route or the usable-protocol flags. Returns 0 or positive errno;
 * EAGAIN when the link and address dumps raced. */
int netmon_snapshot(struct netmon_state *s, const char *tun);
/* The link with index in s, or NULL. */
const struct netmon_link *netmon_snapshot_link(const struct netmon_state *s, uint32_t index);
/* Our tunnel or another Tailscale interface. */
bool netmon_snapshot_tunnel(const char *tun, const char *name);
/* An address that makes its family count as up: not loopback, IPv4 link-local or
 * 224.0.0.0/24; for IPv6 global unicast or a ULA other than Tailscale's. */
bool netmon_snapshot_usable(const struct netprefix *p);
/* An up, non-loopback link with an address whose name is not a tunnel, VPN or container
 * prefix: where a captive-portal probe can tell anything. */
bool netmon_snapshot_captive_link(const struct netmon_state *s);
#endif
