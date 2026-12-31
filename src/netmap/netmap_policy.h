/* Whether the published map's packet filter may be used, and which addresses a rule
 * covers. */
#ifndef SUBSCALE_NETMAP_POLICY_H
#define SUBSCALE_NETMAP_POLICY_H
#include "base/netaddr.h"
#include "netmap/netmap.h"

/* Whether the PacketFilter admits a peer marked UnsignedPeerAPIOnly: a rule with
 * destinations has a source overlapping its AllowedIPs. ipnlocal then discards every
 * rule and raises a health warning. */
int netmap_policy_unlocked(const struct netmap *m);
/* Whether the map's rules may be used at all: not when they are invalid, overflowed or
 * unlocked. ShieldsUp is the caller's to add. */
int netmap_policy_rules_usable(const struct netmap *m);
/* Whether capability grants may use the map's rules: they are usable and ShieldsUp is off. */
int netmap_policy_usable(const struct netmap *m);
/* ShieldsUp, which makes netmap_policy_usable false; the engine gives the filter its own. */
void netmap_policy_set_shields_up(int enabled);
int netmap_policy_shields_up(void);
/* Whether a rule's source or destination covers addr: "*" covers every address, a
 * cap: or invalid entry none. */
int netmap_policy_contains(const struct nm_filter_addr *a, const struct netaddr *addr);
/* The capability a cap: source names, or NULL for an address source. */
const char *netmap_policy_cap(const struct netmap *m, const struct nm_filter_addr *a);
#endif
