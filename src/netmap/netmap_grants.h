/* The application capabilities the packet filter's CapGrant rules give a peer. */
#ifndef SUBSCALE_NETMAP_GRANTS_H
#define SUBSCALE_NETMAP_GRANTS_H
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include "proto/json_write.h"

/* WhoIs's CapMap: the grants node holds as {"cap": [values] or null}, or null for none,
 * for traffic to destination, or to this node's own address of the peer's family when
 * destination is NULL. */
void netmap_grants_json(struct json_w *w, const struct netmap *m, const struct nm_node *node,
                        const struct netaddr *destination);
/* Whether node, sending from source (its first address when NULL) to this node, holds cap. */
int netmap_grants_has(const struct netmap *m, const struct nm_node *node,
                      const struct netaddr *source, const char *cap);
int netmap_grants_has_any_address(const struct netmap *m, const struct nm_node *node,
                                  const char *cap);
/* Write one capability's values as an array. Zero if the capability is absent. */
int netmap_grants_values(struct json_w *w, const struct netmap *m, const struct nm_node *node,
                         const struct netaddr *source, const char *cap);
#endif
