/* The engine's routes: the outbound route table, which routes it holds, and the OS route set. */
#ifndef SUBSCALE_ENGINE_ROUTES_H
#define SUBSCALE_ENGINE_ROUTES_H
#include "base/feature.h"
#include "base/netaddr.h"
#include "conn25/conn25.h"
#include "engine/engine_internal.h"
#include "engine/engine_lan.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The OS routes engine_routes_apply appends past the table's own, which the table keeps room
 * for: both exit default routes, both Quad100 addresses, the ULA aggregate and each LAN route
 * an exit node routes into the tunnel. */
enum {
    ENGINE_OS_ROUTES_EXIT = 2,
    ENGINE_OS_ROUTES_QUAD100 = 2,
    ENGINE_OS_ROUTES_ULA = 1,
    ENGINE_OS_ROUTES_RESERVE = ENGINE_OS_ROUTES_EXIT + ENGINE_OS_ROUTES_QUAD100 +
        ENGINE_OS_ROUTES_ULA + ENGINE_LAN_MAX + UTS_HAS_CONN25 * CONN25_MAGIC_ROUTES_MAX
};
/* engine_route_table.c: the outbound table, WireGuard slots by destination. */
void engine_routes_reset(const struct netmap *map);
/* Admit p for slot, whose node has ID node (the lower ID wins an equal prefix, as in
 * routemanager). Returns 1 when the table is full, short of the OS routes' reserve. */
size_t engine_route_table_add(const struct netprefix *p, size_t slot, int64_t node);
#ifndef UTS_OMIT_CONN25
void engine_routes_transit_changed(void);
void engine_route_table_clear_transit(void);
void engine_route_table_add_transit(const struct netaddr *transit, size_t slot);
#else
static inline void engine_routes_transit_changed(void)
{
}
static inline void engine_route_table_clear_transit(void)
{
}
#endif
/* Move the routes from index start on that match to the front of that range, keeping their
 * slots; returns the end of the moved run. */
size_t engine_route_table_group(size_t start, int (*matches)(const struct netprefix *));
size_t engine_route_table_count(void);
/* The table's storage from route first on, cap routes long: the OS route set is built in
 * place there, past the table's own routes. */
struct netprefix *engine_route_table_from(size_t first, size_t *cap);
/* engine_routes.c: which routes the table holds. Whether prefs choose an exit node at all,
 * by ID or by a still unresolved IP. */
int engine_exit_selected(const struct ipn_prefs *prefs);
/* What a peer's AllowedIPs entry is used as. The table admits every peer's self
 * addresses first, then the selected exit's defaults, then subnets, in this order. */
enum engine_route_use {
    ENGINE_ROUTE_NONE,
    ENGINE_ROUTE_SELF,   /* one of the peer's own addresses */
    ENGINE_ROUTE_EXIT,   /* a default route of the exit node prefs choose */
    ENGINE_ROUTE_SUBNET, /* any other route, when prefs accept routes */
};
/* Whether some AllowedIPs entry of n has a use. */
bool engine_routes_peer_eligible(const struct netmap *nm, const struct nm_node *n,
                                 const struct ipn_prefs *prefs);
/* Adds n's entries of one use for slot. Returns the count dropped because the table
 * was full. */
size_t engine_routes_add(const struct netmap *nm, const struct nm_node *n, size_t slot,
                         const struct ipn_prefs *prefs, enum engine_route_use use);
/* Index the table once a reconfiguration has added and ordered its routes, before packets
 * need it; a lookup indexes it first when a caller has not. */
void engine_routes_index(void);
/* The slot owning ip by longest prefix, or -1. */
int engine_routes_lookup(const struct netaddr *addr);
/* A value that changes whenever a lookup's answer may change, for callers that cache one. */
unsigned engine_routes_generation(void);
/* Whether an authenticated WireGuard slot may originate packets from src. */
bool engine_routes_peer_allows(size_t slot, const struct netaddr *src);
/* Program the router from the table, self's addresses and the exit node
 * prefs; lan is read only when an exit node is selected. router_reconcile_error()
 * holds the result. */
void engine_routes_apply(const struct netmap *nm, const struct nm_node *self,
                         struct engine_exit_config exit, const struct engine_lan *lan);
#ifndef UTS_OMIT_NETLOG
void engine_routes_prepare_audit(const struct netmap *nm, const struct nm_node *self,
                                 struct engine_exit_config exit, const struct engine_lan *lan);
int engine_routes_netlog_subnet(const struct netaddr *addr);
#else
static inline void engine_routes_prepare_audit(const struct netmap *nm, const struct nm_node *self,
                                               struct engine_exit_config exit,
                                               const struct engine_lan *lan)
{
    (void)nm;
    (void)self;
    (void)exit;
    (void)lan;
}
static inline int engine_routes_netlog_subnet(const struct netaddr *addr)
{
    (void)addr;
    return 0;
}
#endif
#endif
