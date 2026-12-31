/* The data plane's state and configuration: TUN, the packet filter hook, WireGuard
 * and magicsock, with peers and routes from the netmap (packets go through
 * engine_datapath.c), after Tailscale wgengine/userspace.go and
 * ipnlocal's router config. A WireGuard peer costs about 100 bytes, so every
 * netmap peer is one; sessions, the costly part, come on demand from wg's
 * pool, which stands in for userspace.go's lazy peer configuration.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "engine/engine.h"
#include "base/bitset.h"
#include "base/go_errno.h"
#include "base/key.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "conn25/conn25.h"
#include "crypto/crypto.h"
#include "crypto/key_private.h"
#include "engine/engine_connreject.h"
#include "engine/engine_dns.h"
#include "engine/engine_filter.h"
#include "engine/engine_internal.h"
#include "engine/engine_lan.h"
#include "engine/engine_masq.h"
#include "engine/engine_routes.h"
#include "magic/magic_debug.h"
#include "magic/magicsock.h"
#include "metrics/metrics.h"
#include "netlog/netlog.h"
#include "netmap/netmap.h"
#include "netmap/netmap_key.h"
#include "os/netfilter.h"
#include "os/netmon.h"
#include "os/router.h"
#include "os/tun.h"
#include "pipe/pipe.h"
#include "prefs/ipn_prefs.h"
#include "proto/packet.h"
#include "wg/wg.h"
#include "wg/wg_bulk.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>

static struct engine_lan lan; /* rescanned on every reconfiguration that needs it */

struct engine_state engine = {.tun = {.fd = -1}};

static void status_fire(struct loop_timer *t)
{
    (void)t;
    engine.told = 1;
    engine.told_peers = engine.live_peers;
    engine.told_derps = engine.live_derps;
    engine.told_router = router_reconcile_error() != 0;
    engine.cb->status(engine.live_peers, engine.live_derps);
}
void engine_request_status(void)
{
    if (engine.cb && engine.cb->status)
        loop_timer_set(&engine.status_timer, 0);
}
static void engine_report(void)
{
    if (!engine.told || engine.live_peers != engine.told_peers ||
        engine.live_derps != engine.told_derps ||
        (router_reconcile_error() != 0) != engine.told_router)
        engine_request_status();
}

void engine_report_live_peers(unsigned live)
{
    if (live == engine.live_peers)
        return;
    engine.live_peers = live;
    engine_report();
}
static void on_derps(unsigned live)
{
    engine.live_derps = live;
    engine_report();
}

/* Engine stop, one of the four places the pipeline drains (wg_lease.h). */
static void stop(void)
{
    pipe_drain();
    netlog_stop();
    engine_connreject_clear_pending();
    engine_filter_clear();
    engine_dns_config(NULL, NULL);
    engine_routes_reset(NULL);
    (void)engine_netstack_reconfig(NULL);
    if (!engine.running)
        return;
    engine.running = 0;
    /* wgengine's empty Reconfig only sets a zero private key: peers keep their
     * receive keys, so a restart with the same node key resumes their sessions. */
    engine_wg_stop();
    if (engine.tun.fd >= 0)
        (void)router_set(NULL);
    magic_set_config(NULL, NULL);
    engine.live_peers = 0;
    engine_report();
}
/* peerViewOf's reachable peers that contribute an eligible prefix: peerConfig
 * refuses any other key, so wireguard-go has no peer for it. */
static bool peer_routable(const struct netmap *nm, const struct nm_node *n,
                          const struct ipn_prefs *prefs)
{
    return !n->expired &&
        (n->wireguard_only || n->home_derp || !key_disco_is_zero(netmap_node_disco_key(n))) &&
        engine_routes_peer_eligible(nm, n, prefs);
}

/* Mark and sweep WireGuard's peers against the netmap's, then rebuild the
 * outbound table and masquerade addresses for their slots. */
static void sync_peers(const struct netmap *nm, const struct ipn_prefs *prefs)
{
    static uint8_t keep[BITSET_BYTES(NETMAP_MAX_PEERS)];
    memset(keep, 0, sizeof keep);
    for (const struct nm_node *n = netmap_first(nm, netmap_state(nm)->peers); n;
         n = netmap_next(nm, n)) {
        if (!peer_routable(nm, n, prefs))
            continue;
        struct wg_peer *p = wg_lookup(&engine_wg, netmap_node_key(n));
        if (!p)
            continue;
        size_t i = engine_wg_slot(p);
        bitset_set(keep, i);
    }
    for (size_t i = 0; i < NETMAP_MAX_PEERS; i++)
        if (!bitset_test(keep, i))
            wg_remove(&engine_wg, &engine_peers[i]);
    engine_routes_reset(nm);
    engine_masq_reset(nm, netmap_self(nm));
    size_t dropped = 0;
    /* Free departed slots before admitting replacements at capacity. */
    for (const struct nm_node *n = netmap_first(nm, netmap_state(nm)->peers); n;
         n = netmap_next(nm, n)) {
        if (!peer_routable(nm, n, prefs))
            continue;
        struct wg_peer *p = wg_add(&engine_wg, netmap_node_key(n));
        if (!p)
            continue;
        size_t slot = engine_wg_slot(p);
        dropped += engine_routes_add(nm, n, slot, prefs, ENGINE_ROUTE_SELF);
        engine_masq_add_peer(nm, n, slot);
    }
    /* WireGuard now holds exactly the admitted peers. */
    for (int use = ENGINE_ROUTE_EXIT; use <= ENGINE_ROUTE_SUBNET; use++)
        for (const struct nm_node *n = netmap_first(nm, netmap_state(nm)->peers); n;
             n = netmap_next(nm, n)) {
            const struct wg_peer *p = wg_lookup(&engine_wg, netmap_node_key(n));
            if (p)
                dropped += engine_routes_add(nm, n, engine_wg_slot(p), prefs, use);
        }
    if (dropped)
        log_printf("engine: dropped %zu outbound routes: route table is full", dropped);
    if (conn25_configured()) {
        conn25_watch_transit_routes(engine_routes_transit_changed);
        engine_routes_transit_changed();
    }
}
static void apply_os_routes(const struct netmap *nm, const struct nm_node *self)
{
    if (engine.tun.fd < 0) {
        engine_routes_prepare_audit(nm, self, engine.exit, &lan);
        return;
    }
    engine_routes_apply(nm, self, engine.exit, &lan);
    engine_report();
}

#ifndef UTS_OMIT_SERVE
void engine_vip_routes_changed(void)
{
    if (engine.running)
        apply_os_routes(engine.nm, netmap_self(engine.nm));
}
#endif

/* Rescans the LAN and rebuilds the exit filter and LAN throws. */
static void lan_refresh(void)
{
    const struct nm_node *self = netmap_self(engine.nm);
    if (!engine.exit.selected && !ipn_prefs_advertises_default(engine.prefs))
        return;
    (void)engine_lan_scan(&lan);
    engine_filter_build(engine.nm, self, engine.prefs, &lan);
    apply_os_routes(engine.nm, self);
}
/* netmon changes can alter LAN throws and the advertised exit filter even
 * without another control map. */
static void link_changed(const struct netlink_change *change)
{
    if (!change->initial) {
        if (change->rebind)
            metric_inc(ENGINE_LINK_MAJOR);
        else
            metric_inc(ENGINE_LINK_MINOR);
        if (!change->default_index)
            metric_inc(DIAL_NO_DEFAULT_ROUTE);
    }
    if (engine.running)
        lan_refresh();
}

void engine_reconfig(const struct netmap *nm, const struct node_private *node_priv,
                     const struct ipn_prefs *prefs)
{
    if (prefs)
        engine_filter_shields_up(prefs->shields_up);
    engine.nm = nm;
    engine.prefs = prefs;
    engine_via_reconfig(prefs);
    const struct nm_node *self = nm ? netmap_self(nm) : NULL;
    if (self)
        tun_gro_knobs(nm, self);
    struct node_public pub;
    if (self && node_priv)
        key_node_public(&pub, node_priv);
    if (!self || !node_priv || !prefs || !key_node_equal(&pub, netmap_node_key(self))) {
        stop();
        return;
    }
    int new_key = !key_node_private_equal(&engine.key, node_priv);
    if (!engine.running || new_key) {
        if (new_key)
            magic_debug_history_clear();
        stop();
        if (new_key) {
            /* A new node key: no session of the old identity carries over. */
            engine_wg_restart(node_priv);
            engine.key = *node_priv;
        }
        engine.running = 1;
    }
    if (engine_netstack_reconfig(nm)) {
        stop();
        return;
    }
    sync_peers(nm, prefs);
    engine.exit =
        (struct engine_exit_config){engine_exit_selected(prefs), prefs->exit_node_allow_lan_access};
    if (engine.exit.selected || ipn_prefs_advertises_default(prefs))
        (void)engine_lan_scan(&lan);
    else
        lan.error = 0;
    engine_filter_build(nm, self, prefs, &lan);
    engine_dns_config(nm, prefs);
    netlog_configure(nm, engine_routes_netlog_subnet);
    apply_os_routes(nm, self);
    engine_routes_index();
    magic_set_config(node_priv, nm);
    engine_wg_changed();
}

static bool path_changes_peer_slots(const struct netmap *nm, const struct netmap_changes *c)
{
    if (!(c->what & NETMAP_CHANGED_PATHS))
        return false;
    for (const struct nm_node *n = netmap_first(nm, netmap_state(nm)->peers); n;
         n = netmap_next(nm, n))
        for (unsigned i = 0; i < c->count; i++)
            if (n->id == c->ids[i] &&
                peer_routable(nm, n, engine.prefs) !=
                    (wg_lookup(&engine_wg, netmap_node_key(n)) != NULL))
                return true;
    return false;
}

void engine_netmap_changed(const struct netmap *nm, const struct netmap_changes *c)
{
    if (!engine.running || nm != engine.nm)
        return;
    bool refresh = path_changes_peer_slots(nm, c);
    if (refresh)
        sync_peers(nm, engine.prefs);
    if (lan.error) /* a failed scan retries on the next map */
        lan_refresh();
    else if (refresh)
        apply_os_routes(nm, netmap_self(nm));
    if (refresh) {
        engine_routes_index();
        engine_wg_changed();
    }
    magic_netmap_changed(c);
}

const struct netmap *engine_running_map(void)
{
    return engine.running ? engine.nm : NULL;
}
const struct nm_node *engine_peer_for_ip(const struct netmap *map, const struct netaddr *ip)
{
    const struct nm_node *node = netmap_source_node(map, ip);
    if (node || !map)
        return node;
    const struct node_public *key = engine_route_peer(ip);
    return key ? netmap_peer(map, key) : NULL;
}

void engine_inject_ip(size_t n)
{
    if (!n || !engine.running || engine.tun.fd < 0)
        return;
    if (netlog_active()) {
        struct packet q;
        if (!packet_parse(&q, engine_ip_buffer(), n))
            netlog_virtual(&q, 1);
    }
    (void)tun_write(engine_ip_buffer(), n);
}

/* Opens the TUN and brings up the router; engine_close undoes a partial start. */
static int start_tun(const char *tun)
{
    int fd = tun_open(tun);
    if (fd < 0)
        return -1;
    engine.tun = (struct loop_fd){.fd = fd, .events = EPOLLIN, .cb = engine_tun_ready};
    if (router_init(tun) || loop_add(&engine.tun))
        return -1;
    tun_gro_link_up();
    return 0;
}
int engine_init(const char *tun, uint16_t port, const struct engine_cb *cb)
{
    static struct magic_cb mcb;
    mcb = (struct magic_cb){
        engine_on_recv,
        cb->endpoints,
        cb->netinfo,
        on_derps,
        tun ? netfilter_ports : NULL,
        engine_on_sent,
#if WG_CRYPTO_WORKERS
        .train = engine_on_train,
#endif
    };
    engine_workers_init();
    engine.cb = cb;
    engine_netstack_init(tun);
    engine_filter_reset();
    engine.status_timer.cb = status_fire;
    if (magic_init(port, &mcb)) {
        log_printf("magicsock: listen on UDP port %u: %s", port, go_errno_text(errno));
        return -1;
    }
    if (tun && start_tun(tun)) {
        engine_close();
        return -1;
    }
    int error = netmon_watch(link_changed);
    if (error) {
        engine_close();
        errno = error;
        return -1;
    }
    return 0;
}
uint16_t engine_peerapi_port(const struct netaddr *local)
{
    return engine.cb && engine.cb->peerapi_port ? engine.cb->peerapi_port(local) : 0;
}
void engine_reset(void)
{
    magic_debug_history_clear();
    engine_reconfig(NULL, NULL, NULL);
    engine_filter_reset();
    engine.exit = (struct engine_exit_config){0};
    lan = (struct engine_lan){0};
    engine_masq_reset(NULL, NULL);
    engine_ping_cancel(NULL);
}
void engine_close(void)
{
    engine_workers_close();
    netmon_unwatch(link_changed);
    stop();
    engine_wg_close();
    crypto_wipe(&engine.key, sizeof engine.key);
    magic_close();
    engine_netstack_close();
    if (engine.tun.fd < 0)
        return;
    (void)router_close();
    loop_del(&engine.tun);
    tun_close();
    engine.tun.fd = -1;
}
