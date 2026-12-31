/* The packet filter for the data plane: building it from the netmap, shields-up,
 * PeerAPI's inbound exception, and the per-profile flow state.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "engine/engine_filter.h"
#include "base/feature.h"
#include "base/key.h"
#include "base/log.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "conn25/conn25.h"
#include "engine/engine.h"
#include "engine/engine_conn25.h"
#include "engine/engine_internal.h"
#include "engine/engine_lan.h"
#include "engine/engine_tsmp.h"
#include "filter/filter.h"
#include "magic/magicsock.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "netmap/netmap_key.h"
#include "netmap/netmap_policy.h"
#include "os/router.h"
#include "prefs/ipn_prefs.h"
#include "proto/disco.h"
#include "proto/json_value.h"
#include "proto/packet.h"
#include "tailcfg/tailcfg.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* Local nets for the filter, as updateFilterLocked builds them (ipnlocal/local.go:
 * 3453-3505): our addresses, the VIP service addresses we host, and every advertised
 * route, approved or not. An advertised exit route is shrunk to exclude the LANs, as
 * a guest network. Service addresses share the second ROUTER_MAX_ADDRS. */
enum {
    EXIT_LOCAL_MAX = 256,
    FILTER_LOCAL_MAX =
        2 * ROUTER_MAX_ADDRS + IPN_MAX_ROUTES + EXIT_LOCAL_MAX + 2 * UTS_HAS_APPCONNECTORS
};
static struct filter filt;
static struct filter_state filt_state; /* flows survive map updates within one profile */
static struct netprefix filt_local[FILTER_LOCAL_MAX];
static uint8_t have_filter;
int engine_tcp_allowed(const struct netaddr *src, const struct netaddr *dst)
{
    struct packet q = {
        .src = *src, .dst = *dst, .n = 40, .proto = PROTO_TCP, .flags = PACKET_TCP_FLAG_SYN};
    return have_filter && filter_check_in(&filt, &q) == FILTER_ACCEPT;
}
/* ShieldsUp applies at once, to packet verdicts and capability grants alike;
 * NewShieldsUpFilter never inherits flows from a normal filter. */
void engine_filter_shields_up(int enabled)
{
    filter_set_shields_up(&filt, enabled);
    netmap_policy_set_shields_up(enabled);
}

/* filterPacketInboundFromWireGuard tells the sender of a dropped IPv4 TCP SYN why, over
 * TSMP, injected past the outbound filter and not rate limited (net/tstun/wrap.go:
 * 1206-1234). */
static void reject(const struct packet *q)
{
    const struct node_public *peer = engine_route_peer(&q->src);
    if (q->src.family != AF_INET || q->proto != PROTO_TCP || !(q->flags & PACKET_TCP_FLAG_SYN) ||
        !peer)
        return;
    engine_send_ip(peer, engine_tsmp_reject(q, filter_shields_up(&filt, &q->src)));
}
/* tstun.Wrapper's filterPacketInboundFromWireGuard / filterPacketOutboundToWireGuard.
 * Like tstun with a nil filter, nothing passes before the first netmap, silently. */
int engine_filter_packet(int direction, const struct packet *q)
{
    if (!have_filter)
        return 0;
    enum filter_verdict v =
        direction == ENGINE_FILTER_IN ? filter_check_in(&filt, q) : filter_check_out(&filt, q);
    if (v != FILTER_ACCEPT) {
        if (conn25_configured() && engine_conn25_filter_allow(&filt, direction, q))
            return 1;
        if (direction == ENGINE_FILTER_IN) {
            metric_inc(TSTUN_IN_FILTER);
            metrics_add(METRIC_DROP_IN_ACL, 1);
            reject(q);
        } else {
            metric_inc(TSTUN_OUT_FILTER);
            metrics_drop_outbound(q);
        }
    }
    return v == FILTER_ACCEPT;
}

int engine_filter_self_disco(const struct packet *q)
{
    size_t offset = q->offset + PACKET_UDP_HEADER_LEN;
    return q->proto == PROTO_UDP && q->n >= offset &&
        disco_is_packet(q->b + offset, q->n - offset) &&
        key_disco_equal(KEY_AT(struct disco_public, q->b + offset + DISCO_MAGIC_SIZE),
                        magic_disco_public());
}

/* tstun's injectedRead (wrap.go:1046-1065): injected packets skip the outbound
 * rules but record their UDP and SCTP return flows. */
void engine_filter_track_out(const struct packet *q)
{
    if (have_filter)
        filter_track_out(&filt, q);
}

/* Use the installed outbound routes, including route acceptance and exit choice. */
static int peer_is_jailed(const struct netmap *nm, const struct netaddr *ip)
{
    const struct node_public *key = engine_route_peer(ip);
    const struct nm_node *n = key ? netmap_peer(nm, key) : NULL;
    return n && n->jailed;
}

struct local_nets {
    const struct engine_lan *lan;
    size_t n, dropped;
};
static void local_add(struct local_nets *l, const struct netprefix *p)
{
    if (!p->bits)
        l->n += engine_lan_shrink_default(l->lan, p->family, filt_local + l->n,
                                          FILTER_LOCAL_MAX - l->n);
    else if (l->n < FILTER_LOCAL_MAX)
        filt_local[l->n++] = *p;
    else
        l->dropped++;
}
/* addServiceIPs (local.go:3358-3379): each address in the "service-host" capability's
 * service name to addresses maps. */
static void local_add_services(struct local_nets *l, const struct netmap *nm,
                               const struct nm_node *self)
{
    size_t n, len, size, cursor = 0;
    const char *map, *addrs, *caps = netmap_node_cap(nm, self, "service-host", &n);
    while (caps && (map = json_value_item(caps, n, &cursor, &len))) {
        size_t service = 0;
        char name[128]; /* a service name is one DNS label after "svc:" */
        while ((addrs = json_value_next(map, len, &service, name, sizeof name, &size))) {
            size_t item = 0, alen;
            const char *v;
            while ((v = json_value_item(addrs, size, &item, &alen))) {
                char text[64];
                struct netaddr ip;
                if (json_value_string(v, alen, text, sizeof text) || netaddr_parse(&ip, text))
                    continue;
                struct netprefix p = prefix_host(&ip);
                local_add(l, &p);
            }
        }
    }
}
/* Without advertised routes (ts_omit_advertiseroutes) none of them is local. */
static void local_add_routes(struct local_nets *l, const struct ipn_prefs *prefs)
{
    size_t cursor = 0;
    struct netprefix p;
    while (UTS_HAS_ADVERTISEROUTES && ipn_prefs_next_route(prefs, &cursor, &p))
        local_add(l, &p);
}

/* Rebuild after every netmap or prefs change (filter.h). */
void engine_filter_build(const struct netmap *nm, const struct nm_node *self,
                         const struct ipn_prefs *prefs, const struct engine_lan *lan)
{
    struct local_nets l = {.lan = lan};
    for (const struct nm_prefix *a = netmap_first(nm, self->addresses); a; a = netmap_next(nm, a))
        local_add(&l, &a->prefix);
    local_add_services(&l, nm, self);
    local_add_routes(&l, prefs);
    if (UTS_HAS_APPCONNECTORS && prefs->app_connector.advertise) {
        /* Tailscale v1.104.7 includes these local addresses for the PeerAPI DNS ACL probe. */
        local_add(&l, &(struct netprefix){.family = AF_INET, .bits = 32});
        local_add(&l, &(struct netprefix){.family = AF_INET6, .bits = 128});
    }
    /* Fail closed: traffic to the nets left out is dropped. */
    if (l.dropped)
        log_printf("filter: %zu local nets over the limit of %d are not accepted", l.dropped,
                   FILTER_LOCAL_MAX);
    filter_init(&filt,
                &(struct filter_config){.map = nm,
                                        .local = filt_local,
                                        .nlocal = l.n,
                                        .state = &filt_state,
                                        .peer_is_jailed = peer_is_jailed,
                                        .has_cap = netmap_source_has_cap,
                                        .shields_up = netmap_policy_shields_up()});
    have_filter = 1;
}

int engine_filter_drive_service(const struct packet *q)
{
    return UTS_HAS_DRIVE && q->proto == PROTO_TCP && q->dst.port == TAILCFG_DRIVE_PORT &&
        tailcfg_service_ip(&q->dst);
}
int engine_filter_peerapi(const struct packet *q)
{
    return q->proto == PROTO_TCP && conn_unfiltered(&q->dst);
}
/* Stopped: nothing passes until the next netmap rebuilds the filter. */
void engine_filter_clear(void)
{
    have_filter = 0;
}
/* A new profile starts with no flows and shields down. */
void engine_filter_reset(void)
{
    filter_state_init(&filt_state);
    engine_filter_shields_up(0);
}
