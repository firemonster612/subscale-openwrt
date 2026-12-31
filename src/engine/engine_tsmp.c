/* TSMP, Tailscale's own IP protocol (net/packet/tsmp.go): every message the engine builds
 * (rejects, pings, pongs and the disco key advertisement each new WireGuard session carries)
 * and receive hooks before the TUN filter (tstun/wrap.go, magicsock.go).
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "engine/engine_tsmp.h"
#include "base/bytes.h"
#include "base/feature.h"
#include "base/key.h"
#include "base/netaddr.h"
#include "conn25/conn25.h"
#include "engine/engine_connreject.h"
#include "engine/engine_internal.h"
#include "magic/magicsock.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "netmap/netmap_key.h"
#include "proto/packet.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* Each message starts with its type byte. */
enum {
    TSMP_REJECT = '!',
    TSMP_PING = 'p',
    TSMP_PONG = 'o',
    TSMP_DISCO_KEY = 'a'
};
/* The type byte, then the payload: a ping's and a pong's data, a pong's PeerAPI port
 * (optional when received) and the disco key. */
enum {
    TSMP_PING_LEN = 1 + ENGINE_PING_TOKEN,
    TSMP_PONG_LEN = TSMP_PING_LEN + 2,
    TSMP_DISCO_KEY_LEN = 33
};

int engine_tsmp_receive(const struct node_public *peer, const struct packet *q)
{
    if (q->proto != PROTO_TSMP)
        return 0;
    int handled = !UTS_HAS_NETLOG;
    const uint8_t *payload = q->b + q->offset;
    size_t len = q->n - q->offset;
    if (len >= TSMP_DISCO_KEY_LEN && payload[0] == TSMP_DISCO_KEY) {
        metric_inc(TSTUN_IN_DROP);
        magic_tsmp_disco_key(peer, KEY_AT(struct disco_public, payload + 1));
        handled = 1;
    } else if (len >= TSMP_PING_LEN && payload[0] == TSMP_PING) {
        metric_inc(TSTUN_IN_DROP);
        uint8_t pong[TSMP_PONG_LEN] = {TSMP_PONG};
        memcpy(pong + 1, payload + 1, ENGINE_PING_TOKEN);
        put_be16(pong + TSMP_PING_LEN, engine_peerapi_port(&q->dst));
        const struct engine_ip reply = {
            .family = q->src.family, .src = q->dst.ip, .dst = q->src.ip, .proto = PROTO_TSMP};
        engine_send_ip(peer, engine_build_ip(&reply, pong, sizeof pong));
        handled = 1;
    } else if (len >= TSMP_PING_LEN && payload[0] == TSMP_PONG)
        engine_ping_pong(peer, &q->src, payload + 1,
                         len >= TSMP_PONG_LEN ? be16(payload + TSMP_PING_LEN) : 0);
    else if (len >= ENGINE_TSMP_REJECT_LEN && payload[0] == TSMP_REJECT) {
        if (UTS_HAS_CONN25 && payload[2] == ENGINE_TSMP_REJECT_TRANSIT)
            conn25_resend(peer, &q->src);
        engine_connreject_recv(q, payload, len);
    }
    return handled;
}
size_t engine_tsmp_ping(int family, const uint8_t *src, const uint8_t *dst,
                        const uint8_t data[ENGINE_PING_TOKEN])
{
    uint8_t ping[TSMP_PING_LEN] = {TSMP_PING};
    memcpy(ping + 1, data, ENGINE_PING_TOKEN);
    return engine_build_ip(
        &(struct engine_ip){.family = family, .src = src, .dst = dst, .proto = PROTO_TSMP}, ping,
        sizeof ping);
}
static size_t reject_packet(const struct packet *q, uint8_t reason)
{
    uint8_t reject[ENGINE_TSMP_REJECT_LEN] = {TSMP_REJECT, q->proto, reason};
    engine_connreject_sent(q, reason);
    put_be16(reject + 3, q->src.port);
    put_be16(reject + 5, q->dst.port);
    int family = UTS_HAS_CONN25 && reason == ENGINE_TSMP_REJECT_TRANSIT ? q->src.family : AF_INET;
    const struct engine_ip reply = {
        .family = family, .src = q->dst.ip, .dst = q->src.ip, .proto = PROTO_TSMP};
    return engine_build_ip(&reply, reject, sizeof reject);
}
size_t engine_tsmp_reject(const struct packet *q, int shields)
{
    return reject_packet(q, shields ? ENGINE_TSMP_REJECT_SHIELDS : ENGINE_TSMP_REJECT_ACL);
}
#ifndef UTS_OMIT_CONN25
size_t engine_tsmp_reject_transit(const struct packet *q)
{
    return reject_packet(q, ENGINE_TSMP_REJECT_TRANSIT);
}
#endif
size_t engine_tsmp_disco_key(int family, const uint8_t *src, const uint8_t *dst,
                             const struct disco_public *disco)
{
    uint8_t advert[TSMP_DISCO_KEY_LEN] = {TSMP_DISCO_KEY};
    memcpy(advert + 1, disco->b, sizeof disco->b);
    return engine_build_ip(
        &(struct engine_ip){.family = family, .src = src, .dst = dst, .proto = PROTO_TSMP}, advert,
        sizeof advert);
}
size_t engine_tsmp_priority(const struct node_public *peer, uint8_t *ip, size_t cap)
{
    const struct netmap *nm = engine_running_map();
    const struct nm_node *n = nm ? netmap_peer(nm, peer) : NULL;
    const struct nm_node *self = nm ? netmap_self(nm) : NULL;
    const struct disco_public *disco = magic_disco_public();
    if (!n || !self || key_disco_is_zero(disco)) {
        metric_inc(TSMP_DISCO_ERROR);
        return 0;
    }
    if (n->wireguard_only)
        return 0;
    const struct nm_prefix *dst = netmap_first(nm, n->addresses);
    const struct nm_prefix *src = dst && self ? netmap_first(nm, self->addresses) : NULL;
    while (src && (!prefix_is_single(&src->prefix) || src->prefix.family != dst->prefix.family))
        src = netmap_next(nm, src);
    if (!src) {
        metric_inc(TSMP_DISCO_ERROR);
        return 0;
    }
    size_t len = engine_tsmp_disco_key(src->prefix.family, src->prefix.ip, dst->prefix.ip, disco);
    if (!len || len > cap) {
        metric_inc(TSMP_DISCO_ERROR);
        return 0;
    }
    memcpy(ip, engine_ip_buffer(), len);
    metric_inc(TSMP_DISCO_SENT);
    return len;
}
