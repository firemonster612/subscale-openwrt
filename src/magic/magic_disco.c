/* magicsock disco: pings and their pongs, CallMeMaybe, and the disco messages peers
 * send, including large pings streamed over DERP; magic_disco_tx.c seals and sends. Ported from Tailscale
 * wgengine/magicsock (endpoint.go, magicsock.go).
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/feature.h"
#include "base/hex.h"
#include "base/key.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "crypto/crypto.h"
#include "magic/magic_debug.h"
#include "magic/magic_disco_internal.h"
#include "magic/magic_internal.h"
#include "magic/magic_net_internal.h"
#include "magic/magic_netlog.h"
#include "magic/magic_path.h"
#include "magic/magicsock.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "proto/disco.h"
#include "tailcfg/tailcfg.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* One disco message in, one out; disco messages in use disco's own scratch. */
static struct disco_msg in, out;

static int send_disco(struct path *p, const struct magic_addr *to, const struct disco_msg *m)
{
    return magic_disco_send(&p->shared, to, &p->node, m);
}
void magic_disco_ping_msg(struct disco_msg *m, const uint8_t txid[DISCO_TXID_SIZE])
{
    disco_msg_reset(m, DISCO_PING);
    memcpy(m->txid, txid, DISCO_TXID_SIZE);
    m->node_key = magic_identity()->pub;
}
void magic_disco_pong_msg(struct disco_msg *m, const uint8_t txid[DISCO_TXID_SIZE],
                          const struct netaddr *src)
{
    disco_msg_reset(m, DISCO_PONG);
    memcpy(m->txid, txid, DISCO_TXID_SIZE);
    m->endpoints[0] = *src;
    m->nendpoints = 1;
}

_Static_assert(TAILCFG_MTU_PROBE_COUNT < 8, "pending probes and ordinary pings share one byte");

/* As in pktLenToPingSize, subtract only IP and UDP here. */
static int probe_size(const struct magic_addr *to, unsigned i)
{
    return (int)(tailcfg_wire_mtu_probes[i - 1] -
                 magic_ping_wire_len(0, &(struct magic_addr){.ap = to->ap}));
}

static void probe_txid(uint8_t out_id[DISCO_TXID_SIZE], const struct ping *s, uint8_t i)
{
    (void)crypto_blake2s(out_id, DISCO_TXID_SIZE, s->txid, sizeof s->txid, &i, sizeof i);
}

static void send_ping(struct path *p, struct ping *s, unsigned i, int size)
{
    magic_disco_ping_msg(&out, s->txid);
    if (i)
        probe_txid(out.txid, s, (uint8_t)i);
    out.padding = size > DISCO_PING_SIZE ? (size_t)size - DISCO_PING_SIZE : 0;
    if (send_disco(p, &s->to, &out))
        return;
    s->used |= (uint8_t)(1u << i);
    if (size) {
        metric_inc(DISCO_SENT_MTU_PROBES);
        metric_change(DISCO_SENT_MTU_PROBE_BYTES, magic_ping_wire_len((uint32_t)size, &s->to));
    }
}

/* startDiscoPingLocked: retain the transaction until pong, timeout or cancellation. */
void magic_start_ping(struct path *p, const struct magic_addr *to, uint64_t now,
                      const struct magic_ping_req *req)
{
    if (!MAGIC_UDP_ENABLED && !magic_is_derp(&to->ap))
        return;
    uint8_t purpose = req->purpose;
    bool probing = UTS_HAS_ROUTECHECK && purpose == MAGIC_PING_ROUTECHECK;
    if (!p->has_disco)
        return;
    /* Candidate state exists only for direct addresses. */
    if (purpose != MAGIC_PING_CLI && !probing && !to->vni) {
        struct ep *e = magic_ep_find(p, &to->ap);
        if (!e)
            return;
        e->last_ping = now;
    }
    if (purpose == MAGIC_PING_CLI)
        magic_note_send(p, now);
    struct ping *s = NULL;
    for (size_t i = 0; i < PATH_PINGS; i++) {
        struct ping *candidate = &p->pings[i];
        if (probing && candidate->used && candidate->reply)
            continue;
        if (!s || !candidate->used || (s->used && candidate->at_us < s->at_us))
            s = candidate;
    }
    if (!s)
        return;
    s->used = 0;
    s->to = *to;
    s->size = req->size > 0 ? (uint16_t)req->size : 0;
    s->purpose = purpose;
    s->reply = req->reply;
    s->ctx = req->ctx;
    s->at_us = loop_now_us();
    random_bytes(s->txid, sizeof s->txid);
    if (magic_socket_pmtu_enabled() && !magic_is_derp(&to->ap) &&
        (purpose == MAGIC_PING_DISCOVERY || (purpose == MAGIC_PING_CLI && !s->size))) {
        /* The six probes share a callback, timestamp and unpublished random seed. */
        for (unsigned i = 1; i <= TAILCFG_MTU_PROBE_COUNT; i++)
            send_ping(p, s, i, probe_size(to, i));
    } else {
        send_ping(p, s, 0, s->size);
    }
    if (s->used)
        magic_arm(now + MAGIC_PING_TIMEOUT_MS);
}
void magic_ping_cancel(void *ctx)
{
    for (struct path *p = NULL; (p = magic_path_next(p));)
        for (size_t j = 0; j < PATH_PINGS; j++)
            if (p->pings[j].ctx == ctx) {
                p->pings[j].reply = NULL;
                if (UTS_HAS_ROUTECHECK && p->pings[j].purpose == MAGIC_PING_ROUTECHECK)
                    p->pings[j].used = 0;
            }
}
/* discoPing: a trusted direct path alone; a trusted relay path and every direct
 * candidate; otherwise the candidates and DERP, the peer's home region or, with
 * none, the one it last wrote from, as send_data. Large probes need a path whose
 * MTU carries them, and candidates still get them to discover support. */
static void ping_paths(struct path *p, const struct magic_ping_req *req)
{
    if (!p || p->expired || !p->has_disco)
        return;
    uint64_t now = loop_now();
    if (req->purpose == MAGIC_PING_CLI)
        magic_path_touch(p, now);
    int size = req->size;
    int trusted = p->best.addr.ap.family && now < p->trust_until &&
        (!size || magic_ping_wire_len((uint32_t)size, &p->best.addr) <= p->best.mtu);
    if (trusted)
        magic_start_ping(p, &p->best.addr, now, req);
    if (trusted && !p->best.addr.vni)
        return;
    for (size_t i = 0; i < PATH_EPS; i++)
        if (p->eps[i].addr.family)
            magic_start_ping(p, &(struct magic_addr){p->eps[i].addr, 0}, now, req);
    magic_relay_discover(p, now);
    uint16_t region = p->home_derp ? p->home_derp : p->derp_route;
    if (!trusted && region) {
        struct magic_addr derp = {magic_derp_addr(region), 0};
        magic_start_ping(p, &derp, now, req);
    }
}
void magic_ping(const struct node_public *peer, int size, magic_ping_reply *reply, void *ctx)
{
    const struct magic_ping_req req = {MAGIC_PING_CLI, size, reply, ctx};
    ping_paths(magic_path_get(peer), &req);
}
#ifndef UTS_OMIT_ROUTECHECK
void magic_routecheck_ping(const struct node_public *peer, magic_ping_reply *reply, void *ctx)
{
    const struct magic_ping_req req = {MAGIC_PING_ROUTECHECK, 0, reply, ctx};
    ping_paths(magic_path_probe(peer), &req);
}
#endif
static void send_call_me_maybe(struct path *p)
{
    size_t n;
    const struct tailcfg_endpoint *eps = magic_endpoints(&n);
    disco_msg_reset(&out, DISCO_CALL_ME_MAYBE);
    out.nendpoints = n;
    for (size_t i = 0; i < n; i++)
        out.endpoints[i] = eps[i].addr;
    struct magic_addr derp = {magic_derp_addr(p->home_derp), 0};
    (void)send_disco(p, &derp, &out);
}
/* enqueueCallMeMaybe: offer our endpoints only once they are fresh. */
static void queue_call_me_maybe(struct path *p)
{
    if (magic_endpoints_fresh()) {
        send_call_me_maybe(p);
        return;
    }
    p->want_cmm = 1;
    magic_restun("refresh-for-peering");
}
void magic_endpoints_refreshed(void)
{
    for (struct path *p = NULL; (p = magic_path_next(p));) {
        if (!p->want_cmm)
            continue;
        p->want_cmm = 0;
        if (p->home_derp)
            send_call_me_maybe(p);
    }
}
/* sendDiscoPingsLocked: ping every live candidate not pinged recently. */
void magic_send_pings(struct path *p, uint64_t now, int call_me_maybe)
{
    if (!MAGIC_UDP_ENABLED)
        return;
    static const struct magic_ping_req discovery = {.purpose = MAGIC_PING_DISCOVERY};
    p->last_full_ping = now;
    int sent = 0;
    for (size_t i = 0; i < PATH_EPS; i++) {
        struct ep *e = &p->eps[i];
        if (!e->addr.family)
            continue;
        if (magic_ep_stale(e, now)) {
            magic_ep_delete(p, e, MAGIC_DELETE_SEND);
            continue;
        }
        if (e->last_ping && now - e->last_ping < MAGIC_DISCO_PING_INTERVAL_MS)
            continue;
        sent = 1;
        magic_start_ping(p, &(struct magic_addr){e->addr, 0}, now, &discovery);
    }
    if (sent && call_me_maybe && p->home_derp)
        queue_call_me_maybe(p);
}
void magic_log_best(const struct path *p, const struct magic_addr *to, uint32_t mtu,
                    const uint8_t *txid)
{
    char text[MAGIC_ADDR_TEXT], node[KEY_NODE_SHORT_MAX], disco[KEY_DISCO_SHORT_MAX];
    char tx[2 * 6 + 1] = ""; /* the txid's first six bytes, as Go's %x of TxID[:6] */
    magic_addr_format(to, text);
    key_node_short(node, &p->node);
    key_disco_short(disco, &p->disco);
    if (txid)
        hex_encode(tx, txid, 6);
    log_printf("magicsock: disco: node [%s] %s now using %s mtu=%u%s%s", node, disco, text,
               (unsigned)mtu, txid ? " tx=" : "", tx);
}
/* Consume a matching pending ping and return its disco size, or -1 if foreign. */
static int take_pong(struct ping *s, const uint8_t txid[DISCO_TXID_SIZE])
{
    if (!s->used)
        return -1;
    if (s->used == 1) {
        if (memcmp(s->txid, txid, DISCO_TXID_SIZE) != 0)
            return -1;
        s->used = 0;
        return s->size;
    }
    for (unsigned i = 1; i <= TAILCFG_MTU_PROBE_COUNT; i++) {
        uint8_t bit = (uint8_t)(1u << i);
        if (!(s->used & bit))
            continue;
        uint8_t want[DISCO_TXID_SIZE];
        probe_txid(want, s, (uint8_t)i);
        if (memcmp(want, txid, sizeof want) == 0) {
            s->used ^= bit;
            return probe_size(&s->to, i);
        }
    }
    return -1;
}

/* handlePongConnLocked; returns whether the pong answers our ping. Relay paths have
 * no candidate state; a pong through one only refreshes or replaces best. */
static int handle_pong(struct path *p, const struct disco_msg *m, const struct magic_src *src)
{
    struct ping *s = NULL;
    int size = -1;
    for (size_t i = 0; i < PATH_PINGS && !s; i++) {
        size = take_pong(&p->pings[i], m->txid);
        if (size >= 0)
            s = &p->pings[i];
    }
    if (!s)
        return 0;
    if (UTS_HAS_CLIENTMETRICS && size)
        metrics_disco_mtu(
            magic_ping_wire_len((uint32_t)size, &(struct magic_addr){src->addr, src->vni}));
    uint64_t now = loop_now(), lat = loop_now_us() - s->at_us;
    uint32_t latency = lat > UINT32_MAX ? UINT32_MAX : (uint32_t)lat;
    if (UTS_HAS_ROUTECHECK && s->purpose != MAGIC_PING_ROUTECHECK)
        magic_path_touch(p, now);
    if (s->reply) {
        magic_ping_reply *reply = s->reply;
        void *ctx = s->ctx;
        magic_ping_cancel(ctx);
        reply(ctx, &s->to, lat);
    }
    if (magic_is_derp(&src->addr))
        return 1;
    /* pingSizeToPktLen: an unpadded ping vouches for the safe wire MTU. */
    uint32_t mtu = size ? magic_ping_wire_len((uint32_t)size, &s->to) : TAILCFG_SAFE_WIRE_MTU;
    if (!src->vni) {
        struct ep *e = magic_ep_find(p, &s->to.ap);
        if (!e)
            return 1;
        e->heard = 1;
        magic_netlog_bind(p, &(struct magic_addr){.ap = src->addr});
    }
    const struct magic_quality pong = {s->to, latency, mtu};
    if (magic_better_addr(&pong, &p->best) || now > p->trust_until) {
        magic_debug_history_event(&p->node, MAGIC_DEBUG_PONG_UPDATE, NULL, 0);
        magic_log_best(p, &s->to, mtu, m->txid);
        if (!magic_addr_equal(&p->best.addr, &s->to))
            memset(&p->best_relay, 0, sizeof p->best_relay);
        if (UTS_HAS_CACHENETMAP && !p->best.addr.ap.family && netmap_is_cached(magic_netmap()))
            metric_inc(CACHED_CONTACT_DIRECT);
        p->best.addr = s->to;
        p->best.mtu = mtu; /* setBestAddrLocked replaces it, smaller or not */
    }
    if (magic_addr_equal(&p->best.addr, &s->to)) {
        magic_debug_history_event(&p->node, MAGIC_DEBUG_PONG_LATENCY, NULL, 0);
        p->best.latency_us = latency;
        p->trust_until = now + MAGIC_TRUST_UDP_ADDR_DURATION_MS;
    }
    return 1;
}
/* addCandidateEndpoint; returns whether this ping is a duplicate. */
static int add_candidate(struct path *p, const struct netaddr *a,
                         const uint8_t txid[DISCO_TXID_SIZE], uint64_t now)
{
    struct ep *e = magic_ep_find(p, a);
    if (e) {
        int dup = !memcmp(e->by_mode.rx_txid, txid, DISCO_TXID_SIZE);
        memcpy(e->by_mode.rx_txid, txid, DISCO_TXID_SIZE);
        e->heard = 1;
        if (e->last_got_ping)
            e->last_got_ping = now;
        return dup;
    }
    e = magic_ep_add(p, &(struct ep){.addr = *a, .last_got_ping = now, .index = -1, .heard = 1},
                     now);
    if (e)
        memcpy(e->by_mode.rx_txid, txid, DISCO_TXID_SIZE);
    return 0;
}
/* handleCallMeMaybe: the peer opened its firewall to us, so ping back now. */
static void log_ping(const struct magic_src *src, const struct path *p, const struct disco_msg *m)
{
    char from[MAGIC_ADDR_TEXT], self[KEY_DISCO_SHORT_MAX], peer[KEY_DISCO_SHORT_MAX];
    char node[KEY_NODE_SHORT_MAX], tx[13];
    magic_addr_format(&(struct magic_addr){src->addr, 0}, from);
    key_disco_short(self, magic_disco_public());
    key_disco_short(peer, &p->disco);
    const struct node_public *sender = src->derp_node ? src->derp_node : &p->node;
    const struct path *first = magic_path_next_disco(&p->disco, NULL);
    int shared = !src->derp_node && first && magic_path_next_disco(&p->disco, first);
    key_node_short(node, sender);
    hex_encode(tx, m->txid, 6);
    log_printf("[v1] magicsock: disco: %s<-%s ([%s], %s)  got ping tx=%s padding=%zu", self, peer,
               shared ? "one-of-multi" : node, from, tx, m->padding);
}

/* handlePingLocked: learn a UDP source, then answer where it came from. Over DERP only
 * a node in the netmap gets an answer. Pings through a relay belong to the relay
 * client, which may be probing that path. */
static void handle_ping(const struct magic_src *src, struct path *p, struct disco_msg *m,
                        uint64_t now)
{
    if (src->vni) {
        magic_relay_disco(p, src, m, now);
        return;
    }
    if (src->derp_node && !magic_netmap_peer(src->derp_node)) {
        char from[MAGIC_ADDR_TEXT], key[KEY_NODE_SHORT_MAX];
        magic_addr_format(&(struct magic_addr){src->addr, 0}, from);
        key_node_short(key, src->derp_node);
        log_printf("[unexpected] got disco ping from %s/[%s] for node not in peers", from, key);
        return;
    }
    if (!src->derp_node && add_candidate(p, &src->addr, m->txid, now))
        return;
    if (magic_debug_logging())
        log_ping(src, p, m);
    magic_disco_pong_msg(&out, m->txid, &src->addr);
    (void)magic_disco_send(&p->shared, &(struct magic_addr){src->addr, 0}, src->derp_node, &out);
}

/* handleDiscoMessage after the box opened with p's shared key. CallMeMaybe, its Via
 * form and allocation responses come only over DERP from the netmap peer that sent
 * them under its own disco key. */
static void handle_disco(const struct magic_src *src, struct path *p, struct disco_msg *m)
{
    uint64_t now = loop_now();
    if (!UTS_HAS_ROUTECHECK || m->type != DISCO_PONG)
        magic_path_touch(p, now);
    if (m->type == DISCO_PING) {
        metric_inc(DISCO_RECV_PING);
        handle_ping(src, p, m, now);
    } else if (m->type == DISCO_PONG) {
        metric_inc(DISCO_RECV_PONG);
        /* Several netmap peers may share a disco key; one of them sent the ping. */
        int claimed = 0;
        for (struct path *r = NULL; !claimed && (r = magic_path_next_disco(&p->disco, r));)
            claimed = handle_pong(r, m, src);
        if (!claimed && src->vni)
            magic_relay_disco(p, src, m, now);
    } else if (UTS_HAS_NATTRAVERSAL &&
               (m->type == DISCO_CALL_ME_MAYBE || m->type == DISCO_CALL_ME_MAYBE_VIA))
        magic_disco_cmm(src, p, m, now);
    else if ((UTS_HAS_RELAYSERVER || UTS_HAS_NATTRAVERSAL) &&
             (m->type == DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_REQUEST ||
              m->type == DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_RESPONSE))
        magic_disco_alloc(src, p, m, &out, now);
}
/* A message under the peer's other key makes that key active, as checkAndUpdateDiscoKey
 * in handleDiscoMessage, except a pong and what a peer relay carries. */
static void opened(const struct magic_src *src, struct path *p, const struct disco_public *sender,
                   struct disco_msg *m)
{
    metric_change(DISCO_RECV_DERP, src->derp_node != NULL);
    metric_change(DISCO_RECV_UDP, src->derp_node == NULL);
    if (m->type != DISCO_PONG && !src->vni)
        magic_disco_seen(p, sender);
    handle_disco(src, p, m);
    if (m->type == DISCO_PING && !src->derp_node && !src->vni)
        magic_netlog_ping(src, sender, &m->node_key);
}
const struct disco_shared *magic_disco_shared(void *ctx, const struct disco_public *sender)
{
    /* disco_key_fn returns a pointer; the stream copies the secret before feed returns. */
    static struct disco_shared scratch;
    if (!magic_identity()->have_key)
        return NULL;
    struct magic_disco_from from = magic_disco_from(ctx, sender);
    return magic_disco_from_secret(&from, &scratch);
}
void magic_streamed_disco(const struct magic_src *src, const struct disco_public *sender,
                          struct disco_msg *m)
{
    struct magic_disco_from from = magic_disco_from(src, sender);
    struct path *p = magic_disco_from_path(&from);
    if (p)
        opened(src, p, sender, m);
}
#ifndef UTS_OMIT_CAPTURE
static magic_capture_fn *magic_disco_sink;

void magic_capture_set(magic_capture_fn *sink)
{
    magic_disco_sink = sink;
}

static void capture_plain(const void *ctx, const uint8_t *plain, size_t n)
{
    magic_disco_sink(ctx, plain, n);
}

disco_plain_fn *magic_disco_capture(void)
{
    return magic_disco_sink ? capture_plain : NULL;
}
#endif

int magic_disco_input(const struct magic_src *src, const uint8_t *pkt, size_t n)
{
    struct disco_envelope envelope;
    if (disco_envelope_parse(&envelope, pkt, n))
        return 0;
    if (!magic_identity()->have_key)
        return 1;
    const struct disco_public *sender = &envelope.sender;
    struct magic_disco_from from = magic_disco_from(src, sender);
    struct disco_shared scratch;
    const struct disco_shared *shared = magic_disco_from_secret(&from, &scratch);
    int rc =
        shared ? disco_open_envelope_tap(&in, &envelope, shared, magic_disco_capture(), src) : 0;
    struct path *p = shared && !rc ? magic_disco_from_path(&from) : NULL;
    if (p)
        opened(src, p, sender, &in);
    else if (!rc)
        metric_inc(DISCO_RECV_BAD_PEER);
    else if (rc == DISCO_ERR_AUTH)
        metric_inc(DISCO_RECV_BAD_KEY);
    else
        metric_inc(DISCO_RECV_BAD_PARSE);
    return 1;
}
