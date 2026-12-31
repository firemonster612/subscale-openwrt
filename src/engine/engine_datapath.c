/* The data plane's packet path: TUN reads to WireGuard and magicsock, WireGuard's
 * callbacks back to the TUN, and the packets the engine builds itself, after
 * Tailscale wgengine/userspace.go and wireguard-go's device.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/bytes.h"
#include "base/key.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "conn25/conn25.h"
#include "engine/engine.h"
#include "engine/engine_capture.h"
#include "engine/engine_conn25.h"
#include "engine/engine_connreject.h"
#include "engine/engine_dns.h"
#include "engine/engine_filter.h"
#include "engine/engine_internal.h"
#include "engine/engine_masq.h"
#include "engine/engine_routes.h"
#include "engine/engine_ssh.h"
#include "engine/engine_testing.h"
#include "engine/engine_tsmp.h"
#include "magic/magicsock.h"
#include "metrics/metrics.h"
#include "netlog/netlog.h"
#include "netmap/netmap.h"
#include "netmap/netmap_key.h"
#include "netstack/netstack.h"
#include "os/tun.h"
#include "pipe/pipe.h"
#include "proto/packet.h"
#include "wg/wg.h"
#include "wg/wg_bulk.h"
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>

_Static_assert(TUN_MTU <= WG_MTU, "WireGuard must carry every packet the TUN reads");
_Static_assert(MAGIC_TX_SLOT >= WG_TRANSPORT_SIZE + WG_PADDED(TUN_MTU),
               "a transmit slot holds a padded, sealed TUN packet");
/* One packet: WireGuard's header, the IP packet, padding and tag. */
static uint8_t packet[WG_TRANSPORT_SIZE + WG_PADDED(TUN_MTU)];
/* The WireGuard device, its peers by slot, and its timer, due when wg_due is set. */
struct wg engine_wg;
struct wg_peer engine_peers[NETMAP_MAX_PEERS];
static void wg_fire(struct loop_timer *t);
static struct loop_timer wg_timer = {.cb = wg_fire};
static uint8_t wg_due;
#ifndef UTS_OMIT_CAPTURE
engine_capture_fn *engine_capture_sink;
void engine_capture_set(engine_capture_fn *sink)
{
    engine_capture_sink = sink;
}
#endif

static struct wg_peer *route_lookup(const struct netaddr *addr)
{
    const struct nm_node *node = netmap_source_node(engine.nm, addr);
    if (node)
        return wg_lookup(&engine_wg, netmap_node_key(node));
    int slot = engine_routes_lookup(addr);
    return slot < 0 ? NULL : &engine_peers[slot];
}
/* The last route one TUN callback looked up: the segments of a split frame share it. A zeroed
 * memo matches no parsed address. */
struct route_memo {
    struct netaddr dst;
    struct wg_peer *peer;
    unsigned generation;
};
static struct wg_peer *memo_lookup(struct route_memo *m, const struct netaddr *dst)
{
    unsigned generation = engine_routes_generation();
    if (m->generation != generation || !netaddr_ip_equal(&m->dst, dst))
        *m = (struct route_memo){*dst, route_lookup(dst), generation};
    return m->peer;
}

/* magicsock reports what reached a path, so WireGuard counts only sends that worked. */
static void wg_output(void *ctx, struct wg_peer *p, const uint8_t *buf, size_t n)
{
    (void)ctx;
    (void)magic_send(&p->public_key, buf, n);
}
void engine_on_sent(const struct node_public *peer, size_t n)
{
    wg_peer_sent(wg_lookup(&engine_wg, peer), n);
}
static void wg_deliver(void *ctx, struct wg_peer *p, uint8_t *ip, size_t n)
{
    (void)ctx;
    struct packet q;
    /* As wireguard-go: a peer may only send from its allowed IPs. */
    if (packet_parse(&q, ip, n) || !engine_routes_peer_allows(engine_wg_slot(p), &q.src))
        return;
    metric_inc(TSTUN_IN);
    const uint8_t *dnat = engine_masq_dnat(ip, &q);
    engine_capture(ENGINE_CAPTURE_PEER, ip, n, dnat);
    engine_connreject_reply(&q);
    if (engine_tsmp_receive(&p->public_key, &q))
        return;
    if (engine_ping_echo_reply(&p->public_key, &q)) {
        metric_inc(TSTUN_IN_DROP);
        return;
    }
    if (engine_filter_self_disco(&q)) {
        metric_inc(TSTUN_IN_SELF_DISCO);
        metric_inc(TSTUN_IN_DROP);
        return;
    }
    if (!engine_filter_drive_service(&q) &&
        (engine_filter_peerapi(&q) || engine_filter_packet(ENGINE_FILTER_IN, &q)) &&
        (!__builtin_expect(conn25_configured(), 0) || engine_conn25_in(&p->public_key, &q, ip))) {
        if (engine_netstack_wants(&q)) {
            metric_inc(TSTUN_IN_DROP);
            engine_netstack_peer_input(&q);
            return;
        }
        if (engine.tun.fd < 0)
            return;
        netlog_virtual(&q, 1);
        engine_ssh_dnat(ip, &q);
        if (tun_queue(ip, n) < 0)
            metrics_add(METRIC_DROP_IN_ERROR, 1);
    } else
        metric_inc(TSTUN_IN_DROP);
}
/* TAI64N with the low 24 nanosecond bits cleared, as wireguard-go's tai64n. */
static void wg_timestamp(void *ctx, uint8_t out[WG_TIMESTAMP_SIZE])
{
    (void)ctx;
    struct timespec ts = loop_wall_clock();
    uint64_t s = UINT64_C(0x400000000000000a) + (uint64_t)ts.tv_sec;
    put_be32(out, (uint32_t)(s >> 32));
    put_be32(out + 4, (uint32_t)s);
    put_be32(out + 8, (uint32_t)ts.tv_nsec & ~UINT32_C(0xffffff));
}
/* WireGuard carries magicsock's packet source as its opaque struct wg_endpoint, which these
 * two convert at the boundary. */
static const struct wg_endpoint *wg_endpoint_of(const struct magic_src *src)
{
    return (const struct wg_endpoint *)src;
}
static const struct magic_src *magic_src_of(const struct wg_endpoint *src)
{
    return (const struct magic_src *)src;
}
static size_t wg_endpoint_key(void *ctx, const struct wg_endpoint *src, uint8_t out[18])
{
    (void)ctx;
    const struct netaddr *a = &magic_src_of(src)->addr;
    size_t n = netaddr_ip_len(a->family);
    memcpy(out, a->ip, n);
    put_be16(out + n, a->port);
    return n + 2;
}
static void wg_reply(void *ctx, const struct wg_endpoint *src, const uint8_t *buf, size_t n)
{
    (void)ctx;
    magic_reply(magic_src_of(src), buf, n);
}
static void wg_endpoint(void *ctx, struct wg_peer *p, const struct wg_endpoint *src)
{
    (void)ctx;
    magic_recv_activity(&p->public_key, magic_src_of(src));
}
static size_t wg_priority(void *ctx, struct wg_peer *p, uint8_t *ip, size_t cap)
{
    (void)ctx;
    return engine_tsmp_priority(&p->public_key, ip, cap);
}
static const struct wg_cb wg_callbacks = {.output = wg_output,
                                          .deliver = wg_deliver,
                                          .endpoint = wg_endpoint,
                                          .timestamp = wg_timestamp,
                                          .endpoint_key = wg_endpoint_key,
                                          .reply = wg_reply,
                                          .priority = wg_priority,
                                          .session_state = engine_wg_peer_session};

/* Run WireGuard's timers, re-arm for the next one and note handshakes for status. */
static void wg_fire(struct loop_timer *t)
{
    (void)t;
    wg_due = 0;
    uint64_t now = loop_now();
    wg_tick(&engine_wg, now);
    uint64_t next = wg_next_deadline(&engine_wg);
    if (next == UINT64_MAX)
        loop_timer_stop(&wg_timer);
    else
        loop_timer_set(&wg_timer, next > now ? next - now : 0);
    engine_report_live_peers(wg_live_peers(&engine_wg));
}
/* WireGuard ran: fire its timer once before the loop next waits, not per packet. */
void engine_wg_changed(void)
{
    if (wg_due)
        return;
    wg_due = 1;
    loop_timer_set(&wg_timer, 0);
}
void engine_wg_restart(const struct node_private *node_priv)
{
    wg_close(&engine_wg);
    wg_init(&engine_wg, node_priv, engine_peers, NETMAP_MAX_PEERS, &wg_callbacks, NULL);
}
void engine_wg_stop(void)
{
    wg_expire_sending(&engine_wg);
    loop_timer_stop(&wg_timer);
    wg_due = 0;
}
void engine_wg_close(void)
{
    wg_close(&engine_wg);
}
size_t engine_wg_slot(const struct wg_peer *p)
{
    return (size_t)(p - engine_peers);
}
void engine_test_deliver(const struct node_public *peer, uint8_t *ip, size_t n)
{
    wg_callbacks.deliver(NULL, wg_lookup(&engine_wg, peer), ip, n);
}
size_t engine_test_priority(const struct node_public *peer, uint8_t *ip, size_t cap)
{
    return wg_callbacks.priority(NULL, wg_lookup(&engine_wg, peer), ip, cap);
}
int engine_test_has_peer(const struct node_public *peer)
{
    return wg_lookup(&engine_wg, peer) != NULL;
}
const struct wg_staged *engine_test_staged(const struct node_public *peer, unsigned *count)
{
    return wg_staged_newest(&engine_wg, wg_lookup(&engine_wg, peer), count);
}
#if WG_CRYPTO_WORKERS
/* Packets read for one direct peer, sealed as one group when the run ends. A job may sit in
 * the pipeline's group (pipe_tx_slot) rather than its transmit slot, its home. */
static struct {
    struct wg_work jobs[MAGIC_TX_BATCH];
    uint8_t *home[MAGIC_TX_BATCH];
    unsigned count;
    struct wg_peer *peer;
} bulk_run;
enum {
    LEND_READS = 4 * MAGIC_TX_BATCH /* reads after which no send is lent, so the callback ends */
};
/* Move a packet read into the pipeline's group to its home, for a send that bypasses it. */
static uint8_t *settle(uint8_t *slot, uint8_t *home, size_t n)
{
    if (slot != home)
        memcpy(home + WG_HEADER_SIZE, slot + WG_HEADER_SIZE, n);
    return home;
}
/* Seal and queue the run; returns how many of its slots a helper may send. */
static unsigned end_run(void)
{
    struct magic_pipe_target target;
    unsigned eligible = 0;
    if (!bulk_run.count || !pipe_enabled() ||
        !magic_pipe_target(&bulk_run.peer->public_key, &target) ||
        !pipe_send(&engine_wg, bulk_run.peer, bulk_run.jobs, bulk_run.count, &target)) {
        for (unsigned i = 0; i < bulk_run.count; i++) {
            struct wg_work *j = &bulk_run.jobs[i];
            j->buf = settle(j->buf, bulk_run.home[i], j->n);
        }
        eligible = wg_send_run(&engine_wg, bulk_run.peer, bulk_run.jobs, bulk_run.count);
    }
    bulk_run.count = 0;
    bulk_run.peer = NULL;
    return eligible;
}
#endif
/* Where the next packet is read: straight into the pipeline's group when it is sending. */
static uint8_t *read_slot(uint8_t *home)
{
#if WG_CRYPTO_WORKERS
    uint8_t *slot = pipe_tx_slot(bulk_run.count);
    if (slot)
        return slot;
#endif
    return home;
}
#ifdef UTS_DATAPATH_PIPELINE
/* Resume a paused TUN even if only the rest of a frame already read into userspace remains. */
static void resume_tun(struct loop_timer *timer)
{
    if (!pipe_tx_room(2)) {
        loop_timer_set(timer, 1);
        return;
    }
    if (!loop_mod(&engine.tun, EPOLLIN) && tun_read_pending())
        engine_tun_ready(&engine.tun, EPOLLIN);
}
static struct loop_timer tun_retry = {.cb = resume_tun};

static int tun_tx_room(struct loop_fd *f)
{
    /* A peer change may finish the pending run and start another from this read. */
    if (pipe_tx_room(2))
        return 1;
    if (!loop_mod(f, 0))
        loop_timer_set(&tun_retry, 1);
    return 0;
}
#else
static inline int tun_tx_room(struct loop_fd *f)
{
    (void)f;
    return 1;
}
#endif
/* tstun's outbound checks and rewrites: 0 when they consumed or dropped the packet. */
static int outbound(struct packet *q, uint8_t *ip)
{
    if (q->proto == PROTO_TSMP) {
        metric_inc(TSTUN_OUT_TSMP);
        metric_inc(TSTUN_OUT_DROP);
        return 0;
    }
    if (engine_filter_self_disco(q)) {
        metric_inc(TSTUN_OUT_SELF_DISCO);
        metric_inc(TSTUN_OUT_DROP);
        return 0;
    }
    engine_ssh_snat(ip, q);
    if (netstack_vip_flags(&q->dst) & NETSTACK_VIP_ACTIVE) {
        metric_inc(TSTUN_OUT_DROP);
        if (q->proto == PROTO_TCP)
            engine_netstack_input(q);
        return 0;
    }
    if (engine_dns_receive(q) || engine_netstack_local(q) ||
        (__builtin_expect(conn25_configured(), 0) && !engine_conn25_out(q, ip)) ||
        !engine_filter_packet(ENGINE_FILTER_OUT, q)) {
        metric_inc(TSTUN_OUT_DROP);
        return 0;
    }
    netlog_virtual(q, 0);
    engine_connreject_syn(q);
    return 1;
}
/* Read a batch from TUN, encrypting each packet in its own transmit slot, then send
 * the batch: magicsock coalesces it into a few UDP system calls. A frame the kernel
 * left for us to split is read to its end, sending as the slots fill. */
void engine_tun_ready(struct loop_fd *f, uint32_t events)
{
    (void)events;
    wg_tick(&engine_wg, loop_now());
    unsigned batch =
        PIPE_TX_GROUP < MAGIC_TX_BATCH && pipe_enabled() ? PIPE_TX_GROUP : MAGIC_TX_BATCH;
    unsigned budget = pipe_enabled() ? 16 * MAGIC_TX_BATCH : MAGIC_TX_BATCH;
    int check_room = 1;
    struct route_memo route = {0};
    for (unsigned i = 0, read = 0;; i++, read++) {
#if WG_CRYPTO_WORKERS
        if (bulk_run.count && (i == batch || !tun_read_pending())) {
            unsigned eligible = end_run();
            check_room = 1;
            if (read < LEND_READS && magic_submit_bulk(eligible)) {
                i = 0;
                budget = read + MAGIC_TX_BATCH;
            }
        }
#endif
        if (read >= budget && !tun_read_pending())
            break;
        if (check_room && !tun_tx_room(f))
            break;
        check_room = 0;
        if (i == batch) {
            magic_flush();
            i = 0;
        }
        uint8_t *home = magic_tx_slot(i), *slot = read_slot(home), *ip = slot + WG_HEADER_SIZE;
        ssize_t n = tun_read(ip, MAGIC_TX_SLOT - WG_HEADER_SIZE);
        if (n < 0)
            break;
        if (!n)
            continue;
        metric_inc(TSTUN_OUT);
        engine_capture(ENGINE_CAPTURE_LOCAL, ip, (size_t)n, NULL);
        struct packet q;
        if (!engine.running || packet_parse(&q, ip, (size_t)n) || !outbound(&q, ip))
            continue;
        struct wg_peer *p = memo_lookup(&route, &q.dst);
        if (!p)
            continue;
        engine_masq_snat(ip, &q);
#if WG_CRYPTO_WORKERS
        if ((pipe_enabled() || wg_workers_enabled()) &&
            (bulk_run.count || tun_read_pending() || pipe_sending())) {
            if (p != bulk_run.peer) {
                check_room = bulk_run.count != 0;
                if (check_room) /* ending the run may move the group the packet is in */
                    slot = settle(slot, home, (size_t)n);
                (void)end_run();
                bulk_run.peer = p;
            }
            if (bulk_run.count || magic_peer_direct(&p->public_key)) {
                bulk_run.home[bulk_run.count] = home;
                bulk_run.jobs[bulk_run.count++] = (struct wg_work){.buf = slot, .n = (size_t)n};
                continue;
            }
        }
        slot = settle(slot, home, (size_t)n);
#endif
        (void)wg_send(&engine_wg, p, slot, (size_t)n, MAGIC_TX_SLOT);
    }
#if WG_CRYPTO_WORKERS
    (void)end_run();
#endif
    pipe_publish();
    magic_tx_end();
    if (engine.running)
        engine_wg_changed();
}
/* The pipeline's receive side hands WireGuard packets from a UDP address. */
static const struct wg_endpoint *pipe_endpoint(const struct netaddr *addr)
{
    static struct magic_src src;
    src = (struct magic_src){.addr = *addr};
    return wg_endpoint_of(&src);
}
static void pipe_tick(void)
{
    wg_tick(&engine_wg, loop_now());
}
void engine_workers_init(void)
{
    static const struct pipe_host host = {&engine_wg, pipe_endpoint, pipe_tick, engine_wg_changed};
    pipe_stop();
    pipe_configure(wg_workers_init(), &host);
}
void engine_workers_close(void)
{
#ifdef UTS_DATAPATH_PIPELINE
    loop_timer_stop(&tun_retry);
#endif
    pipe_stop();
    wg_workers_close();
}
#if WG_CRYPTO_WORKERS
int engine_on_train(const struct magic_src *src, uint8_t *buf, size_t len, size_t stride)
{
    if (!engine.running)
        return 0;
    wg_tick(&engine_wg, loop_now());
    if (pipe_enabled() && pipe_receive(&src->addr, buf, len, stride)) {
        engine_wg_changed();
        return 1;
    }
    int handled = wg_open_train(&engine_wg, buf, len, stride, wg_endpoint_of(src));
    if (handled)
        engine_wg_changed();
    return handled;
}
#endif
void engine_on_recv(const struct magic_src *src, uint8_t *pkt, size_t n)
{
    if (!engine.running)
        return;
    wg_tick(&engine_wg, loop_now());
    (void)wg_input(&engine_wg, pkt, n, wg_endpoint_of(src));
    engine_wg_changed();
}
const struct node_public *engine_route_peer(const struct netaddr *ip)
{
    struct wg_peer *p = route_lookup(ip);
    return p ? &p->public_key : NULL;
}
uint8_t *engine_ip_buffer(void)
{
    return packet + WG_HEADER_SIZE;
}
void engine_send_packet(const struct node_public *peer, struct packet *q)
{
    if (!q->n || !engine.running)
        return;
    metric_inc(TSTUN_OUT);
    wg_tick(&engine_wg, loop_now());
    if (q->proto) {                 /* an undecodable packet goes out unrecorded */
        engine_filter_track_out(q); /* before SNAT, so the reply's tuple matches */
        engine_masq_snat(packet + WG_HEADER_SIZE, q);
        netlog_virtual(q, 0);
    }
    (void)wg_send(&engine_wg, wg_lookup(&engine_wg, peer), packet, q->n, sizeof packet);
    engine_wg_changed();
}
void engine_send_ip(const struct node_public *peer, size_t n)
{
    struct packet q;
    (void)packet_parse(&q, packet + WG_HEADER_SIZE, n); /* proto 0 when undecodable */
    engine_send_packet(peer, &q);
}
