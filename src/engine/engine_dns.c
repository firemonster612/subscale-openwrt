/* Serve Quad100 before the outbound filter: DNS over UDP datagrams and length-framed conn
 * streams, from the snapshot engine_dns_config.c keeps, and echo requests. Packet
 * interception follows Tailscale net/tstun and wgengine/netstack.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _DEFAULT_SOURCE
#include "engine/engine_dns.h"
#include "base/bytes.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "conn/conn.h"
#include "conn25/conn25.h"
#include "dns/dns.h"
#include "dns/dns_fwd.h"
#include "dns/dns_os.h"
#include "engine/engine.h"
#include "engine/engine_capture.h"
#include "engine/engine_internal.h"
#include "metrics/metrics.h"
#include "netstack/netstack.h"
#include "os/tun.h"
#include "proto/packet.h"
#include "tailcfg/tailcfg.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>

struct dns_client {
    uint64_t deadline;
    size_t received, txlen, txsent;
    uint8_t *tx;
    struct loop_timer timer;
    struct conn stream;
    struct netaddr src, dst;
    uint8_t used, tcp, pending;
    uint8_t *rx;
};
/* Streams, each with its tcp_buffers entry, and forwarded UDP queries. */
static struct dns_client tcp_clients[DNS_FWD_QUERIES], udp_clients[DNS_FWD_QUERIES];
enum {
    DNS_TCP_QUERY = 4096,
    DNS_CLIENT_MS = 30000,  /* a forwarded UDP query's lifetime, and a new stream's age */
    DNS_TCP_IDLE_MS = 45000 /* how long a stream may wait for its next query's bytes */
};
static uint8_t tcp_buffers[DNS_FWD_QUERIES][DNS_TCP_QUERY + 2];
static uint8_t answer[DNS_FWD_PACKET], transport[TUN_MTU - 40];
static void free_reply(struct dns_client *c)
{
    if (c->tx && c->tx != c->rx)
        munmap(c->tx, c->txlen);
    c->tx = c->rx;
}
static void forget(struct dns_client *c)
{
    free_reply(c);
    dns_fwd_cancel(c);
    loop_timer_stop(&c->timer);
    conn_close(&c->stream);
    c->used = 0;
}

void engine_dns_cancel(enum engine_dns_cancel what)
{
    dns_fwd_cancel_all();
    for (unsigned i = 0; i < DNS_FWD_QUERIES; i++) {
        if (udp_clients[i].used)
            forget(&udp_clients[i]);
        struct dns_client *c = &tcp_clients[i];
        if (!c->used)
            continue;
        if (what == ENGINE_DNS_CANCEL_ALL)
            forget(c);
        else if (c->pending) {
            c->pending = 0;
            conn_wake(&c->stream);
        }
    }
}
static void transmit(struct dns_client *c)
{
    while (c->txsent < c->txlen) {
        ssize_t n = conn_write(&c->stream, c->tx + c->txsent, c->txlen - c->txsent);
        if (n < 0 && errno == EAGAIN)
            return;
        if (n <= 0) {
            forget(c);
            return;
        }
        c->txsent += (size_t)n;
    }
    free_reply(c);
    c->txlen = c->txsent = 0;
    conn_wake(&c->stream);
}
static void expiry(struct loop_timer *t)
{
    forget(container_of(t, struct dns_client, timer));
}
/* Preserve the whole DNS datagram, fragmenting only at the IP layer, like netstack. */
static void send_udp(struct dns_client *c, const uint8_t *p, size_t n)
{
    int v4 = c->src.family == AF_INET;
    size_t fh = v4 ? 0 : 8; /* IPv6 carries the fragment offset in an extension header */
    if (n > (v4 ? 65507u : 65527u))
        return;
    uint8_t udp[8];
    put_be16(udp, c->dst.port);
    put_be16(udp + 2, c->src.port);
    put_be16(udp + 4, (uint16_t)(n + 8));
    put_be16(udp + 6, 0);
    size_t bytes = netaddr_ip_len(c->src.family);
    uint32_t sum = (uint32_t)n + 8 + PROTO_UDP;
    sum += (uint16_t)~packet_checksum(c->src.ip, bytes, 0);
    sum += (uint16_t)~packet_checksum(c->dst.ip, bytes, 0);
    sum += (uint16_t)~packet_checksum(udp, sizeof udp, 0);
    uint16_t check = packet_checksum(p, n, sum);
    put_be16(udp + 6, check ? check : 65535);
    uint32_t id;
    random_bytes(&id, sizeof id);
    size_t max = (sizeof transport - fh) & ~(size_t)7;
    for (size_t off = 0; off < n + 8;) {
        size_t take = n + 8 - off;
        if (take > max)
            take = max;
        size_t prefix = off ? 0 : 8;
        if (prefix)
            memcpy(transport + fh, udp, prefix);
        memcpy(transport + fh + prefix, p + (off ? off - 8 : 0), take - prefix);
        uint16_t fragment = (uint16_t)(off | (off + take < n + 8));
        if (fh) {
            memset(transport, 0, fh);
            transport[0] = PROTO_UDP;
            put_be16(transport + 2, fragment);
            put_be32(transport + 4, id);
        }
        const struct engine_ip header = {
            .family = c->src.family,
            .src = c->dst.ip,
            .dst = c->src.ip,
            .proto = v4 ? PROTO_UDP : PROTO_IPV6_FRAGMENT,
            .id = (uint16_t)id,
            .frag = (uint16_t)((off >> 3) | (off + take < n + 8 ? 0x2000 : 0))};
        size_t reply = engine_build_ip(&header, transport, take + fh);
        if (reply)
            engine_capture(ENGINE_CAPTURE_TO_LOCAL, engine_ip_buffer(), reply, NULL);
        engine_inject_ip(reply);
        off += take;
    }
}
static void replied(void *ctx, const uint8_t *p, size_t n)
{
    struct dns_client *c = ctx;
    c->pending = 0;
    p = conn25_dns_rewrite(p, &n);
    if (!n) {
        if (!c->tcp)
            forget(c);
        else
            conn_wake(&c->stream);
        return;
    }
    if (c->tcp) {
        c->tx = c->rx;
        if (n + 2 > DNS_TCP_QUERY + 2u) {
            c->tx = mmap(NULL, n + 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (c->tx == MAP_FAILED) {
                c->tx = NULL;
                forget(c);
                return;
            }
        }
        put_be16(c->tx, (uint16_t)n);
        memcpy(c->tx + 2, p, n);
        c->txlen = n + 2;
        c->txsent = 0;
        transmit(c);
        return;
    }
    send_udp(c, p, n);
    forget(c);
}
static struct dns_client *allocate(const struct packet *p, int tcp);
static void query(struct dns_client *c, const struct packet *q, const uint8_t *p, size_t n)
{
    struct dns_forward f;
    const struct dns_config *active = dns_os_config();
    struct dns_config config = *active;
    config.now = (uint32_t)time(NULL);
    metric_inc(DNS_LOCAL);
    int len = dns_query(&config, p, n, answer, sizeof answer, &f);
    if (len > 0) {
        if (c->tcp)
            answer[2] &= (uint8_t)~2;
        replied(c, answer, (size_t)len);
    } else if (len == DNS_FORWARD) {
        if (q) {
            c = allocate(q, 0);
            if (!c)
                return;
        }
        c->pending = 1;
        if (dns_fwd_start(active, &f, p, n, c->tcp ? DNS_FWD_TCP : DNS_FWD_UDP,
                          (struct dns_fwd_completion){.done = replied, .ctx = c})) {
            c->pending = 0;
            if (!c->tcp)
                forget(c);
        }
    } else if (!c->tcp)
        forget(c);
}
static struct dns_client *allocate(const struct packet *p, int tcp)
{
    struct dns_client *oldest = NULL, *pool = tcp ? tcp_clients : udp_clients;
    for (unsigned i = 0; i < DNS_FWD_QUERIES; i++) {
        struct dns_client *c = &pool[i];
        if (c->used) {
            if (!oldest || c->deadline < oldest->deadline)
                oldest = c;
            continue;
        }
        oldest = c;
        break;
    }
    if (oldest && (!oldest->used || tcp)) {
        struct dns_client *c = oldest;
        if (c->used)
            forget(c); /* Keep accepting TCP when idle clients fill its budget. */
        c->src = p->src;
        c->dst = p->dst;
        c->used = 1;
        c->tcp = (uint8_t)tcp;
        c->pending = 0;
        c->rx = tcp ? tcp_buffers[c - tcp_clients] : NULL;
        c->tx = c->rx;
        c->received = c->txlen = c->txsent = 0;
        c->deadline = loop_now() + DNS_CLIENT_MS;
        c->timer.cb = expiry;
        loop_timer_set(&c->timer, DNS_CLIENT_MS);
        return c;
    }
    return NULL;
}
/* tstun answers service-address echoes before netstack absorbs everything else. */
static void answer_echo(const struct packet *q, const uint8_t *p, size_t n)
{
    if (n < 8 || n > TUN_MTU - q->offset || !packet_is_echo_request(q))
        return;
    uint8_t *reply = engine_ip_buffer() + packet_ip_header_len(q->src.family);
    memmove(reply, p, n);
    reply[0] = q->proto == PROTO_ICMP4 ? PACKET_ICMP4_ECHO_REPLY : PACKET_ICMP6_ECHO_REPLY;
    const struct engine_ip header = {
        .family = q->src.family, .src = q->dst.ip, .dst = q->src.ip, .proto = q->proto};
    engine_inject_ip(engine_build_ip(&header, reply, n));
}
static void receive_udp(const struct packet *q, const uint8_t *p, size_t n)
{
    if (q->dst.port != 53 || !engine_dns_current() || n < 8)
        return;
    unsigned len = be16(p + 4);
    if (len < 8 || len > n || len - 8 > DNS_FWD_PACKET || !be16(p + 6))
        return;
    if (!packet_transport_ok(q, len))
        return;
    struct dns_client c = {.src = q->src, .dst = q->dst};
    query(&c, q, p + 8, len - 8);
}
static void tcp_ready(struct conn *stream, unsigned events)
{
    (void)events;
    struct dns_client *c = container_of(stream, struct dns_client, stream);
    if (c->txlen) {
        transmit(c);
        if (!c->used || c->txlen)
            return;
    }
    while (!c->pending && !c->txlen) {
        size_t want = c->received < 2 ? 2 : be16(c->rx) + 2u;
        if (want < 14 && c->received >= 2) {
            forget(c);
            return;
        }
        if (want > DNS_TCP_QUERY + 2u) {
            forget(c);
            return;
        }
        ssize_t n = conn_read(stream, c->rx + c->received, want - c->received);
        if (n < 0 && errno == EAGAIN)
            return;
        if (n <= 0) {
            forget(c);
            return;
        }
        c->received += (size_t)n;
        c->deadline = loop_now() + DNS_TCP_IDLE_MS;
        loop_timer_set(&c->timer, DNS_TCP_IDLE_MS);
        if (c->received < 2 || c->received != be16(c->rx) + 2u)
            continue;
        c->received = 0;
        query(c, NULL, c->rx + 2, want - 2);
        if (!c->used)
            return;
    }
}
struct conn *engine_dns_accept(struct conn_listener *l, const struct netaddr *peer)
{
    if (!engine_dns_current())
        return NULL;
    struct packet q = {.src = *peer, .dst = l->addr};
    struct dns_client *c = allocate(&q, 1);
    if (!c)
        return NULL;
    c->stream.ready = tcp_ready;
    loop_timer_set(&c->timer, DNS_TCP_IDLE_MS);
    return &c->stream;
}
int engine_dns_receive(const struct packet *q)
{
    if (!tailcfg_service_ip(&q->dst))
        return 0;
    if (engine_quad100_loopback(q)) {
        engine_netstack_input(q);
        return 1;
    }
    if (q->proto == PROTO_TCP) {
        if (netstack_wants(q))
            engine_netstack_input(q);
        return 1;
    }
    const uint8_t *p = q->b + q->offset;
    size_t length =
        q->src.family == AF_INET ? be16(q->b + 2) : be16(q->b + 4) + packet_ip_header_len(AF_INET6);
    if (q->offset > length)
        return 1;
    size_t n = length - q->offset;
    answer_echo(q, p, n);
    if (q->proto == PROTO_UDP)
        receive_udp(q, p, n);
    return 1;
}
