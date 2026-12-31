/* Hold userspace forwarding SYNs until a bounded kernel dial succeeds, then relay.
 * After Tailscale v1.104.7 wgengine/netstack acceptTCP and forwardTCP.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/loop.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "engine/engine_dns.h"
#include "engine/engine_internal.h"
#include "metrics/metrics.h"
#include "netstack/netstack.h"
#include "proto/packet.h"
#include "tailcfg/tailcfg.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* Device limits replace the reference's 8192/5461 pending dials. Each of the 16
 * slots includes its two 2 KiB splice buffers; held SYNs reuse the first one.
 * Eight bulk relays leave eight slots for other work. A client holds at most
 * floor(2N/3) flows, dialing or relayed, and a full table evicts for a client
 * holding fewer (engine_forward_victim). */
enum {
    TCP_FORWARD_FLOWS = 16,
    TCP_FORWARD_PER_CLIENT = TCP_FORWARD_FLOWS * 2 / 3,
    TCP_FORWARD_HANDSHAKE_MS = 30000,
    TCP_FORWARD_DIALING = 1,
    TCP_FORWARD_HANDSHAKE,
    TCP_FORWARD_RELAY
};
struct tcp_forward_listener {
    struct conn_listener listener;
    unsigned refs;
};
struct tcp_forward_flow {
    struct netstack_address *address;
    struct tcp_forward_listener *listener;
    struct loop_timer timer;
    struct conn_splice splice;
    uint32_t born;
    uint16_t syn_size;
    struct netaddr src, dst, identity;
    uint8_t state, local;
};
static struct tcp_forward_flow tcp_forward_flows[TCP_FORWARD_FLOWS];
static struct tcp_forward_listener tcp_forward_listeners[TCP_FORWARD_FLOWS];

static void release(struct tcp_forward_flow *f)
{
    loop_timer_stop(&f->timer);
    if (f->state == TCP_FORWARD_HANDSHAKE)
        netstack_cancel_accept(&f->src, &f->dst);
    conn_close(&f->splice.side[0]);
    conn_close(&f->splice.side[1]);
    if (f->listener && !--f->listener->refs)
        conn_unlisten(&f->listener->listener);
    netstack_address_release(f->address);
    memset(f, 0, sizeof *f);
}
static void relayed(struct conn_splice *s)
{
    release(container_of(s, struct tcp_forward_flow, splice));
}
static void handshake_timeout(struct loop_timer *timer)
{
    release(container_of(timer, struct tcp_forward_flow, timer));
}
static struct conn *accept_forward(struct conn_listener *l, const struct netaddr *peer)
{
    for (unsigned i = 0; i < TCP_FORWARD_FLOWS; i++) {
        struct tcp_forward_flow *f = &tcp_forward_flows[i];
        if (f->state != TCP_FORWARD_HANDSHAKE || !netaddr_equal(&f->src, peer) ||
            !netaddr_equal(&f->dst, &l->addr))
            continue;
        loop_timer_stop(&f->timer);
        f->state = TCP_FORWARD_RELAY;
        f->splice.buffer[0].used = 0;
        conn_splice_tcp(&f->splice, relayed);
        return &f->splice.side[0];
    }
    return NULL;
}
static int listen_forward(struct tcp_forward_flow *f)
{
    struct tcp_forward_listener *free = NULL;
    for (unsigned i = 0; i < TCP_FORWARD_FLOWS; i++) {
        struct tcp_forward_listener *l = &tcp_forward_listeners[i];
        if (l->refs && netaddr_equal(&l->listener.addr, &f->dst)) {
            l->refs++;
            f->listener = l;
            return 0;
        }
        if (!l->refs)
            free = l;
    }
    if (!free)
        return -1;
    free->listener = (struct conn_listener){.addr = f->dst, .accept = accept_forward};
    if (conn_listen(&free->listener))
        return -1;
    free->refs = 1;
    f->listener = free;
    return 0;
}
static void dial_ready(struct conn *c, unsigned events)
{
    struct tcp_forward_flow *f = container_of(c, struct tcp_forward_flow, splice.side[1]);
    if (f->state != TCP_FORWARD_DIALING)
        return;
    if (events == CONN_HUP || listen_forward(f)) {
        netstack_reject(f->splice.buffer[0].data, f->syn_size);
        release(f);
        return;
    }
    f->state = TCP_FORWARD_HANDSHAKE;
    f->timer.cb = handshake_timeout;
    loop_timer_set(&f->timer, TCP_FORWARD_HANDSHAKE_MS);
    netstack_input(f->splice.buffer[0].data, f->syn_size);
}
static int live_flow(unsigned i, struct netaddr *client, uint32_t *born)
{
    const struct tcp_forward_flow *f = &tcp_forward_flows[i];
    *client = f->src;
    *born = f->born;
    return f->state;
}
static struct tcp_forward_flow *free_flow(const struct netaddr *client)
{
    if (engine_forward_held(TCP_FORWARD_FLOWS, live_flow, client) >= TCP_FORWARD_PER_CLIENT) {
        metric_inc(TCP_FORWARD_CLIENT_LIMIT);
        return NULL;
    }
    for (unsigned i = 0; i < TCP_FORWARD_FLOWS; i++)
        if (!tcp_forward_flows[i].state)
            return &tcp_forward_flows[i];
    int victim = engine_forward_victim(TCP_FORWARD_FLOWS, live_flow, client);
    if (victim < 0) {
        metric_inc(TCP_FORWARD_LIMIT);
        return NULL;
    }
    release(&tcp_forward_flows[victim]);
    return &tcp_forward_flows[victim];
}
static void start_forward(struct tcp_forward_flow *f, const struct packet *q)
{
    f->src = q->src;
    f->dst = q->dst;
    f->local = (uint8_t)netstack_local_ip(&q->dst);
    if (!f->local && !tailcfg_service_ip(&q->dst)) {
        f->address = netstack_address_acquire(&q->dst);
        if (!f->address)
            return;
    }
    f->state = TCP_FORWARD_DIALING;
    f->born = engine_forward_born();
    f->syn_size = (uint16_t)q->n;
    memcpy(f->splice.buffer[0].data, q->b, q->n);
    struct netaddr target = q->dst;
    if (netaddr_is_via(&target))
        target = netaddr_unmap_via(&target);
    else if (tailcfg_service_ip(&target))
        target = engine_quad100_target(&target);
    else if (netaddr_is_tailscale(&target)) {
        target = (struct netaddr){.family = AF_INET, .ip = {127, 0, 0, 1}, .port = q->dst.port};
    }
    struct conn *backend = &f->splice.side[1];
    backend->ready = dial_ready;
    struct netaddr identity;
    /* Linux assigns the source port in connect(). The backend can accept and ask
     * LocalAPI about it before the daemon dispatches the connection's readiness. */
    if (conn_dial_bare(backend, &target) ||
        (f->local &&
         (conn_sockname(backend, &identity) || engine_tcp_forward_identity(&identity)))) {
        netstack_reject(f->splice.buffer[0].data, f->syn_size);
        release(f);
        return;
    }
    if (f->local)
        f->identity = identity;
}
int engine_tcp_forward_input(const struct packet *q)
{
    if (q->proto != PROTO_TCP || netstack_vip_flags(&q->dst))
        return 0;
    if (tailcfg_service_ip(&q->dst) ? !engine_quad100_loopback(q)
                                    : !conn_userspace() && !netaddr_is_via(&q->dst))
        return 0;
    /* gVisor drops IPv4-mapped addresses (RFC 6890), and a kernel AF_INET6 dial would
     * reach this host's IPv4 LAN and loopback past the IPv4 exclusions. */
    if (q->n > TAILCFG_MTU || netaddr_is_4in6(&q->dst))
        return 1;
    for (unsigned i = 0; i < TCP_FORWARD_FLOWS; i++) {
        struct tcp_forward_flow *f = &tcp_forward_flows[i];
        if (!f->state || !netaddr_equal(&f->src, &q->src) || !netaddr_equal(&f->dst, &q->dst))
            continue;
        if (q->flags & PACKET_TCP_FLAG_RST) {
            release(f);
            return 0;
        }
        return f->state == TCP_FORWARD_DIALING;
    }
    int forwarding = 0;
    for (unsigned i = 0; i < TCP_FORWARD_FLOWS; i++)
        if (tcp_forward_listeners[i].refs &&
            netaddr_equal(&tcp_forward_listeners[i].listener.addr, &q->dst))
            forwarding = 1;
    if ((q->flags &
         (PACKET_TCP_FLAG_FIN | PACKET_TCP_FLAG_SYN | PACKET_TCP_FLAG_RST | PACKET_TCP_FLAG_ACK)) !=
            PACKET_TCP_FLAG_SYN ||
        (!forwarding && netstack_tcp_in_use(&q->dst)))
        return 0;
    size_t header = packet_tcp_header_len(q->b + q->offset), length = q->n - q->offset;
    if (header < PACKET_TCP_HEADER_LEN || header > length || !packet_transport_ok(q, length))
        return 1;
    if (netaddr_is_via(&q->dst) && !engine_via_target_allowed(&q->dst)) {
        struct netstack_address *address = netstack_address_acquire(&q->dst);
        if (address) {
            netstack_reject(q->b, q->n);
            netstack_address_release(address);
        }
        return 1;
    }
    struct tcp_forward_flow *f = free_flow(&q->src);
    if (f)
        start_forward(f, q);
    return 1;
}
int engine_tcp_forward_identity(struct netaddr *addr)
{
    for (unsigned i = 0; i < TCP_FORWARD_FLOWS; i++) {
        const struct tcp_forward_flow *f = &tcp_forward_flows[i];
        if (f->state && f->local && netaddr_equal(&f->identity, addr)) {
            *addr = f->src;
            addr->port = 0;
            return 1;
        }
    }
    return 0;
}
void engine_tcp_forward_clear(void)
{
    for (unsigned i = 0; i < TCP_FORWARD_FLOWS; i++)
        if (tcp_forward_flows[i].state)
            release(&tcp_forward_flows[i]);
}
