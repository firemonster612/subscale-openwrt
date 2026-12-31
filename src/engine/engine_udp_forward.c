/* Relay bounded userspace UDP flows through kernel sockets and retain their identities.
 * After Tailscale v1.104.7 wgengine/netstack forwardUDP.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/bytes.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/sock.h"
#include "conn/conn.h"
#include "engine/engine_dns.h"
#include "engine/engine_internal.h"
#include "netstack/netstack.h"
#include "netstack/netstack_udp.h"
#include "proto/packet.h"
#include "tailcfg/tailcfg.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    UDP_FORWARD_FLOWS = 64,
    UDP_FORWARD_IDLE_MS = 120000,
    UDP_FORWARD_DNS_IDLE_MS = 30000
};
struct udp_forward_flow {
    struct netstack_udp udp;
    struct netstack_address *address;
    struct loop_fd io;
    struct loop_timer timer;
    struct netaddr src, dst, identity;
    uint32_t born;
    uint8_t local, active;
};
static struct udp_forward_flow udp_forward_flows[UDP_FORWARD_FLOWS];

static void release(struct udp_forward_flow *f)
{
    loop_timer_stop(&f->timer);
    if (f->io.fd >= 0) {
        loop_del(&f->io);
        close(f->io.fd);
    }
    netstack_udp_close(&f->udp);
    netstack_address_release(f->address);
    memset(f, 0, sizeof *f);
}
static void expired(struct loop_timer *timer)
{
    release(container_of(timer, struct udp_forward_flow, timer));
}
static void extend(struct udp_forward_flow *f)
{
    loop_timer_set(&f->timer, f->dst.port == 53 ? UDP_FORWARD_DNS_IDLE_MS : UDP_FORWARD_IDLE_MS);
}
static struct netaddr target(const struct udp_forward_flow *f)
{
    if (f->local)
        return (struct netaddr){.family = AF_INET, .ip = {127, 0, 0, 1}, .port = f->dst.port};
    if (netaddr_is_via(&f->dst))
        return netaddr_unmap_via(&f->dst);
    if (tailcfg_service_ip(&f->dst))
        return engine_quad100_target(&f->dst);
    return f->dst;
}
static void receive_peer(struct netstack_udp *u, const void *data, size_t n)
{
    struct udp_forward_flow *f = container_of(u, struct udp_forward_flow, udp);
    struct netaddr dst = target(f);
    union sockaddr_inet sa;
    socklen_t len = netaddr_sockaddr(&dst, &sa);
    ssize_t sent = sendto(f->io.fd, data, n, MSG_NOSIGNAL, &sa.sa, len);
    if (sent == (ssize_t)n)
        extend(f);
    else if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
        release(f);
}
static void receive_kernel(struct loop_fd *io, uint32_t events)
{
    (void)events;
    struct udp_forward_flow *f = container_of(io, struct udp_forward_flow, io);
    for (;;) {
        uint8_t *buffer = engine_ip_buffer();
        ssize_t n = recv(io->fd, buffer, TAILCFG_MTU, MSG_TRUNC);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK)
                release(f);
            return;
        }
        netstack_udp_send(&f->udp, buffer, (size_t)n);
        extend(f);
    }
}
static int backend(struct udp_forward_flow *f)
{
    struct netaddr dst = target(f), local = {.family = dst.family, .port = f->src.port};
    if (f->local || (!netaddr_is_via(&f->dst) && netaddr_is_loopback(&dst))) {
        local = dst;
        local.port = f->src.port;
    }
    int fd = socket(dst.family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    union sockaddr_inet sa;
    socklen_t len = netaddr_sockaddr(&local, &sa);
    if (bind(fd, &sa.sa, len)) {
        local.port = 0;
        len = netaddr_sockaddr(&local, &sa);
        if (bind(fd, &sa.sa, len))
            goto fail;
    }
    len = sizeof sa;
    if (getsockname(fd, &sa.sa, &len))
        goto fail;
    f->identity = netaddr_from_sockaddr(&sa);
    if (f->local && engine_udp_forward_identity(&f->identity))
        goto fail;
    f->io.fd = fd;
    return 0;
fail:
    close(fd);
    return -1;
}
static void start(struct udp_forward_flow *f, const struct packet *q)
{
    f->src = q->src;
    f->dst = q->dst;
    f->local = (uint8_t)netstack_local_ip(&q->dst);
    if (!f->local && !tailcfg_service_ip(&q->dst)) {
        f->address = netstack_address_acquire(&q->dst);
        if (!f->address)
            return;
    }
    f->io = (struct loop_fd){.fd = -1, .events = EPOLLIN, .cb = receive_kernel};
    f->timer.cb = expired;
    f->udp.receive = receive_peer;
    if (backend(f) || netstack_udp_open(&f->udp, &f->src, &f->dst) || loop_add(&f->io)) {
        release(f);
        return;
    }
    f->active = 1;
    f->born = engine_forward_born();
    extend(f);
}
static int live_flow(unsigned i, struct netaddr *client, uint32_t *born)
{
    const struct udp_forward_flow *f = &udp_forward_flows[i];
    *client = f->src;
    *born = f->born;
    return f->active;
}
/* A free slot, or the one a full table evicts for client (engine_forward_victim). */
static struct udp_forward_flow *free_flow(const struct netaddr *client)
{
    for (unsigned i = 0; i < UDP_FORWARD_FLOWS; i++)
        if (!udp_forward_flows[i].active)
            return &udp_forward_flows[i];
    int victim = engine_forward_victim(UDP_FORWARD_FLOWS, live_flow, client);
    if (victim < 0)
        return NULL;
    release(&udp_forward_flows[victim]);
    return &udp_forward_flows[victim];
}
static int valid_udp6(const struct packet *q)
{
    size_t end = PACKET_IP6_HEADER_LEN + be16(q->b + PACKET_IP6_PAYLOAD_LEN_OFFSET);
    if (end < q->offset + PACKET_UDP_HEADER_LEN)
        return 0;
    const uint8_t *udp = q->b + q->offset;
    size_t len = end - q->offset;
    return be16(udp + PACKET_UDP_LEN_OFFSET) == len && be16(udp + PACKET_UDP_CSUM_OFFSET) &&
        packet_transport_ok(q, len);
}
int engine_udp_forward_input(const struct packet *q)
{
    if (q->proto != PROTO_UDP || netstack_vip_flags(&q->dst))
        return 0;
    if (tailcfg_service_ip(&q->dst) ? !engine_quad100_loopback(q)
                                    : !conn_userspace() && !netaddr_is_via(&q->dst))
        return 0;
    /* As engine_tcp_forward_input, drop IPv4-mapped destinations before any socket. */
    if (q->n > TAILCFG_MTU || netaddr_is_4in6(&q->dst) ||
        (q->dst.family == AF_INET6 && !valid_udp6(q)))
        return 1;
    for (unsigned i = 0; i < UDP_FORWARD_FLOWS; i++) {
        struct udp_forward_flow *f = &udp_forward_flows[i];
        if (f->active && netaddr_equal(&f->src, &q->src) && netaddr_equal(&f->dst, &q->dst))
            return 0;
    }
    if (netstack_udp_in_use(&q->src, &q->dst))
        return 0;
    if (netaddr_is_via(&q->dst) && !engine_via_target_allowed(&q->dst))
        return 1;
    struct udp_forward_flow *free = free_flow(&q->src);
    if (free) {
        start(free, q);
        if (free->active)
            return 0;
    }
    return 1;
}
int engine_udp_forward_identity(struct netaddr *addr)
{
    for (unsigned i = 0; i < UDP_FORWARD_FLOWS; i++) {
        const struct udp_forward_flow *f = &udp_forward_flows[i];
        if (f->active && f->local && netaddr_equal(&f->identity, addr)) {
            *addr = f->src;
            addr->port = 0;
            return 1;
        }
    }
    return 0;
}
void engine_udp_forward_clear(void)
{
    for (unsigned i = 0; i < UDP_FORWARD_FLOWS; i++)
        if (udp_forward_flows[i].active)
            release(&udp_forward_flows[i]);
}
