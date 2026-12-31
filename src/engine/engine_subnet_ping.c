/* Confirm subnet echo reachability with bounded child pings before answering the peer.
 * After Tailscale v1.104.7 wgengine/netstack userPing and netstack_userping.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/bytes.h"
#include "base/key.h"
#include "base/loop.h"
#include "base/loop_child.h"
#include "base/netaddr.h"
#include "base/proc.h"
#include "conn/conn.h"
#include "engine/engine_internal.h"
#include "proto/packet.h"
#include "tailcfg/tailcfg.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>

enum {
    SUBNET_PING_CHILDREN = 20,
    SUBNET_PING_TIMEOUT_MS = 3000
};
struct subnet_ping {
    struct loop_child child;
    uint64_t deadline;
    uint16_t n;
    bool local;
    uint8_t packet[TAILCFG_MTU];
};
static struct {
    struct loop_timer timeout;
    struct subnet_ping slots[SUBNET_PING_CHILDREN];
} subnet_pings;

static void answer(struct subnet_ping *p)
{
    struct packet q;
    if (packet_parse(&q, p->packet, p->n))
        return;
    const struct node_public *peer = p->local ? NULL : engine_route_peer(&q.src);
    if (!p->local && !peer)
        return;
    uint8_t *icmp = p->packet + q.offset;
    icmp[0] = q.proto == PROTO_ICMP4 ? PACKET_ICMP4_ECHO_REPLY : PACKET_ICMP6_ECHO_REPLY;
    /* The reply's IPv4 identification or IPv6 flow label inverts the request's. */
    const struct engine_ip header = {.family = q.src.family,
                                     .src = q.dst.ip,
                                     .dst = q.src.ip,
                                     .proto = q.proto,
                                     .id = (uint16_t)~be16(q.b + 4),
                                     .flow = ~be32(q.b)};
    size_t n = engine_build_ip(&header, icmp, q.n - q.offset);
    if (p->local)
        engine_inject_ip(n);
    else
        engine_send_ip(peer, n);
}
static void ping_exited(struct loop_fd *f, uint32_t events)
{
    (void)events;
    struct loop_child *child = container_of(f, struct loop_child, readiness);
    int status = loop_child_reap_watch(child, NULL);
    struct subnet_ping *p = container_of(child, struct subnet_ping, child);
    uint64_t deadline = p->deadline;
    p->deadline = 0;
    if (deadline && !status)
        answer(p);
}
static void ping_timeout(struct loop_timer *timer)
{
    uint64_t now = loop_now(), next = 0;
    timer->when = 0;
    for (unsigned i = 0; i < SUBNET_PING_CHILDREN; i++) {
        struct subnet_ping *p = &subnet_pings.slots[i];
        if (!p->deadline)
            continue;
        if (p->deadline > now) {
            if (!next || p->deadline < next)
                next = p->deadline;
        } else if (!loop_child_expire(&p->child)) {
            p->deadline = 0;
        }
    }
    if (next) {
        now = loop_now();
        loop_timer_set(timer, next > now ? next - now : 0);
    }
}
static pid_t spawn_ping(const struct netaddr *dst)
{
    char address[NETADDR_TEXT_MAX];
    if (netaddr_format(dst, address, sizeof address))
        return -1;
    const char *const args[] = {"ping", "-c", "1", "-W", "3", address, NULL};
    pid_t pid = -1;
    return proc_spawn(args[0], args, -1, -1, &pid) ? -1 : pid;
}
static int input(const struct packet *q, bool local)
{
    if (q->proto != PROTO_ICMP4 && q->proto != PROTO_ICMP6)
        return 0;
    int via = netaddr_is_via(&q->dst);
    if (!via && (!conn_userspace() || netaddr_is_tailscale(&q->dst)))
        return 0;
    if (via && q->proto == PROTO_ICMP6 && q->b[q->offset] != PACKET_ICMP6_ECHO_REQUEST)
        return 0;
    if (q->n > TAILCFG_MTU || (q->proto == PROTO_ICMP6) != (q->dst.family == AF_INET6) ||
        !packet_is_echo_request(q))
        return 1;
    if (!packet_transport_ok(q, q->n - q->offset))
        return 1;
    struct netaddr dst = q->dst;
    if (via) {
        if (!engine_via_target_allowed(&dst))
            return 1;
        dst = netaddr_unmap_via(&dst);
    }
    for (unsigned i = 0; i < SUBNET_PING_CHILDREN; i++) {
        struct subnet_ping *p = &subnet_pings.slots[i];
        if (loop_child_pid(&p->child))
            continue;
        pid_t pid = spawn_ping(&dst);
        if (pid < 0)
            return 1;
        loop_child_watch(&p->child, pid, ping_exited);
        p->deadline = loop_now() + SUBNET_PING_TIMEOUT_MS;
        p->n = (uint16_t)q->n;
        p->local = local;
        memcpy(p->packet, q->b, q->n);
        if (!subnet_pings.timeout.when) {
            subnet_pings.timeout.cb = ping_timeout;
            loop_timer_set(&subnet_pings.timeout, SUBNET_PING_TIMEOUT_MS);
        }
        break;
    }
    return 1;
}
int engine_subnet_ping_input(const struct packet *q)
{
    return input(q, false);
}
int engine_subnet_ping_local(const struct packet *q)
{
    return input(q, true);
}
void engine_subnet_ping_clear(void)
{
    loop_timer_stop(&subnet_pings.timeout);
    for (unsigned i = 0; i < SUBNET_PING_CHILDREN; i++) {
        struct subnet_ping *p = &subnet_pings.slots[i];
        /* Writing an idle slot would fault its page in. */
        if (!loop_child_pid(&p->child))
            continue;
        p->deadline = 0;
        loop_child_cancel(&p->child);
    }
}
