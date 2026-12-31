/* magicsock WireGuard-only peers: they speak no disco, so their path is chosen by
 * ICMP echo round trips and confirmed by authenticated WireGuard receives. Ported from
 * Tailscale wgengine/magicsock (endpoint.go).
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/key.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "base/sock.h"
#include "magic/magic_internal.h"
#include "magic/magic_net_internal.h"
#include "magic/magic_netlog.h"
#include "magic/magic_path.h"
#include "magic/magicsock.h"
#include "proto/packet.h"
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

/* endpoint.go's WireGuard-only timings, ms. */
enum {
    RECV_TRUST_MS = 5000,              /* an authenticated receive trusts its source this long */
    PICK_TRUST_MS = 1000,              /* a pick is kept this long before choosing again */
    WIREGUARD_PING_INTERVAL_MS = 5000, /* wireguardPingInterval: when the oldest ping is stale */
    PING_ROUND_MS = 10000 /* sendWireGuardOnlyPingsLocked: at most one round this often */
};
enum {
    ICMP_READ_BATCH = 64 /* replies read per wakeup */
};
/* Raw ICMP sockets are opened on demand; failure leaves random UDP selection
 * usable on routers without CAP_NET_RAW. No socket or buffer per peer. */
static struct loop_fd icmp[NETADDR_SLOTS] = {{.fd = -1}, {.fd = -1}};

/* Called only after WireGuard authenticates a packet, before its reply is
 * sent. WireGuard-only endpoints have no disco pong to confirm their path. */
void magic_recv_activity(const struct node_public *peer, const struct magic_src *src)
{
    struct path *p = magic_path_get(peer);
    if (p && !src->derp_node)
        magic_netlog_bind(p, &(struct magic_addr){src->addr, src->vni});
    if (!p || !p->wireguard_only || src->derp_node || src->vni)
        return;
    p->best.addr = (struct magic_addr){src->addr, 0};
    uint64_t now = loop_now();
    magic_path_touch(p, now);
    p->trust_until = now + RECV_TRUST_MS;
}
static void icmp_ready(struct loop_fd *f, uint32_t events)
{
    (void)events;
    enum netaddr_slot slot = f == &icmp[NETADDR_V6] ? NETADDR_V6 : NETADDR_V4;
    bool v6 = slot == NETADDR_V6;
    for (int batch = 0; batch < ICMP_READ_BATCH; batch++) {
        uint8_t buf[PACKET_IP4_HEADER_MAX +
                    PACKET_ICMP_ECHO_SIZE]; /* an empty echo after any IPv4 header */
        union sockaddr_inet src;
        socklen_t len = sizeof src;
        ssize_t n = recvfrom(f->fd, buf, sizeof buf, MSG_TRUNC, &src.sa, &len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return;
        const uint8_t *id = (size_t)n <= sizeof buf
            ? packet_icmp_echo_reply(buf, (size_t)n, netaddr_slot_family(slot))
            : NULL;
        if (!id)
            continue;
        const void *ip = v6 ? (const void *)&src.v6.sin6_addr : (const void *)&src.v4.sin_addr;
        uint64_t now = loop_now_us();
        for (struct path *p = NULL; (p = magic_path_next(p));) {
            if (!p->wireguard_only)
                continue;
            for (size_t j = 0; j < PATH_PINGS; j++) {
                struct ping *s = &p->pings[j];
                if (!s->used || s->purpose != MAGIC_PING_WIREGUARD ||
                    s->to.ap.family != netaddr_slot_family(slot) ||
                    memcmp(s->to.ap.ip, ip, netaddr_ip_len(s->to.ap.family)) != 0 ||
                    memcmp(s->txid, id, PACKET_ICMP_ECHO_ID_SIZE) != 0)
                    continue;
                s->used = 0;
                struct ep *ep = magic_ep_find(p, &s->to.ap);
                uint64_t latency = now - s->at_us;
                if (ep && latency < MAGIC_PING_TIMEOUT_MS * UINT64_C(1000))
                    ep->by_mode.latency_us = latency ? (uint32_t)latency : 1;
            }
        }
    }
}
/* sendWireGuardOnlyPingsLocked: latest RTT per candidate, at most one round
 * per ten seconds. The existing ping slots bound all outstanding work. */
static void wireguard_pings(struct path *p, uint64_t now)
{
    if (p->last_full_ping && now - p->last_full_ping <= PING_ROUND_MS)
        return;
    p->last_full_ping = now;
    for (size_t i = 0; i < PATH_EPS; i++) {
        struct ep *ep = &p->eps[i];
        if (!ep->addr.family)
            continue;
        enum netaddr_slot slot = netaddr_slot(ep->addr.family);
        bool v6 = slot == NETADDR_V6;
        if (magic_socket_fd(slot) < 0)
            continue;
        ep->last_ping = now;
        struct loop_fd *f = &icmp[slot];
        if (f->fd < 0) {
            f->fd = socket(netaddr_slot_family(slot), SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
                           v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP);
            if (f->fd < 0)
                continue;
            (void)sock_set_mark(f->fd, SOCK_BYPASS_MARK);
            f->events = EPOLLIN;
            f->cb = icmp_ready;
            if (loop_add(f)) {
                close(f->fd);
                f->fd = -1;
                continue;
            }
        }
        struct ping *s = &p->pings[i];
        memset(s, 0, sizeof *s);
        s->to.ap = ep->addr;
        s->purpose = MAGIC_PING_WIREGUARD;
        s->at_us = loop_now_us();
        random_bytes(s->txid, PACKET_ICMP_ECHO_ID_SIZE);
        uint8_t msg[PACKET_ICMP_ECHO_SIZE];
        packet_icmp_echo(msg, ep->addr.family, s->txid);
        struct netaddr to = ep->addr;
        to.port = 0;
        union sockaddr_inet addr;
        socklen_t len = netaddr_sockaddr(&to, &addr);
        s->used = sendto(f->fd, msg, sizeof msg, 0, &addr.sa, len) == sizeof msg;
        if (s->used)
            magic_arm(now + MAGIC_PING_TIMEOUT_MS);
    }
}
/* addrForWireGuardSendLocked: use the lowest measured RTT, preferring IPv6
 * on ties; without measurements pick randomly for one second. Authenticated
 * receive activity extends that trust, even when ICMP is unavailable. */
void magic_wireguard_addr(struct path *p, uint64_t now)
{
    if (p->best.addr.ap.family && now <= p->trust_until)
        return;
    struct ep *best = NULL, *random = NULL;
    unsigned count = 0;
    uint64_t oldest = now;
    for (size_t i = 0; i < PATH_EPS; i++) {
        struct ep *ep = &p->eps[i];
        if (!ep->addr.family)
            continue;
        uint32_t r;
        random_bytes(&r, sizeof r);
        /* Reservoir sampling; the first candidate is always taken (r % 1 == 0). */
        count++;
        if (!random || r % count == 0)
            random = ep;
        if (ep->last_ping < oldest)
            oldest = ep->last_ping;
        uint32_t latency = ep->by_mode.latency_us;
        if (latency &&
            (!best || latency < best->by_mode.latency_us ||
             (latency == best->by_mode.latency_us && ep->addr.family == AF_INET6)))
            best = ep;
    }
    if (!count)
        return;
    p->best.addr = (struct magic_addr){(best ? best : random)->addr, 0};
    p->trust_until = now + PICK_TRUST_MS;
    if (count > 1 && now - oldest > WIREGUARD_PING_INTERVAL_MS)
        wireguard_pings(p, now);
}
void magic_icmp_close(void)
{
    for (enum netaddr_slot slot = NETADDR_V4; slot < NETADDR_SLOTS; slot++)
        loop_close(&icmp[slot]);
}
