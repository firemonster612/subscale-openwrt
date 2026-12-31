/* The mapper's UDP socket to the gateway: open it, send on it, and handle the discovery and
 * mapping replies for NAT-PMP, PCP and SSDP that arrive on it.
 * Protocol behavior ported from Tailscale net/portmapper.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/lit.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/sock.h"
#include "metrics/metrics.h"
#include "portmap/portmap.h"
#include "portmap/portmap_igd.h"
#include "portmap/portmap_internal.h"
#include "portmap/portmap_pxp.h"
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    PMP_NOT_AUTHORIZED = 2,
    PMP_NETWORK_FAILURE = 3,
    PMP_OUT_OF_RESOURCES = 4,
    PCP_NOT_AUTHORIZED = 2,
    PCP_ADDRESS_MISMATCH = 12
};

static void pmp_probed(struct portmap_state *p, const struct portmap_pmp_reply *r)
{
    p->probe.protocols |= PORTMAP_PMP;
    p->pmp_seen_at = loop_now();
    p->pmp_ip.family = AF_INET;
    memcpy(p->pmp_ip.ip, r->public_ip, 4);
    portmap_trace_probe(p, PORTMAP_PMP, r->epoch);
    static const uint8_t unspecified[4];
    if (!memcmp(r->public_ip, unspecified, 4))
        p->pmp_ip.family = 0;
    if (p->lease.protocol == PORTMAP_PMP && r->epoch && r->epoch < p->epoch)
        portmap_withdraw(p);
}

static void pcp_probed(struct portmap_state *p, const struct portmap_pcp_reply *r)
{
    p->pcp_seen = 1;
    p->pcp_seen_at = loop_now();
    if (r->result)
        p->probe.protocols &= ~(unsigned)PORTMAP_PCP;
    else {
        p->probe.protocols |= PORTMAP_PCP;
        portmap_trace_probe(p, PORTMAP_PCP, r->epoch);
    }
    if (p->lease.protocol == PORTMAP_PCP && r->epoch && r->epoch < p->epoch)
        portmap_withdraw(p);
}

/* A NAT-PMP mapping takes two replies, the public address and the mapped port, in either
 * order; an error result in either header fails the attempt. */
static void pmp_reply(struct portmap_state *p, const uint8_t *b, size_t n)
{
    struct portmap_pmp_reply r;
    enum portmap_pxp_parse parsed = portmap_pmp_parse(b, n, &r);
    if (parsed == PXP_INVALID)
        return;
    if (p->phase == PORTMAP_PROBE) {
        if (r.op != (PXP_REPLY | PORTMAP_PMP_OP_ADDRESS)) {
            metric_inc(PORTMAP_PMP_OPCODE);
            return;
        }
        if (parsed != PXP_OK)
            return;
        if (!r.result) {
            metric_inc(PORTMAP_PMP_OK);
            pmp_probed(p, &r);
        } else if (r.result == PMP_NOT_AUTHORIZED)
            metric_inc(PORTMAP_PMP_AUTH);
        else if (r.result == PMP_NETWORK_FAILURE)
            metric_inc(PORTMAP_PMP_NETWORK);
        else if (r.result == PMP_OUT_OF_RESOURCES)
            metric_inc(PORTMAP_PMP_RESOURCES);
        else
            metric_inc(PORTMAP_PMP_CODE);
        return;
    }
    bool ours = r.op == (PXP_REPLY | PORTMAP_PMP_OP_ADDRESS) ||
        r.op == (PXP_REPLY | PORTMAP_PMP_OP_MAP_UDP);
    if (ours && r.result) {
        portmap_complete(p, ENOENT, 0);
        return;
    }
    if (r.result)
        return;
    static const uint8_t unspecified[4];
    if (parsed == PXP_OK && r.op == (PXP_REPLY | PORTMAP_PMP_OP_ADDRESS) &&
        memcmp(r.public_ip, unspecified, 4) != 0) {
        p->pending.family = AF_INET;
        memcpy(p->pending.ip, r.public_ip, 4);
    } else if (parsed == PXP_OK && r.op == (PXP_REPLY | PORTMAP_PMP_OP_MAP_UDP) &&
               r.internal_port == p->local_port && r.external_port && r.lifetime) {
        p->pending.port = r.external_port;
        p->lifetime = r.lifetime;
        p->epoch = r.epoch;
    }
    if (p->pending.family && p->pending.port && p->lifetime)
        portmap_complete(p, 0, p->lifetime);
}

static void pcp_reply(struct portmap_state *p, const uint8_t *b, size_t n)
{
    struct portmap_pcp_reply r;
    if (portmap_pcp_parse(b, n, &r) != PXP_OK)
        return;
    if (p->phase == PORTMAP_PROBE) {
        if (r.op != (PXP_REPLY | PORTMAP_PCP_OP_ANNOUNCE)) {
            metric_inc(PORTMAP_PCP_CODE);
            return;
        }
        if (!r.result)
            metric_inc(PORTMAP_PCP_OK);
        else if (r.result == PCP_NOT_AUTHORIZED)
            metric_inc(PORTMAP_PCP_AUTH);
        else if (r.result == PCP_ADDRESS_MISMATCH)
            metric_inc(PORTMAP_PCP_MISMATCH);
        else
            metric_inc(PORTMAP_PCP_CODE);
        pcp_probed(p, &r);
        return;
    }
    if (r.op != (PXP_REPLY | PORTMAP_PCP_OP_MAP) || !r.has_nonce ||
        memcmp(r.nonce, p->nonce, sizeof r.nonce) != 0)
        return;
    if (r.result) {
        portmap_complete(p, ENOENT, 0);
        return;
    }
    if (!r.has_map || r.protocol != PORTMAP_PCP_UDP || r.internal_port != p->local_port ||
        !r.external_port || !r.lifetime)
        return;
    p->pending = r.external_ip;
    p->pending.port = r.external_port;
    p->epoch = r.epoch;
    portmap_complete(p, 0, r.lifetime);
}

static void udp_reply(struct portmap_state *p, const uint8_t *b, size_t n, uint16_t port)
{
    if (port != PORTMAP_PXP_PORT) {
        struct portmap_meta m;
        if (p->phase != PORTMAP_PROBE || !memmem(b, n, LIT(":InternetGatewayDevice:")))
            return;
        metric_inc(PORTMAP_UPNP_RESPONSE);
        if (port != PORTMAP_SSDP_PORT)
            metric_inc(PORTMAP_UPNP_ALT_PORT);
        if (portmap_ssdp_parse(b, n, &m)) {
            metric_inc(PORTMAP_UPNP_PARSE);
            return;
        }
        metric_inc(PORTMAP_UPNP_OK);
        portmap_ssdp(p, &m, b, n);
        return;
    }
    if (p->phase == PORTMAP_PROBE)
        metric_inc(PORTMAP_PXP_RESPONSE);
    if (!n || (p->phase != PORTMAP_PROBE && p->phase != PORTMAP_PXP))
        return;
    unsigned protocol = p->attempt;
    if (p->phase == PORTMAP_PROBE)
        protocol = b[0] == PORTMAP_PCP_VERSION ? PORTMAP_PCP : PORTMAP_PMP;
    if (protocol == PORTMAP_PMP)
        pmp_reply(p, b, n);
    else if (protocol == PORTMAP_PCP)
        pcp_reply(p, b, n);
}
static void ready(struct loop_fd *f, uint32_t events)
{
    struct portmap_state *p = container_of(f, struct portmap_state, io);
    (void)events;
    for (unsigned count = 0; count < 32; count++) {
        struct sockaddr_in src = {0};
        socklen_t sl = sizeof src;
        uint8_t packet_buf[2048];
        ssize_t n =
            recvfrom(f->fd, packet_buf, sizeof packet_buf, MSG_TRUNC, (struct sockaddr *)&src, &sl);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return;
        if (n < 0) {
            portmap_complete(p, errno, 0);
            return;
        }
        if ((size_t)n > sizeof packet_buf)
            continue;
        if (p->phase == PORTMAP_PROBE && !p->first_reply)
            p->first_reply = loop_now();
        if (sl < sizeof src || src.sin_family != AF_INET ||
            (src.sin_port == htons(PORTMAP_PXP_PORT) &&
             memcmp(&src.sin_addr, p->gateway.ip, 4) != 0))
            continue;
        udp_reply(p, packet_buf, (size_t)n, ntohs(src.sin_port));
        /* Go checks its 50 ms collection window between receives; absent
         * further packets, the 250 ms socket deadline ends discovery. */
        if (p->phase == PORTMAP_PROBE && (p->probe.protocols & PORTMAP_PMP) &&
            (p->probe.protocols & PORTMAP_UPNP) && p->pcp_seen &&
            loop_now() - p->first_reply >= 50) {
            p->discovered = loop_now();
            portmap_map(p);
            return;
        }
        if (p->phase != PORTMAP_PROBE && p->phase != PORTMAP_PXP)
            return;
    }
}
int portmap_send_udp(struct portmap_state *p, uint16_t port, const void *data, size_t n,
                     const uint8_t *ip)
{
    struct netaddr a = p->gateway;
    a.port = port;
    if (ip)
        memcpy(a.ip, ip, 4);
    union sockaddr_inet sa;
    socklen_t len = netaddr_sockaddr(&a, &sa);
    ssize_t sent;
    do
        sent = sendto(p->io.fd, data, n, MSG_NOSIGNAL, &sa.sa, len);
    while (sent < 0 && errno == EINTR);
    return sent == (ssize_t)n ? 0 : -1;
}
int portmap_udp_open(struct portmap_state *p)
{
    portmap_close_fd(p);
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    (void)sock_set_mark(fd, SOCK_BYPASS_MARK); /* past an exit node's routes, as netns does */
    union sockaddr_inet sa;
    const struct netaddr wildcard = {.family = AF_INET};
    socklen_t n = netaddr_sockaddr(p->diagnostic ? &wildcard : &p->self, &sa);
    if (bind(fd, &sa.sa, n)) {
        int error = errno;
        close(fd);
        errno = error;
        return -1;
    }
    p->io = (struct loop_fd){.fd = fd, .events = EPOLLIN, .cb = ready};
    if (!loop_add(&p->io))
        return 0;
    close(fd);
    p->io.fd = -1;
    return -1;
}
