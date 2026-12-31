/* Integrate conn25's translations and errors with TUN and WireGuard injection.
 * After Tailscale feature/conn25/datapath.go and net/packet/icmp.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "engine/engine_conn25.h"
#include "base/key.h"
#include "base/netaddr.h"
#include "conn25/conn25.h"
#include "engine/engine_filter.h"
#include "engine/engine_internal.h"
#include "engine/engine_tsmp.h"
#include "filter/filter.h"
#include "os/tun.h"
#include "proto/packet.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

__attribute__((noinline)) int engine_conn25_filter_allow(const struct filter *filter, int direction,
                                                         const struct packet *q)
{
    if (!q->proto)
        return 0;
    struct netaddr dst = q->dst;
    netaddr_unmap(&dst);
    if (netaddr_is_multicast(&dst))
        return 0;
    if (direction == ENGINE_FILTER_IN)
        return conn25_transit_destination(&q->dst) && !filter_shields_up(filter, &q->src);
    if (!packet_restricted_link_local(&dst, q->dst.family) || !conn25_allow_link_local(&q->dst) ||
        filter_shields_up(filter, &q->dst))
        return 0;
    filter_track_out(filter, q);
    return 1;
}

__attribute__((noinline)) int engine_conn25_in(const struct node_public *peer, struct packet *q,
                                               uint8_t *ip)
{
    if (!conn25_source_allowed(peer, &q->src))
        return 0;
    if (conn25_from_peer(q, ip) != CONN25_PACKET_UNMAPPED)
        return 1;
    engine_send_ip(peer, engine_tsmp_reject_transit(q));
    return 0;
}

static void host_unreachable(const struct packet *q)
{
    enum {
        ICMP4_UNREACHABLE = 3,
        ICMP4_HOST_UNREACHABLE = 1,
        ICMP6_UNREACHABLE = 1,
        ICMP6_ADDRESS_UNREACHABLE = 3,
        ICMP_ERROR_HEADER = 8,
        ICMP6_QUOTE_MAX = TUN_MTU - PACKET_IP6_HEADER_LEN - ICMP_ERROR_HEADER
    };
    int v4 = q->src.family == AF_INET;
    uint8_t payload[ICMP_ERROR_HEADER + ICMP6_QUOTE_MAX] = {
        v4 ? ICMP4_UNREACHABLE : ICMP6_UNREACHABLE,
        v4 ? ICMP4_HOST_UNREACHABLE : ICMP6_ADDRESS_UNREACHABLE};
    size_t max = v4 ? q->offset + ICMP_ERROR_HEADER : ICMP6_QUOTE_MAX;
    size_t n = q->n < max ? q->n : max;
    memcpy(payload + ICMP_ERROR_HEADER, q->b, n);
    const struct engine_ip reply = {.family = q->src.family,
                                    .src = q->dst.ip,
                                    .dst = q->src.ip,
                                    .proto = v4 ? PROTO_ICMP4 : PROTO_ICMP6};
    engine_inject_ip(engine_build_ip(&reply, payload, ICMP_ERROR_HEADER + n));
}

__attribute__((noinline)) int engine_conn25_out(struct packet *q, uint8_t *ip)
{
    if (conn25_from_tun(q, ip) != CONN25_PACKET_UNMAPPED)
        return 1;
    host_unreachable(q);
    return 0;
}
