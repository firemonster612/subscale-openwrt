/* The engine's side of userspace networking: lwIP takes authenticated inbound
 * packets, and its output goes to peers. Without netstack (ts_omit_netstack)
 * this file is not built and engine_internal.h has no-op stand-ins.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/key.h"
#include "base/log.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "conn25/conn25.h"
#include "engine/engine.h"
#include "engine/engine_capture.h"
#include "engine/engine_conn25.h"
#include "engine/engine_dns.h"
#include "engine/engine_internal.h"
#include "netmap/netmap.h"
#include "netstack/netstack.h"
#include "proto/packet.h"
#include "tailcfg/tailcfg.h"
#include <stddef.h>
#include <stdint.h>

static void output(size_t n)
{
    struct packet q;
    if (!engine_running_map() || packet_parse(&q, engine_ip_buffer(), n))
        return;
    if (UTS_HAS_DRIVE && q.src.port == TAILCFG_DRIVE_PORT && tailcfg_service_ip(&q.src) &&
        engine_loopback_output(&q, n))
        return;
    if (tailcfg_service_ip(&q.src)) {
        engine_capture(ENGINE_CAPTURE_TO_LOCAL, q.b, q.n, NULL);
        engine_inject_ip(n);
        return;
    }
    if (engine_loopback_output(&q, n))
        return;
    if ((netstack_vip_flags(&q.src) || (netaddr_is_via(&q.src) && engine_via_advertised(&q.src))) &&
        netstack_local_ip(&q.dst)) {
        engine_inject_ip(n);
        return;
    }
    if (conn25_configured() && !engine_conn25_out(&q, engine_ip_buffer()))
        return;
    const struct node_public *peer = engine_route_peer(&q.dst);
    if (peer) {
        engine_capture(ENGINE_CAPTURE_TO_PEER, q.b, q.n, NULL);
        /* Tailscale v1.104.7 tstun.InjectOutbound bypasses the outbound filter. */
        engine_send_packet(peer, &q);
    }
}
static int is_peer(const struct netaddr *dst)
{
    const struct netmap *map = engine_running_map();
    return map &&
        (netstack_local_ip(dst) ||
         (UTS_HAS_DRIVE && dst->port == TAILCFG_DRIVE_PORT && tailcfg_service_ip(dst)) ||
         (netstack_vip_flags(dst) & NETSTACK_VIP_ACTIVE) || engine_peer_for_ip(map, dst));
}
void engine_netstack_init(const char *tun)
{
    engine_quad100_init();
    netstack_init(engine_ip_buffer(), output);
    netstack_userspace(tun ? NULL : is_peer);
}
int engine_netstack_reconfig(const struct netmap *nm)
{
    if (!nm) {
        engine_tcp_forward_clear();
        engine_udp_forward_clear();
        engine_subnet_ping_clear();
    }
    if (!netstack_reconfig(nm))
        return engine_quad100_config(nm);
    log_printf("netstack: local addresses exceed capacity");
    return -1;
}
int engine_netstack_wants(const struct packet *q)
{
    if (netaddr_is_via(&q->dst) && !netstack_local_ip(&q->dst))
        return engine_via_advertised(&q->dst);
    return netstack_wants(q);
}
int engine_netstack_local(const struct packet *q)
{
    if (!netaddr_is_via(&q->dst) || netstack_local_ip(&q->dst) || !engine_via_advertised(&q->dst))
        return 0;
    if (!engine_subnet_ping_local(q))
        engine_netstack_input(q);
    return 1;
}
void engine_netstack_input(const struct packet *q)
{
    if (!engine_tcp_forward_input(q) && !engine_udp_forward_input(q) &&
        !engine_subnet_ping_input(q))
        netstack_input_packet(q);
}
void engine_netstack_peer_input(const struct packet *q)
{
    if (!conn_userspace() && engine_quad100_loopback(q))
        return;
    engine_netstack_input(q);
}
int engine_forward_identity(struct netaddr *addr, uint8_t proto)
{
    if (proto == PROTO_TCP)
        return engine_tcp_forward_identity(addr);
    if (proto == PROTO_UDP)
        return engine_udp_forward_identity(addr);
    return 0;
}
void engine_netstack_close(void)
{
    engine_loopback_clear();
    engine_tcp_forward_clear();
    engine_udp_forward_clear();
    engine_subnet_ping_clear();
    (void)engine_quad100_config(NULL);
    netstack_close();
}
