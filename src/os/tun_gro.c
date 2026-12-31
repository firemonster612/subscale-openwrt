/* The switches for TUN coalescing, after Tailscale net/tstun/wrap_linux.go
 * (SetLinkFeaturesPostUp, ApplyGROKnobs, probeTCPGRO) and wgengine/userspace.go
 * (SetSelfNode). The gro feature tag omits this file: the device keeps its offloads,
 * as wireguard-go keeps them under ts_omit_gro, and nothing turns coalescing off.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/bytes.h"
#include "base/flag_env.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "netmap/netmap.h"
#include "os/tun.h"
#include "proto/gro.h"
#include "proto/packet.h"
#include "tailcfg/tailcfg.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>

/* probeTCPGRO: two TCP segments of one flow from and to 100.100.100.100 with TTL 0,
 * which coalesce into one write. Returns tun_flush's result. */
static int probe(void)
{
    static const char fingerprint[] = "tailscale-probe-tun-gro";
    enum {
        IPH = 20,
        TCPH = 20,
        SEGMENT = sizeof fingerprint - 1,
        TOTAL = IPH + TCPH + SEGMENT
    };
    uint8_t p[TOTAL] = {0x45}, *tcp = p + IPH;
    put_be16(p + 2, TOTAL);
    p[9] = PROTO_TCP;
    static const uint8_t quad100[4] = TAILCFG_SERVICE_IP4;
    memcpy(p + 12, quad100, 4); /* source */
    memcpy(p + 16, quad100, 4); /* destination */
    put_be16(p + 10, packet_checksum(p, IPH, 0));
    put_be32(tcp + 8, 1);
    tcp[12] = TCPH / 4 << 4;
    tcp[13] = 0x10; /* ACK */
    put_be16(tcp + 14, 3000);
    memcpy(tcp + TCPH, fingerprint, SEGMENT);
    for (uint32_t i = 0; i < 2; i++) {
        put_be32(tcp + 4, 1 + i * SEGMENT);
        tcp[16] = tcp[17] = 0;
        uint16_t pseudo = packet_pseudo_sum(p, PROTO_TCP, TCPH + SEGMENT);
        put_be16(tcp + 16, packet_checksum(tcp, TCPH + SEGMENT, pseudo));
        if (tun_queue(p, TOTAL))
            return -1;
    }
    return tun_flush();
}
void tun_gro_link_up(void)
{
    if (flag_env_bool("TS_TUN_DISABLE_UDP_GRO"))
        tun_gro_disable(GRO_UDP_OFF);
    if (flag_env_bool("TS_TUN_DISABLE_TCP_GRO"))
        tun_gro_disable(GRO_TCP_OFF);
    if (probe() && errno == EINVAL) {
        tun_gro_disable(GRO_TCP_OFF | GRO_UDP_OFF);
        log_printf("tstun: disabled TUN TCP & UDP GRO due to GRO probe error: %s",
                   go_errno_text(EINVAL));
    }
}

/* Only a change toward disabled acts: disabling is for the device's life. */
void tun_gro_knobs(const struct netmap *nm, const struct nm_node *self)
{
    static int udp_was, tcp_was;
    int udp = netmap_node_has_cap(nm, self, "disable-tun-udp-gro");
    int tcp = netmap_node_has_cap(nm, self, "disable-tun-tcp-gro");
    int changed = (udp && !udp_was) || (tcp && !tcp_was);
    udp_was = udp;
    tcp_was = tcp;
    if (!changed)
        return;
    log_printf("wgengine: TUN GRO knobs changed (DisableTUNUDPGRO=%s DisableTUNTCPGRO=%s); "
               "applying",
               udp ? "true" : "false", tcp ? "true" : "false");
    tun_gro_disable((udp ? GRO_UDP_OFF : 0u) | (tcp ? GRO_TCP_OFF : 0u));
}
