/* NAT-PMP and PCP packet layouts, after Tailscale net/portmapper (portmapper.go, pcp.go).
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "portmap/portmap_pxp.h"
#include "base/bytes.h"
#include "base/netaddr.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* Where our IPv4 address sits in a PCP header, and a suggested address in a MAP request,
 * each as an IPv4-mapped IPv6 address. */
enum {
    PCP_CLIENT_IP = 8,
    PCP_SUGGESTED_IP = 44
};
static const uint8_t v4_mapped[12] = {[10] = 255, [11] = 255};

enum portmap_pxp_parse portmap_pmp_parse(const uint8_t *b, size_t n, struct portmap_pmp_reply *out)
{
    *out = (struct portmap_pmp_reply){0};
    if (n < PORTMAP_PMP_REPLY_LEN || b[0] != 0)
        return PXP_INVALID;
    out->op = b[1];
    out->result = be16(b + 2);
    out->epoch = be32(b + 4);
    if (out->op == (PXP_REPLY | PORTMAP_PMP_OP_MAP_UDP)) {
        if (n != PORTMAP_PMP_MAP_LEN)
            return PXP_HEADER;
        out->internal_port = be16(b + 8);
        out->external_port = be16(b + 10);
        out->lifetime = be32(b + 12);
    }
    if (out->op == (PXP_REPLY | PORTMAP_PMP_OP_ADDRESS)) {
        if (n != PORTMAP_PMP_REPLY_LEN)
            return PXP_HEADER;
        memcpy(out->public_ip, b + 8, 4);
    }
    return PXP_OK;
}

enum portmap_pxp_parse portmap_pcp_parse(const uint8_t *b, size_t n, struct portmap_pcp_reply *out)
{
    *out = (struct portmap_pcp_reply){0};
    if (n < PORTMAP_PCP_HEADER_LEN || b[0] != PORTMAP_PCP_VERSION)
        return PXP_INVALID;
    out->op = b[1];
    out->result = b[3];
    out->lifetime = be32(b + 4);
    out->epoch = be32(b + 8);
    const uint8_t *map = b + PORTMAP_PCP_HEADER_LEN;
    out->has_nonce = n >= PORTMAP_PCP_HEADER_LEN + PORTMAP_PCP_NONCE_LEN;
    if (out->has_nonce)
        memcpy(out->nonce, map, PORTMAP_PCP_NONCE_LEN);
    out->has_map = n >= PORTMAP_PCP_MAP_LEN;
    if (!out->has_map)
        return PXP_OK;
    out->protocol = map[12];
    out->internal_port = be16(map + 16);
    out->external_port = be16(map + 18);
    out->external_ip.family = AF_INET6;
    memcpy(out->external_ip.ip, b + PCP_SUGGESTED_IP, sizeof out->external_ip.ip);
    netaddr_unmap(&out->external_ip);
    return PXP_OK;
}

void portmap_pmp_map_request(uint8_t *out, uint16_t local_port, uint16_t external_port,
                             uint32_t lifetime)
{
    memset(out, 0, PORTMAP_PMP_MAP_REQUEST_LEN);
    out[1] = PORTMAP_PMP_OP_MAP_UDP;
    put_be16(out + 4, local_port);
    put_be16(out + 6, external_port);
    put_be32(out + 8, lifetime);
}

static void pcp_header(uint8_t *out, uint8_t op, uint32_t lifetime, const uint8_t self[4])
{
    memset(out, 0, PORTMAP_PCP_HEADER_LEN);
    out[0] = PORTMAP_PCP_VERSION;
    out[1] = op;
    put_be32(out + 4, lifetime);
    memcpy(out + PCP_CLIENT_IP, v4_mapped, sizeof v4_mapped);
    memcpy(out + PCP_CLIENT_IP + sizeof v4_mapped, self, 4);
}

void portmap_pcp_announce(uint8_t *out, const uint8_t self[4])
{
    pcp_header(out, PORTMAP_PCP_OP_ANNOUNCE, 0, self);
}

void portmap_pcp_map_request(uint8_t *out, const struct portmap_pcp_map *map)
{
    pcp_header(out, PORTMAP_PCP_OP_MAP, map->lifetime, map->self);
    uint8_t *op = out + PORTMAP_PCP_HEADER_LEN;
    memset(op, 0, PORTMAP_PCP_MAP_LEN - PORTMAP_PCP_HEADER_LEN);
    memcpy(op, map->nonce, PORTMAP_PCP_NONCE_LEN);
    op[12] = PORTMAP_PCP_UDP;
    put_be16(op + 16, map->local_port);
    put_be16(op + 18, map->external_port);
    /* Go suggests an unspecified external IP, even for renewal. */
    if (map->suggest_ipv4)
        memcpy(out + PCP_SUGGESTED_IP, v4_mapped, sizeof v4_mapped);
}
