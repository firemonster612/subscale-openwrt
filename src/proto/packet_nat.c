/* Replace an IP address and update the checksums that cover it.
 * After Tailscale net/packet/checksum.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/bytes.h"
#include "proto/packet.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

enum {
    PROTO_DCCP = 33,
    PROTO_GRE = 47
};

/* updateV4Checksum: RFC 1624 equation 3 over each changed 16-bit word. */
static void update_v4(uint8_t *sum, const uint8_t *old, const uint8_t *new)
{
    uint32_t c = (uint16_t)~be16(sum);
    for (unsigned i = 0; i < 4; i += 2)
        c += be16(new + i) + (uint16_t)~be16(old + i);
    while (c >> 16)
        c = (c & 0xffff) + (c >> 16);
    put_be16(sum, (uint16_t)~c);
}

/* checksumUpdate2ByteAlignedAddress, gVisor's combine per changed word. */
static void update_v6(uint8_t *sum, const uint8_t *old, const uint8_t *new)
{
    uint16_t x = (uint16_t)~be16(sum);
    for (unsigned i = 0; i < 16; i += 2) {
        uint16_t o = be16(old + i), m = be16(new + i);
        if (o == m)
            continue;
        uint32_t v = (uint32_t)m + (uint16_t)~o;
        uint16_t d = (uint16_t)(v + (v >> 16));
        v = (uint32_t)x + d;
        x = (uint16_t)(v + (v >> 16));
    }
    put_be16(sum, (uint16_t)~x);
}

/* checksum.UpdateSrcAddr/UpdateDstAddr: write the address at offset in the IP
 * header and fix the header and transport checksums that cover it. */
void packet_nat_rewrite(uint8_t *ip, const struct packet *q, size_t offset, const uint8_t *addr)
{
    uint8_t old[16];
    uint8_t *tr = ip + q->offset;
    size_t left = q->n - q->offset;
    if (q->src.family == AF_INET) {
        memcpy(old, ip + offset, 4);
        memcpy(ip + offset, addr, 4);
        update_v4(ip + 10, old, addr);
        if ((q->proto == PROTO_UDP || q->proto == PROTO_DCCP) && left >= 8)
            update_v4(tr + 6, old, addr);
        else if (q->proto == PROTO_TCP && left >= 20)
            update_v4(tr + 16, old, addr);
        else if (q->proto == PROTO_GRE && left >= 6 && tr[0] == 1)
            update_v4(tr + 4, old, addr);
        return;
    }
    memcpy(old, ip + offset, 16);
    memcpy(ip + offset, addr, 16);
    if (q->proto == PROTO_ICMP6 && left >= 8)
        update_v6(tr + 2, old, addr);
    else if ((q->proto == PROTO_UDP || q->proto == PROTO_DCCP) && left >= 8)
        update_v6(tr + 6, old, addr);
    else if (q->proto == PROTO_TCP && left >= 20)
        update_v6(tr + 16, old, addr);
}
