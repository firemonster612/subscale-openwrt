/* STUN codec, ported from Tailscale net/stun/stun.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "proto/stun.h"
#include "base/bytes.h"
#include "base/netaddr.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
static const uint8_t cookie[4] = {0x21, 0x12, 0xa4, 0x42};
enum {
    XOR_PORT_MASK = 0x2112,      /* the cookie's high 16 bits */
    FINGERPRINT_XOR = 0x5354554e /* "STUN" */
};
int stun_packet_parse(struct stun_packet *out, const uint8_t *p, size_t n)
{
    if (n < STUN_HEADER_SIZE || (p[0] & 0xc0) ||
        memcmp(p + STUN_COOKIE_OFFSET, cookie, sizeof cookie) != 0)
        return 0;
    *out = (struct stun_packet){.data = p, .len = n, .type = be16(p)};
    return 1;
}
int stun_request(uint8_t *out, size_t cap, const uint8_t txid[STUN_TXID_SIZE])
{
    if (cap < STUN_REQUEST_SIZE)
        return -1;
    static const uint8_t attrs[] = {
        0x80, 0x22, 0, 8, 't', 'a', 'i', 'l', 'n', 'o', 'd', 'e', /* SOFTWARE */
        0x80, 0x28, 0, 4,                                         /* FINGERPRINT */
    };
    put_be16(out, STUN_BINDING_REQUEST);
    _Static_assert(STUN_HEADER_SIZE + sizeof attrs + 4 == STUN_REQUEST_SIZE, "request layout");
    put_be16(out + STUN_LENGTH_OFFSET, STUN_REQUEST_SIZE - STUN_HEADER_SIZE);
    memcpy(out + STUN_COOKIE_OFFSET, cookie, sizeof cookie);
    memcpy(out + STUN_TXID_OFFSET, txid, STUN_TXID_SIZE);
    memcpy(out + STUN_HEADER_SIZE, attrs, sizeof attrs);
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < STUN_HEADER_SIZE + sizeof attrs - STUN_ATTR_HEADER_SIZE; i++) {
        crc ^= out[i];
        for (int j = 0; j < 8; j++)
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1)));
    }
    put_be32(out + STUN_HEADER_SIZE + sizeof attrs, ~crc ^ FINGERPRINT_XOR);
    return STUN_REQUEST_SIZE;
}
int stun_response(struct netaddr *addr, uint8_t txid[STUN_TXID_SIZE],
                  const struct stun_packet *packet, const uint8_t expected[STUN_TXID_SIZE])
{
    if (packet->type != STUN_BINDING_RESPONSE)
        return -1;
    const uint8_t *p = packet->data;
    size_t n = packet->len;
    if (expected && memcmp(expected, p + STUN_TXID_OFFSET, STUN_TXID_SIZE) != 0)
        return -1;
    memcpy(txid, p + STUN_TXID_OFFSET, STUN_TXID_SIZE);
    size_t left = be16(p + STUN_LENGTH_OFFSET);
    if (left > n - STUN_HEADER_SIZE)
        return -1;
    p += STUN_HEADER_SIZE;
    struct netaddr best = {0}, fallback = {0};
    while (left) {
        if (left < STUN_ATTR_HEADER_SIZE)
            return -1;
        unsigned type = be16(p), len = be16(p + 2);
        size_t padded = ((size_t)len + 3) & ~(size_t)3;
        p += STUN_ATTR_HEADER_SIZE;
        left -= STUN_ATTR_HEADER_SIZE;
        if (padded > left)
            return -1;
        if (type == STUN_ATTR_MAPPED_ADDRESS || type == STUN_ATTR_XOR_MAPPED_ADDRESS ||
            type == STUN_ATTR_XOR_MAPPED_ADDRESS_ALT) {
            int plain = type == STUN_ATTR_MAPPED_ADDRESS;
            if (len < STUN_ADDRESS_HEADER_SIZE)
                return -1;
            size_t iplen;
            if (p[1] == STUN_ADDRESS_FAMILY_IPV4)
                iplen = 4;
            else if (p[1] == STUN_ADDRESS_FAMILY_IPV6)
                iplen = 16;
            else
                return -1;
            if (len - STUN_ADDRESS_HEADER_SIZE < iplen)
                return -1;
            struct netaddr a = {0};
            a.family = iplen == 4 ? AF_INET : AF_INET6;
            a.port = be16(p + 2) ^ (plain ? 0 : XOR_PORT_MASK);
            for (size_t i = 0; i < iplen; i++) {
                a.ip[i] = p[STUN_ADDRESS_HEADER_SIZE + i];
                if (!plain)
                    a.ip[i] ^= i < sizeof cookie ? cookie[i] : txid[i - sizeof cookie];
            }
            netaddr_unmap(&a);
            if (plain)
                fallback = a;
            else
                best = a;
        }
        p += padded;
        left -= padded;
    }
    if (!best.family)
        best = fallback;
    if (!best.family)
        return -1;
    *addr = best;
    return 0;
}
int stun_parse(struct netaddr *addr, uint8_t txid[STUN_TXID_SIZE], const uint8_t *p, size_t n,
               const uint8_t expected[STUN_TXID_SIZE])
{
    struct stun_packet packet;
    if (!stun_packet_parse(&packet, p, n))
        return -1;
    return stun_response(addr, txid, &packet, expected);
}
