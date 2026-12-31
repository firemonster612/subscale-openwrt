/* IP packet decoding and the Internet checksum.
 * Ported from Tailscale net/packet.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "proto/packet.h"
#include "base/bytes.h"
#include "base/netaddr.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* net/packet's minFragBlks: a non-initial fragment that starts inside the longest IPv4
 * header plus a basic TCP header, in 8-byte blocks, is rejected. */
enum {
    MIN_FRAG_BLOCKS = (PACKET_IP4_HEADER_MAX + PACKET_TCP_HEADER_LEN) / 8
};

static int decode(struct packet *q, const uint8_t *p, size_t n)
{
    unsigned version = packet_ip_version(p), frag = 0;
    size_t off, length;
    if (version == 4) {
        q->src.family = q->dst.family = AF_INET;
        length = be16(p + PACKET_IP4_TOTAL_LEN_OFFSET);
        off = packet_ip4_header_len(p);
        if (length > n || off > length)
            return -1;
        q->proto = p[PACKET_IP4_PROTO_OFFSET];
        memcpy(q->src.ip, p + PACKET_IP4_SRC_OFFSET, netaddr_ip_len(AF_INET));
        memcpy(q->dst.ip, p + PACKET_IP4_DST_OFFSET, netaddr_ip_len(AF_INET));
        frag = be16(p + PACKET_IP4_FLAGS_FRAG_OFFSET);
        if (frag & PACKET_IP4_FRAG_BLOCKS_MASK) {
            if ((frag & PACKET_IP4_FRAG_BLOCKS_MASK) < MIN_FRAG_BLOCKS)
                return -1;
            q->proto = PROTO_FRAGMENT;
            return 0;
        }
        if (q->proto == PROTO_TSMP && (frag & PACKET_IP4_MORE_FRAGMENTS))
            return -1;
    } else if (version == 6) {
        if (n < PACKET_IP6_HEADER_LEN)
            return -1;
        q->src.family = q->dst.family = AF_INET6;
        length = be16(p + PACKET_IP6_PAYLOAD_LEN_OFFSET) + PACKET_IP6_HEADER_LEN;
        if (length > n)
            return -1;
        off = PACKET_IP6_HEADER_LEN;
        q->proto = p[PACKET_IP6_NEXT_OFFSET];
        memcpy(q->src.ip, p + PACKET_IP6_SRC_OFFSET, netaddr_ip_len(AF_INET6));
        memcpy(q->dst.ip, p + PACKET_IP6_DST_OFFSET, netaddr_ip_len(AF_INET6));
        if (q->proto == PROTO_IPV6_FRAGMENT) {
            const uint8_t *fh = p + PACKET_IP6_HEADER_LEN;
            off = PACKET_IP6_HEADER_LEN + PACKET_IP6_FRAGMENT_HEADER_LEN;
            if (n < off)
                return -1;
            q->proto = fh[PACKET_IP6_FRAGMENT_NEXT_OFFSET];
            frag = be16(fh + PACKET_IP6_FRAGMENT_BLOCKS_OFFSET) >> 3;
            if (frag) {
                if (frag < MIN_FRAG_BLOCKS)
                    return -1;
                q->proto = PROTO_FRAGMENT;
                return 0;
            }
        }
    } else
        return -1;
    if (!q->proto || q->proto == PROTO_FRAGMENT)
        return -1;
    size_t need = 0;
    switch (q->proto) {
    case PROTO_TCP:
        need = PACKET_TCP_HEADER_LEN;
        break;
    case PROTO_UDP:
        need = PACKET_UDP_HEADER_LEN;
        break;
    case PROTO_SCTP:
        need = 12;
        break;
    case PROTO_TSMP:
        need = 7;
        break;
    case PROTO_ICMP4:
        if (version == 4)
            need = 4;
        break;
    case PROTO_ICMP6:
        if (version == 6)
            need = 4;
        break;
    case PROTO_IGMP:
        if (version == 4)
            need = 8;
        break;
    default:
        break; /* Unknown protocols need no transport header. */
    }
    if (need > n - off)
        return -1;
    q->offset = off;
    if (q->proto == PROTO_TCP || q->proto == PROTO_UDP || q->proto == PROTO_SCTP) {
        q->src.port = be16(p + off);
        q->dst.port = be16(p + off + 2);
        if (q->proto == PROTO_TCP)
            q->flags = p[off + PACKET_TCP_FLAGS_OFFSET];
    }
    return 0;
}
int packet_parse(struct packet *q, const uint8_t *b, size_t n)
{
    memset(q, 0, sizeof *q);
    q->b = b;
    q->n = n;
    if (n >= PACKET_IP4_HEADER_LEN && !decode(q, b, n))
        return 0;
    q->proto = 0;
    return -1;
}
/* A ones' complement sum folded to 16 bits, end-around carries included. */
static uint16_t fold(uint64_t sum)
{
    while (sum >> 16)
        sum = (sum & 65535) + (sum >> 16);
    return (uint16_t)sum;
}
/* A folded sum between big-endian and host order. */
static uint16_t host16(uint16_t sum)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return (uint16_t)(sum << 8 | sum >> 8);
#else
    return sum;
#endif
}
/* The ones' complement sum is the same in either byte order (RFC 1071), so add the data
 * as the host loads it and swap the folded sum at the end. Each 16-byte block adds as four
 * 32-bit words into separate scalar accumulators, so no addition waits on another's carry
 * and GCC keeps all four in registers at -O2; an accumulator takes 2^32 words to overflow. */
/* Add the last n (< 16) bytes and fold. Words start at even offsets, so a zero-padded tail
 * puts an odd last byte in a word's high half, as the big-endian sum does. */
static uint16_t finish(uint64_t sum, const uint8_t *tail, size_t n)
{
    if (n) {
        uint64_t w0, w1;
        uint8_t pad[16] = {0};
        memcpy(pad, tail, n);
        memcpy(&w0, pad, 8);
        memcpy(&w1, pad + 8, 8);
        sum += (uint32_t)w0 + (w0 >> 32) + (uint32_t)w1 + (w1 >> 32);
    }
    return host16(fold(sum));
}
uint16_t packet_checksum(const uint8_t *p, size_t n, uint32_t sum)
{
    uint64_t a0 = host16(fold(sum)), a1 = 0, a2 = 0, a3 = 0;
    for (const uint8_t *end = p + (n & ~(size_t)15); p != end; p += 16) {
        uint64_t w0, w1;
        memcpy(&w0, p, 8);
        memcpy(&w1, p + 8, 8);
        a0 += (uint32_t)w0;
        a1 += w0 >> 32;
        a2 += (uint32_t)w1;
        a3 += w1 >> 32;
    }
    return (uint16_t)~finish(a0 + a1 + a2 + a3, p, n & 15);
}
uint16_t packet_copy_sum(uint8_t *dst, const uint8_t *src, size_t n, uint32_t sum)
{
    uint64_t a0 = host16(fold(sum)), a1 = 0, a2 = 0, a3 = 0;
    for (const uint8_t *end = src + (n & ~(size_t)15); src != end; src += 16, dst += 16) {
        uint64_t w0, w1;
        memcpy(&w0, src, 8);
        memcpy(&w1, src + 8, 8);
        memcpy(dst, &w0, 8);
        memcpy(dst + 8, &w1, 8);
        a0 += (uint32_t)w0;
        a1 += w0 >> 32;
        a2 += (uint32_t)w1;
        a3 += w1 >> 32;
    }
    memcpy(dst, src, n & 15);
    return finish(a0 + a1 + a2 + a3, src, n & 15);
}
uint16_t packet_pseudo_sum(const uint8_t *ip, uint8_t proto, uint16_t len)
{
    int v6 = packet_ip_version(ip) == 6;
    const uint8_t *addrs = ip + (v6 ? PACKET_IP6_SRC_OFFSET : PACKET_IP4_SRC_OFFSET);
    return (uint16_t)~packet_checksum(addrs, v6 ? PACKET_IP6_ADDRS_LEN : PACKET_IP4_ADDRS_LEN,
                                      (uint32_t)proto + len);
}
int packet_transport_ok(const struct packet *q, size_t len)
{
    uint32_t sum = q->proto == PROTO_ICMP4 ? 0 : packet_pseudo_sum(q->b, q->proto, (uint16_t)len);
    return !packet_checksum(q->b + q->offset, len, sum);
}
int packet_is_echo_request(const struct packet *q)
{
    if (q->n - q->offset < 8 || q->b[q->offset + 1])
        return 0;
    uint8_t type = q->b[q->offset];
    return (q->proto == PROTO_ICMP4 && type == PACKET_ICMP4_ECHO_REQUEST) ||
        (q->proto == PROTO_ICMP6 && type == PACKET_ICMP6_ECHO_REQUEST);
}

void packet_icmp_echo(uint8_t out[PACKET_ICMP_ECHO_SIZE], int family,
                      const uint8_t id[PACKET_ICMP_ECHO_ID_SIZE])
{
    memset(out, 0, PACKET_ICMP_ECHO_SIZE);
    out[0] = family == AF_INET6 ? PACKET_ICMP6_ECHO_REQUEST : PACKET_ICMP4_ECHO_REQUEST;
    memcpy(out + PACKET_ICMP_ECHO_ID_OFFSET, id, PACKET_ICMP_ECHO_ID_SIZE);
    if (family != AF_INET6)
        put_be16(out + 2, packet_checksum(out, PACKET_ICMP_ECHO_SIZE, 0));
}

const uint8_t *packet_icmp_echo_reply(const uint8_t *p, size_t n, int family)
{
    int v6 = family == AF_INET6;
    size_t off = 0;
    if (!v6) {
        if (n < PACKET_IP4_HEADER_LEN || packet_ip_version(p) != 4)
            return NULL;
        off = packet_ip4_header_len(p);
    }
    if ((!v6 && off < PACKET_IP4_HEADER_LEN) || n != off + PACKET_ICMP_ECHO_SIZE)
        return NULL;
    const uint8_t *echo = p + off;
    if (echo[0] != (v6 ? PACKET_ICMP6_ECHO_REPLY : PACKET_ICMP4_ECHO_REPLY) || echo[1] ||
        (!v6 && packet_checksum(echo, PACKET_ICMP_ECHO_SIZE, 0)))
        return NULL;
    return echo + PACKET_ICMP_ECHO_ID_OFFSET;
}
