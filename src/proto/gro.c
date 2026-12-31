/* Ported from wireguard-go tun/offload_linux.go. Flows are found by scanning the
 * batch's items instead of the reference's maps; with at most GRO_MAX_PACKETS items
 * the scan visits a flow's items in the same order the per-flow lists do.
 * Copyright (C) 2017-2023 WireGuard LLC. SPDX-License-Identifier: MIT */
#include "proto/gro.h"
#include "base/bytes.h"
#include "proto/packet.h"
#include "proto/vnet.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/uio.h> // IWYU pragma: keep -- struct iovec; musl defines it in bits/alltypes.h.

enum {
    NO_FRAG = 0xff,
    MAX16 = 65535
};
_Static_assert((int)GRO_MAX_IOV < 1024,
               "a write stays under UIO_MAXIOV, maxScatterGatherFragments");
_Static_assert((int)GRO_MAX_PACKETS < (int)NO_FRAG, "fragment indexes fit a byte");
enum kind {
    NOT_CANDIDATE,
    TCP4,
    TCP6,
    UDP4,
    UDP6
};
enum can {
    UNAVAILABLE,
    APPEND,
    PREPEND
};
enum result {
    PSH_ENDING,
    ITEM_INVALID,
    PKT_INVALID,
    SUCCESS
};
/* The packet tcpGRO weighs. */
struct seg {
    uint8_t *pkt;
    size_t n, iph, tcph;
    uint32_t seq;
    uint16_t gso;
    uint8_t psh, csum_ok;
};

void gro_reset(struct gro *g)
{
    g->n = 0;
    g->nfrag = 0;
}

/* packetIsGROCandidate */
static enum kind candidate(const uint8_t *b, size_t n, uint8_t off)
{
    if (n < PACKET_IP4_HEADER_LEN + PACKET_UDP_HEADER_LEN)
        return NOT_CANDIDATE;
    if (packet_ip_version(b) == 4) {
        if ((b[0] & 15) != PACKET_IP4_HEADER_LEN / 4) /* the IHL nibble: no options */
            return NOT_CANDIDATE;
        if (b[PACKET_IP4_PROTO_OFFSET] == PROTO_TCP &&
            n >= PACKET_IP4_HEADER_LEN + PACKET_TCP_HEADER_LEN && !(off & GRO_TCP_OFF))
            return TCP4;
        if (b[PACKET_IP4_PROTO_OFFSET] == PROTO_UDP && !(off & GRO_UDP_OFF))
            return UDP4;
    } else if (packet_ip_version(b) == 6) {
        if (b[PACKET_IP6_NEXT_OFFSET] == PROTO_TCP &&
            n >= PACKET_IP6_HEADER_LEN + PACKET_TCP_HEADER_LEN && !(off & GRO_TCP_OFF))
            return TCP6;
        if (b[PACKET_IP6_NEXT_OFFSET] == PROTO_UDP &&
            n >= PACKET_IP6_HEADER_LEN + PACKET_UDP_HEADER_LEN && !(off & GRO_UDP_OFF))
            return UDP6;
    }
    return NOT_CANDIDATE;
}
static int is_v6(uint8_t kind)
{
    return kind == TCP6 || kind == UDP6;
}
static int is_udp(uint8_t kind)
{
    return kind == UDP4 || kind == UDP6;
}
/* The checks tcpGRO and udpGRO share: the IP length covers the packet exactly and an
 * IPv4 packet is not a fragment. */
static int whole_packet(const uint8_t *pkt, size_t n, int v6)
{
    if (n > MAX16)
        return 0;
    if (v6)
        return be16(pkt + PACKET_IP6_PAYLOAD_LEN_OFFSET) == n - PACKET_IP6_HEADER_LEN;
    const uint8_t *frag = pkt + PACKET_IP4_FLAGS_FRAG_OFFSET;
    return be16(pkt + PACKET_IP4_TOTAL_LEN_OFFSET) == n &&
        !(frag[0] & (PACKET_IP4_MORE_FRAGMENTS >> 8)) && !(uint8_t)(frag[0] << 3) && !frag[1];
}
/* The IP header's length for a candidate of this kind, whose IPv6 header has no extensions. */
static size_t ip_header_len(const uint8_t *pkt, uint8_t kind)
{
    return is_v6(kind) ? PACKET_IP6_HEADER_LEN : packet_ip4_header_len(pkt);
}
/* A new write led by pkt: wi.appendIov. */
static struct gro_item *push(struct gro *g, uint8_t *pkt, size_t n)
{
    struct gro_item *it = &g->item[g->n++];
    *it =
        (struct gro_item){.head = pkt, .head_len = (uint16_t)n, .first = NO_FRAG, .last = NO_FRAG};
    return it;
}
static void add_frag(struct gro *g, struct gro_item *it, uint8_t *p, size_t len, int front)
{
    uint8_t f = g->nfrag++;
    g->frag[f] = (struct gro_frag){p, (uint16_t)len, NO_FRAG};
    if (it->first == NO_FRAG) {
        it->first = it->last = f;
    } else if (front) {
        g->frag[f].next = it->first;
        it->first = f;
    } else {
        g->frag[it->last].next = f;
        it->last = f;
    }
    it->frags++;
}
/* A table item for the same flow: addresses, ports and, for TCP, the acknowledgment. */
static int same_flow(const struct gro_item *it, uint8_t kind, const uint8_t *pkt, size_t iph)
{
    if (!it->in_table || it->kind != kind)
        return 0;
    size_t at = is_v6(kind) ? PACKET_IP6_SRC_OFFSET : PACKET_IP4_SRC_OFFSET;
    size_t len = is_v6(kind) ? PACKET_IP6_ADDRS_LEN : PACKET_IP4_ADDRS_LEN;
    const uint8_t *h = it->head;
    if (memcmp(h + at, pkt + at, len) != 0 ||
        memcmp(h + iph, pkt + iph, PACKET_TRANSPORT_PORTS_LEN) != 0)
        return 0;
    size_t ack = iph + PACKET_TCP_ACK_OFFSET;
    return is_udp(kind) || !memcmp(h + ack, pkt + ack, sizeof(uint32_t));
}
/* ipHeadersCanCoalesce */
static int ip_headers_match(const uint8_t *a, const uint8_t *b)
{
    if (packet_ip_version(a) == 6) /* version and traffic class fill the first 12 bits */
        return a[0] == b[0] && a[1] >> 4 == b[1] >> 4 &&
            a[PACKET_IP6_HOP_LIMIT_OFFSET] == b[PACKET_IP6_HOP_LIMIT_OFFSET];
    return a[PACKET_IP4_TOS_OFFSET] == b[PACKET_IP4_TOS_OFFSET] &&
        a[PACKET_IP4_FLAGS_FRAG_OFFSET] >> 5 == b[PACKET_IP4_FLAGS_FRAG_OFFSET] >> 5 &&
        a[PACKET_IP4_TTL_OFFSET] == b[PACKET_IP4_TTL_OFFSET];
}
/* tcpPacketsCanCoalesce */
static enum can tcp_can(const struct seg *s, const struct gro_item *it)
{
    if (s->tcph != it->tcph_len)
        return UNAVAILABLE;
    const uint8_t *options = s->pkt + s->iph + PACKET_TCP_HEADER_LEN;
    if (s->tcph > PACKET_TCP_HEADER_LEN &&
        memcmp(options, it->head + it->iph_len + PACKET_TCP_HEADER_LEN,
               s->tcph - PACKET_TCP_HEADER_LEN) != 0)
        return UNAVAILABLE;
    if (!ip_headers_match(s->pkt, it->head) ||
        (size_t)it->iph_len + it->tcph_len + it->payload_len + s->gso > MAX16)
        return UNAVAILABLE;
    if (s->seq == (uint32_t)(it->sent_seq + it->payload_len)) {
        if (it->psh || it->payload_len % it->gso_size || s->gso > it->gso_size)
            return UNAVAILABLE;
        return APPEND;
    }
    if ((uint32_t)(s->seq + s->gso) == it->sent_seq) {
        if (s->psh || s->gso < it->gso_size || (s->gso > it->gso_size && it->frags))
            return UNAVAILABLE;
        return PREPEND;
    }
    return UNAVAILABLE;
}
/* coalesceTCPPackets */
static enum result tcp_coalesce(struct gro *g, enum can mode, const struct seg *s,
                                struct gro_item *it)
{
    size_t headers = (size_t)it->iph_len + it->tcph_len;
    if (mode == PREPEND && s->psh)
        return PSH_ENDING;
    if (!it->frags && !it->csum_ok)
        return ITEM_INVALID;
    if (!s->csum_ok)
        return PKT_INVALID;
    if (mode == PREPEND) {
        uint8_t *old = it->head;
        size_t old_len = it->head_len;
        it->sent_seq = s->seq;
        it->head = s->pkt;
        it->head_len = (uint16_t)s->n;
        it->csum_ok = s->csum_ok;
        if (old_len > headers)
            add_frag(g, it, old + headers, old_len - headers, 1);
    } else {
        if (s->psh) {
            it->psh = 1;
            it->head[it->iph_len + PACKET_TCP_FLAGS_OFFSET] |= PACKET_TCP_FLAG_PSH;
        }
        add_frag(g, it, s->pkt + headers, s->n - headers, 0);
    }
    if (s->gso > it->gso_size)
        it->gso_size = s->gso;
    it->payload_len = (uint16_t)(it->payload_len + s->n - headers);
    return SUCCESS;
}
/* tcpGRO: 1 when the packet joined the table or a write, 0 to write it alone. */
static int tcp_gro(struct gro *g, uint8_t *pkt, size_t n, uint8_t kind, uint8_t csum_ok)
{
    struct seg s = {.pkt = pkt, .n = n, .iph = ip_header_len(pkt, kind), .csum_ok = csum_ok};
    s.tcph = packet_tcp_header_len(pkt + s.iph);
    if (!whole_packet(pkt, n, is_v6(kind)) || s.tcph < PACKET_TCP_HEADER_LEN ||
        s.tcph > PACKET_TCP_HEADER_MAX || n < s.iph + s.tcph)
        return 0;
    uint8_t flags = pkt[s.iph + PACKET_TCP_FLAGS_OFFSET];
    if (flags != PACKET_TCP_FLAG_ACK && flags != (PACKET_TCP_FLAG_ACK | PACKET_TCP_FLAG_PSH))
        return 0;
    s.psh = flags != PACKET_TCP_FLAG_ACK;
    s.gso = (uint16_t)(n - s.tcph - s.iph);
    s.seq = be32(pkt + s.iph + PACKET_TCP_SEQ_OFFSET);
    if (!s.gso)
        return 0;
    for (unsigned i = g->n; i-- > 0;) {
        struct gro_item *it = &g->item[i];
        enum can can = same_flow(it, kind, pkt, s.iph) ? tcp_can(&s, it) : UNAVAILABLE;
        if (can == UNAVAILABLE)
            continue;
        enum result result = tcp_coalesce(g, can, &s, it);
        if (result == SUCCESS)
            return 1;
        if (result == PKT_INVALID)
            return 0;
        if (result == ITEM_INVALID)
            it->in_table = 0;
    }
    struct gro_item *it = push(g, pkt, n);
    it->kind = kind;
    it->in_table = 1;
    it->gso_size = it->payload_len = s.gso;
    it->iph_len = (uint8_t)s.iph;
    it->tcph_len = (uint8_t)s.tcph;
    it->sent_seq = s.seq;
    it->psh = s.psh;
    it->csum_ok = s.csum_ok;
    return 1;
}

/* udpPacketsCanCoalesce */
static int udp_can(const uint8_t *pkt, size_t gso, const struct gro_item *it)
{
    return ip_headers_match(pkt, it->head) && !(it->payload_len % it->gso_size) &&
        gso <= it->gso_size &&
        (size_t)it->iph_len + PACKET_UDP_HEADER_LEN + it->payload_len + gso <= MAX16;
}
/* coalesceUDPPackets */
static enum result udp_coalesce(struct gro *g, uint8_t *pkt, size_t n, uint8_t csum_ok,
                                struct gro_item *it)
{
    size_t headers = (size_t)it->iph_len + PACKET_UDP_HEADER_LEN, gso = n - headers;
    if (!it->frags && !it->csum_ok)
        return ITEM_INVALID;
    if (!csum_ok)
        return PKT_INVALID;
    add_frag(g, it, pkt + headers, gso, 0);
    it->payload_len = (uint16_t)(it->payload_len + gso);
    return SUCCESS;
}
/* udpGRO: only a flow's last item is a candidate, so datagrams keep their order. A packet
 * with a bad checksum leads a new item that nothing joins, as cSumKnownInvalid does. */
static int udp_gro(struct gro *g, uint8_t *pkt, size_t n, uint8_t kind, uint8_t csum_ok)
{
    size_t iph = ip_header_len(pkt, kind);
    if (!whole_packet(pkt, n, is_v6(kind)) || n <= iph + PACKET_UDP_HEADER_LEN)
        return 0;
    for (unsigned i = g->n; i-- > 0;) {
        if (!same_flow(&g->item[i], kind, pkt, iph))
            continue;
        if (!udp_can(pkt, n - iph - PACKET_UDP_HEADER_LEN, &g->item[i]))
            break;
        if (udp_coalesce(g, pkt, n, csum_ok, &g->item[i]) == SUCCESS)
            return 1;
        break;
    }
    struct gro_item *it = push(g, pkt, n);
    it->kind = kind;
    it->in_table = 1;
    it->gso_size = it->payload_len = (uint16_t)(n - iph - PACKET_UDP_HEADER_LEN);
    it->iph_len = (uint8_t)iph;
    it->csum_ok = csum_ok;
    return 1;
}

/* Copy a candidate of this kind and say whether its transport checksum is valid, which
 * makes the folded sum over the pseudo-header and segment all ones. */
static uint8_t copy_checked(uint8_t *dst, const uint8_t *src, size_t n, uint8_t kind)
{
    size_t iph = ip_header_len(src, kind);
    uint16_t pseudo =
        packet_pseudo_sum(src, is_udp(kind) ? PROTO_UDP : PROTO_TCP, (uint16_t)(n - iph));
    memcpy(dst, src, iph);
    return packet_copy_sum(dst + iph, src + iph, n - iph, pseudo) == 0xffff;
}
void gro_add(struct gro *g, uint8_t *dst, const uint8_t *src, size_t n)
{
    uint8_t kind = candidate(src, n, g->off);
    int taken = 0;
    if (kind == NOT_CANDIDATE)
        memcpy(dst, src, n);
    else if (is_udp(kind))
        taken = udp_gro(g, dst, n, kind, copy_checked(dst, src, n, kind));
    else
        taken = tcp_gro(g, dst, n, kind, copy_checked(dst, src, n, kind));
    if (!taken)
        push(g, dst, n);
}

/* applyTCPCoalesceAccounting and applyUDPCoalesceAccounting for one write. */
static void account(struct gro_item *it, struct vnet_hdr *h)
{
    int udp = is_udp(it->kind);
    size_t iph = it->iph_len, l4 = udp ? PACKET_UDP_HEADER_LEN : it->tcph_len;
    uint16_t total = (uint16_t)(iph + l4 + it->payload_len);
    uint8_t *p = it->head;
    uint8_t gso_type;
    if (udp)
        gso_type = VNET_GSO_UDP_L4;
    else if (is_v6(it->kind))
        gso_type = VNET_GSO_TCPV6;
    else
        gso_type = VNET_GSO_TCPV4;
    *h = (struct vnet_hdr){.flags = VNET_F_NEEDS_CSUM,
                           .gso_type = gso_type,
                           .hdr_len = (uint16_t)(iph + l4),
                           .gso_size = it->gso_size,
                           .csum_start = (uint16_t)iph,
                           .csum_offset = udp ? PACKET_UDP_CSUM_OFFSET : PACKET_TCP_CSUM_OFFSET};
    if (is_v6(it->kind)) {
        put_be16(p + PACKET_IP6_PAYLOAD_LEN_OFFSET, (uint16_t)(total - iph));
    } else {
        p[PACKET_IP4_CSUM_OFFSET] = p[PACKET_IP4_CSUM_OFFSET + 1] = 0;
        put_be16(p + PACKET_IP4_TOTAL_LEN_OFFSET, total);
        put_be16(p + PACKET_IP4_CSUM_OFFSET, packet_checksum(p, iph, 0));
    }
    if (udp)
        put_be16(p + iph + PACKET_UDP_LEN_OFFSET,
                 (uint16_t)(PACKET_UDP_HEADER_LEN + it->payload_len));
    put_be16(p + iph + h->csum_offset,
             packet_pseudo_sum(p, udp ? PROTO_UDP : PROTO_TCP, (uint16_t)(total - iph)));
}

/* NOLINTNEXTLINE(misc-include-cleaner) -- musl defines struct iovec in bits/alltypes.h. */
unsigned gro_write(struct gro *g, unsigned i, uint8_t hdr[VNET_HDR_LEN], struct iovec *iov)
{
    struct gro_item *it = &g->item[i];
    struct vnet_hdr h = {0};
    if (it->in_table && it->frags)
        account(it, &h);
    vnet_hdr_encode(hdr, &h);
    iov[0] = (struct iovec){hdr, VNET_HDR_LEN};
    iov[1] = (struct iovec){it->head, it->head_len};
    unsigned k = 2;
    for (uint8_t f = it->first; f != NO_FRAG; f = g->frag[f].next)
        iov[k++] = (struct iovec){g->frag[f].p, g->frag[f].len};
    return k;
}
