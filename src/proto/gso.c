/* Ported from wireguard-go tun/tun_linux.go (handleVirtioRead) and tun/offload.go
 * (GSOSplit), which split into a slab back to front; here each packet is cut on its
 * own from a frame that stays intact, so a caller can take them a batch at a time.
 * Copyright (C) 2017-2023 WireGuard LLC. SPDX-License-Identifier: MIT */
#include "proto/gso.h"
#include "base/bytes.h"
#include "proto/packet.h"
#include "proto/vnet.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* handleVirtioRead's header lengths: the kernel's hdr_len can cover a forwarded
 * packet's whole first segment, so take the transport header from the packet.
 * uint16_t arithmetic wraps as the reference's does. */
static int header_length(struct gso_frame *f)
{
    struct vnet_hdr *h = &f->h;
    if (h->gso_type == VNET_GSO_UDP_L4) {
        h->hdr_len = (uint16_t)(h->csum_start + PACKET_UDP_HEADER_LEN);
    } else if (h->gso_type != VNET_GSO_NONE) {
        if (f->len <= (size_t)h->csum_start + PACKET_TCP_HEADER_LEN_OFFSET)
            return -1;
        uint16_t tcph = (uint16_t)(f->pkt[h->csum_start + PACKET_TCP_HEADER_LEN_OFFSET] >> 4) * 4;
        if (tcph < PACKET_TCP_HEADER_LEN || tcph > PACKET_TCP_HEADER_MAX)
            return -1;
        h->hdr_len = (uint16_t)(h->csum_start + tcph);
    }
    return 0;
}
/* GSOSplit's checks before it writes a segment of a frame it must cut. */
static int segmentable(const struct gso_frame *f)
{
    const struct vnet_hdr *h = &f->h;
    size_t hdr = h->hdr_len, start = h->csum_start, csum_at = start + h->csum_offset;
    int tcp = h->gso_type != VNET_GSO_UDP_L4, version = (int)packet_ip_version(f->pkt);
    size_t ip_min = version == 4 ? PACKET_IP4_HEADER_LEN : PACKET_IP6_HEADER_LEN;
    if (hdr < start || (version != 4 && version != 6))
        return -1;
    if (tcp && h->gso_type != (version == 4 ? VNET_GSO_TCPV4 : VNET_GSO_TCPV6))
        return -1;
    if (f->len < ip_min || (tcp && f->len < start + PACKET_TCP_HEADER_LEN) || hdr < ip_min)
        return -1;
    size_t transport_min = tcp ? PACKET_TCP_HEADER_LEN : PACKET_UDP_HEADER_LEN;
    return hdr < start + transport_min || hdr < csum_at + 2 ? -1 : 0;
}

/* GSOSplit passes a frame on whole only with no segment size or a payload under it.
 * A payload of exactly gso_size is cut as one segment, which rewrites its headers. */
static int passes_whole(const struct gso_frame *f)
{
    return f->h.gso_type == VNET_GSO_NONE || f->len - f->h.hdr_len < f->h.gso_size;
}

/* The transport protocol of a frame to cut. */
static uint8_t frame_proto(const struct gso_frame *f)
{
    return f->h.gso_type == VNET_GSO_UDP_L4 ? PROTO_UDP : PROTO_TCP;
}
/* The IPv4 header sum covers [0, csum_start). From the checksum field on, every field a
 * segment rewrites is a whole word of it, so its sum takes the new values in O(1). */
static int ip4_sum_cached(const struct gso_frame *f)
{
    return packet_ip_version(f->pkt) == 4 && f->h.csum_start >= PACKET_IP4_CSUM_OFFSET + 2;
}
/* The sums every segment of a frame to cut starts from. The IPv4 header's drops the ID,
 * length and checksum by adding their complements (RFC 1624). That leaves a positive sum
 * congruent to the header's without them, which folds the same once a segment adds its
 * nonzero length. */
static void sums(struct gso_frame *f)
{
    f->pseudo = packet_pseudo_sum(f->pkt, frame_proto(f), 0);
    if (!ip4_sum_cached(f))
        return;
    const uint8_t *ip = f->pkt;
    f->ip4_sum = (uint16_t)~packet_checksum(ip, f->h.csum_start, 0);
    f->ip4_sum += (uint16_t)~be16(ip + PACKET_IP4_ID_OFFSET) +
        (uint16_t)~be16(ip + PACKET_IP4_TOTAL_LEN_OFFSET) +
        (uint16_t)~be16(ip + PACKET_IP4_CSUM_OFFSET);
}

int gso_frame_init(struct gso_frame *f, const uint8_t *frame, size_t n)
{
    *f = (struct gso_frame){0};
    if (n < VNET_HDR_LEN)
        return -1;
    vnet_hdr_decode(&f->h, frame);
    f->pkt = frame + VNET_HDR_LEN;
    f->len = n - VNET_HDR_LEN;
    const struct vnet_hdr *h = &f->h;
    if (h->gso_type != VNET_GSO_NONE && h->gso_type != VNET_GSO_TCPV4 &&
        h->gso_type != VNET_GSO_TCPV6 && h->gso_type != VNET_GSO_UDP_L4)
        return -1;
    if (header_length(f) || (h->gso_type != VNET_GSO_NONE && !h->gso_size))
        return -1;
    if ((size_t)h->csum_start + h->csum_offset + 1 >= f->len || f->len < h->hdr_len)
        return -1;
    if (passes_whole(f)) {
        f->segments = 1;
        return 0;
    }
    if (segmentable(f))
        return -1;
    sums(f);
    f->segments = (unsigned)((f->len - h->hdr_len + h->gso_size - 1) / h->gso_size);
    return 0;
}

size_t gso_frame_max(const struct gso_frame *f)
{
    return f->segments > 1 ? (size_t)f->h.hdr_len + f->h.gso_size : f->len;
}

/* Pass the packet on whole, completing a partial checksum. At an even offset the partial
 * sum is one of the data's words, so the sum of the data as it is includes it. */
static size_t whole(const struct gso_frame *f, uint8_t *out)
{
    size_t start = f->h.csum_start, at = start + f->h.csum_offset;
    if (!(f->h.flags & VNET_F_NEEDS_CSUM)) {
        memcpy(out, f->pkt, f->len);
    } else if (f->h.csum_offset % 2 == 0) {
        memcpy(out, f->pkt, start);
        uint16_t sum = packet_copy_sum(out + start, f->pkt + start, f->len - start, 0);
        put_be16(out + at, (uint16_t)~sum);
    } else {
        memcpy(out, f->pkt, f->len);
        uint16_t initial = be16(out + at);
        out[at] = out[at + 1] = 0;
        put_be16(out + at, packet_checksum(out + start, f->len - start, initial));
    }
    return f->len;
}

/* Segment i's IPv4 ID, length and header checksum. */
static void ip4_header(const struct gso_frame *f, unsigned i, uint8_t *out, size_t size)
{
    uint16_t id = (uint16_t)(be16(out + PACKET_IP4_ID_OFFSET) + i);
    put_be16(out + PACKET_IP4_ID_OFFSET, id);
    out[PACKET_IP4_CSUM_OFFSET] = out[PACKET_IP4_CSUM_OFFSET + 1] = 0;
    put_be16(out + PACKET_IP4_TOTAL_LEN_OFFSET, (uint16_t)size);
    uint16_t csum = ip4_sum_cached(f) ? packet_checksum(out, 0, f->ip4_sum + id + (uint16_t)size)
                                      : packet_checksum(out, f->h.csum_start, 0);
    put_be16(out + PACKET_IP4_CSUM_OFFSET, csum);
}

/* The payload is copied and summed in one pass. It starts at an even offset into the
 * transport header, whose length is 8 for UDP and a multiple of 4 for TCP, so the
 * header's sum continues from it. */
size_t gso_frame_segment(const struct gso_frame *f, unsigned i, uint8_t *out)
{
    if (passes_whole(f))
        return whole(f, out);
    const struct vnet_hdr *h = &f->h;
    size_t hdr = h->hdr_len, gso = h->gso_size, start = h->csum_start;
    size_t first = hdr + (size_t)i * gso, end = first + gso < f->len ? first + gso : f->len;
    size_t payload = end - first, size = hdr + payload;
    uint16_t length = (uint16_t)(hdr - start + payload);
    memcpy(out, f->pkt, hdr);
    uint16_t sum =
        packet_copy_sum(out + hdr, f->pkt + first, payload, (uint32_t)f->pseudo + length);
    if (packet_ip_version(out) == 4)
        ip4_header(f, i, out, size);
    else
        put_be16(out + PACKET_IP6_PAYLOAD_LEN_OFFSET, (uint16_t)(size - start));
    if (frame_proto(f) == PROTO_TCP) {
        size_t seq = start + PACKET_TCP_SEQ_OFFSET;
        put_be32(out + seq, be32(f->pkt + seq) + (uint32_t)(i * gso));
        if (end != f->len)
            out[start + PACKET_TCP_FLAGS_OFFSET] &=
                (uint8_t)~(PACKET_TCP_FLAG_FIN | PACKET_TCP_FLAG_PSH);
    } else {
        put_be16(out + start + PACKET_UDP_LEN_OFFSET, (uint16_t)(payload + hdr - start));
    }
    size_t at = start + h->csum_offset;
    out[at] = out[at + 1] = 0;
    put_be16(out + at, packet_checksum(out + start, hdr - start, sum));
    return size;
}
