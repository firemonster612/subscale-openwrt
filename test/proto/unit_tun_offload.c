/* The cases of wireguard-go tun/offload_linux_test.go, as tables over our split and
 * coalescing: Test_handleVirtioRead, Test_handleGRO, Test_packetIsGROCandidate,
 * Test_udpPacketsCanCoalesce, Test_tcpPacketsCanCoalesce and
 * Test_handleGRO_invalidItemCsumClearsVirtioNetHdr. The "too many fragments" cases
 * cannot arise: a batch holds GRO_MAX_PACKETS, far under maxScatterGatherFragments.
 * Copyright (C) 2017-2023 WireGuard LLC. SPDX-License-Identifier: MIT */
#include "../support/check.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "proto/gro.h"
#include "proto/gso.h"
#include "proto/packet.h"
#include <string.h>

enum {
    ACK = 0x10,
    PSH = 0x08,
    BIG = 70000
};
/* Packet mutations: the tests' ipFn and checksum flips. */
enum mutate {
    PLAIN,
    TTL,
    TOS,
    MF,
    DF,
    BAD_CSUM
};
/* One test packet: kind '4' or '6' for TCP, 'u' or 'U' for UDP over IPv4 or IPv6;
 * addresses A=1, B=2, C=3 as ip4PortA.. and ip6PortA.., all port 1. */
struct spec {
    char kind;
    uint8_t src, dst;
    uint16_t payload;
    uint32_t seq;
    uint8_t flags;
    uint8_t mutate;
};

/* tcp4Packet, tcp6Packet, udp4Packet and udp6Packet, their mutations applied. */
static size_t build(uint8_t *p, const struct spec *s)
{
    int v6 = s->kind == '6' || s->kind == 'U', udp = s->kind == 'u' || s->kind == 'U';
    size_t iph = v6 ? 40 : 20, l4 = udp ? 8 : 20, n = iph + l4 + s->payload;
    memset(p, 0, n);
    uint8_t proto = udp ? PROTO_UDP : PROTO_TCP;
    if (v6) {
        p[0] = 0x60;
        put_be16(p + 4, (uint16_t)(l4 + s->payload));
        p[6] = proto;
        p[7] = 64 + (s->mutate == TTL);
        p[1] = s->mutate == TOS ? 0x10 : 0;   /* TrafficClass++ */
        memcpy(p + 8, "\x20\x01\x0d\xb8", 4); /* 2001:db8:: */
        memcpy(p + 24, p + 8, 4);
        p[23] = s->src;
        p[39] = s->dst;
    } else {
        p[0] = 0x45;
        p[1] = s->mutate == TOS;
        put_be16(p + 2, (uint16_t)n);
        p[6] = s->mutate == MF ? 0x20 : s->mutate == DF ? 0x40 : 0;
        p[8] = 64 + (s->mutate == TTL);
        p[9] = proto;
        memcpy(p + 12, "\xc0\x00\x02", 3); /* 192.0.2.0/24 */
        memcpy(p + 16, p + 12, 3);
        p[15] = s->src;
        p[19] = s->dst;
        put_be16(p + 10, packet_checksum(p, 20, 0));
    }
    uint8_t *t = p + iph;
    put_be16(t, 1);
    put_be16(t + 2, 1);
    if (udp) {
        put_be16(t + 4, (uint16_t)(l4 + s->payload));
    } else {
        put_be32(t + 4, s->seq);
        put_be32(t + 8, 1);
        t[12] = 5 << 4;
        t[13] = s->flags;
        put_be16(t + 14, 3000);
    }
    size_t at = udp ? 6 : 16;
    put_be16(t + at,
             packet_checksum(t, l4 + s->payload, packet_pseudo_sum(p, proto, (uint16_t)(n - iph))));
    if (s->mutate == BAD_CSUM)
        put_be16(t + at, (uint16_t)~be16(t + at));
    return n;
}

static uint8_t arena[GRO_MAX_PACKETS * 1400 + 2 * BIG], staging[BIG];
static struct gro g;

/* Add the packet spec describes, copied to at. Returns its length. */
static size_t add_built(uint8_t *at, const struct spec *spec)
{
    size_t n = build(staging, spec);
    gro_add(&g, at, staging, n);
    return n;
}

/* Coalesce the packets; want lists each write's iovec lengths, 0-terminated. */
static void check_gro(const char *name, const struct spec *in, size_t count, uint8_t off,
                      const unsigned want[][5], size_t writes)
{
    for (int round = 0; round < 2; round++) { /* the second checks gro_reset */
        gro_reset(&g);
        g.off = off;
        uint8_t *at = arena;
        for (size_t i = 0; i < count; i++)
            at += add_built(at, &in[i]);
        CHECK_ROW(name, g.n == writes);
        for (unsigned i = 0; i < g.n; i++) {
            uint8_t hdr[VNET_HDR_LEN];
            struct iovec iov[GRO_MAX_IOV];
            unsigned k = gro_write(&g, i, hdr, iov), j = 0;
            for (; want[i][j]; j++)
                CHECK_ROW(name, j < k && iov[j].iov_len == want[i][j]);
            CHECK_ROW(name, j == k);
        }
    }
}
#define GRO_CASE(name, off, in, ...) \
    do { \
        static const unsigned want[][5] = {__VA_ARGS__}; \
        check_gro(name, in, sizeof in / sizeof in[0], off, want, sizeof want / sizeof want[0]); \
    } while (0)
#define H VNET_HDR_LEN

static void handle_gro(void)
{
    static const struct spec flows[] = {
        {'4', 1, 2, 100, 1, ACK, 0},   {'u', 1, 2, 100, 0, 0, 0},     {'u', 1, 3, 100, 0, 0, 0},
        {'4', 1, 2, 100, 101, ACK, 0}, {'4', 1, 3, 100, 201, ACK, 0}, {'6', 1, 2, 100, 1, ACK, 0},
        {'6', 1, 2, 100, 101, ACK, 0}, {'6', 1, 3, 100, 201, ACK, 0}, {'u', 1, 2, 100, 0, 0, 0},
        {'U', 1, 2, 100, 0, 0, 0},     {'U', 1, 2, 100, 0, 0, 0}};
    GRO_CASE("multiple protocols and flows", 0, flows, {H, 140, 100}, {H, 128, 100}, {H, 128},
             {H, 140}, {H, 160, 100}, {H, 160}, {H, 148, 100});
    GRO_CASE("multiple protocols and flows no UDP GRO", GRO_UDP_OFF, flows, {H, 140, 100}, {H, 128},
             {H, 128}, {H, 140}, {H, 160, 100}, {H, 160}, {H, 128}, {H, 148}, {H, 148});
    static const struct spec psh[] = {
        {'4', 1, 2, 100, 1, ACK, 0},   {'4', 1, 2, 100, 101, ACK | PSH, 0},
        {'4', 1, 2, 100, 201, ACK, 0}, {'4', 1, 2, 100, 301, ACK, 0},
        {'6', 1, 2, 100, 1, ACK, 0},   {'6', 1, 2, 100, 101, ACK | PSH, 0},
        {'6', 1, 2, 100, 201, ACK, 0}, {'6', 1, 2, 100, 301, ACK, 0}};
    GRO_CASE("PSH interleaved", 0, psh, {H, 140, 100}, {H, 140, 100}, {H, 160, 100}, {H, 160, 100});
    static const struct spec invalid[] = {
        {'4', 1, 2, 100, 1, ACK, BAD_CSUM}, {'4', 1, 2, 100, 101, ACK, 0},
        {'4', 1, 2, 100, 201, ACK, 0},      {'u', 1, 2, 100, 0, 0, BAD_CSUM},
        {'u', 1, 2, 100, 0, 0, 0},          {'u', 1, 2, 100, 0, 0, 0}};
    GRO_CASE("coalesceItemInvalidCSum", 0, invalid, {H, 140}, {H, 140, 100}, {H, 128},
             {H, 128, 100});
    static const struct spec order[] = {
        {'4', 1, 2, 100, 101, ACK, 0}, {'4', 1, 2, 100, 1, ACK, 0}, {'4', 1, 2, 100, 201, ACK, 0}};
    GRO_CASE("out of order", 0, order, {H, 140, 100, 100});
    static const uint8_t ip4_mutations[] = {TTL, TOS, MF, DF};
    static const char *const ip4_names[] = {
        "unequal TTL", "unequal ToS", "unequal flags more fragments set", "unequal flags DF set"};
    for (size_t m = 0; m < 4; m++) {
        const struct spec unequal[] = {{'4', 1, 2, 100, 1, ACK, 0},
                                       {'4', 1, 2, 100, 101, ACK, ip4_mutations[m]},
                                       {'u', 1, 2, 100, 0, 0, 0},
                                       {'u', 1, 2, 100, 0, 0, ip4_mutations[m]}};
        GRO_CASE(ip4_names[m], 0, unequal, {H, 140}, {H, 140}, {H, 128}, {H, 128});
    }
    static const uint8_t ip6_mutations[] = {TTL, TOS};
    static const char *const ip6_names[] = {"ipv6 unequal hop limit", "ipv6 unequal traffic class"};
    for (size_t m = 0; m < 2; m++) {
        const struct spec unequal[] = {{'6', 1, 2, 100, 1, ACK, 0},
                                       {'6', 1, 2, 100, 101, ACK, ip6_mutations[m]},
                                       {'U', 1, 2, 100, 0, 0, 0},
                                       {'U', 1, 2, 100, 0, 0, ip6_mutations[m]}};
        GRO_CASE(ip6_names[m], 0, unequal, {H, 160}, {H, 160}, {H, 148}, {H, 148});
    }
}

/* The coalesced TCP write's header and fixed-up head packet. */
static void coalesced_headers(void)
{
    static const struct spec two[] = {{'4', 1, 2, 100, 1, ACK, 0}, {'4', 1, 2, 100, 101, ACK, 0}};
    gro_reset(&g);
    g.off = 0;
    size_t n = add_built(arena, &two[0]);
    add_built(arena + n, &two[1]);
    uint8_t hdr[VNET_HDR_LEN];
    struct iovec iov[GRO_MAX_IOV];
    CHECK(g.n == 1 && gro_write(&g, 0, hdr, iov) == 3);
    struct vnet_hdr h;
    vnet_hdr_decode(&h, hdr);
    CHECK(h.flags == VNET_F_NEEDS_CSUM && h.gso_type == VNET_GSO_TCPV4 && h.hdr_len == 40 &&
          h.gso_size == 100 && h.csum_start == 20 && h.csum_offset == 16);
    CHECK(be16(arena + 2) == 240 && packet_checksum(arena, 20, 0) == 0);
    CHECK(be16(arena + 36) == packet_pseudo_sum(arena, PROTO_TCP, 220));
}

/* Test_handleGRO_invalidItemCsumClearsVirtioNetHdr */
static void invalid_item_clears_header(void)
{
    static const struct spec in[] = {{'4', 1, 2, 100, 1, ACK, BAD_CSUM},
                                     {'4', 1, 2, 100, 101, ACK, 0},
                                     {'4', 1, 2, 100, 201, ACK, 0}};
    gro_reset(&g);
    uint8_t *at = arena;
    for (size_t i = 0; i < 3; i++)
        at += add_built(at, &in[i]);
    uint8_t hdr[VNET_HDR_LEN];
    struct iovec iov[GRO_MAX_IOV];
    memset(hdr, 0xab, sizeof hdr);
    CHECK(g.n == 2 && gro_write(&g, 0, hdr, iov) == 2 && iov[1].iov_base == arena);
    for (size_t i = 0; i < sizeof hdr; i++)
        CHECK(hdr[i] == 0);
    CHECK(gro_write(&g, 1, hdr, iov) == 3 && be32((uint8_t *)iov[1].iov_base + 24) == 101);
}

/* Whether a packet and its successor in the flow make one write. */
static int pair_coalesces(const uint8_t *a, size_t na, const uint8_t *b, size_t nb, uint8_t off)
{
    gro_reset(&g);
    g.off = off;
    gro_add(&g, arena, a, na);
    gro_add(&g, arena + na, b, nb);
    return g.n == 1;
}
/* Test_packetIsGROCandidate, seen through gro_add: a candidate joins its successor. */
static void candidates(void)
{
    static uint8_t a[200], b[200];
    static const struct {
        const char *name;
        struct spec first;
        size_t cut;
        int at, byte;
        uint8_t off;
        int want;
    } cases[] = {
        {"tcp4", {'4', 1, 2, 100, 1, ACK, 0}, 0, -1, 0, 0, 1},
        {"tcp4 no support", {'4', 1, 2, 100, 1, ACK, 0}, 0, -1, 0, GRO_TCP_OFF, 0},
        {"tcp6", {'6', 1, 2, 100, 1, ACK, 0}, 0, -1, 0, 0, 1},
        {"tcp6 no support", {'6', 1, 2, 100, 1, ACK, 0}, 0, -1, 0, GRO_TCP_OFF, 0},
        {"udp4", {'u', 1, 2, 100, 0, 0, 0}, 0, -1, 0, 0, 1},
        {"udp4 no support", {'u', 1, 2, 100, 0, 0, 0}, 0, -1, 0, GRO_UDP_OFF, 0},
        {"udp6", {'U', 1, 2, 100, 0, 0, 0}, 0, -1, 0, 0, 1},
        {"udp6 no support", {'U', 1, 2, 100, 0, 0, 0}, 0, -1, 0, GRO_UDP_OFF, 0},
        {"udp4 too short", {'u', 1, 2, 100, 0, 0, 0}, 27, -1, 0, 0, 0},
        {"udp6 too short", {'U', 1, 2, 100, 0, 0, 0}, 47, -1, 0, 0, 0},
        {"tcp4 too short", {'4', 1, 2, 100, 1, ACK, 0}, 39, -1, 0, 0, 0},
        {"tcp6 too short", {'6', 1, 2, 100, 1, ACK, 0}, 59, -1, 0, 0, 0},
        {"invalid IP version", {'4', 1, 2, 100, 1, ACK, 0}, 1, 0, 0x00, 0, 0},
        {"invalid IP header len", {'4', 1, 2, 100, 1, ACK, 0}, 0, 0, 0x46, 0, 0},
        {"ip4 invalid protocol", {'4', 1, 2, 100, 1, ACK, 0}, 0, 9, 47, 0, 0},
        {"ip6 invalid protocol", {'6', 1, 2, 100, 1, ACK, 0}, 0, 6, 47, 0, 0},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        struct spec next = cases[i].first;
        next.seq += next.payload;
        size_t na = build(a, &cases[i].first), nb = build(b, &next);
        if (cases[i].cut)
            na = nb = cases[i].cut;
        if (cases[i].at >= 0)
            a[cases[i].at] = b[cases[i].at] = (uint8_t)cases[i].byte;
        CHECK_ROW(cases[i].name, pair_coalesces(a, na, b, nb, cases[i].off) == cases[i].want);
    }
}
/* Test_udpPacketsCanCoalesce and Test_tcpPacketsCanCoalesce, through gro_add. */
static void can_coalesce(void)
{
    static const struct spec equal[] = {{'u', 1, 2, 100, 0, 0, 0}, {'u', 1, 2, 100, 0, 0, 0}};
    GRO_CASE("udp coalesceAppend equal gso", 0, equal, {H, 128, 100});
    static const struct spec smaller[] = {{'u', 1, 2, 100, 0, 0, 0}, {'u', 1, 2, 10, 0, 0, 0}};
    GRO_CASE("udp coalesceAppend smaller gso", 0, smaller, {H, 128, 10});
    static const struct spec after[] = {
        {'u', 1, 2, 100, 0, 0, 0}, {'u', 1, 2, 10, 0, 0, 0}, {'u', 1, 2, 100, 0, 0, 0}};
    GRO_CASE("udp coalesceUnavailable smaller gso previously appended", 0, after, {H, 128, 10},
             {H, 128});
    static const struct spec larger[] = {{'u', 1, 2, 100, 0, 0, 0}, {'u', 1, 2, 110, 0, 0, 0}};
    GRO_CASE("udp coalesceUnavailable larger following smaller", 0, larger, {H, 128}, {H, 138});
    static const struct spec udp_over[] = {{'u', 1, 2, 40000, 0, 0, 0},
                                           {'u', 1, 2, 30000, 0, 0, 0}};
    GRO_CASE("udp coalesceUnavailable payload overflow", 0, udp_over, {H, 40028}, {H, 30028});
    static const struct spec tcp_over[] = {{'4', 1, 2, 40000, 100, ACK, 0},
                                           {'4', 1, 2, 30000, 40100, ACK, 0}};
    GRO_CASE("tcp coalesceUnavailable payload overflow", 0, tcp_over, {H, 40040}, {H, 30040});
}

/* Test_handleVirtioRead, plus the checksums of what it cuts. */
static void virtio_read(void)
{
    static const struct {
        const char *name;
        struct vnet_hdr h;
        struct spec pkt;
        size_t want;
    } cases[] = {
        {"tcp4",
         {.flags = 1,
          .gso_type = VNET_GSO_TCPV4,
          .hdr_len = 40,
          .gso_size = 100,
          .csum_start = 20,
          .csum_offset = 16},
         {'4', 1, 2, 200, 1, ACK | PSH, 0},
         140},
        {"tcp6",
         {.flags = 1,
          .gso_type = VNET_GSO_TCPV6,
          .hdr_len = 60,
          .gso_size = 100,
          .csum_start = 40,
          .csum_offset = 16},
         {'6', 1, 2, 200, 1, ACK | PSH, 0},
         160},
        {"udp4",
         {.flags = 1,
          .gso_type = VNET_GSO_UDP_L4,
          .hdr_len = 28,
          .gso_size = 100,
          .csum_start = 20,
          .csum_offset = 6},
         {'u', 1, 2, 200, 0, 0, 0},
         128},
        {"udp6",
         {.flags = 1,
          .gso_type = VNET_GSO_UDP_L4,
          .hdr_len = 48,
          .gso_size = 100,
          .csum_start = 40,
          .csum_offset = 6},
         {'U', 1, 2, 200, 0, 0, 0},
         148},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        static uint8_t frame[VNET_HDR_LEN + 400], out[400];
        size_t n = build(frame + VNET_HDR_LEN, &cases[i].pkt);
        vnet_hdr_encode(frame, &cases[i].h);
        struct gso_frame f;
        CHECK_ROW(cases[i].name,
                  gso_frame_init(&f, frame, VNET_HDR_LEN + n) == 0 && f.segments == 2);
        for (unsigned s = 0; s < 2; s++) {
            size_t len = gso_frame_segment(&f, s, out), iph = cases[i].h.csum_start;
            uint8_t proto = cases[i].h.gso_type == VNET_GSO_UDP_L4 ? PROTO_UDP : PROTO_TCP;
            CHECK_ROW(cases[i].name, len == cases[i].want);
            CHECK_ROW(cases[i].name,
                      !packet_checksum(out + iph, len - iph,
                                       packet_pseudo_sum(out, proto, (uint16_t)(len - iph))));
            if (proto == PROTO_TCP)
                CHECK_ROW(cases[i].name,
                          be32(out + iph + 4) == 1 + 100 * s && !!(out[iph + 13] & PSH) == s);
        }
    }
}

/* GSOSplit copies a frame whole only when its payload is under gso_size. At exactly
 * gso_size it cuts one segment, which rewrites the IPv4 header checksum. */
static void virtio_read_one_segment(void)
{
    static uint8_t frame[VNET_HDR_LEN + 200], out[200];
    const struct spec pkt = {'u', 1, 2, 100, 0, 0, 0};
    for (uint16_t gso = 100; gso <= 101; gso++) {
        size_t n = build(frame + VNET_HDR_LEN, &pkt);
        frame[VNET_HDR_LEN + 10] = frame[VNET_HDR_LEN + 11] = 0;
        vnet_hdr_encode(frame,
                        &(struct vnet_hdr){.gso_type = VNET_GSO_UDP_L4,
                                           .hdr_len = 28,
                                           .gso_size = gso,
                                           .csum_start = 20,
                                           .csum_offset = 6});
        struct gso_frame f;
        CHECK(gso_frame_init(&f, frame, VNET_HDR_LEN + n) == 0 && f.segments == 1);
        CHECK(gso_frame_segment(&f, 0, out) == n);
        CHECK(!packet_checksum(out, 20, 0) == (gso == 100));
    }
}

/* The checksum at at over [start, n), recomputed whole from initial with the field zeroed:
 * what the cached and fused sums must equal byte for byte. */
static uint16_t recomputed(const uint8_t *p, size_t start, size_t at, size_t n, uint16_t initial)
{
    static uint8_t copy[400];
    memcpy(copy, p, n);
    copy[at] = copy[at + 1] = 0;
    return packet_checksum(copy + start, n - start, initial);
}
/* A frame of pkt cut at gso 100 or passed whole; with opts, the IPv4 header carries 4
 * option bytes and an ID about to wrap. Every segment's checksums equal a recomputation. */
static void cut_matches(struct vnet_hdr h, const struct spec *pkt, int opts)
{
    static uint8_t frame[VNET_HDR_LEN + 400], out[400];
    uint8_t *p = frame + VNET_HDR_LEN;
    size_t n = build(p, pkt), iph = h.csum_start;
    if (opts) {
        memmove(p + 24, p + 20, n - 20);
        memset(p + 20, 1, 4); /* NOPs */
        n += 4;
        p[0] = 0x46;
        put_be16(p + 2, (uint16_t)n);
        put_be16(p + 4, 0xffff);
        p[10] = p[11] = 0;
        put_be16(p + 10, packet_checksum(p, 24, 0));
    }
    vnet_hdr_encode(frame, &h);
    struct gso_frame f;
    CHECK(gso_frame_init(&f, frame, VNET_HDR_LEN + n) == 0);
    uint8_t proto = pkt->kind == 'u' || pkt->kind == 'U' ? PROTO_UDP : PROTO_TCP;
    for (unsigned s = 0; s < f.segments; s++) {
        size_t len = gso_frame_segment(&f, s, out), at = iph + h.csum_offset;
        uint16_t pseudo = packet_pseudo_sum(out, proto, (uint16_t)(len - iph));
        if (f.segments == 1) /* whole: the partial sum the field held starts the sum */
            pseudo = be16(p + at);
        CHECK(be16(out + at) == recomputed(out, iph, at, len, pseudo));
        if (out[0] >> 4 == 4)
            CHECK(be16(out + 10) == recomputed(out, 0, 10, iph, 0));
    }
}
static void cuts_match(void)
{
    struct vnet_hdr tcp4 = {.flags = 1,
                            .gso_type = VNET_GSO_TCPV4,
                            .gso_size = 100,
                            .csum_start = 24,
                            .csum_offset = 16};
    cut_matches(tcp4, &(struct spec){'4', 1, 2, 250, 1, ACK | PSH, 0}, 1);
    struct vnet_hdr udp6 = {.flags = 1,
                            .gso_type = VNET_GSO_UDP_L4,
                            .gso_size = 100,
                            .csum_start = 40,
                            .csum_offset = 6};
    cut_matches(udp6, &(struct spec){'U', 1, 2, 201, 0, 0, 0}, 0);
    struct vnet_hdr udp4 = udp6;
    udp4.csum_start = 20;
    cut_matches(udp4, &(struct spec){'u', 1, 2, 199, 0, 0, 0}, 0);
    struct vnet_hdr tcp6 = {.flags = 1,
                            .gso_type = VNET_GSO_TCPV6,
                            .gso_size = 100,
                            .csum_start = 40,
                            .csum_offset = 16};
    cut_matches(tcp6, &(struct spec){'6', 1, 2, 300, 1, ACK, 0}, 0);
    /* Whole frames complete the partial sum, at an even offset and at an odd one. */
    for (uint16_t offset = 6; offset <= 7; offset++) {
        struct vnet_hdr whole = {.flags = 1, .csum_start = 20, .csum_offset = offset};
        cut_matches(whole, &(struct spec){'u', 1, 2, 151, 0, 0, 0}, 0);
    }
}

int main(void)
{
    virtio_read();
    virtio_read_one_segment();
    cuts_match();
    handle_gro();
    coalesced_headers();
    invalid_item_clears_header();
    candidates();
    can_coalesce();
    return 0;
}
