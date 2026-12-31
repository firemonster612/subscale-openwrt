/* IP packet decoding and the Internet checksum, after Tailscale net/packet. */
#ifndef SUBSCALE_PACKET_H
#define SUBSCALE_PACKET_H
#include "base/netaddr.h"

enum {
    PROTO_ICMP4 = 1,
    PROTO_IGMP = 2,
    PROTO_TCP = 6,
    PROTO_UDP = 17,
    PROTO_IPV6_FRAGMENT = 44, /* the IPv6 Fragment extension header */
    PROTO_ICMP6 = 58,
    PROTO_TSMP = 99,
    PROTO_SCTP = 132,
    PROTO_FRAGMENT = 255 /* a non-initial fragment, transport header absent */
};
/* Header layouts: a field's byte offset from its header's start, and fixed header lengths
 * (RFC 791, RFC 8200, RFC 768, RFC 9293). */
enum {
    PACKET_IP4_HEADER_LEN = 20, /* without options */
    PACKET_IP4_HEADER_MAX = 60,
    PACKET_IP4_TOS_OFFSET = 1,
    PACKET_IP4_TOTAL_LEN_OFFSET = 2,
    PACKET_IP4_ID_OFFSET = 4,
    PACKET_IP4_FLAGS_FRAG_OFFSET = 6, /* 3 flag bits, then the fragment offset in 8-byte blocks */
    PACKET_IP4_TTL_OFFSET = 8,
    PACKET_IP4_PROTO_OFFSET = 9,
    PACKET_IP4_CSUM_OFFSET = 10,
    PACKET_IP4_SRC_OFFSET = 12,
    PACKET_IP4_DST_OFFSET = 16,
    PACKET_IP4_ADDRS_LEN = 8,             /* source and destination together */
    PACKET_IP4_MORE_FRAGMENTS = 0x2000,   /* in the 16-bit flags and fragment word */
    PACKET_IP4_FRAG_BLOCKS_MASK = 0x1fff, /* the fragment offset in that word */
    PACKET_IP6_HEADER_LEN = 40,
    PACKET_IP6_PAYLOAD_LEN_OFFSET = 4,
    PACKET_IP6_NEXT_OFFSET = 6,
    PACKET_IP6_HOP_LIMIT_OFFSET = 7,
    PACKET_IP6_SRC_OFFSET = 8,
    PACKET_IP6_DST_OFFSET = 24,
    PACKET_IP6_ADDRS_LEN = 32, /* source and destination together */
    PACKET_IP6_FRAGMENT_HEADER_LEN = 8,
    PACKET_IP6_FRAGMENT_NEXT_OFFSET = 0,   /* within the Fragment extension header */
    PACKET_IP6_FRAGMENT_BLOCKS_OFFSET = 2, /* the offset in 8-byte blocks, above 3 flag bits */
    PACKET_TRANSPORT_PORTS_LEN = 4,        /* TCP's and UDP's source and destination ports */
    PACKET_UDP_HEADER_LEN = 8,
    PACKET_UDP_LEN_OFFSET = 4,
    PACKET_UDP_CSUM_OFFSET = 6,
    PACKET_TCP_HEADER_LEN = 20, /* without options */
    PACKET_TCP_HEADER_MAX = 60,
    PACKET_TCP_SEQ_OFFSET = 4,
    PACKET_TCP_ACK_OFFSET = 8,
    PACKET_TCP_HEADER_LEN_OFFSET =
        12, /* the data offset: header length in 32-bit words, high nibble */
    PACKET_TCP_CSUM_OFFSET = 16
};
/* The version nibble of an IP header: 4 or 6 for a packet worth decoding. */
static inline unsigned packet_ip_version(const uint8_t *ip)
{
    return ip[0] >> 4;
}
/* An IPv4 header's length in bytes, options included. */
static inline size_t packet_ip4_header_len(const uint8_t *ip)
{
    return (size_t)(ip[0] & 15) * 4;
}
/* A TCP header's length in bytes, options included. */
static inline size_t packet_tcp_header_len(const uint8_t *tcp)
{
    return (size_t)(tcp[PACKET_TCP_HEADER_LEN_OFFSET] >> 4) * 4;
}
/* TCP header: the flags byte's offset and its bits, as struct packet's flags holds them. */
enum {
    PACKET_TCP_FLAGS_OFFSET = 13,
    PACKET_TCP_FLAG_FIN = 0x01,
    PACKET_TCP_FLAG_SYN = 0x02,
    PACKET_TCP_FLAG_RST = 0x04,
    PACKET_TCP_FLAG_PSH = 0x08,
    PACKET_TCP_FLAG_ACK = 0x10
};
/* ICMP echo message types (RFC 792, RFC 4443). */
enum {
    PACKET_ICMP4_ECHO_REPLY = 0,
    PACKET_ICMP4_ECHO_REQUEST = 8,
    PACKET_ICMP6_ECHO_REQUEST = 128,
    PACKET_ICMP6_ECHO_REPLY = 129
};
/* An ICMP echo with no data: type, code, checksum, then the identifier and sequence
 * number, which carry the sender's ID and come back in the reply. */
enum {
    PACKET_ICMP_ECHO_SIZE = 8,
    PACKET_ICMP_ECHO_ID_OFFSET = 4,
    PACKET_ICMP_ECHO_ID_SIZE = 4
};
/* net/packet.Parsed: the fields policy and routing need. Bytes are borrowed. */
struct packet {
    const uint8_t *b;
    size_t n, offset;        /* whole packet; transport header offset */
    struct netaddr src, dst; /* ports only for TCP, UDP and SCTP */
    uint8_t proto, flags;    /* proto 0: undecodable; flags: TCP flags */
};
/* Check an unmapped destination for the filter and its drop counters. GCP's
 * metadata server 169.254.169.254 passes only for native IPv4. */
static inline int packet_restricted_link_local(const struct netaddr *dst, int original_family)
{
    int gcp = original_family == AF_INET && dst->ip[2] == 169 && dst->ip[3] == 254;
    return netaddr_is_link_local_unicast(dst) && !gcp;
}
/* The bytes of an IPv4 header without options or of an IPv6 header, and where in either the
 * source and destination addresses start. */
static inline size_t packet_ip_header_len(int family)
{
    return family == AF_INET ? PACKET_IP4_HEADER_LEN : PACKET_IP6_HEADER_LEN;
}
static inline size_t packet_src_offset(int family)
{
    return family == AF_INET ? PACKET_IP4_SRC_OFFSET : PACKET_IP6_SRC_OFFSET;
}
static inline size_t packet_dst_offset(int family)
{
    return family == AF_INET ? PACKET_IP4_DST_OFFSET : PACKET_IP6_DST_OFFSET;
}
/* Decode once per packet. Returns 0, or -1 with proto 0 when the packet is not
 * IPv4/IPv6 or its headers do not fit; every later access stays within n. */
int packet_parse(struct packet *q, const uint8_t *b, size_t n);
/* Whether q is an ICMPv4 or ICMPv6 echo request with code 0 and a whole 8-byte header. */
int packet_is_echo_request(const struct packet *q);
/* An echo request of family carrying id. ICMPv4 gets its checksum; the kernel fills
 * ICMPv6's on a raw socket. */
void packet_icmp_echo(uint8_t out[PACKET_ICMP_ECHO_SIZE], int family,
                      const uint8_t id[PACKET_ICMP_ECHO_ID_SIZE]);
/* The ID of the echo reply read from a raw ICMP socket of family (ICMPv4 after its IP
 * header), or NULL unless the n bytes are exactly one reply to packet_icmp_echo. */
const uint8_t *packet_icmp_echo_reply(const uint8_t *p, size_t n, int family);
/* RFC 1071 checksum of p, continuing from a partial sum (e.g. a pseudo-header). */
uint16_t packet_checksum(const uint8_t *p, size_t n, uint32_t sum);
/* Copy n bytes from src to dst, which must not overlap, reading each once, and return their
 * folded, uncomplemented sum continuing from sum: ~packet_checksum(src, n, sum). Data that
 * follows at an even offset continues from the result. */
uint16_t packet_copy_sum(uint8_t *dst, const uint8_t *src, size_t n, uint32_t sum);
/* The folded, uncomplemented pseudo-header sum of the IPv4 or IPv6 packet at ip for a
 * transport payload of len bytes: the sum to continue packet_checksum from. */
uint16_t packet_pseudo_sum(const uint8_t *ip, uint8_t proto, uint16_t len);
/* Whether the len-byte transport segment at q->offset carries a valid checksum: ICMPv4's
 * own, or TCP's, UDP's or ICMPv6's over the pseudo-header. len is at most 65535. */
int packet_transport_ok(const struct packet *q, size_t len);
/* Replace a same-family address at an IP header's source or destination offset.
 * Adjusts the checksums in ip. The caller updates any parsed address it reuses. */
void packet_nat_rewrite(uint8_t *ip, const struct packet *q, size_t offset, const uint8_t *addr);
#endif
