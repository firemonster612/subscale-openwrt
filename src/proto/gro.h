/* Coalescing IP packets for one TUN write, after wireguard-go tun/offload_linux.go
 * (handleGRO, tcpGRO, udpGRO). TCP segments of a flow that continue each other's
 * sequence, and equal-sized UDP datagrams of a flow, become one segment with a
 * virtio-net header that has the kernel cut it again; every other packet is written
 * alone. Writes come out in the order their first packet went in. */
#ifndef SUBSCALE_GRO_H
#define SUBSCALE_GRO_H
#include "proto/vnet.h"
#include <stddef.h>
#include <stdint.h>
#include <sys/uio.h>

enum {
    /* Packets per batch; each takes one item. */
    GRO_MAX_PACKETS = 64,
    /* iovecs one write takes: the header, the head packet and the other packets. */
    GRO_MAX_IOV = GRO_MAX_PACKETS + 1,
    /* groDisablementFlags */
    GRO_TCP_OFF = 1,
    GRO_UDP_OFF = 2
};
struct gro_item {
    uint8_t *head; /* the packet whose headers lead the write */
    uint16_t head_len, payload_len, gso_size;
    uint32_t sent_seq;
    uint8_t kind, iph_len, tcph_len, psh, in_table;
    uint8_t csum_ok;            /* whether the head's transport checksum is valid */
    uint8_t first, last, frags; /* the other packets' payloads, a list in frag[] */
};
struct gro {
    uint8_t off; /* GRO_TCP_OFF and GRO_UDP_OFF */
    uint8_t n, nfrag;
    struct gro_item item[GRO_MAX_PACKETS];
    struct gro_frag {
        uint8_t *p;
        uint16_t len;
        uint8_t next;
    } frag[GRO_MAX_PACKETS];
};
/* Empty the batch, keeping off. */
void gro_reset(struct gro *g);
/* Add a packet of at most 65535 bytes by copying it from src to dst, where it must stay
 * until gro_reset: the batch may rewrite its headers. dst must not overlap src. The copy
 * sums a TCP or UDP packet's checksum, so coalescing never reads the packet again. The
 * caller adds at most GRO_MAX_PACKETS. */
void gro_add(struct gro *g, uint8_t *dst, const uint8_t *src, size_t n);
/* After the last gro_add, finish write i (< n): fix the head packet's headers and lay
 * out the write as iov[0, return), at most GRO_MAX_IOV entries, the first hdr. Call
 * once per write. */
unsigned gro_write(struct gro *g, unsigned i, uint8_t hdr[VNET_HDR_LEN], struct iovec *iov);
#endif
