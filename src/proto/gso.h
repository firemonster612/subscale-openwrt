/* Splitting a TUN frame into IP packets, after wireguard-go tun/tun_linux.go
 * (handleVirtioRead) and tun/offload.go (GSOSplit). A frame is a virtio-net header
 * and one packet: either a packet to pass on whole, completing its checksum when the
 * header says it is partial, or a TCP or UDP segment for us to cut at the header's
 * segment size, fixing lengths, IPv4 IDs, sequence numbers, flags and checksums. */
#ifndef SUBSCALE_GSO_H
#define SUBSCALE_GSO_H
#include "proto/vnet.h"
#include <stddef.h>
#include <stdint.h>

struct gso_frame {
    const uint8_t *pkt; /* the packet after the virtio-net header, borrowed */
    size_t len;
    struct vnet_hdr h; /* hdr_len as handleVirtioRead derives it */
    uint16_t pseudo;   /* a cut frame's pseudo-header sum without the length */
    uint32_t ip4_sum;  /* a cut IPv4 frame's header sum without its ID, length and checksum */
    unsigned segments; /* the packets the frame yields */
};
/* Decode a frame of n bytes. Returns 0, or -1 for a frame the reference rejects. */
int gso_frame_init(struct gso_frame *f, const uint8_t *frame, size_t n);
/* The largest packet the frame yields. */
size_t gso_frame_max(const struct gso_frame *f);
/* Write packet i (< segments) into out, which holds gso_frame_max bytes. out must not
 * overlap the frame. Returns the packet's length. */
size_t gso_frame_segment(const struct gso_frame *f, unsigned i, uint8_t *out);
#endif
