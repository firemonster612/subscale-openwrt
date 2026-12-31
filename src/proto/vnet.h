/* The virtio-net header that starts every frame on a TUN opened with IFF_VNET_HDR
 * (Linux include/uapi/linux/virtio_net.h, struct virtio_net_hdr). The legacy TUN
 * header carries its 16-bit fields in host byte order. */
#ifndef SUBSCALE_VNET_H
#define SUBSCALE_VNET_H
#include <stdint.h>
#include <string.h>

enum {
    VNET_HDR_LEN = 10,
    VNET_F_NEEDS_CSUM = 1,
    VNET_GSO_NONE = 0,
    VNET_GSO_TCPV4 = 1,
    VNET_GSO_TCPV6 = 4,
    VNET_GSO_UDP_L4 = 5
};
struct vnet_hdr {
    uint8_t flags, gso_type;
    uint16_t hdr_len, gso_size, csum_start, csum_offset;
};
static inline void vnet_hdr_decode(struct vnet_hdr *h, const uint8_t b[VNET_HDR_LEN])
{
    h->flags = b[0];
    h->gso_type = b[1];
    memcpy(&h->hdr_len, b + 2, 2);
    memcpy(&h->gso_size, b + 4, 2);
    memcpy(&h->csum_start, b + 6, 2);
    memcpy(&h->csum_offset, b + 8, 2);
}
static inline void vnet_hdr_encode(uint8_t b[VNET_HDR_LEN], const struct vnet_hdr *h)
{
    b[0] = h->flags;
    b[1] = h->gso_type;
    memcpy(b + 2, &h->hdr_len, 2);
    memcpy(b + 4, &h->gso_size, 2);
    memcpy(b + 6, &h->csum_start, 2);
    memcpy(b + 8, &h->csum_offset, 2);
}
#endif
