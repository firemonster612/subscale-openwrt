/* Fixed Geneve header used by the peer relay. */
#ifndef SUBSCALE_GENEVE_H
#define SUBSCALE_GENEVE_H
#include <stddef.h>
#include <stdint.h>

#define GENEVE_FIXED_HEADER_SIZE 8
#define GENEVE_MAX_VERSION 3
#define GENEVE_VNI_MAX UINT32_C(0xffffff)
#define GENEVE_PROTOCOL_DISCO UINT16_C(0x7a11)
#define GENEVE_PROTOCOL_WIREGUARD UINT16_C(0x7a12)

struct geneve_header {
    uint32_t vni;
    uint16_t protocol;
    uint8_t version;
    uint8_t control, vni_set;
};

/* Both return 0 on success or -1 on error and use only the first eight bytes.
 * Encode requires vni_set and a two-bit version. It writes the low 24 VNI bits.
 * Initialize the destination before Decode. The control bit can set control,
 * and a clear bit leaves the previous value in place, as in the Go reference. */
int geneve_encode(uint8_t *p, size_t n, const struct geneve_header *h);
int geneve_decode(struct geneve_header *h, const uint8_t *p, size_t n);
#endif
