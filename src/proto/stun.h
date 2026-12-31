/* STUN binding requests and bounded response decoding. */
#ifndef SUBSCALE_STUN_H
#define SUBSCALE_STUN_H
#include "base/netaddr.h"
enum {
    STUN_BINDING_REQUEST = 1,
    STUN_BINDING_RESPONSE = 0x0101
};
/* The message header (RFC 5389 section 6): type, body length, magic cookie, transaction ID. */
enum {
    STUN_LENGTH_OFFSET = 2,
    STUN_COOKIE_OFFSET = 4,
    STUN_TXID_OFFSET = 8,
    STUN_TXID_SIZE = 12,
    STUN_HEADER_SIZE = STUN_TXID_OFFSET + STUN_TXID_SIZE,
    STUN_REQUEST_SIZE = 40 /* header, SOFTWARE "tailnode" and FINGERPRINT */
};
/* Attributes (RFC 5389 section 15): a type and length, then the value padded to 4 bytes. */
enum {
    STUN_ATTR_HEADER_SIZE = 4,
    STUN_ATTR_MAPPED_ADDRESS = 0x0001,
    STUN_ATTR_XOR_MAPPED_ADDRESS = 0x0020,
    STUN_ATTR_XOR_MAPPED_ADDRESS_ALT = 0x8020, /* the pre-RFC code some servers still send */
    STUN_ADDRESS_FAMILY_IPV4 = 1,
    STUN_ADDRESS_FAMILY_IPV6 = 2,
    STUN_ADDRESS_HEADER_SIZE = 4 /* reserved byte, family and port before the address */
};
struct stun_packet {
    const uint8_t *data;
    size_t len;
    uint16_t type;
};
/* Returns 1 for a recognized STUN header, even if its body cannot be used. */
int stun_packet_parse(struct stun_packet *out, const uint8_t *p, size_t n);
static inline int stun_is(const uint8_t *p, size_t n)
{
    struct stun_packet packet;
    return stun_packet_parse(&packet, p, n);
}
/* Request returns STUN_REQUEST_SIZE, or -1 for insufficient capacity. */
int stun_request(uint8_t *out, size_t cap, const uint8_t txid[STUN_TXID_SIZE]);
/* expected may be NULL; otherwise a different transaction fails. Returns 0/-1. */
int stun_response(struct netaddr *addr, uint8_t txid[STUN_TXID_SIZE],
                  const struct stun_packet *packet, const uint8_t expected[STUN_TXID_SIZE]);
int stun_parse(struct netaddr *addr, uint8_t txid[STUN_TXID_SIZE], const uint8_t *p, size_t n,
               const uint8_t expected[STUN_TXID_SIZE]);
#endif
