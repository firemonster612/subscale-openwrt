/* Build a successful STUN response with an IPv4 XOR-MAPPED-ADDRESS. */
#ifndef SUBSCALE_TEST_STUN_FIXTURE_H
#define SUBSCALE_TEST_STUN_FIXTURE_H
#include "base/bytes.h"
#include <string.h>

static inline void stun_test_response(uint8_t out[32], const uint8_t txid[12], uint16_t port)
{
    const uint32_t cookie = 0x2112a442;
    memset(out, 0, 32);
    put_be16(out, 0x0101);
    put_be16(out + 2, 12);
    put_be32(out + 4, cookie);
    put_be16(out + 20, 0x20);
    put_be16(out + 22, 8);
    out[25] = 1;
    memcpy(out + 8, txid, 12);
    put_be16(out + 26, port ^ (cookie >> 16));
    put_be32(out + 28, 0xcb007101 ^ cookie); /* 203.0.113.1 */
}
#endif
