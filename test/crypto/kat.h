/* Known-answer test helpers shared by the crypto unit binaries: vectors written in hex. */
#ifndef SUBSCALE_TEST_KAT_H
#define SUBSCALE_TEST_KAT_H
#include "../support/check.h"
#include "base/hex.h"
#include "crypto/crypto.h"
#include <stdint.h>
#include <string.h>
/* hex decodes s into out and returns its length; a malformed vector fails the test. */
static inline size_t kat_hex(uint8_t *out, const char *s)
{
    CHECK_ROW(s, !hex_decode(out, s, strlen(s)));
    return strlen(s) / 2;
}
/* out holds the bytes that expected spells in hex; name is the vector. */
static inline void kat_equal_hex(const uint8_t *out, const char *expected, const char *name)
{
    uint8_t bytes[1024];
    size_t n = kat_hex(bytes, expected);
    CHECK_ROW(name, crypto_equal(out, bytes, n));
}
#endif
