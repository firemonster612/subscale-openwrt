/* Go's base32.StdEncoding without padding. */
#include "base/base32.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static const char base32_alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
void base32_encode(char *dst, const uint8_t *src, size_t n)
{
    unsigned bits = 0;
    uint32_t acc = 0;
    for (size_t i = 0; i < n; i++) {
        acc = acc << 8 | src[i];
        for (bits += 8; bits >= 5; bits -= 5)
            *dst++ = base32_alphabet[acc >> (bits - 5) & 31];
    }
    if (bits)
        *dst++ = base32_alphabet[acc << (5 - bits) & 31];
    *dst = 0;
}

int base32_decode(uint8_t *dst, size_t cap, const char *src, size_t n, size_t *len)
{
    unsigned bits = 0;
    uint32_t acc = 0;
    size_t out = 0;
    for (size_t i = 0; i < n; i++) {
        if (src[i] == '\n' || src[i] == '\r')
            continue;
        const char *c = src[i] ? strchr(base32_alphabet, src[i]) : NULL;
        if (!c)
            return -1;
        acc = acc << 5 | (uint32_t)(c - base32_alphabet);
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            if (out == cap)
                return -1;
            dst[out++] = (uint8_t)(acc >> bits);
        }
    }
    if (bits > 4)
        return -1; /* incomplete final quantum */
    *len = out;
    return 0;
}
