/* Hexadecimal text of byte strings, and single hex digits. */
#include "base/hex.h"
#include "base/ascii.h"
#include <stddef.h>
#include <stdint.h>

const char hex_lower[] = "0123456789abcdef", hex_upper[] = "0123456789ABCDEF";

static void hex_digits(char *dst, const uint8_t *src, size_t n, const char hex[16])
{
    for (size_t i = 0; i < n; i++) {
        dst[2 * i] = hex[src[i] >> 4];
        dst[2 * i + 1] = hex[src[i] & 15];
    }
    dst[2 * n] = 0;
}
void hex_encode(char *dst, const uint8_t *src, size_t n)
{
    hex_digits(dst, src, n, hex_lower);
}
void hex_encode_upper(char *dst, const uint8_t *src, size_t n)
{
    hex_digits(dst, src, n, hex_upper);
}

int hex_digit(int c)
{
    if (ascii_is_digit(c))
        return c - '0';
    c |= 32;
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

int hex_decode(uint8_t *dst, const char *src, size_t n)
{
    if (n & 1)
        return -1;
    for (size_t i = 0; i < n; i += 2) {
        int hi = hex_digit((unsigned char)src[i]), lo = hex_digit((unsigned char)src[i + 1]);
        if ((hi | lo) < 0)
            return -1;
        *dst++ = (uint8_t)(hi * 16 + lo);
    }
    return 0;
}
