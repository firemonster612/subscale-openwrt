/* Decoding UTF-8 one rune at a time, for input that may arrive in pieces. */
#ifndef SUBSCALE_UTF8_H
#define SUBSCALE_UTF8_H
#include "base/ascii.h"
#include <stddef.h>
#include <stdint.h>

/* The rune at s, n nonzero. Returns the bytes it takes: an invalid byte takes one and yields
 * U+FFFD; the valid start of a rune cut off by n takes zero. */
unsigned utf8_decode(const uint8_t *s, size_t n, uint32_t *cp);
/* Whether utf8_decode's width and rune are a valid rune, not a cut-off or invalid byte. */
static inline int utf8_valid(unsigned width, uint32_t cp)
{
    return width > 1 || (width == 1 && cp < 0x80);
}
/* Unicode White_Space, as used by Go's strings.TrimSpace. */
static inline int utf8_is_space(uint32_t c)
{
    return ascii_is_space(c) || c == 0x85 || c == 0xa0 || c == 0x1680 ||
        (c >= 0x2000 && c <= 0x200a) || c == 0x2028 || c == 0x2029 || c == 0x202f || c == 0x205f ||
        c == 0x3000;
}
#endif
