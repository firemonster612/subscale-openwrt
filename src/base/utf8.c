/* Decoding one UTF-8 rune, rejecting overlong forms, surrogates and runes past U+10FFFF. */
#include "base/utf8.h"
#include <stddef.h>
#include <stdint.h>

unsigned utf8_decode(const uint8_t *s, size_t n, uint32_t *cp)
{
    unsigned c = s[0], need;
    *cp = 0xfffd;
    if (c < 0x80) {
        *cp = c;
        return 1;
    }
    if (c < 0xc2 || c > 0xf4)
        return 1;
    if (c < 0xe0)
        need = 2;
    else if (c < 0xf0)
        need = 3;
    else
        need = 4;
    for (unsigned i = 1; i < need; i++) {
        if (i >= n)
            return 0;
        unsigned b = s[i];
        if (b < 0x80 || b > 0xbf)
            return 1;
        if (i == 1 &&
            ((c == 0xe0 && b < 0xa0) || (c == 0xed && b >= 0xa0) || (c == 0xf0 && b < 0x90) ||
             (c == 0xf4 && b >= 0x90)))
            return 1;
    }
    *cp = c & (0x7f >> need);
    for (unsigned i = 1; i < need; i++)
        *cp = (*cp << 6) | (s[i] & 63);
    return need;
}
