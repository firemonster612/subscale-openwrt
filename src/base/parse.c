/* Bounded parsing of unsigned numbers and key text. */
#include "base/parse.h"
#include "base/hex.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

int parse_u64(const char *s, size_t n, unsigned base, uint64_t *v)
{
    uint64_t x = 0;
    if (!n)
        return -1;
    for (size_t i = 0; i < n; i++) {
        int d = hex_digit((unsigned char)s[i]);
        if (d < 0 || (unsigned)d >= base || x > (UINT64_MAX - (unsigned)d) / base)
            return -1;
        x = x * base + (unsigned)d;
    }
    *v = x;
    return 0;
}
int parse_key_text(uint8_t out[32], const char *prefix, const char *text)
{
    size_t n = strlen(prefix);
    if (strlen(text) != n + 64 || memcmp(text, prefix, n) != 0)
        return -1;
    return hex_decode(out, text + n, 64);
}
