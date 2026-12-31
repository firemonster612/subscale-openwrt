/* Hexadecimal key text and its prefix; parse_key_text reads it back. */
#include "base/fmt.h"
#include "base/hex.h"
#include <stdint.h>
#include <string.h>

void fmt_key(char *out, const char *prefix, const uint8_t key[32])
{
    size_t n = strlen(prefix);
    memcpy(out, prefix, n + 1);
    hex_encode(out + n, key, 32);
}
