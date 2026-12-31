/* Taildrop basename validation, URL decoding and reference conflict numbering.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/parse.h"
#include "base/utf8.h"
#include "taildrop/taildrop.h"
#include "taildrop/taildrop_internal.h"
#include "taildrop/taildrop_unicode.h"
#include <stdint.h>
#include <string.h>

static uint32_t range_value(const uint8_t **next)
{
    uint32_t value = 0;
    unsigned shift = 0, byte;
    do {
        byte = *(*next)++;
        value |= (byte & 127) << shift;
        shift += 7;
    } while (byte & 128);
    return value;
}
static int graphic(uint32_t r)
{
    if (r < 128)
        return r >= 32 && r < 127;
    const uint8_t *p = taildrop_graphic;
    uint32_t start = 128;
    while (p < taildrop_graphic + sizeof taildrop_graphic) {
        start += range_value(&p);
        uint32_t end = start + range_value(&p);
        if (r < start)
            return 0;
        if (r <= end)
            return 1;
        start = end + 1;
    }
    return 0;
}
static int whitespace(uint32_t r)
{
    return r == 32 || r == 0xa0 || r == 0x1680 || (r >= 0x2000 && r <= 0x200a) || r == 0x202f ||
        r == 0x205f || r == 0x3000;
}
enum taildrop_result taildrop_name(const char *name)
{
    size_t len = strlen(name);
    if (!len || len > TAILDROP_NAME_MAX || !strcmp(name, ".") || !strcmp(name, "..") ||
        (len >= 8 && !strcmp(name + len - 8, TAILDROP_PARTIAL_SUFFIX)) ||
        (len >= 8 && !strcmp(name + len - 8, TAILDROP_DELETED_SUFFIX)))
        return TAILDROP_INVALID_NAME;
    for (size_t i = 0; i < len;) {
        size_t start = i;
        uint32_t r;
        unsigned n = utf8_decode((const uint8_t *)name + i, len - i, &r);
        if (!utf8_valid(n, r))
            return TAILDROP_INVALID_NAME;
        i += n;
        if (!graphic(r) || (r < 128 && strchr("/\\:*\"<>|", (int)r)) ||
            ((!start || i == len) && whitespace(r)))
            return TAILDROP_INVALID_NAME;
    }
    return TAILDROP_OK;
}

enum taildrop_result taildrop_partial_suffix(char *out, size_t cap, const char *id)
{
    for (const char *p = id; *p; p++)
        if (!(ascii_is_alnum(*p) || *p == '-' || *p == '_'))
            return TAILDROP_INVALID_NAME;
    return fmt(out, cap, "%s%s" TAILDROP_PARTIAL_SUFFIX, *id ? "." : "", id) >= cap
        ? TAILDROP_INVALID_NAME
        : TAILDROP_OK;
}

enum taildrop_result taildrop_partial_name(char out[TAILDROP_NAME_SIZE], const char *id,
                                           const char *name)
{
    if (taildrop_name(name))
        return TAILDROP_INVALID_NAME;
    size_t n = fmt_copy(out, TAILDROP_NAME_SIZE, name);
    return taildrop_partial_suffix(out + n, TAILDROP_NAME_SIZE - n, id);
}
static int extension(const char *s, size_t n)
{
    unsigned letters = 0;
    if (!n || n > 7)
        return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned c = (unsigned char)s[i];
        if (ascii_is_alpha(c)) {
            if (i <= 3 && n - i <= 4)
                letters++;
        } else if (!ascii_is_digit(c))
            return 0;
    }
    return letters != 0;
}
enum taildrop_result taildrop_next_name(char *out, size_t cap, const char *name)
{
    size_t end = strlen(name), ext = end;
    while (ext) {
        size_t dot = ext;
        while (dot && name[dot - 1] != '.')
            dot--;
        if (dot < 2 || !extension(name + dot, ext - dot))
            break;
        ext = dot - 1;
    }
    size_t base = ext;
    uint64_t number = 0;
    if (base && name[base - 1] == ')') {
        size_t digit = base - 1;
        while (digit && ascii_is_digit(name[digit - 1]))
            digit--;
        if (digit >= 2 && digit + 1 < base && name[digit - 1] == '(' && name[digit - 2] == ' ') {
            if (parse_u64(name + digit, base - digit - 1, 10, &number))
                number = UINT64_MAX;
            if (number)
                base = digit - 2;
        }
    }
    return fmt(out, cap, "%.*s (%llu)%s", (int)base, name, (unsigned long long)number + 1,
               name + ext) >= cap
        ? TAILDROP_IO
        : TAILDROP_OK;
}
