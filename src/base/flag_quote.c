/* Go strconv.Quote escaping for CLI argv, including invalid UTF-8 and nonprinting runes.
 * Copyright 2013 The Go Authors. SPDX-License-Identifier: BSD-3-Clause.
 * Ported from Go 1.27.4 strconv/quote.go; see third_party/go_quote/LICENSE. */
#include "base/flag_quote.h"
#include "../../third_party/go_quote/isprint.h"
#include "base/fmt.h"
#include "base/utf8.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define QUOTE_COUNT(a) (sizeof(a) / sizeof((a)[0]))

static size_t lower16(const uint16_t *table, size_t count, uint32_t rune)
{
    size_t lo = 0;
    while (lo < count) {
        size_t mid = lo + (count - lo) / 2;
        if (table[mid] < rune)
            lo = mid + 1;
        else
            count = mid;
    }
    return lo;
}

static size_t lower32(const uint32_t *table, size_t count, uint32_t rune)
{
    size_t lo = 0;
    while (lo < count) {
        size_t mid = lo + (count - lo) / 2;
        if (table[mid] < rune)
            lo = mid + 1;
        else
            count = mid;
    }
    return lo;
}

/* Within one of print's [lo, hi] pairs and not listed in not_print. */
static int print16(const uint16_t *print, size_t nprint, const uint16_t *not_print, size_t nnot,
                   uint32_t r)
{
    size_t i = lower16(print, nprint, r);
    if (i == nprint || r < print[i & ~(size_t)1])
        return 0;
    i = lower16(not_print, nnot, r);
    return i == nnot || not_print[i] != r;
}

static int is_print(uint32_t rune)
{
    if (rune <= 0xff)
        return (rune >= 0x20 && rune <= 0x7e) || (rune >= 0xa1 && rune != 0xad);
    if (rune < 0x10000)
        return print16(quote_print16, QUOTE_COUNT(quote_print16), quote_not_print16,
                       QUOTE_COUNT(quote_not_print16), rune);
    if (rune < 0x20000)
        return print16(quote_print17, QUOTE_COUNT(quote_print17), quote_not_print32,
                       QUOTE_COUNT(quote_not_print32), rune - 0x10000);
    size_t i = lower32(quote_print32, QUOTE_COUNT(quote_print32), rune);
    return i < QUOTE_COUNT(quote_print32) && rune >= quote_print32[i & ~(size_t)1];
}

size_t flag_quote_bytes(char *out, size_t cap, const void *bytes, size_t len)
{
    size_t n = fmt(out, cap, "\"");
    const uint8_t *p = bytes, *end = p + len;
    while (p < end) {
        uint32_t rune = 0;
        unsigned width = utf8_decode(p, (size_t)(end - p), &rune);
        size_t escaped_len;
        char escaped[11];
        const char *special = "\a\b\f\n\r\t\v\\\"", *at = *p ? strchr(special, *p) : NULL;
        if (!utf8_valid(width, rune) || (*p < 32 && !at) || *p == 127) {
            escaped_len = fmt(escaped, sizeof escaped, "\\x%02x", (unsigned)*p);
            width = 1;
        } else if (at)
            escaped_len = fmt(escaped, sizeof escaped, "\\%c", "abfnrtv\\\""[at - special]);
        else if (is_print(rune)) {
            memcpy(escaped, p, width);
            escaped_len = width;
        } else
            escaped_len =
                fmt(escaped, sizeof escaped, rune < 0x10000 ? "\\u%04x" : "\\U%08x", rune);
        if (n < cap) {
            size_t room = cap - n - 1;
            size_t copy = escaped_len < room ? escaped_len : room;
            memcpy(out + n, escaped, copy);
            out[n + copy] = 0;
        }
        n += escaped_len;
        p += width;
    }
    if (n < cap)
        fmt(out + n, cap - n, "\"");
    return n + 1;
}

size_t flag_quote(char *out, size_t cap, const char *text)
{
    return flag_quote_bytes(out, cap, text, strlen(text));
}

void flag_quote_args(char *out, size_t cap, int argc, char **argv)
{
    size_t n = fmt(out, cap, "[");
    for (int i = 0; i < argc && n < cap; i++) {
        if (i)
            n += fmt(out + n, cap - n, " ");
        if (n < cap)
            n += flag_quote(out + n, cap - n, argv[i]);
    }
    if (n < cap)
        fmt(out + n, cap - n, "]");
}
