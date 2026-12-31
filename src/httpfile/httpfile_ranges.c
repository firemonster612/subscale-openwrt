/* Parse byte ranges as Go's net/http/fs.go does.
 * Copyright 2009 The Go Authors. All rights reserved. SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/lit.h"
#include "base/parse.h"
#include "httpfile/httpfile.h"
#include "httpfile/httpfile_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int range_space(unsigned c)
{
    return ascii_is_blank(c) || c == '\n' || c == '\r';
}
static size_t trim(const char **s, size_t n)
{
    while (n && range_space((unsigned char)**s)) {
        ++*s;
        n--;
    }
    while (n && range_space((unsigned char)(*s)[n - 1]))
        n--;
    return n;
}

/* Go uses ParseInt: a leading plus is allowed, and -0 is zero. */
static int number(const char *s, size_t n, int64_t *out)
{
    int negative = n && *s == '-';
    if (n && (*s == '+' || negative)) {
        s++;
        n--;
    }
    uint64_t v;
    if (parse_u64(s, n, 10, &v) || v > INT64_MAX || (negative && v != 0))
        return -1;
    *out = (int64_t)v;
    return 0;
}

static enum httpfile_range_result parse_range(const char *s, size_t n, int64_t size,
                                              struct httpfile_range *range)
{
    const char *dash = memchr(s, '-', n);
    if (!dash)
        return HTTPFILE_RANGE_INVALID;
    const char *end = dash + 1;
    size_t end_len = trim(&end, (size_t)(s + n - end));
    size_t start_len = trim(&s, (size_t)(dash - s));
    int64_t first, last = size - 1;
    if (!start_len) {
        if (!end_len || *end == '-' || number(end, end_len, &last))
            return HTTPFILE_RANGE_INVALID;
        if (last > size)
            last = size;
        *range = (struct httpfile_range){size - last, last};
        return HTTPFILE_RANGE_OK;
    }
    if (number(s, start_len, &first))
        return HTTPFILE_RANGE_INVALID;
    if (first >= size)
        return HTTPFILE_RANGE_NO_OVERLAP;
    if (end_len && (number(end, end_len, &last) || last < first))
        return HTTPFILE_RANGE_INVALID;
    if (last >= size)
        last = size - 1;
    *range = (struct httpfile_range){first, last - first + 1};
    return HTTPFILE_RANGE_OK;
}

enum httpfile_range_result httpfile_parse_ranges(const char *s, struct httpfile_ranges *ranges)
{
    if (!*s)
        return HTTPFILE_RANGE_OK;
    if (strncmp(s, LIT("bytes=")) != 0)
        return HTTPFILE_RANGE_INVALID;
    s += sizeof "bytes=" - 1;
    const char *comma = s;
    for (unsigned i = 1; (comma = strchr(comma, ',')); i++, comma++)
        if (i == HTTPFILE_MAX_RANGES)
            return HTTPFILE_RANGE_OK;
    /* Go preserves order, overlap and duplicates. The combined length still has to fit. */
    int64_t remaining = ranges->size;
    int missed = 0, oversized = 0;
    for (;;) {
        size_t len = strcspn(s, ",");
        const char *next = s + len;
        len = trim(&s, len);
        if (len) {
            struct httpfile_range range;
            enum httpfile_range_result result = parse_range(s, len, ranges->size, &range);
            if (result == HTTPFILE_RANGE_INVALID)
                return result;
            if (result == HTTPFILE_RANGE_NO_OVERLAP)
                missed = 1;
            else {
                oversized |= range.length > remaining;
                if (!oversized)
                    remaining -= range.length;
                ranges->parts[ranges->count++] = range;
            }
        }
        if (!*next)
            break;
        s = next + 1;
    }
    if (missed && !ranges->count && ranges->size)
        return HTTPFILE_RANGE_NO_OVERLAP;
    if (oversized) {
        ranges->count = 0;
        ranges->parts[0] = (struct httpfile_range){0};
    }
    return HTTPFILE_RANGE_OK;
}
