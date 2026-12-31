/* Normalize one UTF-8 segment at a time using the pinned x/text NFC tables.
 * Copyright 2011 The Go Authors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/utf8_nfc.h"
#include "base/utf8.h"
#include "base/utf8_nfc_tables.h"
#include <stdint.h>
#include <string.h>

enum {
    MAX_NONSTARTERS = 30,
    NFC_NO = 0x10,
    COMBINES_BACKWARD = 0x08,
    JAMO_L = 0x1100,
    JAMO_V = 0x1161,
    JAMO_T = 0x11a7,
    L_COUNT = 19,
    V_COUNT = 21,
    T_COUNT = 28,
    VT_COUNT = V_COUNT * T_COUNT,
    HANGUL = 0xac00,
    HANGUL_END = HANGUL + L_COUNT * VT_COUNT,
    RUNE_BITS = 21,
    RUNE_MASK = (1 << RUNE_BITS) - 1,
};

struct nfc_info {
    uint16_t decomp;
    uint8_t len, ccc, flags, lead;
};

struct nfc_rune {
    uint8_t bytes[4], len, ccc, flags;
};

struct nfc_buffer {
    uint8_t *out;
    size_t remaining;
    unsigned count, nonstarters;
    struct nfc_rune runes[MAX_NONSTARTERS + 4];
};

static uint16_t trie_value(unsigned block, unsigned byte)
{
    if (block < NFC_DENSE_BLOCKS)
        return nfc_dense[block * 64 + byte];
    unsigned offset = nfc_sparse_offsets[block - NFC_DENSE_BLOCKS];
    for (unsigned i = 1; i <= nfc_sparse[offset]; i++) {
        uint32_t range = nfc_sparse[offset + i];
        if (byte >= ((range >> 8) & 255) && byte <= (range & 255))
            return (uint16_t)(range >> 16);
    }
    return 0;
}

/* x/text groups a malformed prefix by its continuation bytes, including non-scalar
 * encodings. An incomplete encoding at EOF stays in the quick span. */
static uint16_t trie_lookup(const uint8_t *in, size_t len, uint8_t *width)
{
    unsigned first = in[0];
    *width = 1;
    if (first < 0x80)
        return nfc_dense[first];
    if (first < 0xc2 || first >= 0xf8)
        return 0;
    unsigned count = 4;
    if (first < 0xe0)
        count = 2;
    else if (first < 0xf0)
        count = 3;
    if (len < count) {
        *width = 0;
        return 0;
    }
    unsigned block = nfc_index[first];
    for (unsigned i = 1; i < count; i++) {
        unsigned byte = in[i];
        if (byte < 0x80 || byte >= 0xc0)
            return 0;
        (*width)++;
        if (i + 1 == count)
            return trie_value(block, byte);
        block = nfc_index[block * 64 + byte];
    }
    return 0;
}

static struct nfc_info rune_info(const uint8_t *in, size_t len)
{
    struct nfc_info p = {0};
    uint16_t value = trie_lookup(in, len, &p.len);
    if (value >= 0x8000) {
        p.ccc = (uint8_t)value;
        p.flags = (value >> 8) & 0x3f;
        if (p.ccc || (p.flags & COMBINES_BACKWARD))
            p.lead = p.flags & 3;
    } else if (value) {
        unsigned header = nfc_decomp[value];
        p.decomp = value;
        p.flags = (header & 0xe0) >> 2;
        if (value >= NFC_FIRST_TRAIL) {
            unsigned end = value + 1 + (header & 31);
            p.flags |= nfc_decomp[end] & 3;
            if (value >= NFC_FIRST_LEAD) {
                p.lead = nfc_decomp[end] & 3;
                if (value >= NFC_FIRST_STARTER_WITH_LEAD) {
                    p.flags &= 3;
                    p.decomp = 0;
                } else {
                    p.ccc = nfc_decomp[end + 1];
                }
            }
        }
    }
    return p;
}

static size_t quick_span(const uint8_t *in, size_t len)
{
    size_t at = 0, segment = 0;
    unsigned nonstarters = 0, last_ccc = 0;
    while (at < len) {
        struct nfc_info p = rune_info(in + at, len - at);
        if (!p.len)
            return len;
        nonstarters += p.lead;
        if (nonstarters > MAX_NONSTARTERS || (p.lead && last_ccc > p.ccc))
            return segment;
        if (!p.lead) {
            segment = at;
            nonstarters = p.flags & 3;
        }
        if (p.flags & NFC_NO)
            return segment;
        last_ccc = p.ccc;
        at += p.len;
    }
    return at;
}

/* The rows with a rune outside the BMP, keyed by left << RUNE_BITS | right. */
static uint32_t combine_wide(uint64_t key)
{
    size_t lo = 0, hi = sizeof nfc_recomp_wide / sizeof *nfc_recomp_wide;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        uint64_t candidate = nfc_recomp_wide[mid];
        if ((candidate >> RUNE_BITS) == key)
            return (uint32_t)(candidate & RUNE_MASK);
        if ((candidate >> RUNE_BITS) < key)
            lo = mid + 1;
        else
            hi = mid;
    }
    return 0;
}

static uint32_t combine(uint32_t left, uint32_t right)
{
    if (left >= JAMO_L && left < JAMO_L + L_COUNT && right >= JAMO_V && right < JAMO_V + V_COUNT)
        return HANGUL + (left - JAMO_L) * VT_COUNT + (right - JAMO_V) * T_COUNT;
    if (left >= HANGUL && left < HANGUL_END && (left - HANGUL) % T_COUNT == 0 && right > JAMO_T &&
        right < JAMO_T + T_COUNT)
        return left + right - JAMO_T;
    if (left < 0x10000 && right < 0x10000) {
        uint32_t key = left << 16 | right;
        size_t lo = 0, hi = sizeof nfc_recomp_bmp_keys / sizeof *nfc_recomp_bmp_keys;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (nfc_recomp_bmp_keys[mid] == key)
                return nfc_recomp_bmp[mid];
            if (nfc_recomp_bmp_keys[mid] < key)
                lo = mid + 1;
            else
                hi = mid;
        }
    }
    return combine_wide((uint64_t)left << RUNE_BITS | right);
}

static void encode(struct nfc_rune *r, uint32_t cp)
{
    if (cp < 0x80)
        r->len = 1;
    else if (cp < 0x800)
        r->len = 2;
    else if (cp < 0x10000)
        r->len = 3;
    else
        r->len = 4;
    for (unsigned i = r->len - 1; i; i--) {
        r->bytes[i] = (uint8_t)((cp & 63) | 0x80);
        cp >>= 6;
    }
    static const uint8_t prefix[] = {0, 0xc0, 0xe0, 0xf0};
    r->bytes[0] = (uint8_t)(prefix[r->len - 1] | cp);
}

static uint32_t rune_value(const struct nfc_rune *r)
{
    uint32_t value;
    utf8_decode(r->bytes, r->len, &value);
    return value;
}

static void compose(struct nfc_buffer *b)
{
    struct nfc_rune *runes = b->runes;
    unsigned starter = 0, next = 1;
    for (unsigned i = 1; i < b->count; i++) {
        unsigned prev = runes[next - 1].ccc;
        if (!prev)
            starter = next - 1;
        uint32_t right = rune_value(&runes[i]);
        if ((runes[i].flags & COMBINES_BACKWARD || (right >= JAMO_V && right < JAMO_T + T_COUNT)) &&
            (starter == next - 1 || prev < runes[i].ccc)) {
            uint32_t cp = combine(rune_value(&runes[starter]), right);
            if (cp) {
                encode(&runes[starter], cp);
                continue;
            }
        }
        runes[next++] = runes[i];
    }
    if (b->count)
        b->count = next;
}

static int append(struct nfc_buffer *b, const uint8_t *src, size_t len)
{
    if (len > b->remaining)
        return -1;
    memcpy(b->out, src, len);
    b->out += len;
    b->remaining -= len;
    return 0;
}

static int flush(struct nfc_buffer *b)
{
    compose(b);
    for (unsigned i = 0; i < b->count; i++)
        if (append(b, b->runes[i].bytes, b->runes[i].len))
            return -1;
    b->count = 0;
    return 0;
}

static void insert(struct nfc_buffer *b, const uint8_t *src, struct nfc_info p)
{
    unsigned i = b->count++;
    while (p.ccc && i && b->runes[i - 1].ccc > p.ccc) {
        b->runes[i] = b->runes[i - 1];
        i--;
    }
    b->runes[i] = (struct nfc_rune){.len = p.len, .ccc = p.ccc, .flags = p.flags};
    memcpy(b->runes[i].bytes, src, p.len);
}

static void insert_hangul(struct nfc_buffer *b, uint32_t syllable)
{
    unsigned index = syllable - HANGUL;
    const uint32_t jamo[] = {JAMO_L + index / VT_COUNT, JAMO_V + index / T_COUNT % V_COUNT,
                             JAMO_T + index % T_COUNT};
    unsigned count = 2 + (index % T_COUNT != 0);
    for (unsigned i = 0; i < count; i++) {
        struct nfc_rune r = {0};
        encode(&r, jamo[i]);
        b->runes[b->count++] = r;
    }
}

static int decompose(struct nfc_buffer *b, const uint8_t *in, struct nfc_info p)
{
    uint32_t cp;
    utf8_decode(in, p.len, &cp);
    if (cp >= HANGUL && cp < HANGUL_END)
        insert_hangul(b, cp);
    else if (p.decomp) {
        const uint8_t *decomp = nfc_decomp + p.decomp;
        size_t n = *decomp++ & 31;
        for (size_t i = 0; i < n;) {
            struct nfc_info part = rune_info(decomp + i, n - i);
            if (!part.ccc && !(part.flags & COMBINES_BACKWARD) && flush(b))
                return -1;
            insert(b, decomp + i, part);
            i += part.len;
        }
    } else
        insert(b, in, p);
    return 0;
}

static size_t normalize_segment(struct nfc_buffer *b, const uint8_t *in, size_t len)
{
    size_t at = 0;
    while (at < len) {
        struct nfc_info p = rune_info(in + at, len - at);
        if (!p.len)
            break;
        b->nonstarters += p.lead;
        if (b->nonstarters > MAX_NONSTARTERS) {
            const uint8_t joiner[] = {0xcd, 0x8f};
            insert(b, joiner, (struct nfc_info){.len = sizeof joiner});
            b->nonstarters = 0;
            break;
        }
        if (!p.lead) {
            b->nonstarters = p.flags & 3;
            if (at)
                break;
        }
        if (decompose(b, in + at, p))
            return SIZE_MAX;
        at += p.len;
    }
    return flush(b) ? SIZE_MAX : at;
}

size_t utf8_nfc(uint8_t *out, size_t cap, const uint8_t *input, size_t len)
{
    struct nfc_buffer b = {.out = out, .remaining = cap};
    while (len) {
        size_t span = quick_span(input, len);
        if (append(&b, input, span))
            return SIZE_MAX;
        input += span;
        len -= span;
        if (!len)
            break;
        size_t segment = normalize_segment(&b, input, len);
        if (segment == SIZE_MAX)
            return SIZE_MAX;
        input += segment;
        len -= segment;
    }
    return cap - b.remaining;
}
