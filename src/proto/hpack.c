/* Bounded RFC 7541 HPACK codec. */
#include "proto/hpack.h"
#include "base/bytes.h"
#include "proto/hpack_table.h"
#include <stdint.h>
#include <string.h>

void hpack_init(struct hpack *h, uint8_t *table, size_t max)
{
    *h = (struct hpack){.table = table, .limit = max, .max = max};
}

static int integer(const uint8_t **p, const uint8_t *end, unsigned bits, uint64_t *v)
{
    if (*p == end)
        return -1;
    unsigned mask = (1u << bits) - 1;
    *v = *(*p)++ & mask;
    if (*v != mask)
        return 0;
    for (unsigned shift = 0; shift < 63 && *p < end; shift += 7) {
        uint8_t b = *(*p)++;
        *v += (uint64_t)(b & 127) << shift;
        if (!(b & 128))
            return 0;
    }
    return -1;
}

static int string(const uint8_t **p, const uint8_t *end, uint8_t *out, size_t cap, size_t *len)
{
    if (*p == end)
        return -1;
    int huffman = **p & 128;
    uint64_t n;
    if (integer(p, end, 7, &n) || n > (uint64_t)(end - *p))
        return -1;
    *len = 0;
    if (!huffman) {
        if (n > cap)
            return -1;
        memcpy(out, *p, (size_t)n);
        *len = (size_t)n;
        *p += n;
        return 0;
    }
    /* code holds the bits since the last symbol; first is the smallest code
     * of that length and index its position in huffman_symbols. The code is
     * complete, so some symbol always matches by 30 bits. */
    uint32_t code = 0, first = 0;
    unsigned bits = 0, index = 0;
    for (size_t i = 0; i < n; i++) {
        for (int shift = 7; shift >= 0; shift--) {
            code = code << 1 | (((*p)[i] >> shift) & 1);
            if (++bits < 5)
                continue;
            unsigned count = huffman_counts[bits - 5];
            if (code - first >= count) {
                index += count;
                first = (first + count) << 1;
                continue;
            }
            index += code - first;
            if (index == 256 || *len == cap)
                return -1;
            out[(*len)++] = huffman_symbols[index];
            code = first = bits = index = 0;
        }
    }
    *p += n;
    /* Padding is a prefix of EOS: at most seven one bits. */
    return bits > 7 || code != (1u << bits) - 1 ? -1 : 0;
}

static int lookup(const struct hpack *h, uint64_t index, const char **name, size_t *nl,
                  const char **val, size_t *vl)
{
    if (!index)
        return -1;
    if (index <= 61) {
        const char *s = static_table;
        while (--index) {
            s += strlen(s) + 1;
            s += strlen(s) + 1;
        }
        *name = s;
        *nl = strlen(s);
        *val = s + *nl + 1;
        *vl = strlen(*val);
        return 0;
    }
    size_t off = 0;
    for (index -= 62; off < h->used; index--) {
        size_t a = be16(h->table + off), b = be16(h->table + off + 2);
        if (!index) {
            *name = (const char *)h->table + off + 4;
            *val = *name + a;
            *nl = a;
            *vl = b;
            return 0;
        }
        off += 4 + a + b;
    }
    return -1;
}

/* Packed storage costs four bytes per entry, less than HPACK's 32-byte
 * accounting. Keeping the newest first makes eviction and indexing bounded. */
static void evict(struct hpack *h, size_t reserve)
{
    size_t off = 0, cost = 0;
    while (off < h->used) {
        size_t bytes = be16(h->table + off) + be16(h->table + off + 2);
        if (bytes + 32 > h->limit - reserve - cost)
            break;
        off += 4 + bytes;
        cost += 32 + bytes;
    }
    h->used = off;
    h->size = cost;
}

static void insert(struct hpack *h, const uint8_t *field, size_t bytes)
{
    size_t cost = bytes + 28;
    if (cost > h->limit) {
        h->used = h->size = 0;
        return;
    }
    evict(h, cost);
    memmove(h->table + bytes, h->table, h->used);
    memcpy(h->table, field, bytes);
    h->used += bytes;
    h->size += cost;
}

static unsigned index_prefix_bits(uint8_t tag)
{
    if (tag & 128)
        return 7;
    if (tag & 64)
        return 6;
    return 4;
}

int hpack_decode(struct hpack *h, const uint8_t *p, size_t n, const struct hpack_buf *buf,
                 hpack_header_fn emit, void *ctx)
{
    uint8_t *scratch = buf->p;
    size_t cap = buf->cap;
    const uint8_t *end = p + n;
    size_t used = 0;
    int first = 1;
    if (h->failed)
        return -1;
    while (p < end) {
        uint8_t tag = *p;
        uint64_t index;
        if ((tag & 224) == 32) {
            if ((!first && h->size) || integer(&p, end, 5, &index) || index > h->max)
                goto invalid;
            h->limit = (size_t)index;
            evict(h, 0);
            first = 0;
            continue;
        }
        first = 0;
        if (cap - used < 4)
            goto invalid;
        uint8_t *field = scratch + used;
        const char *name = NULL, *value = NULL;
        size_t nl = 0, vl = 0;
        int indexed = tag & 128;
        int add = !indexed && (tag & 64);
        if (integer(&p, end, index_prefix_bits(tag), &index))
            goto invalid;
        if (indexed || index) {
            if (lookup(h, index, &name, &nl, &value, &vl))
                goto invalid;
            if (nl > cap - used - 4)
                goto invalid;
            memcpy(field + 4, name, nl);
        } else if (string(&p, end, field + 4, cap - used - 4, &nl))
            goto invalid;
        if (indexed) {
            if (vl > cap - used - 4 - nl)
                goto invalid;
            memcpy(field + 4 + nl, value, vl);
        } else if (string(&p, end, field + 4 + nl, cap - used - 4 - nl, &vl))
            goto invalid;
        if (nl > UINT16_MAX || vl > UINT16_MAX)
            goto invalid;
        put_be16(field, (uint16_t)nl);
        put_be16(field + 2, (uint16_t)vl);
        size_t bytes = 4 + nl + vl;
        if (add)
            insert(h, field, bytes);
        used += bytes;
    }
    for (size_t off = 0; off < used;) {
        size_t nl = be16(scratch + off), vl = be16(scratch + off + 2);
        const char *name = (const char *)scratch + off + 4;
        if (emit(ctx, name, nl, name + nl, vl))
            goto invalid;
        off += 4 + nl + vl;
    }
    return 0;
invalid:
    h->failed = 1;
    return -1;
}

static void encode_integer(struct hpack_buf *buf, unsigned bits, uint8_t tag, size_t n)
{
    unsigned mask = (1u << bits) - 1;
    buf->p[buf->used++] = tag | (uint8_t)(n < mask ? n : mask);
    if (n < mask)
        return;
    n -= mask;
    while (n >= 128) {
        buf->p[buf->used++] = (uint8_t)(n | 128);
        n >>= 7;
    }
    buf->p[buf->used++] = (uint8_t)n;
}

int hpack_encode(struct hpack_buf *buf, const char *name, size_t nl, const char *value, size_t vl)
{
    /* The tag plus two lengths of at most 16 KiB take at most seven bytes. */
    if (nl > buf->cap || vl > buf->cap || nl + vl + 7 > buf->cap - buf->used)
        return -1;
    buf->p[buf->used++] = 0; /* Literal without indexing, new name. */
    encode_integer(buf, 7, 0, nl);
    memcpy(buf->p + buf->used, name, nl);
    buf->used += nl;
    encode_integer(buf, 7, 0, vl);
    memcpy(buf->p + buf->used, value, vl);
    buf->used += vl;
    return 0;
}
