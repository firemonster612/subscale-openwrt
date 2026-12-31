/* Bounded RFC 7541 header compression; no allocation or transport ownership. */
#ifndef SUBSCALE_HPACK_H
#define SUBSCALE_HPACK_H
#include <stddef.h>
#include <stdint.h>

struct hpack {
    uint8_t *table;
    size_t used, size, limit, max;
    int failed;
};
struct hpack_buf {
    uint8_t *p;
    size_t used, cap;
};
typedef int (*hpack_header_fn)(void *, const char *, size_t, const char *, size_t);

/* table is caller-owned and must hold max bytes; normally max is 4096.
 * Any decode error poisons the decoder. Reinitialize before reusing it. */
void hpack_init(struct hpack *h, uint8_t *table, size_t max);
/* Whole blocks only. scratch holds all decoded fields, including four bytes
 * per field. No headers are emitted until the entire block is valid. Header
 * pointers expire on return. Decoder scratch uses only buf->p and buf->cap. An exhausted table/scratch budget is an error. */
int hpack_decode(struct hpack *h, const uint8_t *p, size_t n, const struct hpack_buf *buf,
                 hpack_header_fn emit, void *ctx);
/* Append one field as a literal without indexing, new name, no Huffman
 * coding. buf->cap is at most 16 KiB and buf->used <= buf->cap. used is unchanged on error. */
int hpack_encode(struct hpack_buf *buf, const char *name, size_t nl, const char *value, size_t vl);
#endif
