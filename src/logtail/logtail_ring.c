/* A byte ring of length-prefixed log entries that drops the oldest when full. */
#include "logtail/logtail_internal.h"
#include <stdint.h>
#include <string.h>

static void put(struct logtail_ring *r, size_t at, const uint8_t *p, size_t n)
{
    at %= LOGTAIL_RING_SIZE;
    size_t first = n < LOGTAIL_RING_SIZE - at ? n : LOGTAIL_RING_SIZE - at;
    memcpy(r->data + at, p, first);
    memcpy(r->data, p + first, n - first);
}
static void get(const struct logtail_ring *r, size_t at, uint8_t *out, size_t n)
{
    at %= LOGTAIL_RING_SIZE;
    size_t first = n < LOGTAIL_RING_SIZE - at ? n : LOGTAIL_RING_SIZE - at;
    memcpy(out, r->data + at, first);
    memcpy(out + first, r->data, n - first);
}
size_t logtail_ring_peek(const struct logtail_ring *r)
{
    if (!r->used)
        return 0;
    uint8_t len[LOGTAIL_ENTRY_PREFIX];
    get(r, r->head, len, LOGTAIL_ENTRY_PREFIX);
    return (size_t)len[0] << 16 | (size_t)len[1] << 8 | len[2];
}
static void drop(struct logtail_ring *r, size_t n)
{
    r->head = (r->head + LOGTAIL_ENTRY_PREFIX + n) % LOGTAIL_RING_SIZE;
    r->used -= LOGTAIL_ENTRY_PREFIX + n;
}
size_t logtail_ring_pop(struct logtail_ring *r, uint8_t *out)
{
    if (!r->used)
        return 0;
    size_t n = logtail_ring_peek(r);
    if (out)
        get(r, r->head + LOGTAIL_ENTRY_PREFIX, out, n);
    drop(r, n);
    return n;
}
int logtail_ring_push(struct logtail_ring *r, const uint8_t *p, size_t n)
{
    if (!n || LOGTAIL_ENTRY_PREFIX + n > LOGTAIL_RING_SIZE) {
        r->dropped++;
        return -1;
    }
    while (LOGTAIL_RING_SIZE - r->used < LOGTAIL_ENTRY_PREFIX + n) {
        drop(r, logtail_ring_peek(r));
        r->dropped++;
    }
    const uint8_t len[LOGTAIL_ENTRY_PREFIX] = {(uint8_t)(n >> 16), (uint8_t)(n >> 8), (uint8_t)n};
    size_t tail = r->head + r->used;
    put(r, tail, len, LOGTAIL_ENTRY_PREFIX);
    put(r, tail + LOGTAIL_ENTRY_PREFIX, p, n);
    r->used += LOGTAIL_ENTRY_PREFIX + n;
    return 0;
}
