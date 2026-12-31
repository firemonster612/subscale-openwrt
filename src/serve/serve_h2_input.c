/* Bound what an HTTP/2 peer sends: each frame's declared length, and request bodies that
 * arrive before the peer acknowledges our smaller stream window. */
#define _GNU_SOURCE
#include "serve/serve_h2_alloc.h"
#include "serve/serve_h2_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>

enum {
    RECORD = 3 /* an early record's slot and little-endian length */
};

size_t serve_h2_frames_check(struct serve_h2_frames *f, const uint8_t *data, size_t n)
{
    if (f->oversized)
        return 0;
    for (size_t i = 0; i < n;) {
        if (f->skip) {
            size_t take = n - i < f->skip ? n - i : f->skip;
            f->skip -= (uint32_t)take;
            i += take;
            continue;
        }
        f->length = f->length << 8 | data[i++];
        if (++f->have < 3)
            continue;
        if (f->length > SERVE_H2_FRAME_MAX) {
            f->oversized = 1;
            return i - 1;
        }
        f->skip = 6 + f->length;
        f->have = 0;
        f->length = 0;
    }
    return n;
}

static size_t record_len(const uint8_t *r)
{
    return r[1] | (size_t)r[2] << 8;
}
static int early_put(struct serve_h2_stream *s, const uint8_t *data, size_t len)
{
    struct serve_h2 *h = s->session;
    if (!h->early) {
        /* Mapped apart from the arena, so its pages leave RSS once it drains. */
        void *p =
            mmap(NULL, SERVE_H2_EARLY, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        h->early = p == MAP_FAILED ? NULL : p;
    }
    /* early_used never passes SERVE_H2_EARLY, and len is at most a frame, so neither side wraps. */
    if (!h->early || RECORD + len > SERVE_H2_EARLY - h->early_used)
        return -1;
    uint8_t *r = h->early + h->early_used;
    r[0] = s->slot;
    r[1] = (uint8_t)len;
    r[2] = (uint8_t)(len >> 8);
    memcpy(r + RECORD, data, len);
    h->early_used += RECORD + len;
    s->early += len;
    return 0;
}
int serve_h2_store(struct serve_h2_stream *s, const uint8_t *data, size_t len)
{
    if (!len)
        return 0;
    if (!s->input) {
        s->input = serve_h2_alloc(SERVE_H2_WINDOW, s->session->io.arena);
        if (!s->input)
            return -1;
    }
    size_t n = s->early ? 0 : SERVE_H2_WINDOW - s->received;
    if (n > len)
        n = len;
    memcpy(s->input + s->received, data, n);
    s->received += n;
    return n == len ? 0 : early_put(s, data + n, len - n);
}
/* Remove up to cap of s's oldest early bytes, copying them to out unless it is NULL. */
static size_t take(struct serve_h2_stream *s, uint8_t *out, size_t cap)
{
    struct serve_h2 *h = s->session;
    size_t taken = 0;
    for (size_t at = 0; s->early && taken < cap && at < h->early_used;) {
        uint8_t *r = h->early + at;
        size_t len = record_len(r);
        if (r[0] != s->slot) {
            at += RECORD + len;
            continue;
        }
        size_t n = len < cap - taken ? len : cap - taken;
        if (out)
            memcpy(out + taken, r + RECORD, n);
        taken += n;
        s->early -= n;
        /* A record taken whole goes, header and all; otherwise its first n bytes go. */
        uint8_t *cut = n == len ? r : r + RECORD;
        size_t gone = n == len ? RECORD + len : n;
        memmove(cut, cut + gone, h->early_used - (size_t)(cut - h->early) - gone);
        h->early_used -= gone;
        if (n < len) {
            r[1] = (uint8_t)(len - n);
            r[2] = (uint8_t)((len - n) >> 8);
        }
    }
    if (!h->early_used)
        serve_h2_early_free(h);
    return taken;
}
void serve_h2_early_free(struct serve_h2 *h)
{
    if (h->early)
        munmap(h->early, SERVE_H2_EARLY);
    h->early = NULL;
    h->early_used = 0;
}
void serve_h2_refill(struct serve_h2_stream *s)
{
    if (s->early)
        s->received += take(s, s->input + s->received, SERVE_H2_WINDOW - s->received);
}
size_t serve_h2_discard(struct serve_h2_stream *s)
{
    return take(s, NULL, SIZE_MAX);
}
