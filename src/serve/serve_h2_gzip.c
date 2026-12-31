/* Decode gzip members into the exchange's spare buffer, with fixed zlib workspace. */
#define _GNU_SOURCE
#include "serve/serve_h2_gzip.h"
#include "base/stream.h"
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <zconf.h>
#include <zlib.h>

static void *alloc(void *ctx, unsigned count, unsigned size)
{
    struct serve_h2_gzip *g = ctx;
    size_t align = _Alignof(max_align_t);
    size_t at = (g->used + align - 1) & ~(align - 1);
    if (at > sizeof g->workspace || !size || count > (sizeof g->workspace - at) / size)
        return NULL;
    g->used = at + (size_t)count * size;
    return g->workspace + at;
}
static void release(void *ctx, void *p)
{
    (void)ctx;
    (void)p;
}

struct serve_h2_gzip *serve_h2_gzip_open(void)
{
    struct serve_h2_gzip *g =
        mmap(NULL, sizeof *g, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g == MAP_FAILED)
        return NULL;
    g->stream.zalloc = alloc;
    g->stream.zfree = release;
    g->stream.opaque = g;
    if (inflateInit2(&g->stream, MAX_WBITS + 16) == Z_OK)
        return g;
    munmap(g, sizeof *g);
    return NULL;
}
void serve_h2_gzip_close(struct serve_h2_gzip *g)
{
    if (g) {
        inflateEnd(&g->stream);
        munmap(g, sizeof *g);
    }
}

ssize_t serve_h2_gzip_read(struct serve_h2_gzip *g, const uint8_t *data, size_t len,
                           struct stream_buffer *out, size_t cap)
{
    z_stream *z = &g->stream;
    if (g->end && inflateReset(z) != Z_OK)
        return -1;
    z->next_in = (Bytef *)data;
    z->avail_in = (uInt)len;
    z->next_out = out->data;
    z->avail_out = (uInt)cap;
    int result = inflate(z, Z_NO_FLUSH);
    if (result != Z_OK && result != Z_BUF_ERROR && result != Z_STREAM_END)
        return -1;
    out->sent = 0;
    out->used = cap - z->avail_out;
    g->end = result == Z_STREAM_END;
    g->more = !g->end && !z->avail_out;
    return (ssize_t)(len - z->avail_in);
}
