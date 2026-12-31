/* Bounded streaming decoder for gzip added by the h2c transport. */
#ifndef SUBSCALE_SERVE_H2_GZIP_H
#define SUBSCALE_SERVE_H2_GZIP_H
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <zlib.h>

struct stream_buffer;
struct serve_h2_gzip {
    z_stream stream;
    size_t used;
    uint8_t end, more;
    /* zlib 1.3 uses an inflate state and at most one 32 KiB window per decoder. */
    _Alignas(max_align_t) uint8_t workspace[48 * 1024];
};
struct serve_h2_gzip *serve_h2_gzip_open(void);
void serve_h2_gzip_close(struct serve_h2_gzip *g);
ssize_t serve_h2_gzip_read(struct serve_h2_gzip *g, const uint8_t *data, size_t len,
                           struct stream_buffer *out, size_t cap);
#endif
