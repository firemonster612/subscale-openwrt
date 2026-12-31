/* Bounded libzstd frames decoded through a caller's streaming sink. */
#ifndef SUBSCALE_ZSTD_STREAM_H
#define SUBSCALE_ZSTD_STREAM_H
#include "base/byte_sink.h"
#include <stddef.h>
#include <stdint.h>

enum {
    ZSTD_STREAM_MORE = 0,
    ZSTD_STREAM_DONE = 1,
    ZSTD_STREAM_ECORRUPT = -1,
    ZSTD_STREAM_EWINDOW = -2,
    ZSTD_STREAM_EDICT = -3,
    ZSTD_STREAM_ECHECKSUM = -4,
    ZSTD_STREAM_EABORT = -5
};

struct zstd_stream {
    struct ZSTD_DCtx_s *ctx;
    size_t magic_n;
    int status;
};

/* Allocate one context. wincap is a power of two, at least 1024 bytes.
 * Close after completion, cancellation or failure, before reinitializing. */
void zstd_stream_init(struct zstd_stream *d, size_t wincap);
void zstd_stream_close(struct zstd_stream *d);

/* Decodes exactly one frame per zstd_stream_init and consumes all n input bytes.
 * Skippable frames and any bytes after the frame are ZSTD_STREAM_ECORRUPT. DONE means
 * the frame is complete; MORE means it needs more input. With n == 0, reports
 * the current status. Negative errors persist until init. A sink span is
 * valid only during its call.
 * Output precedes checksum verification, so callers must discard a failed
 * frame's effects. There is no EOF operation: MORE at EOF means truncation. */
int zstd_stream_feed(struct zstd_stream *d, const uint8_t *in, size_t n, byte_sink_fn *sink,
                     void *ctx);
#endif
