/* Adapt libzstd's bounded streaming decoder to the sans-IO sink interface. */
#include "proto/zstd_stream.h"
#include "base/byte_sink.h"
#include <stdint.h>
#include <string.h>
#include <zstd.h>
#include <zstd_errors.h>

void zstd_stream_init(struct zstd_stream *d, size_t wincap)
{
    *d = (struct zstd_stream){.ctx = ZSTD_createDCtx()};
    unsigned log = 0;
    for (size_t n = wincap; n > 1; n >>= 1)
        log++;
    if (wincap < 1024 || (wincap & (wincap - 1)))
        d->status = ZSTD_STREAM_EWINDOW;
    else if (!d->ctx || ZSTD_isError(ZSTD_DCtx_setParameter(d->ctx, ZSTD_d_windowLogMax, (int)log)))
        d->status = ZSTD_STREAM_ECORRUPT;
}

void zstd_stream_close(struct zstd_stream *d)
{
    ZSTD_freeDCtx(d->ctx);
    d->ctx = NULL;
}

static int decode_error(size_t rc)
{
    switch (ZSTD_getErrorCode(rc)) {
    case ZSTD_error_frameParameter_windowTooLarge:
        return ZSTD_STREAM_EWINDOW;
    case ZSTD_error_dictionary_wrong:
    case ZSTD_error_dictionary_corrupted:
        return ZSTD_STREAM_EDICT;
    case ZSTD_error_checksum_wrong:
        return ZSTD_STREAM_ECHECKSUM;
    default:
        return ZSTD_STREAM_ECORRUPT;
    }
}

int zstd_stream_feed(struct zstd_stream *d, const uint8_t *in, size_t n, byte_sink_fn *sink,
                     void *ctx)
{
    if (d->status < 0 || !n)
        return d->status;
    if (d->status == ZSTD_STREAM_DONE)
        return d->status = ZSTD_STREAM_ECORRUPT;
    static const uint8_t magic[] = {0x28, 0xb5, 0x2f, 0xfd};
    size_t take = sizeof magic - d->magic_n;
    if (take > n)
        take = n;
    if (take && memcmp(in, magic + d->magic_n, take) != 0)
        return d->status = ZSTD_STREAM_ECORRUPT;
    if (!d->magic_n) {
        /* libzstd 1.5.7's single-pass shortcut skips windowLogMax. Splitting
         * the magic prevents that shortcut for every caller chunk size. */
        ZSTD_inBuffer prefix = {in, 1, 0};
        ZSTD_outBuffer empty = {NULL, 0, 0};
        size_t rc = ZSTD_decompressStream(d->ctx, &empty, &prefix);
        if (ZSTD_isError(rc))
            return d->status = decode_error(rc);
        in++;
        n--;
    }
    d->magic_n += take;
    if (!n)
        return ZSTD_STREAM_MORE;
    ZSTD_inBuffer input = {in, n, 0};
    uint8_t bytes[4096];
    for (;;) {
        ZSTD_outBuffer output = {bytes, sizeof bytes, 0};
        size_t rc = ZSTD_decompressStream(d->ctx, &output, &input);
        if (ZSTD_isError(rc))
            return d->status = decode_error(rc);
        if (output.pos && sink(ctx, bytes, output.pos))
            return d->status = ZSTD_STREAM_EABORT;
        if (!rc)
            return d->status = input.pos == n ? ZSTD_STREAM_DONE : ZSTD_STREAM_ECORRUPT;
        if (input.pos == n && output.pos < output.size)
            return ZSTD_STREAM_MORE;
    }
}
