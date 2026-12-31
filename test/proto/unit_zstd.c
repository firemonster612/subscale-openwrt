/* Known-answer frames exercise the streaming adapter over libzstd: chunking, error
 * mapping, one frame per init, abort and the window cap. */
#include "../support/check.h"
#include "base/fmt.h"
#include "proto/zstd_stream.h"
#include <stdio.h>
#include <string.h>
#include <zstd.h>

static const uint8_t raw[] = {0x28, 0xb5, 0x2f, 0xfd, 0x20, 5, 0x29, 0, 0, 'h', 'e', 'l', 'l', 'o'};
static const uint8_t rle[] = {0x28, 0xb5, 0x2f, 0xfd, 0x20, 5, 0x2b, 0, 0, 'a'};
/* klauspost/compress default encoder, single segment and XXH64 checksum. */
static const uint8_t compressed[] = {0x28, 0xb5, 0x2f, 0xfd, 0x24, 0x78, 0x75, 0,    0,
                                     0x30, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x20, 1,    0x54,
                                     6,    3,    0x2a, 0x2f, 1,    0x7a, 0x3e, 0x7c, 0x28};

static uint8_t output[1024];
static size_t peak_heap;
static size_t used;

static void measure_heap(const struct zstd_stream *d)
{
    size_t heap = ZSTD_sizeof_DCtx(d->ctx);
    if (heap > peak_heap)
        peak_heap = heap;
}

static int collect(void *ctx, const uint8_t *p, size_t n)
{
    if (ctx)
        measure_heap(ctx);
    CHECK(n <= sizeof output - used);
    memcpy(output + used, p, n);
    used += n;
    return 0;
}

static int abort_sink(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    (void)p;
    (void)n;
    return 1;
}

static int count_window(void *ctx, const uint8_t *p, size_t n)
{
    measure_heap(ctx);
    for (size_t i = 0; i < n; i++)
        CHECK(p[i] == 'x');
    used += n;
    return 0;
}

static void check_window(void)
{
    /* A 256 KiB window and two 128 KiB RLE blocks, with unknown content size. */
    static const uint8_t frame[] = {0x28, 0xb5, 0x2f, 0xfd, 0, 64, 2, 0, 16, 'x', 3, 0, 16, 'x'};
    struct zstd_stream d;
    zstd_stream_init(&d, 256 * 1024);
    used = 0;
    CHECK(zstd_stream_feed(&d, frame, sizeof frame, count_window, &d) == ZSTD_STREAM_DONE);
    CHECK(used == 256 * 1024);
    zstd_stream_close(&d);
}

static void check(const uint8_t *frame, size_t n, const char *want)
{
    for (size_t chunk = 1; chunk <= n; chunk++) {
        struct zstd_stream d;
        zstd_stream_init(&d, 256 * 1024);
        used = 0;
        int rc = ZSTD_STREAM_MORE;
        for (size_t i = 0; i < n; i += chunk) {
            size_t take = n - i < chunk ? n - i : chunk;
            rc = zstd_stream_feed(&d, frame + i, take, collect, &d);
            if (rc < 0)
                fd_printf(2, "frame length %zu chunk %zu offset %zu error %d\n", n, chunk, i, rc);
            CHECK(rc >= 0);
        }
        CHECK(rc == ZSTD_STREAM_DONE);
        CHECK(used == strlen(want));
        CHECK(memcmp(output, want, used) == 0);
        zstd_stream_close(&d);
    }
}

static void check_frames(void)
{
    check(raw, sizeof raw, "hello");
    check(rle, sizeof rle, "aaaaa");
    char repeated[121];
    for (unsigned i = 0; i < 20; i++)
        memcpy(repeated + i * 6, "hello ", 6);
    repeated[120] = 0;
    check(compressed, sizeof compressed, repeated);
}

static void check_errors(void)
{
    struct zstd_stream d;
    /* One frame per init: skippable frames and trailing bytes are corrupt. */
    static const uint8_t skip[] = {0x50, 0x2a, 0x4d, 0x18, 3, 0, 0, 0, 1, 2, 3};
    zstd_stream_init(&d, 256 * 1024);
    CHECK(zstd_stream_feed(&d, skip, sizeof skip, collect, NULL) == ZSTD_STREAM_ECORRUPT);
    uint8_t pair[sizeof raw + sizeof rle];
    memcpy(pair, raw, sizeof raw);
    memcpy(pair + sizeof raw, rle, sizeof rle);
    used = 0;
    zstd_stream_close(&d);
    zstd_stream_init(&d, 256 * 1024);
    CHECK(zstd_stream_feed(&d, pair, sizeof pair, collect, NULL) == ZSTD_STREAM_ECORRUPT);
    static const uint8_t large[] = {0x28, 0xb5, 0x2f, 0xfd, 0, 72, 1, 0, 0};
    zstd_stream_close(&d);
    zstd_stream_init(&d, 256 * 1024);
    CHECK(zstd_stream_feed(&d, large, sizeof large, collect, NULL) == ZSTD_STREAM_EWINDOW);
    static const uint8_t small[] = {0x28, 0xb5, 0x2f, 0xfd, 0x80, 8,   5,   0,   0,
                                    0,    0x29, 0,    0,    'h',  'e', 'l', 'l', 'o'};
    zstd_stream_close(&d);
    zstd_stream_init(&d, 1024);
    CHECK(zstd_stream_feed(&d, small, sizeof small, collect, NULL) == ZSTD_STREAM_EWINDOW);
    zstd_stream_close(&d);
    zstd_stream_init(&d, 256 * 1024);
    CHECK(zstd_stream_feed(&d, raw, sizeof raw, abort_sink, NULL) == ZSTD_STREAM_EABORT);
    CHECK(zstd_stream_feed(&d, raw, sizeof raw, collect, NULL) == ZSTD_STREAM_EABORT);
    uint8_t bad[sizeof compressed];
    memcpy(bad, compressed, sizeof bad);
    bad[sizeof bad - 1] ^= 1;
    used = 0;
    zstd_stream_close(&d);
    zstd_stream_init(&d, 256 * 1024);
    CHECK(zstd_stream_feed(&d, bad, sizeof bad, collect, NULL) == ZSTD_STREAM_ECHECKSUM);
    static const uint8_t dict[] = {0x28, 0xb5, 0x2f, 0xfd, 0x21, 1, 0};
    zstd_stream_close(&d);
    zstd_stream_init(&d, 256 * 1024);
    CHECK(zstd_stream_feed(&d, dict, sizeof dict, collect, NULL) == ZSTD_STREAM_EDICT);
    used = 0;
    zstd_stream_close(&d);
    zstd_stream_init(&d, 256 * 1024);
    CHECK(zstd_stream_feed(&d, raw, sizeof raw - 1, collect, NULL) == ZSTD_STREAM_MORE);
    CHECK(zstd_stream_feed(&d, raw + sizeof raw - 1, 1, collect, NULL) == ZSTD_STREAM_DONE);
    CHECK(zstd_stream_feed(&d, NULL, 0, collect, NULL) == ZSTD_STREAM_DONE);
    zstd_stream_close(&d);
}

int main(void)
{
    check_frames();
    check_errors();
    check_window();
    fd_printf(1, "size struct zstd_stream: %zu bytes\n", sizeof(struct zstd_stream));
    fd_printf(1, "size zstd peak DCtx heap: %zu bytes\n", peak_heap);
    return 0;
}
