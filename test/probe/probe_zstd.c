/* Oracle adapter for zstd, with bounded allocations confined to test code. */
#include "base/bytes.h"
#include "probe.h"
#include "proto/zstd_stream.h"
#include <stdlib.h>
#include <string.h>

/* A request generates at most 300 KiB, but mutations can expand it. This
 * bound also matches the Go oracle's decoder memory limit. */
#define OUTPUT_CAP (4U * 1024 * 1024)
struct result {
    uint8_t *p;
    size_t n;
};

static int collect(void *ctx, const uint8_t *p, size_t n)
{
    struct result *r = ctx;
    if (n > OUTPUT_CAP - r->n)
        return -1;
    memcpy(r->p + r->n, p, n);
    r->n += n;
    return 0;
}

void probe_zstd_decode(const struct probe_req *r)
{
    size_t n, cn, mn;
    const uint8_t *p = probe_field(r, "hex", &n);
    const uint8_t *cap = probe_field(r, "wincap", &cn);
    const uint8_t *mutated = probe_field(r, "mutated", &mn);
    if (!p || !cap || cn != 4) {
        probe_err("corrupt");
        return;
    }
    size_t wincap = be32(cap);
    if (wincap > 8U * 1024 * 1024) {
        probe_err("window too large");
        return;
    }
    struct result out = {malloc(OUTPUT_CAP), 0};
    if (!out.p) {
        probe_err("corrupt");
        return;
    }
    struct zstd_stream d;
    zstd_stream_init(&d, wincap);
    int rc = ZSTD_STREAM_MORE;
    /* Mix byte-wise and larger chunks without adding a protocol field. */
    size_t chunk = n % 3 == 0 ? 1 : n % 3 == 1 ? 17 : 4093;
    for (size_t off = 0; off < n; off += chunk) {
        size_t take = n - off < chunk ? n - off : chunk;
        rc = zstd_stream_feed(&d, p + off, take, collect, &out);
        if (rc < 0)
            break;
    }
    if (rc == ZSTD_STREAM_DONE || (!n && rc == ZSTD_STREAM_MORE))
        probe_hex(out.p, out.n);
    else
        probe_err(rc == ZSTD_STREAM_EWINDOW && !(mn && mutated[0]) ? "window too large"
                                                                   : "corrupt");
    zstd_stream_close(&d);
    free(out.p);
}
