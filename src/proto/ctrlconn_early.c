/* Strip the optional EarlyNoise message from the start of the HTTP/2 stream.
 * Protocol behavior ported from Tailscale control/ts2021.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/byte_sink.h"
#include "base/bytes.h"
#include "base/lit.h"
#include "proto/ctrlconn.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    EARLY_PAYLOAD_MAX = 10 * 1024 * 1024
};

static int early_header(struct ctrlconn_early *e, byte_sink_fn *frame, void *ctx)
{
    if (memcmp(e->header, LIT("\xff\xff\xffTS")) != 0) {
        e->done = 1;
        return frame(ctx, e->header, sizeof e->header);
    }
    e->remaining = be32(e->header + 5);
    return !e->remaining || e->remaining > EARLY_PAYLOAD_MAX ? -1 : 0;
}
int ctrlconn_early_feed(struct ctrlconn_early *e, const uint8_t *p, size_t n, byte_sink_fn *payload,
                        byte_sink_fn *frame, void *ctx)
{
    if (e->done)
        return frame(ctx, p, n);
    if (e->used != sizeof e->header) {
        size_t take = sizeof e->header - e->used;
        if (take > n)
            take = n;
        memcpy(e->header + e->used, p, take);
        e->used += (uint8_t)take;
        p += take;
        n -= take;
        if (e->used != sizeof e->header)
            return 0;
        if (early_header(e, frame, ctx))
            return -1;
        if (e->done)
            return frame(ctx, p, n);
    }
    size_t take = n < e->remaining ? n : e->remaining;
    if (take && payload(ctx, p, take))
        return -1;
    e->remaining -= (uint32_t)take;
    if (e->remaining)
        return 0;
    if (payload(ctx, NULL, 0))
        return -1;
    e->done = 1;
    return frame(ctx, p + take, n - take);
}
