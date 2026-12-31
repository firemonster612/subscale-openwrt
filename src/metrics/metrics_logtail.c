/* clientmetric.EncodeLogTailMetricsDelta: the client metrics' changes since the last
 * encoding, in logtail's compact delta format.
 * After Tailscale v1.104.7. Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/hex.h"
#include "metrics/metrics.h"
#include "metrics/metrics_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    DELTA_INTERVAL_MS = 15000,         /* minMetricEncodeInterval */
    DELTA_RENAME_MS = 4 * 3600 * 1000, /* metricLogNameFrequency */
    DELTA_METRICS = METRICS_FIXED_CLIENT_COUNT + METRICS_UPLOAD_MAX
};
static struct metrics_delta_state {
    uint64_t last_ms, wires;
    struct {
        uint64_t logged, named_ms;
        uint32_t wire;
    } m[DELTA_METRICS];
} metrics_delta_state;
/* deltaEncBuf.writeHexVarint: a zigzag varint as lowercase hex. */
static size_t hex_varint(char *out, int64_t v)
{
    uint64_t u = ((uint64_t)v << 1) ^ (uint64_t)(v >> 63);
    uint8_t b[10];
    size_t n = 0;
    for (; u >= 0x80; u >>= 7)
        b[n++] = (uint8_t)u | 0x80;
    b[n++] = (uint8_t)u;
    hex_encode(out, b, n);
    return 2 * n;
}
/* One metric's records: its name when due (then its value), else its increment. */
static size_t delta_record(char *out, size_t i, uint64_t value, uint64_t now_ms)
{
    struct metrics_delta_state *s = &metrics_delta_state;
    char name[METRICS_NAME_MAX];
    const char *base = metrics_client_name(i, name);
    int gauge;
    (void)metrics_client_value(i, &gauge);
    if (!s->m[i].wire)
        s->m[i].wire = (uint32_t)++s->wires;
    size_t n = 0;
    int named = !s->m[i].named_ms || now_ms - s->m[i].named_ms > DELTA_RENAME_MS;
    if (named) {
        out[n++] = 'N';
        n += hex_varint(out + n, (int64_t)(strlen(base) + (gauge ? 6 : 0)));
        n += fmt(out + n, 136, "%s%s", gauge ? "gauge_" : "", base);
    }
    out[n++] = named ? 'S' : 'I';
    n += hex_varint(out + n, s->m[i].wire);
    n += hex_varint(out + n, named ? (int64_t)value : (int64_t)(value - s->m[i].logged));
    return n;
}
size_t metrics_logtail_delta(char *out, size_t cap, uint64_t now_ms)
{
    struct metrics_delta_state *s = &metrics_delta_state;
    *out = 0;
    if (s->last_ms && now_ms - s->last_ms < DELTA_INTERVAL_MS)
        return 0;
    s->last_ms = now_ms;
    size_t n = 0;
    for (size_t i = 0; i < metrics_client_count(); i++) {
        int gauge;
        uint64_t value = metrics_client_value(i, &gauge);
        if (value == s->m[i].logged)
            continue;
        char record[200];
        size_t k = delta_record(record, i, value, now_ms);
        if (k >= cap - n)
            break; /* the rest stay pending for the next encoding */
        memcpy(out + n, record, k);
        n += k;
        if (record[0] == 'N')
            s->m[i].named_ms = now_ms;
        s->m[i].logged = value;
    }
    out[n] = 0;
    return n;
}
