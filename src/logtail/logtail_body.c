/* The logtail envelope of one line and the JSON array body an upload carries.
 * After logtail/logtail.go, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "logtail/logtail.h"
#include "logtail/logtail_internal.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>
#include <zstd.h>

/* parseAndRemoveLogLevel for "[v1] " and "[v2] ": the level, with every marker of
 * that level removed. out holds n bytes; *len is the result's length. */
static unsigned remove_level(const char *line, size_t n, char *out, size_t *len)
{
    unsigned level = 0;
    if (n && line[0] != '{' && memmem(line, n, "[v1] ", 5))
        level = 1;
    else if (n && line[0] != '{' && memmem(line, n, "[v2] ", 5))
        level = 2;
    const char marker[] = {'[', 'v', (char)('0' + level), ']', ' '};
    *len = 0;
    for (size_t i = 0; i < n; i++) {
        if (level && n - i >= sizeof marker && !memcmp(line + i, marker, sizeof marker)) {
            i += sizeof marker - 1;
            continue;
        }
        out[(*len)++] = line[i];
    }
    return level;
}
void logtail_write_metadata(struct json_w *w, int64_t sec, uint32_t nsec, uint32_t proc_id,
                            uint64_t proc_seq)
{
    char time[40];
    json_key(w, "logtail");
    json_obj(w);
    fmt_time(time, sizeof time, sec, nsec, 0);
    json_key_str(w, "client_time", time);
    json_key_u64(w, "proc_id", proc_id);
    json_key_u64(w, "proc_seq", proc_seq);
    json_obj_end(w);
}

/* appendMetadata: the opening brace, "logtail", "metrics" when there are any, and "v". */
static void begin(struct json_w *w, char *out, size_t cap, const struct logtail_meta *m,
                  unsigned level)
{
    json_w_init(w, out, cap > 0 ? cap - 1 : 0);
    json_obj(w);
    logtail_write_metadata(w, m->sec, m->nsec, m->proc_id, m->proc_seq);
    if (*m->metrics)
        json_key_str(w, "metrics", m->metrics);
    if (level)
        json_key_u64(w, "v", level);
}
static size_t end(struct json_w *w, char *out)
{
    json_obj_end(w);
    if (w->overflow)
        return 0;
    out[w->len] = '\n';
    return w->len + 1;
}
size_t logtail_entry(char *out, size_t cap, const struct logtail_meta *m, const char *line,
                     size_t n)
{
    char text[LOGTAIL_TEXT_MAX];
    size_t len;
    if (n > sizeof text)
        return 0;
    unsigned level = remove_level(line, n, text, &len);
    struct json_w w;
    begin(&w, out, cap, m, level);
    json_key(&w, "text");
    if (w.overflow || w.cap - w.len < 3)
        return 0;
    /* Keep room for the closing quote and brace. The writer stops before an
     * escape or UTF-8 rune that does not fit, leaving the complete prefix. */
    w.cap -= 2;
    json_str_plain(&w, text, len);
    w.cap += 2;
    if (w.overflow) {
        out[w.len++] = '"';
        w.overflow = 0;
    }
    return end(&w, out);
}
size_t logtail_entry_record(char *out, size_t cap, const struct logtail_meta *m, unsigned level,
                            const char *type, logtail_json_fn *write)
{
    struct json_w w;
    begin(&w, out, cap, m, level);
    size_t metadata = w.len;
    json_key(&w, type);
    write(&w);
    /* The record's own object, including its member name, is limited before metadata. */
    if (w.len - metadata + 1 > LOGTAIL_RECORD_MAX)
        return 0;
    return end(&w, out);
}

void logtail_body_fill(struct logtail_body *b, struct logtail_ring *r)
{
    const size_t cap = sizeof b->data - 1; /* room for the closing bracket */
    size_t n = 0;
    b->len = b->orig_len = 0;
    if (!r->used && !r->dropped)
        return;
    b->data[n++] = '[';
    if (r->dropped) {
        n += fmt((char *)b->data + n, cap - n,
                 "{\"text\":\"----------- %u logs dropped ----------\"}\n,", r->dropped);
        r->dropped = 0;
    }
    size_t first = n;
    for (size_t len; (len = logtail_ring_peek(r));) {
        if (n > first && n + len + 1 > LOGTAIL_BATCH_MAX)
            break;
        if (n + len + 1 > cap) {
            if (n > 1)
                break;
            logtail_ring_pop(r, NULL); /* never fits a body */
            r->dropped++;
            continue;
        }
        n += logtail_ring_pop(r, b->data + n);
        b->data[n++] = ',';
    }
    if (n > 1) {
        b->data[n - 1] = ']';
        b->len = n;
    }
}

size_t logtail_compress(uint8_t *data, size_t len, uint8_t *scratch, size_t cap)
{
    if (len <= LOGTAIL_COMPRESS_ABOVE)
        return len;
    ZSTD_CCtx *z = ZSTD_createCCtx();
    if (!z)
        return len;
    size_t n = ZSTD_isError(ZSTD_CCtx_setParameter(z, ZSTD_c_compressionLevel, 1)) ||
            ZSTD_isError(ZSTD_CCtx_setParameter(z, ZSTD_c_windowLog, 16))
        ? 0
        : ZSTD_compress2(z, scratch, cap, data, len);
    ZSTD_freeCCtx(z);
    if (!n || ZSTD_isError(n) || n + LOGTAIL_COMPRESS_SAVING >= len)
        return len;
    memcpy(data, scratch, n);
    return n;
}

void logtail_body_compress(struct logtail_body *b, uint8_t *scratch, size_t cap)
{
    if (b->orig_len)
        return;
    size_t n = logtail_compress(b->data, b->len, scratch, cap);
    if (n == b->len)
        return;
    b->orig_len = b->len;
    b->len = n;
}
