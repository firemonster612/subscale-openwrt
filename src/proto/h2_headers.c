/* One HTTP/2 response header block: HPACK decoding, :status, and content-length
 * checks that end a stream whose body cannot match. */
#include "base/ascii.h"
#include "base/lit.h"
#include "base/parse.h"
#include "proto/h2.h"
#include "proto/h2_internal.h"
#include "proto/hpack.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int header(void *ctx, const char *name, size_t nl, const char *value, size_t vl)
{
    struct h2_conn *c = ctx;
    struct h2_stream *s = h2_find_stream(c, c->continuation);
    if (!s)
        return 0; /* Closed streams still update the compression context. */
    if (!nl)
        return -1;
    /* Names are lowercase tokens; an uppercase Content-Length must not dodge the length check. */
    for (size_t i = 0; i < nl; i++) {
        unsigned char ch = (unsigned char)name[i];
        if (ch <= 32 || ch >= 127 || ascii_is_upper(ch))
            return -1;
    }
    if (name[0] == ':') {
        if (c->block_status || s->status || nl != 7 || memcmp(name, LIT(":status")) != 0 ||
            vl != 3 || value[0] < '1' || value[0] > '5' ||
            !ascii_is_digit((unsigned char)value[1]) || !ascii_is_digit((unsigned char)value[2]))
            return -1;
        c->block_status = (value[0] - '0') * 100 + (value[1] - '0') * 10 + value[2] - '0';
        if (c->block_status == 101)
            return -1;
    } else if (!s->status && !c->block_status)
        return -1;
    if (!s->status && c->block_status >= 200 && nl == 14 && !memcmp(name, LIT("content-length"))) {
        uint64_t length;
        if (parse_u64(value, vl, 10, &length) || length > INT64_MAX ||
            (s->length == H2_LENGTH_EXACT && s->content_length != length)) {
            if (h2_reset(c, s->id, H2_ERR_PROTOCOL))
                c->failed = 1;
            h2_finish(c, s, H2_ERR_PROTOCOL);
            return c->failed ? -1 : 0;
        }
        /* HEAD, 204 and 304 may describe a body that is not transferred. */
        if (s->length != H2_LENGTH_HEAD && c->block_status != 204 && c->block_status != 304) {
            s->length = H2_LENGTH_EXACT;
            s->content_length = length;
        }
    }
    const struct h2_field field = {name, value, nl, vl};
    c->cb.headers(c->ctx, s->id, s->status ? s->status : c->block_status, &field);
    return c->failed ? -1 : 0;
}

int h2_headers_done(struct h2_conn *c)
{
    c->block_status = 0;
    /* The completed frame is no longer needed: reuse it for decoded fields. */
    const struct hpack_buf scratch = {.p = c->buf, .cap = H2_FRAME_SIZE};
    if (hpack_decode(&c->decoder, c->buf + H2_AREA_BLOCK, c->header_size, &scratch, header, c))
        return H2_ERR_COMPRESSION;
    struct h2_stream *s = h2_find_stream(c, c->continuation);
    c->continuation = 0;
    c->header_size = 0;
    if (!s)
        return 0;
    if (s->status) {
        if (!c->header_end)
            return H2_ERR_PROTOCOL;
    } else if (c->block_status >= 200)
        s->status = c->block_status;
    else if (!c->block_status || c->header_end)
        return H2_ERR_PROTOCOL;
    if (c->header_end)
        h2_finish(c, s, 0);
    return 0;
}
