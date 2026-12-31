/* HTTP/2 client framing, multiplexing and flow control, without transport I/O. */
#include "proto/h2.h"
#include "base/bytes.h"
#include "crypto/crypto.h"
#include "proto/h2_internal.h"
#include "proto/hpack.h"
#include <limits.h>
#include <stdint.h>
#include <string.h>

struct h2_stream *h2_find_stream(struct h2_conn *c, uint32_t id)
{
    if (!id)
        return NULL;
    for (size_t i = 0; i < H2_MAX_STREAMS; i++)
        if (c->streams[i].id == id)
            return &c->streams[i];
    return NULL;
}

int h2_frame(struct h2_conn *c, enum h2_frame_type type, uint8_t flags, uint32_t sid,
             const uint8_t *p, size_t n)
{
    uint8_t *f = c->buf + H2_AREA_REQUEST;
    f[0] = (uint8_t)(n >> 16);
    f[1] = (uint8_t)(n >> 8);
    f[2] = (uint8_t)n;
    f[3] = (uint8_t)type;
    f[4] = flags;
    put_be32(f + 5, sid);
    if (n && p != f + H2_FRAME_HEADER_SIZE)
        memcpy(f + H2_FRAME_HEADER_SIZE, p, n);
    int failed = c->cb.write(c->ctx, f, H2_FRAME_HEADER_SIZE + n);
    if (type == H2_TYPE_DATA)
        crypto_wipe(f + H2_FRAME_HEADER_SIZE, n);
    return failed;
}

int h2_reset(struct h2_conn *c, uint32_t sid, enum h2_error code)
{
    uint8_t payload[4];
    put_be32(payload, code);
    return h2_frame(c, H2_TYPE_RST_STREAM, 0, sid, payload, sizeof payload);
}

static int h2_credit(struct h2_conn *c, uint32_t sid, uint32_t increment)
{
    uint8_t payload[4];
    put_be32(payload, increment);
    return h2_frame(c, H2_TYPE_WINDOW_UPDATE, 0, sid, payload, sizeof payload);
}

void h2_finish(struct h2_conn *c, struct h2_stream *s, int err)
{
    uint32_t id = s->id;
    if (!err && s->length == H2_LENGTH_EXACT && s->received != s->content_length) {
        if (h2_reset(c, id, H2_ERR_PROTOCOL))
            c->failed = 1;
        err = H2_ERR_PROTOCOL;
    }
    uint32_t previous = c->ending;
    c->ending = id;
    c->cb.end(c->ctx, id, err);
    c->ending = previous;
    /* Data from a closed stream still consumes connection credit. */
    if (s->pending && !c->failed) {
        if (h2_credit(c, 0, s->pending))
            c->failed = 1;
        c->recv_window += (int32_t)s->pending;
    }
    *s = (struct h2_stream){0};
}

int h2_fail(struct h2_conn *c, enum h2_error err)
{
    if (!c->failed) {
        uint8_t p[8] = {0};
        put_be32(p + 4, (uint32_t)err);
        c->failed = 1;
        (void)h2_frame(c, H2_TYPE_GOAWAY, 0, 0, p, sizeof p);
    }
    for (size_t i = 0; i < H2_MAX_STREAMS; i++)
        if (c->streams[i].id && c->streams[i].id != c->ending)
            h2_finish(c, &c->streams[i], err);
    return -1;
}

int h2_init(struct h2_conn *c, const struct h2_cb *cb, void *ctx, uint8_t *buf, size_t bufcap)
{
    if (bufcap < H2_BUFFER_SIZE || !cb->write || !cb->headers || !cb->data || !cb->end)
        return -1;
    *c = (struct h2_conn){.cb = *cb,
                          .ctx = ctx,
                          .buf = buf,
                          .next_id = 1,
                          .peer_streams = UINT32_MAX,
                          .peer_window = 65535,
                          .send_window = 65535,
                          .recv_window = H2_LOCAL_WINDOW,
                          .goaway_last = INT32_MAX};
    hpack_init(&c->decoder, buf + H2_AREA_TABLE, H2_TABLE_SIZE);
    static const uint8_t preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    static const uint8_t settings[] = {
        0, H2_SETTINGS_HEADER_TABLE_SIZE,   0, 0, 16, 0, /* HEADER_TABLE_SIZE = 4096 */
        0, H2_SETTINGS_ENABLE_PUSH,         0, 0, 0,  0, /* ENABLE_PUSH = 0 */
        0, H2_SETTINGS_INITIAL_WINDOW_SIZE, 0, 1, 0,  0, /* INITIAL_WINDOW_SIZE = 65536 */
        0, H2_SETTINGS_MAX_FRAME_SIZE,      0, 0, 64, 0, /* MAX_FRAME_SIZE = 16384 */
    };
    if (c->cb.write(c->ctx, preface, sizeof preface - 1) ||
        h2_frame(c, H2_TYPE_SETTINGS, 0, 0, settings, sizeof settings) || h2_credit(c, 0, 1))
        return h2_fail(c, H2_ERR_INTERNAL);
    return 0;
}

int h2_cancel(struct h2_conn *c, uint32_t sid)
{
    if (c->failed)
        return -1;
    struct h2_stream *s = h2_find_stream(c, sid);
    if (!s)
        return 0;
    if (h2_reset(c, sid, H2_ERR_CANCEL))
        return h2_fail(c, H2_ERR_INTERNAL);
    h2_finish(c, s, H2_ERR_CANCEL);
    return c->failed ? -1 : 0;
}

int h2_send_data(struct h2_conn *c, uint32_t sid, const uint8_t *body, size_t len, size_t framecap,
                 int final)
{
    struct h2_stream *s = h2_find_stream(c, sid);
    if (c->failed || !s)
        return -1;
    if (!len)
        return h2_frame(c, H2_TYPE_DATA, final ? H2_FLAG_END_STREAM : 0, sid, NULL, 0)
            ? h2_fail(c, H2_ERR_INTERNAL)
            : 0;
    if (c->send_window <= 0 || s->send_window <= 0)
        return 0;
    size_t n =
        len < H2_REQUEST_SIZE - H2_FRAME_HEADER_SIZE ? len : H2_REQUEST_SIZE - H2_FRAME_HEADER_SIZE;
    if (n > framecap)
        n = framecap;
    if (n > (size_t)c->send_window)
        n = (size_t)c->send_window;
    if (n > (size_t)s->send_window)
        n = (size_t)s->send_window;
    if (h2_frame(c, H2_TYPE_DATA, final && n == len ? H2_FLAG_END_STREAM : 0, sid, body, n))
        return h2_fail(c, H2_ERR_INTERNAL);
    c->send_window -= (int32_t)n;
    s->send_window -= (int32_t)n;
    return (int)n;
}

void h2_consumed(struct h2_conn *c, uint32_t sid, size_t n)
{
    struct h2_stream *s = h2_find_stream(c, sid);
    if (c->failed)
        return;
    if (!s || n > s->pending) {
        (void)h2_fail(c, H2_ERR_FLOW_CONTROL);
        return;
    }
    if (!n)
        return;
    if (h2_credit(c, sid, (uint32_t)n) || h2_credit(c, 0, (uint32_t)n)) {
        (void)h2_fail(c, H2_ERR_INTERNAL);
        return;
    }
    s->pending -= (uint32_t)n;
    s->recv_window += (int32_t)n;
    c->recv_window += (int32_t)n;
}

static int settings(struct h2_conn *c, uint8_t flags, const uint8_t *p, size_t n)
{
    if (flags & H2_FLAG_ACK)
        return n ? H2_ERR_FRAME_SIZE : 0;
    if (n % 6)
        return H2_ERR_FRAME_SIZE;
    for (size_t off = 0; off < n; off += 6) {
        unsigned id = be16(p + off);
        uint32_t v = be32(p + off + 2);
        if (id == H2_SETTINGS_ENABLE_PUSH && v)
            return H2_ERR_PROTOCOL; /* Servers may only send ENABLE_PUSH = 0. */
        if (id == H2_SETTINGS_MAX_CONCURRENT_STREAMS)
            c->peer_streams = v;
        if (id == H2_SETTINGS_INITIAL_WINDOW_SIZE) {
            if (v > INT32_MAX)
                return H2_ERR_FLOW_CONTROL;
            int64_t delta = (int64_t)v - c->peer_window;
            for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
                struct h2_stream *s = &c->streams[i];
                if (!s->id)
                    continue;
                int64_t w = s->send_window + delta;
                if (w > INT32_MAX || w < INT32_MIN)
                    return H2_ERR_FLOW_CONTROL;
                s->send_window = (int32_t)w;
            }
            c->peer_window = v;
        }
        if (id == H2_SETTINGS_MAX_FRAME_SIZE && (v < H2_FRAME_SIZE || v > 16777215))
            return H2_ERR_PROTOCOL;
        /* No dynamic encoder table and no frames above 16 KiB are generated. */
    }
    c->settings_seen = 1;
    return h2_frame(c, H2_TYPE_SETTINGS, H2_FLAG_ACK, 0, NULL, 0) ? H2_ERR_INTERNAL : 0;
}

static int wire_error(uint32_t err)
{
    return err && err <= INT32_MAX ? (int)err : -1;
}

/* GOAWAY: no new streams; IDs above last were not processed. */
static int goaway(struct h2_conn *c, const uint8_t *p, size_t n)
{
    if (n < 8)
        return H2_ERR_FRAME_SIZE;
    uint32_t last = be32(p) & INT32_MAX, err = be32(p + 4);
    if (last > c->goaway_last)
        return H2_ERR_PROTOCOL;
    c->goaway = 1;
    c->goaway_last = last;
    for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
        struct h2_stream *s = &c->streams[i];
        if (s->id && (s->id > last || err))
            h2_finish(c, s, s->id > last && !s->status ? H2_END_GOAWAY : wire_error(err));
    }
    return 0;
}

static int window_update(struct h2_conn *c, uint32_t sid, const uint8_t *p, size_t n)
{
    if (n != 4)
        return H2_ERR_FRAME_SIZE;
    uint32_t inc = be32(p) & INT32_MAX;
    if (!inc)
        return H2_ERR_PROTOCOL;
    struct h2_stream *s = h2_find_stream(c, sid);
    if (sid && !s)
        return sid >= c->next_id ? H2_ERR_PROTOCOL : 0;
    int32_t *w = s ? &s->send_window : &c->send_window;
    if ((int64_t)*w + inc > INT32_MAX)
        return H2_ERR_FLOW_CONTROL;
    *w += (int32_t)inc;
    return 0;
}

/* DATA in the frame buffer for stream s, or for a stream already gone (s NULL), whose
 * bytes are credited straight back to the connection window. */
static int data(struct h2_conn *c, struct h2_stream *s, uint8_t flags)
{
    const uint8_t *p = c->buf;
    size_t n = c->frame_have;
    if (n > (size_t)c->recv_window)
        return H2_ERR_FLOW_CONTROL;
    c->recv_window -= (int32_t)n;
    if (!s) {
        c->recv_window += (int32_t)n;
        return n && h2_credit(c, 0, (uint32_t)n) ? H2_ERR_INTERNAL : 0;
    }
    if (!s->status)
        return H2_ERR_PROTOCOL;
    if (n > (size_t)s->recv_window)
        return H2_ERR_FLOW_CONTROL;
    s->recv_window -= (int32_t)n;
    s->pending += (uint32_t)n;
    if (s->length == H2_LENGTH_EXACT) {
        s->received += n;
        if (s->received > s->content_length) {
            h2_finish(c, s, 0);
            return 0;
        }
    }
    if (n)
        c->cb.data(c->ctx, s->id, p, n);
    if (c->failed)
        return H2_ERR_INTERNAL;
    if (flags & H2_FLAG_END_STREAM)
        h2_finish(c, s, 0);
    return 0;
}

static int received(struct h2_conn *c)
{
    const uint8_t *h = c->frame_header;
    uint8_t type = h[3], flags = h[4];
    uint32_t sid = be32(h + 5) & INT32_MAX;
    uint8_t *p = c->buf;
    size_t n = c->frame_have;
    if (!c->settings_seen && (type != H2_TYPE_SETTINGS || (flags & H2_FLAG_ACK)))
        return H2_ERR_PROTOCOL;
    if (c->continuation && (type != H2_TYPE_CONTINUATION || sid != c->continuation))
        return H2_ERR_PROTOCOL;
    if (type == H2_TYPE_SETTINGS)
        return sid ? H2_ERR_PROTOCOL : settings(c, flags, p, n);
    if (type == H2_TYPE_PING) {
        if (sid)
            return H2_ERR_PROTOCOL;
        if (n != 8)
            return H2_ERR_FRAME_SIZE;
        return !(flags & H2_FLAG_ACK) && h2_frame(c, H2_TYPE_PING, H2_FLAG_ACK, 0, p, n)
            ? H2_ERR_INTERNAL
            : 0;
    }
    if (type == H2_TYPE_GOAWAY)
        return sid ? H2_ERR_PROTOCOL : goaway(c, p, n);
    if (type == H2_TYPE_WINDOW_UPDATE)
        return window_update(c, sid, p, n);
    /* Unknown extension frames and deprecated PRIORITY frames are ignored. */
    if (type == H2_TYPE_PRIORITY || type > H2_TYPE_CONTINUATION)
        return 0;
    if (!sid || !(sid & 1) || sid >= c->next_id)
        return H2_ERR_PROTOCOL;
    struct h2_stream *s = h2_find_stream(c, sid);
    if (type == H2_TYPE_RST_STREAM) {
        if (n != 4)
            return H2_ERR_FRAME_SIZE;
        if (s) {
            uint32_t err = be32(p);
            h2_finish(c, s,
                      err == H2_ERR_REFUSED_STREAM && !s->status ? H2_END_REFUSED
                                                                 : wire_error(err));
        }
        return 0;
    }
    if (type == H2_TYPE_PUSH_PROMISE)
        return H2_ERR_PROTOCOL;
    if (type == H2_TYPE_CONTINUATION) {
        if (!c->continuation)
            return H2_ERR_PROTOCOL;
    } else if (type == H2_TYPE_HEADERS) {
        c->continuation = sid;
        c->header_end = flags & H2_FLAG_END_STREAM;
    } else if (type != H2_TYPE_DATA)
        return H2_ERR_PROTOCOL;
    /* Servers we talk to never pad or prioritize; fail closed instead of parsing. */
    if ((type != H2_TYPE_CONTINUATION && (flags & H2_FLAG_PADDED)) ||
        (type == H2_TYPE_HEADERS && (flags & H2_FLAG_PRIORITY)))
        return H2_ERR_PROTOCOL;
    if (type == H2_TYPE_HEADERS || type == H2_TYPE_CONTINUATION) {
        if (n > H2_FRAME_SIZE - c->header_size)
            return H2_ERR_COMPRESSION;
        memcpy(c->buf + H2_AREA_BLOCK + c->header_size, p, n);
        c->header_size += n;
        return flags & H2_FLAG_END_HEADERS ? h2_headers_done(c) : 0;
    }
    return data(c, s, flags);
}

int h2_feed(struct h2_conn *c, const uint8_t *in, size_t n)
{
    if (c->failed)
        return -1;
    while (n) {
        if (c->frame_header_have < H2_FRAME_HEADER_SIZE) {
            size_t take = H2_FRAME_HEADER_SIZE - c->frame_header_have;
            if (take > n)
                take = n;
            memcpy(c->frame_header + c->frame_header_have, in, take);
            c->frame_header_have += (unsigned)take;
            in += take;
            n -= take;
            if (c->frame_header_have < H2_FRAME_HEADER_SIZE)
                continue;
        }
        size_t len =
            (size_t)c->frame_header[0] << 16 | (size_t)c->frame_header[1] << 8 | c->frame_header[2];
        if (len > H2_FRAME_SIZE)
            return h2_fail(c, H2_ERR_FRAME_SIZE);
        size_t take = len - c->frame_have;
        if (take > n)
            take = n;
        memcpy(c->buf + c->frame_have, in, take);
        c->frame_have += take;
        in += take;
        n -= take;
        if (c->frame_have < len)
            continue;
        int err = received(c);
        if (err || c->failed)
            return h2_fail(c, err ? err : H2_ERR_INTERNAL);
        c->frame_have = c->frame_header_have = 0;
    }
    return 0;
}
