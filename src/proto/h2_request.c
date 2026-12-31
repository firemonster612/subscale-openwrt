/* HTTP/2 request header encoding and outbound body framing. */
#include "proto/h2.h"
#include "proto/h2_internal.h"
#include "proto/hpack.h"
#include <stdint.h>
#include <string.h>

static int encode(struct hpack_buf *out, const char *name, const char *value)
{
    return hpack_encode(out, name, strlen(name), value, strlen(value));
}

static int request_headers(uint8_t *p, size_t cap, const struct h2_request *r)
{
    const char *const *hdrs = r->headers;
    struct hpack_buf out = {.p = p, .cap = cap};
    const char *scheme = "http";
    if (hdrs && hdrs[0] && !strcmp(hdrs[0], ":scheme")) {
        if (!hdrs[1] || (strcmp(hdrs[1], "http") != 0 && strcmp(hdrs[1], "https") != 0))
            return -1;
        scheme = hdrs[1];
        hdrs += 2;
    }
    if (encode(&out, ":method", r->method) || encode(&out, ":scheme", scheme) ||
        encode(&out, ":path", r->path) || encode(&out, ":authority", r->authority))
        return -1;
    if (hdrs) {
        for (; *hdrs; hdrs += 2)
            if (!hdrs[1] || hdrs[0][0] == ':' || encode(&out, hdrs[0], hdrs[1]))
                return -1;
    }
    return (int)out.used;
}

static uint32_t open_stream(struct h2_conn *c, struct h2_stream *slot, const char *method,
                            int32_t recv_window)
{
    uint32_t id = c->next_id;
    c->next_id += 2;
    *slot =
        (struct h2_stream){.id = id,
                           .send_window = (int32_t)c->peer_window,
                           .recv_window = recv_window,
                           .length = strcmp(method, "HEAD") ? H2_LENGTH_UNKNOWN : H2_LENGTH_HEAD};
    return id;
}

int h2_request_first(struct h2_conn *c, const struct h2_request *r, size_t framecap)
{
    if (framecap < H2_FRAME_HEADER_SIZE || framecap > H2_REQUEST_SIZE)
        return -1;
    uint8_t *p = c->buf + H2_AREA_REQUEST + H2_FRAME_HEADER_SIZE;
    int n = request_headers(p, framecap - H2_FRAME_HEADER_SIZE, r);
    if (n < 0)
        return -1;
    uint32_t id = open_stream(c, &c->streams[0], r->method, c->recv_window);
    return h2_frame(c, H2_TYPE_HEADERS, H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, id, p, (size_t)n);
}

int h2_request(struct h2_conn *c, const struct h2_request *r)
{
    const uint8_t *body = r->body;
    size_t bodylen = r->bodylen;
    if (!h2_accepts_streams(c) || c->next_id > INT32_MAX ||
        (body &&
         (c->send_window < 0 || bodylen > (size_t)c->send_window || bodylen > c->peer_window)))
        return -1;
    struct h2_stream *slot = NULL;
    uint32_t active = 0;
    for (size_t i = 0; i < H2_MAX_STREAMS; i++) {
        if (c->streams[i].id)
            active++;
        else
            slot = &c->streams[i];
    }
    if (!slot || active >= c->peer_streams)
        return -1;
    /* A request may start while both a frame and a header block are partial.
     * The block is encoded in place after the frame header h2_frame() adds. */
    uint8_t *p = c->buf + H2_AREA_REQUEST + H2_FRAME_HEADER_SIZE;
    int n = request_headers(p, H2_REQUEST_SIZE - H2_FRAME_HEADER_SIZE, r);
    if (n < 0)
        return -1;
    uint32_t id = open_stream(c, slot, r->method, H2_LOCAL_WINDOW);
    if (h2_frame(c, H2_TYPE_HEADERS, H2_FLAG_END_HEADERS | (bodylen ? 0 : H2_FLAG_END_STREAM), id,
                 p, (size_t)n))
        return h2_fail(c, H2_ERR_INTERNAL);
    while (body && bodylen) {
        size_t chunk = bodylen < H2_REQUEST_SIZE - H2_FRAME_HEADER_SIZE
            ? bodylen
            : H2_REQUEST_SIZE - H2_FRAME_HEADER_SIZE;
        bodylen -= chunk;
        if (h2_frame(c, H2_TYPE_DATA, bodylen ? 0 : H2_FLAG_END_STREAM, id, body, chunk))
            return h2_fail(c, H2_ERR_INTERNAL);
        body += chunk;
        c->send_window -= (int32_t)chunk;
        slot->send_window -= (int32_t)chunk;
    }
    return (int)id;
}
