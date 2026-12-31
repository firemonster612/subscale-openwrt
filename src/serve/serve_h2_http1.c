/* Translate HTTP/1 request and response framing at a pooled HTTP/2 backend. */
#include "base/lit.h"
#include "base/loop.h"
#include "base/parse.h"
#include "base/stream.h"
#include "proto/http1.h"
#include "serve/serve_h2.h"
#include "serve/serve_h2_backend.h"
#include "serve/serve_h2_internal.h"
#include "serve/serve_http_internal.h"
#include "serve/serve_internal.h"
#include "serve/serve_tls.h"
#include <errno.h>
#include <nghttp2/nghttp2.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

int serve_h2_http1_request(struct serve_http_conn *c)
{
    /* Go's HTTP/2 transport rejects the Connection: Upgrade request. */
    if (*c->exchange.upgrade)
        return -1;
    char *head = serve_head_scratch()->data;
    memcpy(head, c->head, c->exchange.head_used);
    head[c->exchange.head_used] = 0;
    char *path = strchr(head, ' ');
    char *version = path ? strchr(path + 1, ' ') : NULL;
    if (!version || strncmp(version, LIT(" HTTP/1.1\r\nHost: ")) != 0)
        return -1;
    char *host = version + sizeof " HTTP/1.1\r\nHost: " - 1;
    char *end = strstr(host, "\r\n");
    if (!end)
        return -1;
    *path++ = 0;
    *version = 0;
    *end = 0;
    nghttp2_nv *fields = serve_h2_fields();
    fields[0] = serve_h2_field(":method", head);
    fields[1] = serve_h2_field(":scheme", "https");
    fields[2] = serve_h2_field(":authority", host);
    fields[3] = serve_h2_field(":path", path);
    return serve_h2_text_fields(end + 2, 4);
}

static int take_upload(void *ctx, const uint8_t *data, size_t len)
{
    return stream_queue_push(ctx, data, len);
}

ssize_t serve_h2_http1_upload(struct serve_http_conn *c, uint8_t *out, size_t cap)
{
    struct http1 *p = &c->exchange.parser[SERVE_CLIENT];
    struct stream_buffer *in = serve_stream_buffer(&c->stream, SERVE_CLIENT);
    struct stream_queue payload = {.data = out, .cap = cap};
    unsigned batch = 0;
    for (; batch < SERVE_BATCH && !c->exchange.done[SERVE_CLIENT]; batch++) {
        enum serve_read ready = serve_stream_read(&c->stream, SERVE_CLIENT);
        if (ready == SERVE_READ_BLOCKED)
            break;
        size_t used, len = in->used - in->sent;
        p->body = take_upload;
        p->ctx = &payload;
        int parsed = http1_feed(p, in->data + in->sent, len < cap ? len : cap, &used);
        p->body = NULL;
        p->ctx = NULL;
        in->sent += used;
        if (parsed < 0 || (ready == SERVE_READ_END && parsed != HTTP1_DONE)) {
            errno = EIO;
            return -1;
        }
        c->exchange.done[SERVE_CLIENT] = parsed == HTTP1_DONE;
        if (payload.len)
            return (ssize_t)payload.len;
    }
    if (c->exchange.done[SERVE_CLIENT])
        return 0;
    if (batch == SERVE_BATCH)
        serve_http_wake(c);
    errno = EAGAIN;
    return -1;
}

static int queue_head(struct serve_h2_backend *b, unsigned status, uint8_t flags, int count)
{
    struct serve_http_conn *c = b->http;
    struct serve_head *out = serve_head_scratch();
    unsigned minor = serve_http_response_minor(c);
    out->len = http1_status_line(out->data, sizeof out->data, minor, status);
    out->error = !out->len;
    out->packed = 0;
    int length = 0, trailers = 0;
    nghttp2_nv *fields = serve_h2_fields();
    for (int i = 1; i < count; i++) {
        const char *name = (const char *)fields[i].name;
        length |= !strcmp(name, "content-length");
        trailers |= !strcmp(name, "trailer");
    }
    if (status >= 200 && status != 204 && status != 304 && !c->exchange.is_head) {
        if (trailers || (!length && !(flags & NGHTTP2_FLAG_END_STREAM))) {
            c->exchange.chunked = minor != 0;
            c->exchange.close_after |= !minor;
        } else if (flags & NGHTTP2_FLAG_END_STREAM) {
            if (!length)
                serve_head_field(out, "Content-Length", "0");
        }
    }
    if (status >= 200 &&
        (c->exchange.expect == SERVE_CONTINUE_WAIT || c->exchange.expect == SERVE_CONTINUE_WRITE)) {
        c->exchange.expect = SERVE_CONTINUE_ABANDONED;
        c->exchange.close_after = 1;
    }
    for (int i = 1; i < count; i++) {
        const char *name = (const char *)fields[i].name;
        if ((!c->exchange.chunked || strcmp(name, "content-length") != 0) &&
            (minor || strcmp(name, "trailer") != 0))
            serve_head_field(out, name, (const char *)fields[i].value);
    }
    if (c->exchange.chunked)
        serve_head_field(out, "Transfer-Encoding", "chunked");
    if (status >= 200 && c->exchange.close_after)
        serve_head_field(out, "Connection", "close");
    if (!b->head_started) {
        b->head_started = 1;
        c->exchange.head_used = 0;
    }
    if (out->error || out->len + 2 > sizeof c->head - c->exchange.head_used)
        return -1;
    memcpy(c->head + c->exchange.head_used, out->data, out->len);
    memcpy(c->head + c->exchange.head_used + out->len, LIT("\r\n"));
    c->exchange.head_used += out->len + 2;
    return 0;
}

int serve_h2_http1_response(struct serve_h2_backend *b, int count, uint8_t flags)
{
    struct serve_http_conn *c = b->http;
    const char *text = (const char *)serve_h2_fields()[0].value;
    uint64_t status;
    if (parse_u64(text, strlen(text), 10, &status) || status == 101)
        return -1;
    if (status == 100 && c->exchange.expect == SERVE_CONTINUE_SENT)
        return 0;
    if (queue_head(b, (unsigned)status, flags, count))
        return -1;
    if (status == 100 &&
        (c->exchange.expect == SERVE_CONTINUE_WAIT || c->exchange.expect == SERVE_CONTINUE_WRITE))
        c->exchange.expect = SERVE_CONTINUE_SENT;
    return 0;
}

int serve_h2_http1_trailers(struct serve_h2_backend *b)
{
    struct serve_http_conn *c = b->http;
    if (!c->exchange.chunked)
        return 0;
    struct serve_head *out = serve_head_scratch();
    out->len = sizeof "0\r\n" - 1;
    memcpy(out->data, LIT("0\r\n"));
    out->error = 0;
    out->packed = 0;
    int count = serve_h2_packed_fields(b->session->head, b->session->head_used);
    if (count < 0)
        return -1;
    nghttp2_nv *fields = serve_h2_fields();
    for (int i = 0; i < count; i++)
        serve_head_field(out, (const char *)fields[i].name, (const char *)fields[i].value);
    if (out->error || out->len + 2 > sizeof c->head - c->exchange.head_used)
        return -1;
    memcpy(out->data + out->len, LIT("\r\n"));
    b->trailer_len = (uint16_t)(out->len + 2);
    memcpy(c->head + sizeof c->head - b->trailer_len, out->data, b->trailer_len);
    return 0;
}

static enum serve_step flush(struct serve_http_conn *c, const void *data, size_t len, size_t *sent)
{
    if (*sent == len)
        return SERVE_STEP_DONE;
    ssize_t n = serve_write(&c->stream, SERVE_CLIENT, (const char *)data + *sent, len - *sent);
    if (n <= 0)
        return n < 0 && errno == EAGAIN ? SERVE_STEP_WAIT : SERVE_STEP_FAILED;
    *sent += (size_t)n;
    if (c->exchange.expect != SERVE_CONTINUE_WAIT)
        loop_timer_set(&c->stream.timer, SERVE_IDLE_MS);
    if (*sent == len)
        return SERVE_STEP_DONE;
    serve_http_wake(c);
    return SERVE_STEP_WAIT;
}

enum serve_step serve_h2_http1_flush(struct serve_h2_backend *b)
{
    struct serve_http_conn *c = b->http;
    if (c->exchange.expect == SERVE_CONTINUE_WRITE) {
        if (queue_head(b, 100, 0, 0))
            return SERVE_STEP_FAILED;
        c->exchange.expect = SERVE_CONTINUE_SENT;
    }
    if (b->head_started && c->exchange.head_used) {
        if (!b->head_write_end)
            b->head_write_end = (uint16_t)c->exchange.head_used;
        enum serve_step sent = flush(c, c->head, b->head_write_end, &c->exchange.head_sent);
        if (sent != SERVE_STEP_DONE)
            return sent;
        b->head_write_end = 0;
        if (c->exchange.head_sent < c->exchange.head_used) {
            serve_http_wake(c);
            return SERVE_STEP_WAIT;
        }
        c->exchange.head_sent = c->exchange.head_used = 0;
    }
    struct stream_buffer *out = serve_stream_buffer(&c->stream, SERVE_BACKEND);
    enum serve_step sent = flush(c, out->data, out->used, &out->sent);
    if (sent == SERVE_STEP_DONE)
        out->used = out->sent = 0;
    return sent;
}

enum serve_step serve_h2_http1_finish(struct serve_h2_backend *b)
{
    struct serve_http_conn *c = b->http;
    if (c->exchange.chunked && !b->finishing) {
        b->finishing = 1;
        if (b->trailer_len) {
            memmove(c->head, c->head + sizeof c->head - b->trailer_len, b->trailer_len);
            c->exchange.head_used = b->trailer_len;
        } else {
            memcpy(c->head, LIT("0\r\n\r\n"));
            c->exchange.head_used = sizeof "0\r\n\r\n" - 1;
        }
        return SERVE_STEP_DONE;
    }
    serve_h2_backend_close(c);
    serve_http_next_request(c);
    return SERVE_STEP_WAIT;
}
