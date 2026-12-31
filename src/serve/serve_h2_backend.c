/* Proxy each HTTP/2 request and stream its upload and response over a pooled session. */
#include "serve/serve_h2_backend.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/stream.h"
#include "proto/http1.h"
#include "serve/serve_h2.h"
#include "serve/serve_h2_alloc.h"
#include "serve/serve_h2_gzip.h"
#include "serve/serve_h2_internal.h"
#include "serve/serve_http_internal.h"
#include "serve/serve_internal.h"
#include <errno.h>
#include <nghttp2/nghttp2.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>

static ssize_t read_request_data(nghttp2_session *wire, int32_t id, uint8_t *out, size_t cap,
                                 uint32_t *flags, nghttp2_data_source *source, void *user)
{
    (void)source;
    (void)user;
    struct serve_h2_backend *b = nghttp2_session_get_stream_user_data(wire, id);
    if (!b || b->stop_upload)
        return NGHTTP2_ERR_DEFERRED;
    struct serve_http_conn *c = b->http;
    if (c->exchange.expect == SERVE_CONTINUE_WAIT || c->exchange.expect == SERVE_CONTINUE_WRITE ||
        c->exchange.expect == SERVE_CONTINUE_ABANDONED)
        return NGHTTP2_ERR_DEFERRED;
    ssize_t len = c->h2_stream ? serve_h2_read(c, out, cap) : serve_h2_http1_upload(c, out, cap);
    if (len < 0)
        return errno == EAGAIN ? NGHTTP2_ERR_DEFERRED : NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    if (!len) {
        *flags |= NGHTTP2_DATA_FLAG_EOF;
        b->stop_upload = 1;
    }
    return len;
}

static int begin_headers(nghttp2_session *wire, const nghttp2_frame *frame, void *user)
{
    (void)user;
    struct serve_h2_backend *b = nghttp2_session_get_stream_user_data(wire, frame->hd.stream_id);
    if (!b)
        return 0;
    if (b->http->h2_stream && b->http->exchange.response)
        b->http->exchange.head_used = 0;
    else
        b->session->head_used = 0;
    b->header_cost = 0;
    return 0;
}

static int header(nghttp2_session *wire, const nghttp2_frame *frame, nghttp2_rcbuf *name,
                  nghttp2_rcbuf *value, uint8_t flags, void *user)
{
    (void)flags;
    (void)user;
    struct serve_h2_backend *b = nghttp2_session_get_stream_user_data(wire, frame->hd.stream_id);
    if (!b)
        return 0;
    struct serve_http_conn *c = b->http;
    nghttp2_vec key = nghttp2_rcbuf_get_buf(name), val = nghttp2_rcbuf_get_buf(value);
    b->header_cost += key.len + val.len + SERVE_H2_HEADER_COST;
    if (b->header_cost > SERVE_HEAD_MAX)
        return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    const char *field = (const char *)key.base;
    if (http1_hop_header(field, "") || (c->exchange.response && !strcmp(field, "trailer")))
        return 0;
    int front_trailers = c->h2_stream && c->exchange.response;
    char *head = front_trailers ? c->head : b->session->head;
    size_t *used = front_trailers ? &c->exchange.head_used : &b->session->head_used;
    char *at = head + *used;
    memcpy(at, key.base, key.len + 1);
    memcpy(at + key.len + 1, val.base, val.len + 1);
    *used += key.len + val.len + 2;
    return 0;
}

static int decode_response(struct serve_h2_backend *b, nghttp2_nv *fields, int count)
{
    int i = 1;
    while (i < count && strcmp((const char *)fields[i].name, "content-encoding") != 0)
        i++;
    if (i == count || strcasecmp((const char *)fields[i].value, "gzip") != 0)
        return count;
    b->gzip = serve_h2_gzip_open();
    if (!b->gzip)
        return -1;
    int kept = 1;
    for (int i = 1; i < count; i++) {
        const char *name = (const char *)fields[i].name;
        if (strcmp(name, "content-encoding") != 0 && strcmp(name, "content-length") != 0)
            fields[kept++] = fields[i];
    }
    return kept;
}

static int submit_response(struct serve_h2_backend *b, uint8_t flags)
{
    struct serve_http_conn *c = b->http;
    int count = serve_h2_packed_fields(b->session->head, b->session->head_used);
    nghttp2_nv *fields = serve_h2_fields();
    if (count < 1 || strcmp((const char *)fields[0].name, ":status") != 0)
        return -1;
    int final = fields[0].value[0] != '1';
    if (final && b->requested_gzip && !(flags & NGHTTP2_FLAG_END_STREAM))
        count = decode_response(b, fields, count);
    if (count < 0)
        return -1;
    int submitted = c->h2_stream ? serve_h2_submit_response(c, (size_t)count, flags)
                                 : serve_h2_http1_response(b, count, flags);
    if (submitted)
        return -1;
    c->exchange.response = final;
    b->stop_upload |= fields[0].value[0] >= '3';
    if (final && c->h2_stream)
        c->exchange.head_used = 0;
    return 0;
}

static int frame_received(nghttp2_session *wire, const nghttp2_frame *frame, void *user)
{
    struct serve_h2_connection *p = user;
    if (frame->hd.type == NGHTTP2_SETTINGS && !(frame->hd.flags & NGHTTP2_FLAG_ACK)) {
        if (!p->settings)
            loop_timer_stop(&p->socket.timer);
        p->settings = 1;
        serve_h2_pool_waiters(p);
    } else if (frame->hd.type == NGHTTP2_GOAWAY) {
        p->draining = 1;
        p->last_id = frame->goaway.last_stream_id;
        if (!p->goaway_code)
            p->goaway_code = frame->goaway.error_code;
        for (unsigned i = 0; i < SERVE_H2_STREAMS; i++)
            if (p->requests[i])
                serve_http_wake(p->requests[i]->http);
    } else if (frame->hd.type == NGHTTP2_HEADERS || frame->hd.type == NGHTTP2_DATA) {
        struct serve_h2_backend *b =
            nghttp2_session_get_stream_user_data(wire, frame->hd.stream_id);
        if (!b)
            return 0;
        if (frame->hd.type == NGHTTP2_HEADERS) {
            if (!b->http->exchange.response)
                b->failed |= submit_response(b, frame->hd.flags) != 0;
            else if (!b->http->h2_stream)
                b->failed |= serve_h2_http1_trailers(b) != 0;
        }
        b->end |= !!(frame->hd.flags & NGHTTP2_FLAG_END_STREAM);
        serve_http_wake(b->http);
    }
    return 0;
}

static int frame_sent(nghttp2_session *wire, const nghttp2_frame *frame, void *user)
{
    struct serve_h2_connection *p = user;
    if (frame->hd.type != NGHTTP2_HEADERS || frame->hd.stream_id != p->opening_id)
        return 0;
    p->opening_id = 0;
    serve_h2_pool_waiters(p);
    /* A canceled request may still have had its HEADERS queued inside nghttp2. */
    if (!nghttp2_session_get_stream_user_data(wire, frame->hd.stream_id) &&
        nghttp2_submit_rst_stream(wire, 0, frame->hd.stream_id, NGHTTP2_CANCEL))
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    return 0;
}

static int frame_unsent(nghttp2_session *wire, const nghttp2_frame *frame, int error, void *user)
{
    (void)error;
    struct serve_h2_connection *p = user;
    if (frame->hd.type != NGHTTP2_HEADERS || frame->hd.stream_id != p->opening_id)
        return 0;
    p->opening_id = 0;
    serve_h2_pool_waiters(p);
    struct serve_h2_backend *b = nghttp2_session_get_stream_user_data(wire, frame->hd.stream_id);
    if (b) {
        b->failed = 1;
        serve_http_wake(b->http);
    }
    return 0;
}

static int data_received(nghttp2_session *wire, uint8_t flags, int32_t id, const uint8_t *data,
                         size_t len, void *user)
{
    (void)flags;
    (void)user;
    struct serve_h2_backend *b = nghttp2_session_get_stream_user_data(wire, id);
    if (!b || !len)
        return nghttp2_session_consume_connection(wire, len) ? NGHTTP2_ERR_CALLBACK_FAILURE : 0;
    if (!b->data)
        b->data = serve_h2_alloc(SERVE_H2_WINDOW, b->session->io.arena);
    if (!b->data || len > SERVE_H2_WINDOW - (size_t)b->received)
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    size_t tail = (b->offset + b->received) % SERVE_H2_WINDOW;
    size_t first = SERVE_H2_WINDOW - tail;
    if (first > len)
        first = len;
    memcpy(b->data + tail, data, first);
    memcpy(b->data, data + first, len - first);
    b->received += len;
    serve_http_wake(b->http);
    /* Each stream's window bounds its buffer. Return connection credit now so a
     * stalled stream cannot hold up unrelated responses. */
    return nghttp2_session_consume_connection(wire, len) ? NGHTTP2_ERR_CALLBACK_FAILURE : 0;
}

static int stream_closed(nghttp2_session *wire, int32_t id, uint32_t error, void *user)
{
    struct serve_h2_connection *p = user;
    struct serve_h2_backend *b = nghttp2_session_get_stream_user_data(wire, id);
    if (b) {
        b->closed = 1;
        b->close_code = error;
        p->active--;
        serve_http_wake(b->http);
        serve_h2_pool_waiters(p);
    }
    return 0;
}

int serve_h2_backend_wire(struct serve_h2_connection *p)
{
    static const struct serve_h2_callbacks callbacks = {
        .begin_headers = begin_headers,
        .header = header,
        .frame_received = frame_received,
        .frame_sent = frame_sent,
        .frame_unsent = frame_unsent,
        .data_received = data_received,
        .stream_closed = stream_closed,
    };
    return serve_h2_wire_init(&p->io, &callbacks, p, 0) || serve_h2_wire_settings(&p->io, 0) ? -1
                                                                                             : 0;
}

/* ReverseProxy suppresses the transport default when the caller has no User-Agent. */
static int request_encoding(struct serve_h2_backend *b, nghttp2_nv *fields, int count)
{
    int agent = 0, kept = 4;
    const char *method = (const char *)fields[0].value;
    int send_zero = !strcmp(method, "POST") || !strcmp(method, "PUT") || !strcmp(method, "PATCH");
    b->requested_gzip = strcmp(method, "HEAD") != 0;
    for (int i = 4; i < count; i++) {
        const char *name = (const char *)fields[i].name;
        if (!strcmp(name, "accept-encoding") || !strcmp(name, "range"))
            b->requested_gzip = 0;
        if (!strcmp(name, "user-agent") && (agent++ || !fields[i].valuelen))
            continue;
        if (!send_zero && !strcmp(name, "content-length") && !strcmp((char *)fields[i].value, "0"))
            continue;
        fields[kept++] = fields[i];
    }
    if (b->requested_gzip) {
        if (kept == SERVE_H2_FIELDS)
            return -1;
        fields[kept++] = serve_h2_field("accept-encoding", "gzip");
    }
    return kept;
}

static int submit_request(struct serve_h2_backend *b)
{
    struct serve_h2_connection *p = b->session;
    struct serve_http_conn *c = b->http;
    int count = c->backend.scheme == SERVE_BACKEND_H2C
        ? serve_h2_packed_fields(c->head, c->exchange.head_used)
        : serve_h2_http1_request(c);
    nghttp2_nv *fields = serve_h2_fields();
    if (count < 4)
        return -1;
    count = request_encoding(b, fields, count);
    if (count < 0)
        return -1;
    char length[21];
    if (c->backend.scheme != SERVE_BACKEND_H2C && c->exchange.h2_content_length) {
        if (count == SERVE_H2_FIELDS)
            return -1;
        fmt(length, sizeof length, "%llu", (unsigned long long)c->exchange.h2_content_length);
        fields[count++] = serve_h2_field("content-length", length);
    }
    const nghttp2_data_provider provider = {{.ptr = NULL}, read_request_data};
    int32_t id = nghttp2_submit_request(p->io.wire, NULL, fields, (size_t)count,
                                        b->bodyless ? NULL : &provider, b);
    if (id < 0)
        return -1;
    b->id = p->opening_id = id;
    p->active++;
    if (c->exchange.expect == SERVE_CONTINUE_WAIT)
        loop_timer_set(&c->stream.timer, SERVE_CONTINUE_MS);
    serve_h2_pool_wake(p);
    return 0;
}

static void close_request(struct serve_h2_backend *b)
{
    struct serve_h2_connection *p = b->session;
    if (b->id && !b->closed) {
        p->active--;
        nghttp2_session_set_stream_user_data(p->io.wire, b->id, NULL);
        if (!p->failed && b->id <= p->last_id &&
            nghttp2_submit_rst_stream(p->io.wire, 0, b->id,
                                      b->end ? NGHTTP2_NO_ERROR : NGHTTP2_CANCEL))
            nghttp2_session_terminate_session(p->io.wire, NGHTTP2_INTERNAL_ERROR);
    }
    serve_h2_release(b->data, p->io.arena);
    serve_h2_pool_wake(p);
    serve_h2_pool_detach(b);
}

void serve_h2_backend_close(struct serve_http_conn *c)
{
    struct serve_h2_backend *b = c->h2_backend;
    serve_h2_gzip_close(b->gzip);
    close_request(b);
    c->h2_backend = NULL;
}

int serve_h2_backend_can_retry(const struct serve_http_conn *c)
{
    const struct serve_h2_backend *b = c->h2_backend;
    const struct serve_h2_connection *p = b->session;
    if (!b->bodyless || c->exchange.response || b->head_started)
        return 0;
    if (p->draining && (!b->id || b->id > p->last_id))
        return p->goaway_code == NGHTTP2_NO_ERROR;
    return b->closed && b->close_code == NGHTTP2_REFUSED_STREAM;
}

static size_t readable(const struct serve_h2_backend *b)
{
    size_t tail = SERVE_H2_WINDOW - b->offset;
    return b->received < tail ? b->received : tail;
}

static int consume(struct serve_h2_backend *b, size_t n)
{
    struct serve_h2_connection *p = b->session;
    b->offset = (b->offset + n) % SERVE_H2_WINDOW;
    b->received -= n;
    if (!n || p->failed || b->closed)
        return 0;
    serve_h2_pool_wake(p);
    return nghttp2_session_consume_stream(p->io.wire, b->id, n);
}

static enum serve_step forward_data(struct serve_h2_backend *b)
{
    ssize_t n = serve_h2_write(b->http, b->data + b->offset, readable(b));
    if (n < 0)
        return errno == EAGAIN ? SERVE_STEP_WAIT : SERVE_STEP_FAILED;
    return consume(b, (size_t)n) ? SERVE_STEP_FAILED : SERVE_STEP_DONE;
}

static enum serve_step decode_data(struct serve_h2_backend *b, struct stream_buffer *out)
{
    if (out->used) {
        ssize_t n = serve_h2_write(b->http, out->data, out->used);
        if (n < 0)
            return errno == EAGAIN ? SERVE_STEP_WAIT : SERVE_STEP_FAILED;
        out->used = 0;
        return SERVE_STEP_DONE;
    }
    ssize_t n =
        serve_h2_gzip_read(b->gzip, b->data + b->offset, readable(b), out, sizeof out->data);
    if (n < 0 || (b->received && !n && !out->used) || consume(b, (size_t)n))
        return SERVE_STEP_FAILED;
    return SERVE_STEP_DONE;
}

static enum serve_step forward_http1(struct serve_h2_backend *b)
{
    enum serve_step flushed = serve_h2_http1_flush(b);
    if (flushed != SERVE_STEP_DONE)
        return flushed;
    if (b->received || (b->gzip && b->gzip->more)) {
        struct serve_http_conn *c = b->http;
        struct stream_buffer *out = serve_stream_buffer(&c->stream, SERVE_BACKEND);
        size_t cap = sizeof out->data - sizeof "FFFF\r\n\r\n";
        size_t available = readable(b);
        size_t n = available < cap ? available : cap;
        if (b->gzip) {
            ssize_t decoded = serve_h2_gzip_read(b->gzip, b->data + b->offset, available, out, cap);
            if (decoded < 0 || (available && !decoded && !out->used))
                return SERVE_STEP_FAILED;
            n = (size_t)decoded;
        } else {
            memcpy(out->data, b->data + b->offset, n);
            out->used = n;
        }
        if (c->exchange.chunked && out->used)
            out->used = http1_chunk_frame((char *)out->data, out->used, sizeof out->data);
        if (consume(b, n))
            return SERVE_STEP_FAILED;
        return SERVE_STEP_DONE;
    }
    if (!b->end)
        return SERVE_STEP_WAIT;
    if (b->gzip && !b->gzip->end)
        return SERVE_STEP_FAILED;
    return serve_h2_http1_finish(b);
}

static enum serve_step forward_response(struct serve_h2_backend *b)
{
    struct serve_http_conn *c = b->http;
    if (b->failed || (!b->end && (b->closed || b->id > b->session->last_id || b->session->failed)))
        return SERVE_STEP_FAILED;
    if (!c->h2_stream)
        return forward_http1(b);
    if (b->gzip) {
        struct stream_buffer *out = serve_stream_buffer(&c->stream, SERVE_CLIENT);
        if (b->received || b->gzip->more || out->used)
            return decode_data(b, out);
        if (b->end && !b->gzip->end)
            return SERVE_STEP_FAILED;
    } else if (b->received)
        return forward_data(b);
    if (b->end) {
        serve_h2_finish(c, c->exchange.head_used);
        serve_http_close(c);
    }
    return SERVE_STEP_WAIT;
}

static enum serve_step pending(struct serve_h2_backend *b)
{
    struct serve_h2_connection *p = b->session;
    if (p->failed || p->draining)
        return SERVE_STEP_FAILED;
    if (!p->settings || p->opening_id)
        return SERVE_STEP_WAIT;
    unsigned limit = serve_h2_pool_limit(p);
    if (!limit)
        return SERVE_STEP_WAIT;
    if (p->active >= limit) {
        struct serve_http_conn *c = b->http;
        serve_h2_backend_close(c);
        serve_proxy_dial(c, c->backend.name);
        return SERVE_STEP_WAIT;
    }
    return submit_request(b) ? SERVE_STEP_FAILED : SERVE_STEP_WAIT;
}

enum serve_step serve_h2_backend_run(struct serve_http_conn *c)
{
    struct serve_h2_backend *b = c->h2_backend;
    if (!b->id)
        return pending(b);
    if (!b->end && !b->stop_upload && !b->bodyless && !b->closed &&
        !nghttp2_session_resume_data(b->session->io.wire, b->id))
        serve_h2_pool_wake(b->session);
    return forward_response(b);
}
