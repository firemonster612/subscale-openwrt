/* Drive a TLS HTTP/2 session and multiplex its requests through the Serve exchange pool. */
#include "serve/serve_h2.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/stream.h"
#include "conn/conn.h"
#include "serve/serve_h2_alloc.h"
#include "serve/serve_h2_internal.h"
#include "serve/serve_http_internal.h"
#include "serve/serve_internal.h"
#include "serve/serve_tls.h"
#include <nghttp2/nghttp2.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

static unsigned serve_h2_sessions;

static struct serve_h2_stream *stream(nghttp2_session *wire, const nghttp2_frame *frame)
{
    return nghttp2_session_get_stream_user_data(wire, frame->hd.stream_id);
}

int serve_h2_reset(struct serve_h2_stream *s, uint32_t error)
{
    if (nghttp2_submit_rst_stream(s->session->io.wire, 0, s->id, error))
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    s->closed = 1;
    return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
}

static int begin_headers(nghttp2_session *wire, const nghttp2_frame *frame, void *user)
{
    struct serve_h2 *h = user;
    if (frame->headers.cat != NGHTTP2_HCAT_REQUEST) {
        struct serve_h2_stream *s = stream(wire, frame);
        if (s)
            s->header_cost = 0;
        return 0;
    }
    h->last_id = frame->hd.stream_id;
    unsigned i = 0;
    while (i < SERVE_H2_STREAMS && h->streams[i])
        i++;
    struct serve_h2_stream *s =
        i < SERVE_H2_STREAMS ? serve_h2_alloc(sizeof *s, h->io.arena) : NULL;
    struct serve_http_conn *front = h->front;
    front->stream.pending = 0; /* a request is starting, so admission must not evict front */
    struct serve_http_conn *c = s
        ? serve_http_open(front->stream.port, front->stream.service, &front->peer,
                          front->funnel ? SERVE_ACCEPT_FUNNEL : 0)
        : NULL;
    if (!c) {
        front->stream.pending = !h->active;
        serve_h2_release(s, h->io.arena);
        if (nghttp2_submit_rst_stream(wire, 0, frame->hd.stream_id, NGHTTP2_REFUSED_STREAM))
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    }
    *s = (struct serve_h2_stream){0};
    s->session = h;
    s->id = frame->hd.stream_id;
    s->slot = (uint8_t)i;
    s->http = c;
    c->h2_stream = s;
    serve_http_enter(c, SERVE_HTTP_HEAD);
    h->streams[i] = s;
    if (!h->active++)
        loop_timer_stop(&front->stream.timer);
    loop_timer_set(&c->stream.timer, SERVE_HEAD_MS);
    return nghttp2_session_set_stream_user_data(wire, s->id, s) ? NGHTTP2_ERR_CALLBACK_FAILURE : 0;
}

static int header(nghttp2_session *wire, const nghttp2_frame *frame, nghttp2_rcbuf *name,
                  nghttp2_rcbuf *value, uint8_t flags, void *user)
{
    (void)flags;
    (void)user;
    struct serve_h2_stream *s = stream(wire, frame);
    if (!s || !s->http || s->closed)
        return 0;
    return serve_h2_request_field(s, frame, (const char *)nghttp2_rcbuf_get_buf(name).base,
                                  (const char *)nghttp2_rcbuf_get_buf(value).base);
}

static int frame_received(nghttp2_session *wire, const nghttp2_frame *frame, void *user)
{
    (void)user;
    if (frame->hd.type != NGHTTP2_HEADERS && frame->hd.type != NGHTTP2_DATA)
        return 0;
    struct serve_h2_stream *s = stream(wire, frame);
    if (!s || !s->http || s->closed)
        return 0;
    s->request_end |= !!(frame->hd.flags & NGHTTP2_FLAG_END_STREAM);
    if (frame->hd.type == NGHTTP2_HEADERS && frame->headers.cat == NGHTTP2_HCAT_REQUEST) {
        s->head_ready = 1;
        s->bodiless = s->request_end;
    }
    return 0;
}

static int data_received(nghttp2_session *wire, uint8_t flags, int32_t id, const uint8_t *data,
                         size_t len, void *user)
{
    (void)flags;
    (void)user;
    struct serve_h2_stream *s = nghttp2_session_get_stream_user_data(wire, id);
    if (!s || !s->http || s->closed)
        return nghttp2_session_consume(wire, id, len) ? NGHTTP2_ERR_CALLBACK_FAILURE : 0;
    return serve_h2_store(s, data, len) ? NGHTTP2_ERR_CALLBACK_FAILURE : 0;
}

static int frame_sent(nghttp2_session *wire, const nghttp2_frame *frame, void *user)
{
    (void)user;
    if ((frame->hd.type != NGHTTP2_HEADERS && frame->hd.type != NGHTTP2_DATA) ||
        !(frame->hd.flags & NGHTTP2_FLAG_END_STREAM))
        return 0;
    struct serve_h2_stream *s = stream(wire, frame);
    if (s && !s->request_end && nghttp2_submit_rst_stream(wire, 0, s->id, NGHTTP2_NO_ERROR))
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    return 0;
}

static int stream_closed(nghttp2_session *wire, int32_t id, uint32_t error, void *user)
{
    (void)error;
    struct serve_h2 *h = user;
    struct serve_h2_stream *s = nghttp2_session_get_stream_user_data(wire, id);
    if (!s)
        return 0;
    s->closed = 1;
    if (s->http)
        serve_http_close(s->http);
    for (unsigned i = 0; i < SERVE_H2_STREAMS; i++)
        if (h->streams[i] == s)
            h->streams[i] = NULL;
    if (!--h->active) {
        loop_timer_set(&h->front->stream.timer, SERVE_IDLE_MS);
        h->front->stream.pending = 1;
    }
    size_t unread = s->received + s->delivered + serve_h2_discard(s);
    int result = nghttp2_session_consume_connection(wire, unread);
    serve_h2_release(s->trailers, h->io.arena);
    serve_h2_release(s->input, h->io.arena);
    serve_h2_release(s, h->io.arena);
    return result ? NGHTTP2_ERR_CALLBACK_FAILURE : 0;
}

/* Send a connection error's GOAWAY; the session ends once it is out. */
static int close_with(struct serve_h2 *h, uint32_t error, const char *reason, size_t len)
{
    h->closing = 1;
    return nghttp2_submit_goaway(h->io.wire, 0, h->last_id, error, (const uint8_t *)reason, len);
}
static int start_wire(struct serve_h2 *h, unsigned prohibited)
{
    static const struct serve_h2_callbacks callbacks = {
        .begin_headers = begin_headers,
        .header = header,
        .frame_received = frame_received,
        .frame_sent = frame_sent,
        .data_received = data_received,
        .stream_closed = stream_closed,
    };
    if (serve_h2_wire_init(&h->io, &callbacks, h, 1))
        return -1;
    if (prohibited) {
        /* Go refuses the connection before its SETTINGS, naming the suite. */
        char reason[64];
        size_t n = fmt(reason, sizeof reason, "Prohibited TLS 1.2 Cipher Suite: %x", prohibited);
        return close_with(h, NGHTTP2_INADEQUATE_SECURITY, reason, n);
    }
    return serve_h2_wire_settings(&h->io, SERVE_H2_STREAMS);
}

int serve_h2_open(struct serve_http_conn *front)
{
    if (serve_h2_sessions == SERVE_H2_SESSIONS)
        return -1;
    struct serve_h2_arena *arena = serve_h2_arena_open();
    if (!arena)
        return -1;
    struct serve_h2 *h = serve_h2_alloc(sizeof *h, arena);
    if (!h) {
        serve_h2_arena_close(arena);
        return -1;
    }
    *h = (struct serve_h2){.front = front, .io = {.arena = arena, .frames.skip = SERVE_H2_PREFACE}};
    serve_h2_sessions++;
    if (start_wire(h, serve_tls_h2_prohibited(&front->stream))) {
        serve_h2_close(h);
        return -1;
    }
    front->h2 = h;
    return 0;
}

void serve_h2_close(struct serve_h2 *h)
{
    h->front->h2 = NULL;
    for (unsigned i = 0; i < SERVE_H2_STREAMS; i++) {
        struct serve_h2_stream *s = h->streams[i];
        if (s && s->http) {
            s->closed = 1;
            serve_http_close(s->http);
        }
    }
    nghttp2_session_del(h->io.wire);
    serve_h2_early_free(h);
    serve_h2_arena_close(h->io.arena);
    serve_h2_sessions--;
}

struct serve_http_conn *serve_h2_front(struct serve_http_conn *c)
{
    return c->h2_stream ? c->h2_stream->session->front : c;
}

void serve_h2_detach(struct serve_http_conn *c)
{
    struct serve_h2_stream *s = c->h2_stream;
    struct serve_h2 *h = s->session;
    if (!s->closed && !s->response_end &&
        serve_h2_reset(s, NGHTTP2_INTERNAL_ERROR) == NGHTTP2_ERR_CALLBACK_FAILURE)
        h->failed = 1;
    s->http = NULL;
    s->lent_len = s->lent_sent = 0;
    c->h2_stream = NULL;
    serve_http_wake(h->front);
}

static void drive_streams(struct serve_h2 *h)
{
    for (unsigned i = 0; i < SERVE_H2_STREAMS; i++) {
        struct serve_h2_stream *s = h->streams[i];
        if (s && s->http && !s->closed)
            serve_http_drive(s->http, CONN_WAKE);
    }
}

static int reading(const struct serve_h2 *h)
{
    return !h->closing && nghttp2_session_want_read(h->io.wire);
}
/* Dispatch the requests whose heads the last receive batch completed, after the whole batch:
 * a reset that came with a head cancels it before any backend work starts. Each pending
 * request holds one of SERVE_H2_STREAMS streams, which bounds them as Go bounds handlers. */
static void dispatch(struct serve_h2 *h)
{
    for (unsigned i = 0; i < SERVE_H2_STREAMS; i++) {
        struct serve_h2_stream *s = h->streams[i];
        if (!s || !s->head_ready)
            continue;
        s->head_ready = 0;
        if (s->http && !s->closed && serve_h2_request_head(s) == NGHTTP2_ERR_CALLBACK_FAILURE)
            h->failed = 1;
    }
}
/* nghttp2 checks no CONTINUATION frame's length, so every header is checked before it
 * sees it. While it decodes, no block it asks for may exceed one header string's bound. */
static enum serve_step receive(struct serve_h2 *h)
{
    if (!reading(h))
        return SERVE_STEP_WAIT;
    enum serve_read read = serve_stream_read(&h->front->stream, SERVE_CLIENT);
    if (read != SERVE_READ_READY)
        return read == SERVE_READ_END ? SERVE_STEP_FAILED : SERVE_STEP_WAIT;
    struct stream_buffer *b = serve_stream_buffer(&h->front->stream, SERVE_CLIENT);
    const uint8_t *data = b->data + b->sent;
    ssize_t used = serve_h2_receive(&h->io, data, b->used - b->sent);
    if (used < 0 || (h->io.frames.oversized && close_with(h, NGHTTP2_FRAME_SIZE_ERROR, "", 0)))
        return SERVE_STEP_FAILED;
    b->sent = b->used;
    dispatch(h);
    return SERVE_STEP_DONE;
}

enum serve_step serve_h2_run(struct serve_h2 *h)
{
    drive_streams(h);
    if (h->failed)
        return SERVE_STEP_FAILED;
    enum serve_step input = receive(h);
    if (input == SERVE_STEP_FAILED)
        return SERVE_STEP_FAILED;
    enum serve_step output = serve_h2_send(&h->io, &h->front->stream, SERVE_CLIENT);
    if (output == SERVE_STEP_FAILED ||
        (!h->io.output_len && !reading(h) && !nghttp2_session_want_write(h->io.wire)))
        return SERVE_STEP_FAILED;
    return input == SERVE_STEP_DONE || output == SERVE_STEP_DONE ? SERVE_STEP_DONE
                                                                 : SERVE_STEP_WAIT;
}
