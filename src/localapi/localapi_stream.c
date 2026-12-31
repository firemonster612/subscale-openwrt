/* LocalAPI streams: chunked framing, pieces pulled as the client drains the
 * output buffer, subscribers' chunks, and sending. */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/loop.h"
#include "localapi/localapi_conn.h"
#include "localapi/localapi_internal.h"
#include "proto/http1.h"
#include "proto/json_write.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

/* Frames the n bytes at at, with free bytes of room, as one chunk. HTTP/1.0 gets no
 * chunks: the body ends at close. Returns the framed length, 0 if it does not fit. */
static size_t frame(const struct localapi_req *c, char *at, size_t n, size_t free)
{
    return c->exchange.minor ? http1_chunk_frame(at, n, free) : n;
}

/* Queues the end of a chunked body, which HTTP/1.0 and HEAD do not have. */
static int end_chunks(struct localapi_req *c)
{
    return c->exchange.minor && !c->exchange.head_only ? localapi_queue(c, "0\r\n\r\n", 5) : 0;
}

static int localapi_queue_chunk(struct localapi_req *c, const char *s, size_t n)
{
    size_t free = localapi_room(c);
    if (n > free)
        return -1;
    char *at = c->out + c->out_len;
    memcpy(at, s, n);
    size_t framed = frame(c, at, n, free);
    c->out_len += framed;
    return framed ? 0 : -1;
}

/* Frames the pending body as the first chunk of a chunked response (none if
 * nothing is pending). A HEAD response has only its head: net/http sends
 * neither length nor chunks. HTTP/1.0 gets no chunks: the body ends at close. */
static void start_chunks(struct localapi_req *c)
{
    char h[LOCALAPI_HEAD_MAX + LOCALAPI_CHUNK_SIZE_MAX];
    size_t n = localapi_head(c, h, 200, c->stream_type, -1), body = c->pending;
    c->chunked = 1;
    c->pending = 0;
    if (c->exchange.head_only)
        c->out_len -= body;
    else if (body && c->exchange.minor)
        n += fmt(h + n, sizeof h - n, "%zx\r\n", body);
    localapi_insert(c, c->exchange.head_only ? 0 : body, h, n);
    if (!c->exchange.head_only && body && c->exchange.minor)
        localapi_queue(c, "\r\n", 2);
}

/* Ends a pulled stream: a body that stayed unchunked gets its Content-Length. */
static void end_stream(struct localapi_req *c)
{
    localapi_conn_enter(c, LOCALAPI_MODE_READING);
    if (!c->chunked)
        localapi_frame_body(c, 200, c->stream_type, c->pending);
    else
        end_chunks(c);
}

/* A piece that cannot fit even an empty buffer ends the response. */
static void stream_too_large(struct localapi_req *c)
{
    localapi_conn_enter(c, LOCALAPI_MODE_READING);
    if (c->chunked)
        localapi_conn_close(c);
    else
        localapi_error_body(c, 500, "response too large");
}

/* Pulls pieces until there is something to send, then one piece per call
 * (flush calls again once the buffer drains). Only one piece must fit. Once
 * a HEAD response's head is out, pieces are pulled and dropped, as net/http
 * drops a handler's writes, until the stream ends or waits. */
static void pull(struct localapi_req *c)
{
    if (c->raw_stream) {
        ssize_t n;
        do {
            n = read(c->file_fd, c->out, 4096);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            localapi_conn_close(c);
            return;
        }
        c->out_len = (size_t)n;
        if (!n) {
            close(c->file_fd);
            c->raw_stream = 0;
            localapi_conn_enter(c, LOCALAPI_MODE_READING);
        }
        return;
    }
    do {
        size_t free = localapi_room(c),
               reserve = c->chunked ? LOCALAPI_CHUNK_SIZE_MAX + 2 : LOCALAPI_FRAME_MAX;
        char *piece = c->out + c->out_len;
        size_t n = free < reserve ? LOCALAPI_STREAM_FULL : c->next(c, piece, free - reserve);
        if (n == LOCALAPI_STREAM_WAIT) { /* send the head and what is written */
            if (!c->chunked)
                start_chunks(c);
            localapi_conn_enter(
                c, LOCALAPI_MODE_SUBSCRIBED); /* a HEAD subscriber stays open but is sent nothing */
            return;
        }
        if (n == LOCALAPI_STREAM_FULL) { /* send what is pending, then retry */
            if (!c->chunked && c->pending)
                start_chunks(c);
            else if (!c->out_len)
                stream_too_large(c);
            return;
        }
        if (n == LOCALAPI_STREAM_END) {
            end_stream(c);
            return;
        }
        if (c->chunked && c->exchange.head_only)
            continue;
        if (c->chunked) {
            c->out_len += frame(c, piece, n, free);
            return;
        }
        c->out_len += n;
        c->pending += n;
        if (c->pending > LOCALAPI_CHUNKING_SIZE)
            start_chunks(c);
    } while (c->mode == LOCALAPI_MODE_STREAMING && (!c->chunked || c->exchange.head_only));
}
void localapi_send_file(struct localapi_req *r, int fd, int64_t size)
{
    char h[LOCALAPI_HEAD_MAX];
    r->raw_stream = !r->exchange.head_only;
    localapi_queue(r, h, localapi_head(r, h, 200, "application/octet-stream", (long)size));
    if (r->exchange.head_only) {
        close(fd);
        return;
    }
    r->file_fd = fd;
    localapi_conn_enter(r, LOCALAPI_MODE_STREAMING);
}

void localapi_flush(struct localapi_req *c)
{
    for (;;) {
        while (c->out_off < c->out_len) {
            ssize_t n = send(c->lf.fd, c->out + c->out_off, c->out_len - c->out_off, MSG_NOSIGNAL);
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0 && errno == EAGAIN) {
                if (!(c->lf.events & EPOLLOUT))
                    loop_mod(&c->lf, EPOLLIN | EPOLLOUT);
                return;
            }
            if (n <= 0) {
                localapi_conn_close(c);
                return;
            }
            c->out_off += (size_t)n;
        }
        c->out_off = c->out_len = 0;
        if (c->mode != LOCALAPI_MODE_STREAMING)
            break;
        pull(c);
        if (c->mode == LOCALAPI_MODE_FREE)
            return;
    }
    localapi_release_output(c);
    c->last_active = loop_now();
    if (c->close_after && c->mode != LOCALAPI_MODE_SUBSCRIBED) {
        localapi_conn_close(c);
        return;
    }
    if (c->lf.events & EPOLLOUT)
        loop_mod(&c->lf, EPOLLIN);
}

static void begin(struct localapi_req *r, localapi_piece_fn *next, const char *type,
                  enum localapi_subscription subscription)
{
    if (!localapi_replying(r))
        return;
    r->subscription = (uint8_t)subscription;
    int deferred = r->mode == LOCALAPI_MODE_DEFERRED;
    localapi_conn_enter(r, LOCALAPI_MODE_STREAMING);
    r->stream_type = type;
    r->next = next;
    r->chunked = 0;
    r->pending = 0;
    pull(r);
    if (deferred && r->mode != LOCALAPI_MODE_FREE)
        localapi_flush(r);
}

void localapi_stream_begin(struct localapi_req *r, localapi_piece_fn *next, const char *type)
{
    begin(r, next, type, LOCALAPI_NO_SUBSCRIPTION);
}

void localapi_stream(struct localapi_req *r, localapi_piece_fn *next)
{
    begin(r, next, "application/json", LOCALAPI_NO_SUBSCRIPTION);
}

void localapi_stream_cleanup(struct localapi_req *r, void (*cleanup)(void *))
{
    r->cancel = cleanup;
}

void localapi_subscribe(struct localapi_req *r, localapi_piece_fn *next, const char *type,
                        enum localapi_subscription subscription)
{
    begin(r, next, type, subscription);
}

#ifndef UTS_OMIT_LOGTAIL
void localapi_logtap_buffer(struct localapi_req *r, char *out, size_t cap)
{
    size_t len = r->out_len - r->out_off;
    memcpy(out, r->out + r->out_off, len);
    r->out = out;
    r->out_cap = cap;
    r->out_off = 0;
    r->out_len = len;
}
#endif

void localapi_stream_write(struct localapi_req *r, const char *s, size_t n)
{
    if (r->mode != LOCALAPI_MODE_SUBSCRIBED)
        return;
    if (!r->exchange.head_only && localapi_queue_chunk(r, s, n))
        localapi_conn_close(r);
    else
        localapi_flush(r);
}

int localapi_stream_offer(struct localapi_req *r, const char *s, size_t n)
{
    size_t last = 5; /* the body's end */
    if (r->mode != LOCALAPI_MODE_SUBSCRIBED ||
        LOCALAPI_CHUNK_SIZE_MAX + n + 2 + last > localapi_room(r))
        return -1;
    localapi_stream_write(r, s, n);
    return 0;
}

#ifndef UTS_OMIT_CAPTURE
int localapi_stream_offer_parts(struct localapi_req *r, const void *a, size_t a_len, const void *b,
                                size_t b_len)
{
    size_t last = 5; /* the body's end */
    size_t free = localapi_room(r), n = a_len + b_len;
    if (r->mode != LOCALAPI_MODE_SUBSCRIBED || LOCALAPI_CHUNK_SIZE_MAX + n + 2 + last > free)
        return -1;
    if (r->exchange.head_only)
        return 0;
    char *at = r->out + r->out_len;
    memcpy(at, a, a_len);
    if (b_len)
        memcpy(at + a_len, b, b_len);
    r->out_len += frame(r, at, n, free);
    localapi_flush(r);
    return 0;
}

#endif

void localapi_stream_restart(struct localapi_req *r)
{
    if (r->mode != LOCALAPI_MODE_SUBSCRIBED)
        return;
    localapi_conn_enter(r, LOCALAPI_MODE_STREAMING);
    localapi_flush(r);
}

void localapi_watch_cancel(void *ctx)
{
    struct localapi_req *r = ctx;
    if (r->chunked && end_chunks(r)) {
        localapi_conn_close(r);
        return;
    }
    if (r->cancel) {
        void (*cancel)(void *) = r->cancel;
        r->cancel = NULL;
        cancel(r);
    }
    localapi_conn_enter(r, LOCALAPI_MODE_READING);
    r->close_after = 1;
    localapi_flush(r);
}

void localapi_stream_end(struct localapi_req *r)
{
    if (r->mode != LOCALAPI_MODE_SUBSCRIBED)
        return;
    r->cancel = NULL;
    end_stream(r);
    localapi_flush(r);
}

struct encoded_reply {
    const char *body;
    size_t len, sent;
    uint8_t owned, newline;
};
LOCALAPI_STATE(encoded_reply_of, struct encoded_reply);

static void release_encoded(void *ctx)
{
    struct localapi_req *r = ctx;
    struct encoded_reply *s = encoded_reply_of(r);
    munmap((void *)s->body, s->len);
    r->cancel = NULL;
}

static size_t encoded_piece(struct localapi_req *r, char *out, size_t cap)
{
    struct encoded_reply *s = encoded_reply_of(r);
    size_t left = s->len + s->newline - s->sent;
    if (!left)
        return LOCALAPI_STREAM_END;
    if (left > cap && (!cap || (!s->sent && left <= r->out_cap - LOCALAPI_FRAME_MAX)))
        return LOCALAPI_STREAM_FULL;
    size_t n = left < cap ? left : cap;
    size_t copy = n - (n == left && s->newline);
    memcpy(out, s->body + s->sent, copy);
    s->sent += n;
    if (copy != n)
        out[copy] = '\n';
    if (n == left && s->owned)
        release_encoded(r);
    return n;
}

static void send_encoded(struct localapi_req *r, struct encoded_reply reply)
{
    *encoded_reply_of(r) = reply;
    r->cancel = reply.owned ? release_encoded : NULL;
    localapi_stream(r, encoded_piece);
}

static char *allocate_document(struct localapi_req *r, size_t len)
{
    void *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED)
        return p;
    localapi_reply_error(r, 500, "response too large");
    return NULL;
}

static void reply_encoded(struct localapi_req *r, const char *body, size_t len, uint8_t newline)
{
    if (len + newline + LOCALAPI_FRAME_MAX <= localapi_room(r)) {
        send_encoded(r, (struct encoded_reply){.body = body, .len = len, .newline = newline});
        return;
    }
    char *copy = allocate_document(r, len + newline);
    if (!copy)
        return;
    memcpy(copy, body, len);
    if (newline)
        copy[len] = '\n';
    send_encoded(r, (struct encoded_reply){.body = copy, .len = len + newline, .owned = 1});
}

void localapi_reply_encoded(struct localapi_req *r, const struct json_w *w)
{
    if (!localapi_replying(r))
        return;
    if (w->overflow)
        localapi_reply_error(r, 500, "response too large");
    else
        reply_encoded(r, w->buf, w->len, 1);
}

static int render_document(struct json_window *window, const struct localapi_document *doc,
                           const void *ctx)
{
    struct json_w w;
    json_w_window(&w, window);
    doc->write(&w, ctx);
    json_window_end(window, doc->ending);
    return !w.overflow && window->total <= doc->max;
}

void localapi_reply_document(struct localapi_req *r, const struct localapi_document *doc,
                             const void *ctx)
{
    if (!localapi_replying(r))
        return;
    struct json_w scratch;
    localapi_json_init(&scratch);
    struct json_window w = {.buf = scratch.buf, .cap = scratch.cap, .indent = doc->indent};
    if (!render_document(&w, doc, ctx)) {
        localapi_reply_error(r, 500, "response too large");
        return;
    }
    if (w.total <= w.cap) {
        reply_encoded(r, w.buf, w.total, 0);
        return;
    }
    size_t len = w.total;
    char *body = allocate_document(r, len);
    if (!body)
        return;
    w = (struct json_window){.buf = body, .cap = len, .indent = doc->indent};
    if (!render_document(&w, doc, ctx) || w.total != len) {
        munmap(body, len);
        localapi_reply_error(r, 500, "response changed during encoding");
        return;
    }
    send_encoded(r, (struct encoded_reply){.body = body, .len = len, .owned = 1});
}
