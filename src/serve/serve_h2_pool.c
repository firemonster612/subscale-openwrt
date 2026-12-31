/* Share sockets, dials and nghttp2 state across requests to the same target. */
#include "base/loop.h"
#include "base/resolve.h"
#include "base/stream.h"
#include "conn/conn.h"
#include "serve/serve_h2.h"
#include "serve/serve_h2_alloc.h"
#include "serve/serve_h2_backend.h"
#include "serve/serve_h2_internal.h"
#include "serve/serve_http_internal.h"
#include "serve/serve_internal.h"
#include "serve/serve_tls.h"
#include <nghttp2/nghttp2.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

enum {
    SERVE_H2_IDLE_BACKENDS = 4
};
static struct serve_h2_connection *serve_h2_pool[SERVE_CONNS];

static void close_session(struct serve_h2_connection *p)
{
    for (unsigned i = 0; i < SERVE_CONNS; i++)
        if (serve_h2_pool[i] == p) {
            serve_h2_pool[i] = NULL;
            break;
        }
    serve_stream_close(&p->socket);
    nghttp2_session_del(p->io.wire);
    serve_h2_arena_close(p->io.arena);
}

void serve_h2_backend_close_all(void)
{
    for (unsigned i = 0; i < SERVE_CONNS; i++)
        if (serve_h2_pool[i])
            close_session(serve_h2_pool[i]);
}

void serve_h2_pool_wake(struct serve_h2_connection *p)
{
    if (p->io.wire && !p->failed)
        conn_wake(serve_stream_side(&p->socket, SERVE_BACKEND));
}

void serve_h2_pool_waiters(struct serve_h2_connection *p)
{
    for (unsigned i = 0; i < SERVE_H2_STREAMS; i++) {
        struct serve_h2_backend *b = p->requests[i];
        if (b && !b->id)
            serve_http_wake(b->http);
    }
}

static void socket_failed(struct serve_h2_connection *p)
{
    if (!p->count) {
        close_session(p);
        return;
    }
    p->failed = 1;
    serve_stream_close(&p->socket);
    for (unsigned i = 0; i < SERVE_H2_STREAMS; i++)
        if (p->requests[i])
            serve_http_wake(p->requests[i]->http);
}

static void expired(struct loop_timer *timer)
{
    socket_failed(container_of(timer, struct serve_h2_connection, socket.timer));
}

static enum serve_step receive(struct serve_h2_connection *p)
{
    enum serve_read ready = serve_stream_read(&p->socket, SERVE_BACKEND);
    if (ready == SERVE_READ_END)
        return SERVE_STEP_FAILED;
    if (ready == SERVE_READ_BLOCKED)
        return SERVE_STEP_WAIT;
    struct stream_buffer *input = serve_stream_buffer(&p->socket, SERVE_BACKEND);
    size_t len = input->used - input->sent;
    ssize_t used = serve_h2_receive(&p->io, input->data + input->sent, len);
    if (used < 0 || (size_t)used != len || p->io.frames.oversized)
        return SERVE_STEP_FAILED;
    input->sent = input->used;
    return SERVE_STEP_DONE;
}

static void socket_ready(struct conn *conn, unsigned events)
{
    struct serve_h2_connection *p =
        container_of(conn, struct serve_h2_connection, socket.relay.side[SERVE_BACKEND]);
    if (events == CONN_HUP) {
        socket_failed(p);
        return;
    }
    for (unsigned batch = 0; batch < SERVE_BATCH; batch++) {
        enum serve_step in = receive(p);
        if (in == SERVE_STEP_FAILED) {
            socket_failed(p);
            return;
        }
        enum serve_step out = serve_h2_send(&p->io, &p->socket, SERVE_BACKEND);
        if (out == SERVE_STEP_FAILED ||
            (!p->io.output_len && !nghttp2_session_want_read(p->io.wire) &&
             !nghttp2_session_want_write(p->io.wire))) {
            socket_failed(p);
            return;
        }
        if (in == SERVE_STEP_WAIT && out == SERVE_STEP_WAIT)
            return;
    }
    serve_h2_pool_wake(p);
}

static void connected(struct conn *conn, unsigned events)
{
    struct serve_h2_connection *p =
        container_of(conn, struct serve_h2_connection, socket.relay.side[SERVE_BACKEND]);
    if (events == CONN_HUP) {
        conn_close(conn);
        if (serve_stream_dial(&p->socket))
            socket_failed(p);
        return;
    }
    loop_timer_stop(&p->socket.timer);
    if (serve_h2_backend_wire(p)) {
        socket_failed(p);
        return;
    }
    conn->ready = socket_ready;
    socket_ready(conn, events);
}

static void resolved(void *ctx, int error, const struct resolve_result *result)
{
    struct serve_stream *socket = ctx;
    struct serve_h2_connection *p = container_of(socket, struct serve_h2_connection, socket);
    if (serve_stream_resolved(socket, error, result))
        socket_failed(p);
}

unsigned serve_h2_pool_limit(struct serve_h2_connection *p)
{
    if (!p->settings)
        return SERVE_H2_STREAMS;
    uint32_t limit =
        nghttp2_session_get_remote_settings(p->io.wire, NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS);
    return limit < SERVE_H2_STREAMS ? limit : SERVE_H2_STREAMS;
}

static int same_target(const struct serve_h2_connection *p, const struct serve_http_conn *c)
{
    return p->scheme == c->backend.scheme && p->socket.backend_port == c->stream.backend_port &&
        p->socket.prefer_ipv6 == c->stream.prefer_ipv6 && !strcmp(p->host, c->backend.name);
}

static struct serve_h2_connection *new_session(struct serve_http_conn *c)
{
    unsigned slot = 0;
    while (slot < SERVE_CONNS && serve_h2_pool[slot])
        slot++;
    if (slot == SERVE_CONNS)
        return NULL;
    struct serve_h2_arena *arena = serve_h2_arena_open();
    if (!arena)
        return NULL;
    struct serve_h2_connection *p = serve_h2_alloc(sizeof *p, arena);
    if (!p) {
        serve_h2_arena_close(arena);
        return NULL;
    }
    if (serve_stream_open(&p->socket, 0, "", NULL)) {
        serve_h2_arena_close(arena);
        return NULL;
    }
    /* The first allocation in a fresh arena is zero-filled by mmap. */
    p->io.arena = arena;
    p->last_id = INT32_MAX;
    p->scheme = c->backend.scheme;
    p->socket.backend_port = c->stream.backend_port;
    p->socket.prefer_ipv6 = c->stream.prefer_ipv6;
    memcpy(p->host, c->backend.name, strlen(c->backend.name) + 1);
    p->socket.timer.cb = expired;
    serve_h2_pool[slot] = p;
    return p;
}

static struct serve_h2_connection *find_session(const struct serve_http_conn *c)
{
    for (unsigned i = 0; i < SERVE_CONNS; i++) {
        struct serve_h2_connection *p = serve_h2_pool[i];
        if (!p || p->failed || p->draining || !same_target(p, c))
            continue;
        unsigned limit = serve_h2_pool_limit(p);
        if (p->count < (limit ? limit : SERVE_H2_STREAMS))
            return p;
    }
    return NULL;
}

static void attach(struct serve_h2_connection *p, struct serve_h2_backend *b)
{
    unsigned slot = 0;
    while (p->requests[slot])
        slot++;
    p->requests[slot] = b;
    p->count++;
    b->session = p;
}

int serve_h2_backend_open(struct serve_http_conn *c)
{
    struct serve_h2_connection *p = find_session(c);
    int h2c = c->backend.scheme == SERVE_BACKEND_H2C;
    int negotiated = !h2c && serve_tls_h2(&c->stream, SERVE_BACKEND);
    int fresh = !p;
    if (fresh) {
        if (!h2c && !negotiated)
            return 1;
        p = new_session(c);
        if (!p)
            return -1;
        if (negotiated && serve_h2_backend_wire(p)) {
            close_session(p);
            return -1;
        }
    }
    struct serve_h2_backend *b = serve_h2_alloc(sizeof *b, p->io.arena);
    if (!b) {
        if (fresh)
            close_session(p);
        return -1;
    }
    *b = (struct serve_h2_backend){.http = c, .bodyless = c->exchange.done[SERVE_CLIENT]};
    c->h2_backend = b;
    if (c->h2_stream)
        c->h2_stream->request_chunked = 0;
    if (!p->count)
        loop_timer_stop(&p->socket.timer);
    attach(p, b);
    if (fresh && h2c) {
        serve_stream_side(&p->socket, SERVE_BACKEND)->ready = connected;
        loop_timer_set(&p->socket.timer, SERVE_DIAL_MS);
        if (resolve_start(p->host, resolved, &p->socket))
            socket_failed(p);
    } else if (fresh) {
        serve_stream_side(&p->socket, SERVE_BACKEND)->ready = socket_ready;
        loop_timer_set(&p->socket.timer, SERVE_DIAL_MS);
        serve_tls_move_backend(&p->socket, &c->stream);
    } else if (negotiated)
        serve_close(&c->stream, SERVE_BACKEND);
    return 0;
}

static void keep_idle(struct serve_h2_connection *p)
{
    if (p->draining || p->failed || !p->settings) {
        close_session(p);
        return;
    }
    unsigned idle = 0;
    struct serve_h2_connection *oldest = NULL;
    for (unsigned i = 0; i < SERVE_CONNS; i++) {
        struct serve_h2_connection *other = serve_h2_pool[i];
        if (!other || other == p || other->count)
            continue;
        idle++;
        if (!oldest || other->socket.timer.when < oldest->socket.timer.when)
            oldest = other;
    }
    if (idle >= SERVE_H2_IDLE_BACKENDS)
        close_session(oldest);
    loop_timer_set(&p->socket.timer, SERVE_IDLE_MS);
    serve_h2_pool_wake(p);
}

void serve_h2_pool_detach(struct serve_h2_backend *b)
{
    struct serve_h2_connection *p = b->session;
    for (unsigned i = 0; i < SERVE_H2_STREAMS; i++)
        if (p->requests[i] == b) {
            p->requests[i] = NULL;
            break;
        }
    serve_h2_release(b, p->io.arena);
    if (!--p->count)
        keep_idle(p);
    else
        serve_h2_pool_waiters(p);
}
