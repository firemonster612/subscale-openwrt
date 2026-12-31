/* Drive bounded HTTP requests and streamed proxy exchanges on conn listeners. */
#include "base/lifecycle.h"
#include "base/lit.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "base/stream.h"
#include "conn/conn.h"
#include "netmap/netmap.h"
#include "proto/http1.h"
#include "serve/serve.h"
#include "serve/serve_h2.h"
#include "serve/serve_http_internal.h"
#include "serve/serve_internal.h"
#include "serve/serve_tls.h"
#include "serveconfig/serve_config.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>

static struct serve_http_conn serve_http_conns[SERVE_CONNS];
static unsigned serve_http_conns_end;

/* Each phase's legal next phases. A request's head is answered locally or proxied; a
 * failure before the backend's response head is answered locally. */
static const uint16_t serve_http_successors[] = {
    [SERVE_HTTP_TLS] = TO(SERVE_HTTP_HEAD) | TO(SERVE_HTTP_H2),
    [SERVE_HTTP_H2] = 0,
    [SERVE_HTTP_HEAD] = TO(SERVE_HTTP_LOCAL) | TO(SERVE_HTTP_DIAL),
    [SERVE_HTTP_DIAL] = TO(SERVE_HTTP_REQUEST) | TO(SERVE_HTTP_H2_BACKEND) | TO(SERVE_HTTP_LOCAL),
    [SERVE_HTTP_H2_BACKEND] =
        TO(SERVE_HTTP_HEAD) | TO(SERVE_HTTP_LOCAL) | TO(SERVE_HTTP_DIAL) | TO(SERVE_HTTP_H2_RETRY),
    [SERVE_HTTP_H2_RETRY] = TO(SERVE_HTTP_DIAL),
    [SERVE_HTTP_REQUEST] = TO(SERVE_HTTP_RELAY),
    /* The response head arrived, the exchange ended, or the backend failed. */
    [SERVE_HTTP_RELAY] = TO(SERVE_HTTP_RESPONSE) | TO(SERVE_HTTP_HEAD) | TO(SERVE_HTTP_LOCAL),
    /* An informational head relays on; a 101 hands the streams to the splice. */
    [SERVE_HTTP_RESPONSE] = TO(SERVE_HTTP_RELAY) | TO(SERVE_HTTP_UPGRADE),
    [SERVE_HTTP_LOCAL] = TO(SERVE_HTTP_HEAD),
    [SERVE_HTTP_UPGRADE] = 0,
};
void serve_http_enter(struct serve_http_conn *c, enum serve_http_phase next)
{
    /* Closed slots return to their initial phase before reuse. */
    if (next != SERVE_HTTP_TLS || c->stream.active)
        lifecycle_check(serve_http_successors, c->phase, next);
    c->phase = next;
    /* Waiting for a request head, or for an HTTP/2 client's first stream. */
    c->stream.pending = (next == SERVE_HTTP_HEAD && !c->h2_stream) || next == SERVE_HTTP_H2;
}

void serve_http_close(struct serve_http_conn *c)
{
    if (c->h2)
        serve_h2_close(c->h2);
    if (c->h2_backend)
        serve_h2_backend_close(c);
    if (c->h2_stream)
        serve_h2_detach(c);
    serve_file_close(c);
    serve_stream_close(&c->stream);
    serve_http_enter(c, SERVE_HTTP_TLS);
    while (serve_http_conns_end && !serve_http_conns[serve_http_conns_end - 1].stream.active)
        serve_http_conns_end--;
}
static void allow_upload(struct serve_http_conn *c)
{
    uint64_t deadline = c->stream.timer.when + SERVE_HEAD_MS - SERVE_CONTINUE_MS;
    uint64_t now = loop_now();
    c->exchange.expect = SERVE_CONTINUE_WRITE;
    loop_timer_set(&c->stream.timer, deadline > now ? deadline - now : 0);
}
static void expired(struct loop_timer *t)
{
    struct serve_http_conn *c = container_of(t, struct serve_http_conn, stream.timer);
    if (c->exchange.expect == SERVE_CONTINUE_WAIT &&
        (c->phase == SERVE_HTTP_RELAY || c->phase == SERVE_HTTP_RESPONSE)) {
        allow_upload(c);
        serve_http_wake(c);
    } else if (c->phase == SERVE_HTTP_H2_BACKEND && c->exchange.expect == SERVE_CONTINUE_WAIT) {
        c->exchange.expect = SERVE_CONTINUE_WRITE;
        serve_http_wake(c);
    } else if (c->phase == SERVE_HTTP_H2_RETRY)
        serve_proxy_dial(c, c->backend.name);
    else if (c->phase == SERVE_HTTP_DIAL)
        serve_http_error(c, 502);
    else
        serve_http_close(c);
}
void serve_http_wake(struct serve_http_conn *c)
{
    conn_wake(serve_stream_side(&serve_h2_front(c)->stream, SERVE_CLIENT));
}
const char *serve_http_sni(struct serve_http_conn *c)
{
    return serve_tls_name(&serve_h2_front(c)->stream, SERVE_CLIENT);
}
/* Read side's head into c->head: DONE at its blank line. A head too long for c->head is
 * answered with an error reply and leaves WAIT. */
static enum serve_step read_head(struct serve_http_conn *c, enum serve_side side)
{
    for (unsigned batch = 0; batch < SERVE_BATCH; batch++) {
        enum serve_read read = serve_stream_read(&c->stream, side);
        if (read == SERVE_READ_END)
            return SERVE_STEP_FAILED;
        if (read == SERVE_READ_BLOCKED)
            return SERVE_STEP_WAIT;
        if (side == SERVE_CLIENT && c->idle) {
            c->idle = 0;
            loop_timer_set(&c->stream.timer, SERVE_HEAD_MS);
        }
        struct stream_buffer *b = serve_stream_buffer(&c->stream, side);
        while (b->sent < b->used) {
            if (c->exchange.head_used == sizeof c->head) {
                serve_http_error(c, side == SERVE_BACKEND ? 502 : 431);
                return SERVE_STEP_WAIT;
            }
            c->head[c->exchange.head_used++] = (char)b->data[b->sent++];
            if (c->exchange.head_used >= 4 &&
                !memcmp(c->head + c->exchange.head_used - 4, LIT("\r\n\r\n")))
                return SERVE_STEP_DONE;
        }
    }
    conn_wake(serve_stream_side(&c->stream, side));
    return SERVE_STEP_WAIT;
}
static ssize_t write_bytes(struct serve_http_conn *c, enum serve_side side, const void *data,
                           size_t len)
{
    ssize_t n = side == SERVE_CLIENT && c->h2_stream ? serve_h2_write(c, data, len)
                                                     : serve_write(&c->stream, side, data, len);
    if (n > 0 && (c->phase == SERVE_HTTP_LOCAL || c->exchange.response))
        loop_timer_set(&c->stream.timer, SERVE_IDLE_MS);
    return n;
}
/* Write the rest of a head to side: DONE once all len bytes are out. */
static enum serve_step write_head_bytes(struct serve_http_conn *c, enum serve_side side, char *data,
                                        size_t len)
{
    if (side == SERVE_CLIENT && c->h2_stream && !c->exchange.local_body && !c->exchange.head_sent) {
        ssize_t used = serve_h2_write_head(c, data, len);
        if (used < 0)
            return SERVE_STEP_FAILED;
        c->exchange.head_sent = (size_t)used;
    }
    while (c->exchange.head_sent < len) {
        ssize_t n = write_bytes(c, side, data + c->exchange.head_sent, len - c->exchange.head_sent);
        if (n < 0)
            return errno == EAGAIN ? SERVE_STEP_WAIT : SERVE_STEP_FAILED;
        c->exchange.head_sent += (size_t)n;
    }
    c->exchange.head_sent = 0;
    return SERVE_STEP_DONE;
}
static enum serve_read read_body(struct serve_http_conn *c, enum serve_side side)
{
    if (!c->h2_stream || side != SERVE_CLIENT)
        return serve_stream_read(&c->stream, side);
    struct stream_buffer *b = serve_stream_buffer(&c->stream, side);
    ssize_t n = serve_h2_read(c, b->data, sizeof b->data);
    b->sent = 0;
    b->used = n > 0 ? (size_t)n : 0;
    if (n > 0)
        return SERVE_READ_READY;
    return n < 0 && errno == EAGAIN ? SERVE_READ_BLOCKED : SERVE_READ_END;
}
/* Validate each body frame before forwarding it, retaining pipelined request bytes: DONE
 * once side's whole body is forwarded. */
static enum serve_step body(struct serve_http_conn *c, enum serve_side side)
{
    struct stream_buffer *b = serve_stream_buffer(&c->stream, side);
    for (unsigned batch = 0; batch < SERVE_BATCH; batch++) {
        while (c->exchange.valid[side]) {
            ssize_t n =
                write_bytes(c, serve_other_side(side), b->data + b->sent, c->exchange.valid[side]);
            if (n < 0)
                return errno == EAGAIN ? SERVE_STEP_WAIT : SERVE_STEP_FAILED;
            b->sent += (size_t)n;
            c->exchange.valid[side] -= (size_t)n;
        }
        if (c->exchange.done[side])
            return SERVE_STEP_DONE;
        enum serve_read read = read_body(c, side);
        if (read == SERVE_READ_BLOCKED)
            return SERVE_STEP_WAIT;
        size_t raw = read == SERVE_READ_END ? 0 : b->used, used;
        /* The chunk decoder rewrites the buffer in place, appending payload at used. Its
         * downstream closes at EOF. */
        int decoding = c->exchange.parser[side].body != NULL;
        if (decoding)
            b->used = 0;
        int parsed = http1_feed(&c->exchange.parser[side], b->data, raw, &used);
        if (parsed < 0)
            return SERVE_STEP_FAILED;
        if (decoding)
            used = b->used;
        c->exchange.done[side] = parsed == HTTP1_DONE;
        c->exchange.valid[side] = used;
    }
    if (side == SERVE_CLIENT)
        serve_http_wake(c);
    else
        conn_wake(serve_stream_side(&c->stream, side));
    return SERVE_STEP_WAIT;
}
/* The next piece of a self-made response's body in c->head, framed as selected in its head. */
static enum serve_piece local_body(struct serve_http_conn *c)
{
    enum serve_piece piece = serve_file_next(c);
    if (piece == SERVE_PIECE_FAILED || !c->exchange.chunked)
        return piece;
    if (piece == SERVE_PIECE_END)
        c->exchange.chunked = 0; /* the empty last chunk ends the body */
    c->exchange.head_used = http1_chunk_frame(c->head, c->exchange.head_used, sizeof c->head);
    return c->exchange.head_used ? SERVE_PIECE_READY : SERVE_PIECE_FAILED;
}
static void upgraded_done(struct conn_splice *s)
{
    serve_http_close(container_of(s, struct serve_http_conn, stream.relay));
}
void serve_http_next_request(struct serve_http_conn *c)
{
    if (c->h2_stream) {
        serve_h2_finish(c, c->phase == SERVE_HTTP_RELAY ? c->exchange.head_used : 0);
        serve_http_close(c);
        return;
    }
    if (c->exchange.close_after || !c->exchange.done[SERVE_CLIENT] ||
        c->exchange.valid[SERVE_CLIENT]) {
        serve_http_close(c);
        return;
    }
    serve_stream_next(&c->stream);
    c->exchange = (struct serve_http_exchange){0};
    serve_http_enter(c, SERVE_HTTP_HEAD);
    c->idle = 1;
    loop_timer_set(&c->stream.timer, SERVE_IDLE_MS);
    serve_http_wake(c);
}
static enum serve_step exchange(struct serve_http_conn *c)
{
    if (c->exchange.expect == SERVE_CONTINUE_WRITE) {
        char reply[] = "HTTP/1.1 100 Continue\r\n\r\n"; /* writable: HTTP/2 tokenises heads */
        enum serve_step written = write_head_bytes(c, SERVE_CLIENT, reply, sizeof reply - 1);
        if (written != SERVE_STEP_DONE)
            return written;
        c->exchange.expect = SERVE_CONTINUE_SENT;
    }
    if (c->exchange.expect != SERVE_CONTINUE_WAIT &&
        c->exchange.expect != SERVE_CONTINUE_ABANDONED &&
        body(c, SERVE_CLIENT) == SERVE_STEP_FAILED)
        return SERVE_STEP_FAILED;
    if (!c->exchange.response) {
        enum serve_step head = read_head(c, SERVE_BACKEND);
        if (head == SERVE_STEP_FAILED) {
            serve_http_error(c, 502);
            return SERVE_STEP_WAIT;
        }
        if (head == SERVE_STEP_WAIT)
            return SERVE_STEP_WAIT;
        if (serve_proxy_response(c)) {
            serve_http_error(c, 502);
            return SERVE_STEP_WAIT;
        }
        unsigned status = c->exchange.parser[SERVE_BACKEND].status;
        if (status == 100 && c->exchange.expect != SERVE_CONTINUE_NONE) {
            c->exchange.head_used = 0;
            if (c->exchange.expect == SERVE_CONTINUE_WAIT)
                allow_upload(c);
            return SERVE_STEP_DONE;
        }
        if (status >= 200)
            loop_timer_set(&c->stream.timer, SERVE_IDLE_MS);
        serve_http_enter(c, SERVE_HTTP_RESPONSE);
        return SERVE_STEP_DONE;
    }
    enum serve_step response = body(c, SERVE_BACKEND);
    if (response == SERVE_STEP_DONE)
        serve_http_next_request(c);
    return response == SERVE_STEP_FAILED ? SERVE_STEP_FAILED : SERVE_STEP_WAIT;
}
/* A head is written: send a self-made body, hand a 101's streams to the splice, or relay
 * the bodies. */
static enum serve_step head_written(struct serve_http_conn *c)
{
    enum serve_http_phase phase = c->phase;
    c->exchange.head_used = 0;
    if (phase == SERVE_HTTP_LOCAL) {
        c->exchange.local_body = 1;
        enum serve_piece piece = local_body(c);
        if (piece == SERVE_PIECE_READY)
            return SERVE_STEP_DONE;
        if (piece == SERVE_PIECE_FAILED)
            return SERVE_STEP_FAILED;
        serve_http_next_request(c);
        return SERVE_STEP_WAIT;
    }
    unsigned status = c->exchange.parser[SERVE_BACKEND].status;
    if (phase == SERVE_HTTP_RESPONSE && status == 101) {
        loop_timer_stop(&c->stream.timer);
        serve_http_enter(c, SERVE_HTTP_UPGRADE);
        serve_stream_splice(&c->stream, upgraded_done);
        return SERVE_STEP_WAIT;
    }
    serve_http_enter(c, SERVE_HTTP_RELAY);
    if (phase == SERVE_HTTP_RESPONSE)
        c->exchange.response = status >= 200;
    else
        loop_timer_set(&c->stream.timer,
                       c->exchange.expect == SERVE_CONTINUE_WAIT ? SERVE_CONTINUE_MS
                                                                 : SERVE_HEAD_MS);
    return SERVE_STEP_DONE;
}
static void retry_h2(struct serve_http_conn *c)
{
    unsigned retry = c->exchange.h2_retries++;
    if (!retry) {
        serve_proxy_dial(c, c->backend.name);
        return;
    }
    uint32_t seconds = 1u << (retry - 1);
    /* Go's HTTP/2 transport truncates the 10% jitter to whole seconds. */
    if (seconds >= 10) {
        uint32_t random;
        random_bytes(&random, sizeof random);
        seconds += (uint32_t)((uint64_t)seconds * random >> 32) / 10u;
    }
    serve_http_enter(c, SERVE_HTTP_H2_RETRY);
    loop_timer_set(&c->stream.timer, (uint64_t)seconds * 1000u);
}

/* Run c's phase once. DONE runs the next step on this event. */
static enum serve_step advance(struct serve_http_conn *c)
{
    enum serve_step step;
    switch (c->phase) {
    case SERVE_HTTP_TLS:
        step = serve_tls_handshake(&c->stream, SERVE_CLIENT);
        if (step != SERVE_STEP_DONE)
            return step;
        if (serve_tls_h2(&c->stream, SERVE_CLIENT)) {
            if (serve_h2_open(c))
                return SERVE_STEP_FAILED;
            serve_http_enter(c, SERVE_HTTP_H2);
            loop_timer_set(&c->stream.timer, SERVE_IDLE_MS);
        } else {
            serve_http_enter(c, SERVE_HTTP_HEAD);
            loop_timer_set(&c->stream.timer, SERVE_HEAD_MS);
        }
        return SERVE_STEP_DONE;
    case SERVE_HTTP_H2:
        return serve_h2_run(c->h2);
    case SERVE_HTTP_H2_BACKEND:
        step = serve_h2_backend_run(c);
        if (step != SERVE_STEP_FAILED || c->exchange.response)
            return step;
        int retry = c->exchange.h2_retries < 7 && serve_h2_backend_can_retry(c);
        serve_h2_backend_close(c);
        if (retry)
            retry_h2(c);
        else
            serve_http_error(c, 502);
        return SERVE_STEP_WAIT;
    case SERVE_HTTP_HEAD:
        if (c->h2_stream)
            return SERVE_STEP_WAIT;
        step = read_head(c, SERVE_CLIENT);
        if (step != SERVE_STEP_DONE)
            return step;
        struct serve_view config;
        const struct netmap *map = serve_current(&config);
        serve_http_dispatch(c, map, config);
        return SERVE_STEP_WAIT;
    case SERVE_HTTP_REQUEST:
    case SERVE_HTTP_RESPONSE:
    case SERVE_HTTP_LOCAL:
        step = write_head_bytes(c, c->phase == SERVE_HTTP_REQUEST ? SERVE_BACKEND : SERVE_CLIENT,
                                c->head, c->exchange.head_used);
        return step == SERVE_STEP_DONE ? head_written(c) : step;
    case SERVE_HTTP_RELAY:
        return exchange(c);
    case SERVE_HTTP_DIAL:
    case SERVE_HTTP_UPGRADE:
    case SERVE_HTTP_H2_RETRY:
        return SERVE_STEP_WAIT;
    }
    return SERVE_STEP_WAIT;
}
void serve_http_drive(struct serve_http_conn *c, unsigned events)
{
    if (events == CONN_HUP) {
        serve_http_close(c);
        return;
    }
    for (unsigned batch = 0; batch < SERVE_BATCH && c->stream.active; batch++) {
        enum serve_step step = advance(c);
        if (step == SERVE_STEP_FAILED)
            serve_http_close(c);
        if (step != SERVE_STEP_DONE)
            return;
    }
    if (c->stream.active)
        serve_http_wake(c);
}
static void front_ready(struct conn *front, unsigned events)
{
    serve_http_drive(container_of(front, struct serve_http_conn, stream.relay.side[SERVE_CLIENT]),
                     events);
}
static void back_ready(struct conn *back, unsigned events)
{
    struct serve_http_conn *c =
        container_of(back, struct serve_http_conn, stream.relay.side[SERVE_BACKEND]);
    serve_http_drive(c, events);
}
void serve_http_connected(struct serve_http_conn *c)
{
    serve_stream_side(&c->stream, SERVE_BACKEND)->ready = back_ready;
    serve_http_enter(c, SERVE_HTTP_REQUEST);
    serve_http_drive(c, CONN_WAKE);
}
struct serve_http_conn *serve_http_open(uint16_t port, const char *service,
                                        const struct netaddr *peer, unsigned flags)
{
    /* Pending connections are the only streams admission evicts, so a full table frees
     * one here. */
    const struct netaddr *funnel_client = serve_funnel_client(peer, flags);
    if (serve_stream_admit(funnel_client))
        return NULL;
    for (unsigned i = 0; i < SERVE_CONNS; i++) {
        struct serve_http_conn *c = &serve_http_conns[i];
        if (c->stream.active)
            continue;
        if (serve_stream_open(&c->stream, port, service, funnel_client))
            return NULL;
        /* Admission may have evicted a connection and shortened the table. */
        if (i >= serve_http_conns_end)
            serve_http_conns_end = i + 1;
        /* head is written by the exchange as it reads or builds a head. */
        c->exchange = (struct serve_http_exchange){0};
        c->file.fd = -1;
        c->idle = 0;
        c->peer = *peer;
        netaddr_unmap(&c->peer);
        c->funnel = !!(flags & SERVE_ACCEPT_FUNNEL);
        c->h2 = NULL;
        c->h2_stream = NULL;
        c->h2_backend = NULL;
        c->stream.timer.cb = expired;
        return c;
    }
    return NULL;
}
struct conn *serve_http_accept(struct conn_listener *l, const struct netaddr *peer, unsigned flags,
                               const char *service)
{
    struct serve_http_conn *c = serve_http_open(l->addr.port, service, peer, flags);
    if (!c)
        return NULL;
    unsigned https = flags & SERVE_ACCEPT_TLS;
    c->stream.pending = 1; /* in its TLS handshake, until serve_http_enter moves it on */
    if (!https)
        serve_http_enter(c, SERVE_HTTP_HEAD);
    loop_timer_set(&c->stream.timer, https ? SERVE_TLS_HANDSHAKE_MS : SERVE_HEAD_MS);
    serve_stream_side(&c->stream, SERVE_CLIENT)->ready = front_ready;
    if (https && serve_tls_server(&c->stream, c->stream.port, "")) {
        serve_http_close(c);
        return NULL;
    }
    return serve_stream_side(&c->stream, SERVE_CLIENT);
}
void serve_http_close_all(void)
{
    for (unsigned i = 0; i < serve_http_conns_end; i++)
        if (serve_http_conns[i].stream.active)
            serve_http_close(&serve_http_conns[i]);
    serve_h2_backend_close_all();
}
void serve_http_retire(uint16_t port)
{
    for (unsigned i = 0; i < serve_http_conns_end; i++)
        if (serve_stream_retired(&serve_http_conns[i].stream, port))
            serve_http_close(&serve_http_conns[i]);
}
