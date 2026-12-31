/* Own a serve stream's relay buffers: HTTP reads into them, and the splice relays them
 * through TLS-aware I/O with fixed-buffer backpressure. */
#include "base/loop.h"
#include "base/stream.h"
#include "conn/conn.h"
#include "serve/serve_internal.h"
#include "serve/serve_tls.h"
#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <sys/types.h>

static void compact(struct stream_buffer *b)
{
    if (b->sent) {
        memmove(b->data, b->data + b->sent, b->used - b->sent);
        b->used -= b->sent;
        b->sent = 0;
    }
}
enum serve_read serve_stream_read(struct serve_stream *s, enum serve_side side)
{
    struct stream_buffer *b = &s->relay.buffer[side];
    compact(b);
    if (b->used)
        return SERVE_READ_READY;
    ssize_t n = serve_read(s, side, b->data, sizeof b->data);
    if (n < 0)
        return errno == EAGAIN ? SERVE_READ_BLOCKED : SERVE_READ_END;
    if (!n)
        return SERVE_READ_END;
    b->used = (size_t)n;
    return SERVE_READ_READY;
}
void serve_stream_next(struct serve_stream *s)
{
    serve_close(s, SERVE_BACKEND);
    memset(&s->relay.buffer[SERVE_BACKEND], 0, sizeof s->relay.buffer[SERVE_BACKEND]);
    compact(&s->relay.buffer[SERVE_CLIENT]);
}

/* Relay side's bytes to the other side until either would block. */
static int pump(struct serve_stream *s, enum serve_side side)
{
    struct stream_buffer *b = serve_stream_buffer(s, side);
    for (unsigned batch = 0; batch < SERVE_BATCH; batch++) {
        if (b->used) {
            ssize_t n =
                serve_write(s, serve_other_side(side), b->data + b->sent, b->used - b->sent);
            if (n < 0)
                return errno == EAGAIN ? 0 : -1;
            b->sent += (size_t)n;
            if (b->sent < b->used)
                continue;
            b->used = b->sent = 0;
        }
        ssize_t n = serve_read(s, side, b->data, sizeof b->data);
        if (n <= 0)
            return n < 0 && errno == EAGAIN ? 0 : -1;
        b->used = (size_t)n;
    }
    conn_wake(serve_stream_side(s, side));
    return 0;
}
static void run(struct conn_splice *relay, unsigned events)
{
    struct serve_stream *s = container_of(relay, struct serve_stream, relay);
    if (events == CONN_HUP || pump(s, SERVE_CLIENT) < 0 || pump(s, SERVE_BACKEND) < 0) {
        serve_close(s, SERVE_CLIENT);
        serve_close(s, SERVE_BACKEND);
        relay->done(relay);
    }
}
static void ready0(struct conn *c, unsigned events)
{
    run(container_of(c, struct conn_splice, side[SERVE_CLIENT]), events);
}
static void ready1(struct conn *c, unsigned events)
{
    run(container_of(c, struct conn_splice, side[SERVE_BACKEND]), events);
}
void serve_stream_splice(struct serve_stream *stream, void (*done)(struct conn_splice *s))
{
    struct conn_splice *s = &stream->relay;
    compact(&s->buffer[SERVE_CLIENT]);
    compact(&s->buffer[SERVE_BACKEND]);
    s->done = done;
    s->side[SERVE_CLIENT].ready = ready0;
    s->side[SERVE_BACKEND].ready = ready1;
    conn_wake(&s->side[SERVE_CLIENT]);
}
