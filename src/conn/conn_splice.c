/* Relay two caller-owned streams both ways with bounded buffers and backpressure. */
#include "base/loop.h"
#include "base/stream.h"
#include "conn/conn.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

enum {
    SPLICE_BATCH = 16
};
/* Move side[i]'s bytes to the other side: 0 when blocked, 1 at EOF, -1 on error.
 * A full batch asks for a wake instead of waiting for an edge that will not come. */
static int pump(struct conn_splice *s, unsigned i)
{
    struct stream_buffer *b = &s->buffer[i];
    struct conn *from = &s->side[i], *to = &s->side[1 - i];
    for (unsigned batch = 0; batch < SPLICE_BATCH; batch++) {
        if (b->used) {
            ssize_t n = conn_write(to, b->data + b->sent, b->used - b->sent);
            if (n < 0 && (errno != EMSGSIZE || !conn_intercepted(to)))
                return errno == EAGAIN ? 0 : -1;
            if (n >= 0) {
                b->sent += (size_t)n;
                if (b->sent < b->used)
                    continue;
            }
            b->used = b->sent = 0;
        }
        ssize_t n = conn_read(from, b->data, sizeof b->data);
        if (n < 0)
            return errno == EAGAIN ? 0 : -1;
        if (!n)
            return 1;
        b->used = (size_t)n;
        s->received |= (uint8_t)(1u << i);
    }
    conn_wake(from);
    return 0;
}
static void relay(struct conn_splice *s)
{
    int finished = 0;
    for (unsigned i = 0; i < 2; i++) {
        if (s->eof & (1u << i))
            continue;
        int result = pump(s, i);
        if (result < 0 || (result && !s->half_close)) {
            finished = 1;
            break;
        }
        if (result) {
            s->eof |= (uint8_t)(1u << i);
            conn_shutdown(&s->side[1 - i]);
        }
    }
    if (finished || s->eof == 3)
        s->done(s);
}
static void ready0(struct conn *c, unsigned events)
{
    (void)events;
    relay(container_of(c, struct conn_splice, side[0]));
}
static void ready1(struct conn *c, unsigned events)
{
    (void)events;
    relay(container_of(c, struct conn_splice, side[1]));
}
void conn_splice(struct conn_splice *s, void (*done)(struct conn_splice *s))
{
    s->eof = s->half_close = s->received = 0;
    s->done = done;
    s->side[0].ready = ready0;
    s->side[1].ready = ready1;
    conn_wake(&s->side[0]);
}

void conn_splice_tcp(struct conn_splice *s, void (*done)(struct conn_splice *s))
{
    conn_splice(s, done);
    s->half_close = 1;
}
