/* A DERP connection's output side: one in-flight frame through TLS or plain TCP,
 * ServerInfo's token bucket, and large packets streamed from a producer. */
#define _GNU_SOURCE
#include "base/bytes.h"
#include "base/feature.h"
#include "base/key.h"
#include "base/loop.h"
#include "base/opt_bool.h"
#include "derp/derpconn.h"
#include "derp/derpconn_internal.h"
#include "outproxy/outproxy.h"
#include "proto/derp.h"
#include "proto/tls.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>

int derpconn_flush(struct derpconn *c)
{
    while (c->tx_start < c->tx_end) {
        ssize_t n =
            send(c->stream.fd, c->tx_buffer + c->tx_start, c->tx_end - c->tx_start, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            break;
        if (n <= 0) {
            c->error = derpconn_error_system(n ? errno : EPIPE);
            return -1;
        }
        c->tx_start += (size_t)n;
    }
    if (c->tx_start == c->tx_end)
        c->tx_start = c->tx_end = 0;
    if (loop_mod(&c->stream,
                 (c->produce && c->tx_end ? 0 : EPOLLIN) | (c->tx_end ? EPOLLOUT : 0))) {
        c->error = derpconn_error_system(errno);
        return -1;
    }
    return 0;
}
int derpconn_socket_write(void *ctx, const uint8_t *p, size_t n)
{
    struct derpconn *c = ctx;
    if (n > sizeof c->tx_buffer - (c->tx_end - c->tx_start)) {
        c->error = derpconn_error_system(ENOBUFS);
        return -1;
    }
    if (c->tx_start && n > sizeof c->tx_buffer - c->tx_end) {
        memmove(c->tx_buffer, c->tx_buffer + c->tx_start, c->tx_end - c->tx_start);
        c->tx_end -= c->tx_start;
        c->tx_start = 0;
    }
    memcpy(c->tx_buffer + c->tx_end, p, n);
    c->tx_end += n;
    return derpconn_flush(c);
}
int derpconn_transport(void *ctx, const uint8_t *p, size_t n)
{
    struct derpconn *c = ctx;
    return UTS_HAS_USEPROXY && c->proxy_stream ? outproxy_write(c->proxy_stream, p, n)
                                               : derpconn_socket_write(c, p, n);
}
int derpconn_stream_write(void *ctx, const uint8_t *p, size_t n)
{
    struct derpconn *c = ctx;
    if (c->state >= DERPCONN_FRAMES) {
        if (!c->tx_remaining) {
            /* Every DERP write starts with a complete five-byte header. Nothing
             * queues behind an in-flight frame: derp.c drops an automatic pong. */
            if (c->tx_end)
                return 1;
            c->tx_remaining = DERP_FRAME_HEADER + be32(p + 1);
        }
        c->tx_remaining -= n;
    }
    return c->node.plain_http ? derpconn_transport(c, p, n) : tls_write(&c->tls, p, n);
}
void derpconn_packet_error(struct derpconn *c)
{
    if (!c->packet_pending)
        return;
    c->packet_pending = 0;
    if (c->cb.packet_error)
        c->cb.packet_error(c->ctx);
}
/* rc is 0, or a TLS_* or DERP_* failure (or -1 with c->error recorded). */
static int sent(struct derpconn *c, int rc)
{
    if (!rc)
        return 0;
    struct derpconn_error error = derpconn_failed(c, rc);
    /* A receive callback may send. Unwind TLS before wiping its live buffer. */
    if (c->feeding) {
        derpconn_packet_error(c);
        c->error = error;
    } else
        derpconn_disconnect(c, error);
    errno = EIO;
    return -1;
}
static int writable(struct derpconn *c, size_t n)
{
    if (c->state != DERPCONN_CONNECTED) {
        errno = ENOTCONN;
        return -1;
    }
    if (c->produce) {
        errno = EAGAIN;
        return -1;
    }
    /* Accept one whole frame or none. TCP partial writes must retain their
     * remainder, but later packets are dropped instead of joining a queue. */
    size_t need = n + DERP_SEND_HEADER +
        (c->node.plain_http ? 0 : DERPCONN_TLS_OVERHEAD * DERPCONN_TLS_RECORDS(n));
    if (UTS_HAS_USEPROXY && c->proxy && c->proxy->https)
        need += DERPCONN_TLS_OVERHEAD * DERPCONN_TLS_RECORDS(n);
    if (need > sizeof c->tx_buffer) {
        errno = EMSGSIZE;
        return -1;
    }
    if (c->tx_end && derpconn_flush(c)) {
        (void)sent(c, DERP_IO);
        errno = ENOTCONN;
        return -1;
    }
    if (c->tx_end) {
        errno = EAGAIN;
        return -1;
    }
    c->packet_pending = 0;
    return 0;
}
static int sent_packet(struct derpconn *c, int rc)
{
    c->packet_pending = rc || c->tx_end || c->produce;
    return sent(c, rc);
}
/* ServerInfo's token bucket applies to generated and ordinary packets alike. */
static int allow_packet(struct derpconn *c, size_t n)
{
    if (!c->derp.rate)
        return 1;
    uint64_t now = loop_now(), elapsed = now - c->rate_time;
    uint64_t cap = c->derp.burst * 1000, room = cap - c->tokens;
    c->tokens += elapsed > room / c->derp.rate ? room : elapsed * c->derp.rate;
    c->rate_time = now;
    uint64_t cost = (n + DERP_SEND_HEADER) * 1000;
    if (cost > c->tokens)
        return 0;
    c->tokens -= cost;
    return 1;
}
int derpconn_send(struct derpconn *c, const struct node_public *dst, const uint8_t *pkt, size_t n)
{
    if (n > DERPCONN_MAX_PACKET) {
        errno = EMSGSIZE;
        return -1;
    }
    if (writable(c, n))
        return -1;
    if (!allow_packet(c, n))
        return 0; /* Go's AllowN drops without an error. */
    return sent_packet(c, derp_send(&c->derp, dst, pkt, n));
}
/* A TLS record plus its overhead fits the existing 2048-byte TX buffer. */
int derpconn_produce_more(struct derpconn *c)
{
    uint8_t chunk[DERPCONN_TLS_CHUNK];
    while (c->produce && !c->tx_end) {
        size_t n = c->produce_size - c->produce_offset;
        if (!n) {
            c->produce(c->produce_ctx, NULL, 0, 0);
            c->produce = NULL;
            return 0;
        }
        if (n > sizeof chunk)
            n = sizeof chunk;
        c->produce(c->produce_ctx, chunk, n, c->produce_offset);
        c->produce_offset += n;
        if (derpconn_stream_write(c, chunk, n))
            return -1;
    }
    return 0;
}
int derpconn_send_large(struct derpconn *c, const struct node_public *dst, size_t n,
                        derpconn_producer *produce, void *ctx)
{
    if (n > DERP_MAX_PACKET) {
        errno = EMSGSIZE;
        return -1;
    }
    if (writable(c, 0))
        return -1;
    if (!allow_packet(c, n)) {
        produce(ctx, NULL, 0, 0);
        return 0;
    }
    uint8_t head[DERP_SEND_HEADER] = {DERP_SEND_PACKET};
    put_be32(head + 1, (uint32_t)(DERP_KEY_SIZE + n));
    memcpy(head + DERP_FRAME_HEADER, dst->b, DERP_KEY_SIZE);
    c->produce = produce;
    c->produce_ctx = ctx;
    c->produce_size = n;
    c->produce_offset = 0;
    int rc = derpconn_stream_write(c, head, sizeof head);
    return sent_packet(c, rc ? rc : derpconn_produce_more(c));
}
int derpconn_note_preferred(struct derpconn *c, int preferred)
{
    if (c->state != DERPCONN_CONNECTED) {
        errno = ENOTCONN;
        return -1;
    }
    c->note_preferred = preferred ? OPT_TRUE : OPT_FALSE;
    return derpconn_note_pending(c);
}
int derpconn_note_pending(struct derpconn *c)
{
    if (c->note_preferred == OPT_UNSET || c->state != DERPCONN_CONNECTED)
        return 0;
    if (writable(c, 1))
        return errno == EAGAIN ? 0 : -1;
    int preferred = c->note_preferred == OPT_TRUE;
    c->note_preferred = OPT_UNSET;
    return sent(c, derp_note_preferred(&c->derp, preferred));
}
int derpconn_ping(struct derpconn *c, const uint8_t data[DERPCONN_PING_SIZE])
{
    if (writable(c, DERPCONN_PING_SIZE))
        return -1;
    return sent(c, derp_ping(&c->derp, data));
}
