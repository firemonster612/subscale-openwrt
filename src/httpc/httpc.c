/* Drive one bounded outbound HTTP/1.1 exchange without blocking the event loop. */
#include "httpc/httpc.h"
#include "base/byte_sink.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/resolve.h"
#include "base/sock.h"
#include "base/stream.h"
#include "outproxy/outproxy.h"
#include "proto/http1.h"
#include "proto/tls.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    CHUNK = 2048, /* request body plaintext per write, so its TLS record always fits tx */
    HEAD_MAX = HTTPC_TX_SIZE - 256
};

static int discard(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    (void)p;
    (void)n;
    return 0;
}
static void fail(struct httpc *c, const char *error)
{
    if (!c->error)
        c->error = error;
    loop_timer_set(&c->timer, 0);
}
static void close_io(struct httpc *c)
{
    if (c->io.fd >= 0) {
        loop_del(&c->io);
        close(c->io.fd);
        c->io.fd = -1;
    }
    tls_destroy(&c->tls);
    outproxy_close(&c->proxy_stream);
}
static int flush(struct httpc *c)
{
    return stream_queue_flush(&c->tx, c->io.fd) ||
            loop_mod(&c->io, EPOLLIN | (c->tx.len ? EPOLLOUT : 0))
        ? -1
        : 0;
}
static int socket_write(void *ctx, const uint8_t *p, size_t n)
{
    struct httpc *c = ctx;
    return stream_queue_push(&c->tx, p, n) || flush(c) ? -1 : 0;
}
static int transport_write(void *ctx, const uint8_t *p, size_t n)
{
    struct httpc *c = ctx;
    return UTS_HAS_USEPROXY && c->proxy_stream ? outproxy_write(c->proxy_stream, p, n)
                                               : socket_write(c, p, n);
}
static int request_write(void *ctx, const uint8_t *p, size_t n)
{
    struct httpc *c = ctx;
    return c->request.https ? tls_write(&c->tls, p, n) : transport_write(c, p, n);
}
static int write_request_head(void *ctx, const uint8_t *p, size_t n)
{
    struct httpc *c = ctx;
    const struct outproxy *proxy = c->request.https ? NULL : c->proxy;
    return outproxy_forward(proxy, c->request.head.host, p, n, request_write, c);
}
static int response_feed(void *ctx, const uint8_t *p, size_t n)
{
    struct httpc *c = ctx;
    size_t used;
    int rc = http1_feed(&c->response, p, n, &used);
    c->complete |= rc == HTTP1_DONE || (rc == HTTP1_UPGRADE && c->request.headers_only);
    return rc < 0 || (used != n && !(c->complete && c->request.headers_only)) ? -1 : 0;
}
static int write_head(const struct http1_request *r, size_t capacity, byte_sink_fn *write,
                      void *ctx)
{
    char head[HEAD_MAX];
    return http1_write_head_in(r, head, capacity < sizeof head ? capacity : sizeof head, write,
                               ctx);
}
/* Sends the head once TLS is up, then the body a chunk at a time while the socket keeps up. */
static int send_request(struct httpc *c)
{
    if (!c->connected || !outproxy_ready(c->proxy_stream) ||
        (c->request.https && !tls_ready(&c->tls)))
        return 0;
    if (!c->head_sent) {
        c->head_sent = 1;
        c->request_sent_us = loop_now_us();
        c->phase_deadline = 0;
        if (write_head(&c->request.head, c->tx.cap, write_request_head, c))
            return -1;
    }
    size_t length = c->request.head.length > 0 ? (size_t)c->request.head.length : 0;
    while (!c->tx.len && c->sent < length) {
        size_t n = length - c->sent < CHUNK ? length - c->sent : CHUNK;
        if (request_write(c, c->request.body + c->sent, n))
            return -1;
        c->sent += n;
    }
    return 0;
}
static void begin_origin(struct httpc *c)
{
    c->phase_deadline = 0;
    if (!c->request.https)
        return;
    if (c->request.timeouts.handshake_ms)
        c->phase_deadline = loop_now() + c->request.timeouts.handshake_ms;
    static const uint8_t alpn[] = {8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    const struct tls_options options = tls_https_options(c->request.host, alpn, sizeof alpn);
    const struct tls_callbacks cb = {transport_write, response_feed};
    if (tls_init(&c->tls, c->request.tls_options ? c->request.tls_options : &options, &cb, c,
                 c->tls_buffer, TLS_BUFFER_SIZE))
        fail(c, "TLS handshake failed");
}
static int origin_data(void *ctx, const uint8_t *p, size_t n)
{
    struct httpc *c = ctx;
    if (!c->request.https)
        return response_feed(c, p, n);
    return n ? tls_feed(&c->tls, p, n) : tls_feed_eof(&c->tls);
}
static void fail_proxy_connect(struct httpc *c)
{
    const char *why = outproxy_error(c->proxy_stream);
    fmt_copy(c->response.line, sizeof c->response.line, why ? why : "proxy connect failed");
    fail(c, c->response.line);
}
static void connected(struct httpc *c)
{
    c->connected = 1;
    if (loop_mod(&c->io, EPOLLIN))
        return fail(c, "connection failed");
    static const struct outproxy_io io = {socket_write, origin_data};
    if (UTS_HAS_USEPROXY && c->proxy &&
        outproxy_open(&c->proxy_stream, c->proxy, c->request.https ? c->request.host : NULL,
                      c->request.port, &io, c))
        return fail_proxy_connect(c);
    if (outproxy_ready(c->proxy_stream))
        begin_origin(c);
}
static void receive(struct httpc *c)
{
    uint8_t in[2048];
    ssize_t n = recv(c->io.fd, in, sizeof in, 0);
    if (n < 0 && (errno == EAGAIN || errno == EINTR))
        return;
    if (n < 0)
        return fail(c, "connection reset");
    int ready = outproxy_ready(c->proxy_stream);
    int rc = UTS_HAS_USEPROXY && c->proxy_stream ? outproxy_feed(c->proxy_stream, in, (size_t)n)
                                                 : origin_data(c, in, (size_t)n);
    if (!ready) {
        if (rc)
            fail_proxy_connect(c);
        else if (outproxy_ready(c->proxy_stream))
            begin_origin(c);
        return;
    }
    if (!n && (rc || !c->complete))
        fail(c, "unexpected EOF");
    else if (rc)
        fail(c,
             c->request.https && !tls_ready(&c->tls) ? "TLS handshake failed"
                                                     : "malformed HTTP response");
}
/* The next deadline, or the finish when the exchange is over. */
static void arm(struct httpc *c)
{
    uint64_t at = c->deadline;
    if (c->phase_deadline && (!at || c->phase_deadline < at))
        at = c->phase_deadline;
    uint64_t now = loop_now();
    if (c->error || c->complete)
        loop_timer_set(&c->timer, 0);
    else if (at)
        loop_timer_set(&c->timer, at > now ? at - now : 0);
    else
        loop_timer_stop(&c->timer);
}
static void io_ready(struct loop_fd *fd, uint32_t events);
static void dial_next(struct httpc *c)
{
    while (c->next_ip < c->ips.n4 + c->ips.n6) {
        unsigned i = c->next_ip++;
        struct netaddr addr = i < c->ips.n4 ? c->ips.v4[i] : c->ips.v6[i - c->ips.n4];
        addr.port = UTS_HAS_USEPROXY && c->proxy ? c->proxy->port : c->request.port;
        c->family = addr.family;
        union sockaddr_inet sa;
        socklen_t len = netaddr_sockaddr(&addr, &sa);
        c->io = (struct loop_fd){
            .fd = sock_tcp_connect_bypass(&sa.sa, len), .events = EPOLLOUT, .cb = io_ready};
        if (c->io.fd >= 0 && !loop_add(&c->io))
            return;
        close_io(c);
    }
    fail(c,
         UTS_HAS_USEPROXY && c->proxy ? "proxyconnect tcp: connect: connection refused"
                                      : "connection refused");
}
static void io_ready(struct loop_fd *fd, uint32_t events)
{
    struct httpc *c = container_of(fd, struct httpc, io);
    if (!c->connected) {
        if (sock_connect_result(fd->fd)) {
            close_io(c);
            dial_next(c);
            arm(c);
            return;
        }
        connected(c);
    } else if ((events & EPOLLOUT) && flush(c))
        fail(c, "connection reset");
    if (!c->error && !c->complete && (events & (EPOLLIN | EPOLLHUP | EPOLLERR)))
        receive(c);
    if (!c->error && !c->complete && send_request(c))
        fail(c, "connection reset");
    arm(c);
}
static void resolved(void *ctx, int error, const struct resolve_result *result)
{
    struct httpc *c = ctx;
    if (error)
        return fail(
            c, UTS_HAS_USEPROXY && c->proxy ? "proxyconnect tcp: lookup failed" : "lookup failed");
    c->ips = *result;
    if (c->request.timeouts.dial_ms)
        c->phase_deadline = loop_now() + c->request.timeouts.dial_ms;
    dial_next(c);
    arm(c);
}
/* Runs on the timer: the exchange finished, failed or ran out of time. */
static void tick(struct loop_timer *timer)
{
    struct httpc *c = container_of(timer, struct httpc, timer);
    uint64_t now = loop_now();
    if (!c->error && !c->complete) {
        if (c->deadline && now >= c->deadline)
            c->error = "context deadline exceeded";
        else if (c->phase_deadline && now >= c->phase_deadline)
            c->error = c->connected ? "TLS handshake timeout" : "i/o timeout";
        else
            return arm(c);
    }
    unsigned status = c->complete && !c->error ? c->response.status : 0;
    const char *error = status ? NULL : c->error;
    const struct httpc_handler h = c->handler;
    httpc_cancel(c);
    h.done(h.ctx, status, error);
}
void httpc_cancel(struct httpc *c)
{
    if (!c->handler.done)
        return;
    resolve_cancel(c);
    loop_timer_stop(&c->timer);
    close_io(c);
    c->handler.done = NULL;
}
int httpc_request_sent(const struct httpc *c, uint64_t *started_us)
{
    *started_us = c->request_sent_us;
    return c->family;
}
static int start(struct httpc *c, const struct httpc_request *r, const struct httpc_handler *h,
                 uint8_t *tls_buffer, uint8_t *tx_buffer, size_t tx_capacity)
{
    if (c->handler.done || !h->done || !tx_capacity ||
        ((r->https || r->head.length > 0) && tx_capacity < HTTPC_TX_SIZE) ||
        (r->head.length < 0 && r->head.length != HTTP1_NO_LENGTH) ||
        write_head(&r->head, tx_capacity, discard, NULL))
        return -1;
    memset(c, 0, sizeof *c);
    c->io.fd = -1;
    c->timer.cb = tick;
    c->request = *r;
    c->handler = *h;
    c->tls_buffer = tls_buffer;
    c->tx = (struct stream_queue){tx_buffer, tx_capacity, 0};
    http1_init(&c->response, h->header, h->body, h->ctx);
    c->response.skip_long_headers = r->skip_long_headers;
    c->response.no_body = r->headers_only || !strcmp(r->head.method, "HEAD");
    if (r->timeouts.total_ms)
        c->deadline = loop_now() + r->timeouts.total_ms;
    return 0;
}
int httpc_start(struct httpc *c, const struct httpc_request *r, const struct httpc_handler *h,
                uint8_t *tls_buffer, uint8_t *tx_buffer, size_t tx_capacity)
{
    if (start(c, r, h, tls_buffer, tx_buffer, tx_capacity))
        return -1;
    if (UTS_HAS_USEPROXY && r->use_proxy) {
        const char *error =
            outproxy_select(r->host, r->port, r->https ? OUTPROXY_HTTPS : OUTPROXY_HTTP, &c->proxy);
        if (error) {
            fail(c, error);
            return 0;
        }
    }
    if (resolve_start(UTS_HAS_USEPROXY && c->proxy ? c->proxy->host : r->host, resolved, c)) {
        c->handler.done = NULL;
        return -1;
    }
    arm(c);
    return 0;
}
int httpc_start_connected(struct httpc *c, const struct httpc_request *r,
                          const struct httpc_handler *h, uint8_t *tls_buffer, uint8_t *tx_buffer,
                          int fd)
{
    union sockaddr_inet peer;
    socklen_t len = sizeof peer;
    if (getpeername(fd, &peer.sa, &len) || start(c, r, h, tls_buffer, tx_buffer, HTTPC_TX_SIZE)) {
        close(fd);
        return -1;
    }
    c->family = (uint8_t)peer.sa.sa_family;
    c->proxy = UTS_HAS_USEPROXY ? r->connected_proxy : NULL;
    c->io = (struct loop_fd){.fd = fd, .events = EPOLLIN, .cb = io_ready};
    if (loop_add(&c->io)) {
        httpc_cancel(c);
        return -1;
    }
    connected(c);
    if (!c->error && send_request(c))
        fail(c, "connection reset");
    arm(c);
    return 0;
}
