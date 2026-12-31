/* Forward an approved web request to the local Unix socket with bounded buffering. */
#include "base/fmt.h"
#include "base/loop.h"
#include "base/sock.h"
#include "conn/conn.h"
#include "engine/engine.h"
#include "localapi/localapi.h"
#include "localapi/localapi_web_internal.h"
#include "proto/http1.h"
#include "tailcfg/tailcfg.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

static const char *web_socket;

void localapi_web_init(const char *socket)
{
    web_socket = socket;
    engine_quad100_web_set(localapi_web_accept);
}

void localapi_web_proxy_abort(struct web_conn *c)
{
    conn_close(&c->upstream);
}

static int proxy_header(void *ctx, const char *name, const char *value)
{
    struct web_conn *c = ctx;
    if (!c->proxy_head && !strcmp(name, "content-type") &&
        fmt_copy(c->type, sizeof c->type, value) >= sizeof c->type)
        return -1;
    return 0;
}

static int proxy_head(void *ctx)
{
    struct web_conn *c = ctx;
    c->proxy_head = 1;
    c->out_len =
        localapi_web_response_head(c, c->parser.status, *c->type ? c->type : NULL, NULL, NULL);
    return c->out_len == 0;
}

static int proxy_body(void *ctx, const uint8_t *p, size_t n)
{
    struct web_conn *c = ctx;
    if (n > sizeof c->out - c->out_len)
        return -1;
    memcpy(c->out + c->out_len, p, n);
    c->out_len += n;
    return 0;
}

static void failed(struct web_conn *c)
{
    localapi_web_proxy_abort(c);
    if (c->proxy_head)
        localapi_web_close(c);
    else
        localapi_web_reply_error(c, 502, "LocalAPI request failed");
}

static void receive(struct web_conn *c)
{
    if (c->out_len)
        return; /* The browser's writable callback resumes us. */
    uint8_t data[1024];
    ssize_t n = conn_read(&c->upstream, data, sizeof data);
    if (n < 0 && errno == EAGAIN)
        return;
    if (n < 0) {
        failed(c);
        return;
    }
    size_t used;
    int rc = http1_feed(&c->parser, data, (size_t)n, &used);
    if (rc == HTTP1_DONE) {
        c->proxy_done = 1;
        localapi_web_proxy_abort(c);
    } else if (rc != HTTP1_MORE || !n) {
        failed(c);
        return;
    }
    if (c->out_len || c->proxy_done)
        conn_wake(&c->stream);
    else
        conn_wake(&c->upstream);
}

static int write_request(struct web_conn *c)
{
    while (c->out_sent < c->out_len || c->body_sent < c->body_len) {
        int head = c->out_sent < c->out_len;
        size_t *offset = head ? &c->out_sent : &c->body_sent;
        const char *data = head ? c->out : c->body;
        size_t len = head ? c->out_len : c->body_len;
        ssize_t n = conn_write(&c->upstream, data + *offset, len - *offset);
        if (n < 0 && errno == EAGAIN)
            return 0;
        if (n <= 0) {
            failed(c);
            return 0;
        }
        *offset += (size_t)n;
    }
    c->out_sent = c->out_len = 0;
    c->type[0] = 0;
    c->state = WEB_PROXY_READ;
    http1_init(&c->parser, proxy_header, proxy_body, c);
    c->parser.headers_done = proxy_head;
    c->parser.no_body = !strcmp(c->method, "HEAD");
    return 1;
}

static void proxy_ready(struct conn *upstream, unsigned events)
{
    (void)events;
    struct web_conn *c = container_of(upstream, struct web_conn, upstream);
    if (c->state == WEB_PROXY_SEND && !write_request(c))
        return;
    receive(c);
}

void localapi_web_proxy(struct web_conn *c, const char *path)
{
    c->out_len = fmt(c->out, sizeof c->out,
                     "%s /localapi/v0/%s HTTP/1.1\r\nHost: local-tailscaled.sock\r\n"
                     "Tailscale-Cap: " TS_CAP_VERSION "\r\nContent-Length: %zu\r\n"
                     "Connection: close\r\n\r\n",
                     c->method, path, c->body_len);
    if (c->out_len >= sizeof c->out) {
        failed(c);
        return;
    }
    int fd = sock_unix_connect(web_socket);
    c->upstream.ready = proxy_ready;
    if (fd < 0 || conn_adopt(&c->upstream, fd)) {
        failed(c);
        return;
    }
    c->state = WEB_PROXY_SEND;
    conn_wake(&c->upstream);
}
