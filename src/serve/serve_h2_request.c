/* Adapt HTTP/2 request fields and flow-controlled uploads to the shared Serve exchange. */
#include "base/fmt.h"
#include "base/lit.h"
#include "base/parse.h"
#include "netmap/netmap.h"
#include "proto/http1.h"
#include "serve/serve_h2.h"
#include "serve/serve_h2_internal.h"
#include "serve/serve_http_internal.h"
#include "serve/serve_internal.h"
#include "serveconfig/serve_config.h"
#include <errno.h>
#include <nghttp2/nghttp2.h>
#include <stddef.h>
#include <string.h>
#include <sys/types.h>

int serve_h2_request_field(struct serve_h2_stream *s, const nghttp2_frame *frame, const char *name,
                           const char *value)
{
    size_t nn = strlen(name) + 1, vn = strlen(value) + 1;
    s->header_cost += nn + vn - 2 + SERVE_H2_HEADER_COST;
    if (s->header_cost > SERVE_HEAD_MAX)
        return serve_h2_reset(s, NGHTTP2_ENHANCE_YOUR_CALM);
    /* Go's ReverseProxy clones the request before reading the incoming trailers. */
    if (frame->headers.cat == NGHTTP2_HCAT_HEADERS)
        return 0;
    struct serve_http_conn *c = s->http;
    char *at = c->head + c->exchange.head_used;
    memcpy(at, name, nn);
    memcpy(at + nn, value, vn);
    c->exchange.head_used += nn + vn;
    return 0;
}

static const char *field_value(const struct serve_http_conn *c, const char *key)
{
    const char *end = c->head + c->exchange.head_used;
    for (const char *name = c->head; name < end;) {
        const char *value = name + strlen(name) + 1;
        if (!strcmp(name, key))
            return value;
        name = value + strlen(value) + 1;
    }
    return NULL;
}

static int expects_continue(const struct serve_http_conn *c)
{
    const char *limit = c->head + c->exchange.head_used;
    for (const char *name = c->head; name < limit;) {
        const char *value = name + strlen(name) + 1;
        if (!strcmp(name, "expect") && http1_header_token(value, "100-continue"))
            return 1;
        name = value + strlen(value) + 1;
    }
    return 0;
}

static void cookies(struct serve_head *h, const struct serve_http_conn *c)
{
    const char *limit = c->head + c->exchange.head_used;
    int seen = 0;
    for (const char *name = c->head; name < limit;) {
        const char *value = name + strlen(name) + 1;
        if (!strcmp(name, "cookie")) {
            if (h->len >= sizeof h->data) {
                h->error = 1;
                return;
            }
            h->len += fmt(h->data + h->len, sizeof h->data - h->len, "%s%s",
                          seen ? "; " : "Cookie: ", value);
            seen = 1;
        }
        name = value + strlen(value) + 1;
    }
    if (seen && h->len < sizeof h->data)
        h->len += fmt(h->data + h->len, sizeof h->data - h->len, "\r\n");
}
int serve_h2_request_head(struct serve_h2_stream *s)
{
    struct serve_http_conn *c = s->http;
    const char *method = field_value(c, ":method");
    const char *path = field_value(c, ":path");
    const char *host = field_value(c, ":authority");
    if (!host)
        host = field_value(c, "host");
    if (!method || !path || !host || strpbrk(path, " \t\r\n") ||
        (*path != '/' && strcmp(path, "*") != 0))
        return serve_h2_reset(s, NGHTTP2_PROTOCOL_ERROR);
    const char *content_type = field_value(c, "content-type");
    static const char grpc[] = "application/grpc";
    if (content_type && !strncmp(content_type, grpc, sizeof grpc - 1)) {
        char suffix = content_type[sizeof grpc - 1];
        c->exchange.grpc = !suffix || suffix == '+' || suffix == ';';
    }
    struct serve_head *h = serve_head_scratch();
    h->len = fmt(h->data, sizeof h->data, "%s %s HTTP/1.1\r\n", method, path);
    h->error = 0;
    h->packed = 0;
    serve_head_field(h, "Host", host);
    const char *length = field_value(c, "content-length");
    s->request_chunked = !s->bodiless && (!length || field_value(c, "trailer"));
    if (s->request_chunked && length &&
        parse_u64(length, strlen(length), 10, &c->exchange.h2_content_length))
        return serve_h2_reset(s, NGHTTP2_PROTOCOL_ERROR);
    s->expect_continue = expects_continue(c);
    const char *limit = c->head + c->exchange.head_used;
    for (const char *name = c->head; name < limit;) {
        const char *value = name + strlen(name) + 1;
        if (*name != ':' && strcmp(name, "host") != 0 && strcmp(name, "cookie") != 0 &&
            (!s->request_chunked || strcmp(name, "content-length") != 0) &&
            (!s->expect_continue || strcmp(name, "expect") != 0))
            serve_head_field(h, name, value);
        name = value + strlen(value) + 1;
    }
    cookies(h, c);
    if (s->request_chunked)
        serve_head_field(h, "Transfer-Encoding", "chunked");
    if (h->error || h->len + 2 > sizeof h->data)
        return serve_h2_reset(s, NGHTTP2_ENHANCE_YOUR_CALM);
    memcpy(h->data + h->len, LIT("\r\n"));
    c->exchange.head_used = h->len + 2;
    memcpy(c->head, h->data, c->exchange.head_used);
    struct serve_view config;
    const struct netmap *map = serve_current(&config);
    serve_http_dispatch(c, map, config);
    return 0;
}

static int send_continue(struct serve_h2_stream *s)
{
    if (!s->expect_continue)
        return 0;
    s->expect_continue = 0;
    if (s->response_head)
        return 0;
    nghttp2_nv status = serve_h2_field(":status", "100");
    if (nghttp2_submit_headers(s->session->io.wire, 0, s->id, NULL, &status, 1, NULL))
        return -1;
    serve_http_wake(s->http);
    return 0;
}

ssize_t serve_h2_read(struct serve_http_conn *c, void *data, size_t cap)
{
    struct serve_h2_stream *s = c->h2_stream;
    struct serve_h2 *h = s->session;
    if (send_continue(s)) {
        errno = EIO;
        return -1;
    }
    serve_h2_refill(s);
    if (s->delivered) {
        if (nghttp2_session_consume(h->io.wire, s->id, s->delivered)) {
            h->failed = 1;
            errno = EIO;
            return -1;
        }
        s->delivered = 0;
        serve_http_wake(h->front);
    }
    if (!s->received) {
        if (s->request_end) {
            if (!s->request_chunked || s->final_chunk)
                return 0;
            s->final_chunk = 1;
            return (ssize_t)http1_chunk_frame(data, 0, cap);
        }
        errno = EAGAIN;
        return -1;
    }
    size_t limit = s->request_chunked ? cap - sizeof "FFFF\r\n\r\n" : cap;
    size_t n = s->received < limit ? s->received : limit;
    memcpy(data, s->input, n);
    s->received -= n;
    memmove(s->input, s->input + n, s->received);
    s->delivered = n;
    return s->request_chunked ? (ssize_t)http1_chunk_frame(data, n, cap) : (ssize_t)n;
}
