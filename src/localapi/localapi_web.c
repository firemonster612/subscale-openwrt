/* Read one bounded web request and drive asynchronous or streamed replies.
 * After Tailscale v1.104.7 client/web/web.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/lit.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "httpfile/web_assets.h"
#include "localapi/localapi_internal.h"
#include "localapi/localapi_web_internal.h"
#include "proto/http1.h"
#include "proto/http_date.h"
#include "proto/json_write.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

static struct web_conn web_connections[WEB_CONNECTIONS];
static int web_started;

void localapi_web_close(struct web_conn *c)
{
    localapi_web_auth_cancel(c);
    localapi_web_proxy_abort(c);
    conn_close(&c->stream);
    loop_timer_stop(&c->deadline);
    c->state = WEB_FREE;
}

void localapi_web_stop(void)
{
    if (!web_started)
        return;
    for (unsigned i = 0; i < WEB_CONNECTIONS; i++)
        if (web_connections[i].state != WEB_FREE)
            localapi_web_close(&web_connections[i]);
    localapi_web_auth_clear();
    web_started = 0;
}

static void expire(struct loop_timer *t)
{
    localapi_web_close(container_of(t, struct web_conn, deadline));
}

static void read_cookie(struct web_conn *c, const char *text)
{
    while (*text && !c->cookie[0]) {
        text += strspn(text, " \t;");
        size_t n = strcspn(text, ";");
        if (n == sizeof WEB_SESSION_COOKIE + WEB_SESSION_ID_SIZE - 1 &&
            !memcmp(text, LIT(WEB_SESSION_COOKIE "="))) {
            memcpy(c->cookie, text + sizeof WEB_SESSION_COOKIE, WEB_SESSION_ID_SIZE - 1);
            c->cookie[WEB_SESSION_ID_SIZE - 1] = 0;
        }
        text += n;
    }
}

static int on_header(void *ctx, const char *name, const char *value)
{
    struct web_conn *c = ctx;
    if (c->headers_done)
        return 0;
    if (!strcmp(name, ":path")) {
        if (value[0] != '/' || fmt_copy(c->path, sizeof c->path, value) >= sizeof c->path)
            return -1;
    } else if (!strcmp(name, ":method"))
        return fmt_copy(c->method, sizeof c->method, value) >= sizeof c->method ? -1 : 0;
    else if (!strcmp(name, "host"))
        return *c->host || fmt_copy(c->host, sizeof c->host, value) >= sizeof c->host ? -1 : 0;
    else if (!strcmp(name, "origin"))
        return *c->origin || fmt_copy(c->origin, sizeof c->origin, value) >= sizeof c->origin ? -1
                                                                                              : 0;
    else if (!strcmp(name, "sec-fetch-site"))
        return *c->fetch_site ||
                fmt_copy(c->fetch_site, sizeof c->fetch_site, value) >= sizeof c->fetch_site
            ? -1
            : 0;
    else if (!strcmp(name, "content-type"))
        return fmt_copy(c->type, sizeof c->type, value) >= sizeof c->type ? -1 : 0;
    else if (!strcmp(name, "cookie"))
        read_cookie(c, value);
    else
        web_assets_header(&c->asset.request, name, value);
    return 0;
}

static int on_headers_done(void *ctx)
{
    struct web_conn *c = ctx;
    c->headers_done = 1;
    return c->parser.has_length && c->parser.remaining > sizeof c->body ? -1 : 0;
}

static int on_body(void *ctx, const uint8_t *p, size_t n)
{
    struct web_conn *c = ctx;
    if (n > sizeof c->body - c->body_len)
        return -1;
    memcpy(c->body + c->body_len, p, n);
    c->body_len += n;
    return 0;
}

static size_t response_head(struct web_conn *c, unsigned status, const struct http1_header *extra,
                            size_t extra_count)
{
    static const char csp[] =
        "default-src 'self'; img-src * data:; script-src 'self' "
        "'sha384-CW2AYVfS14P7QHZN27thEkMLKiCj3YNURPoLc1elwiEkMVHeuYTWkJOEki1F3nZc'";
    char date[30];
    struct http1_header h[6 + WEB_ASSET_HEADERS] = {{"Connection", "close"}};
    size_t count = 1;
    if (status != 204 || strcmp(c->path, "/ok") != 0 || strcmp(c->method, "GET") != 0) {
        h[count++] = (struct http1_header){"Content-Security-Policy", csp};
        h[count++] = (struct http1_header){"Cross-Origin-Resource-Policy", "same-origin"};
        h[count++] = (struct http1_header){"X-Frame-Options", "DENY"};
    }
    for (size_t i = 0; i < extra_count; i++)
        h[count++] = extra[i];
    if (status >= 400)
        h[count++] = (struct http1_header){"X-Content-Type-Options", "nosniff"};
    if (!http_date_format(date, loop_wall_clock().tv_sec))
        h[count++] = (struct http1_header){"Date", date};
    return http1_response_head(c->out, sizeof c->out, status, h, count);
}

size_t localapi_web_response_head(struct web_conn *c, unsigned status, const char *type,
                                  const char *cookie, const char *length)
{
    struct http1_header extra[3];
    size_t count = 0;
    if (type)
        extra[count++] = (struct http1_header){"Content-Type", type};
    if (length)
        extra[count++] = (struct http1_header){"Content-Length", length};
    if (cookie)
        extra[count++] = (struct http1_header){"Set-Cookie", cookie};
    return response_head(c, status, extra, count);
}

static void begin_reply(struct web_conn *c, size_t n)
{
    if (!n) {
        localapi_web_close(c);
        return;
    }
    c->state = WEB_REPLY;
    c->out_sent = 0;
    c->out_len = n;
    conn_wake(&c->stream);
}

void localapi_web_asset(struct web_conn *c)
{
    const struct web_asset_request request = c->asset.request;
    struct web_asset_reply *reply = &c->asset.reply;
    web_assets_open(reply, &request, c->method, c->path);
    reply->chunked &= c->parser.minor != 0;
    struct http1_header headers[WEB_ASSET_HEADERS];
    size_t count = web_assets_headers(reply, headers);
    begin_reply(c, response_head(c, reply->status, headers, count));
    if (c->state == WEB_REPLY)
        c->state = WEB_ASSET;
}

void localapi_web_redirect(struct web_conn *c, const char *host)
{
    char location[sizeof c->path + NETADDR_PORT_TEXT_MAX + 2];
    fmt(location, sizeof location, "//%s%s", host, c->path);
    const struct http1_header h[] = {{"Location", location}, {"Connection", "close"}};
    begin_reply(c, http1_response_head(c->out, sizeof c->out, 301, h, sizeof h / sizeof h[0]));
}

static void reply_bytes(struct web_conn *c, unsigned status, const char *type, const char *body,
                        size_t len, const char *cookie)
{
    char length[24];
    fmt(length, sizeof length, "%zu", len);
    size_t n = localapi_web_response_head(c, status, type, cookie, status == 204 ? NULL : length);
    if (n && strcmp(c->method, "HEAD") != 0) {
        if (len > sizeof c->out - n) {
            localapi_web_reply_error(c, 500, "response too large");
            return;
        }
        memcpy(c->out + n, body, len);
        n += len;
    }
    begin_reply(c, n);
}

void localapi_web_reply(struct web_conn *c, unsigned status, const char *type, const char *body,
                        size_t len)
{
    reply_bytes(c, status, type, body, len, NULL);
}

void localapi_web_reply_error(struct web_conn *c, unsigned status, const char *message)
{
    char body[512];
    size_t n = fmt(body, sizeof body, "%s\n", message);
    localapi_web_reply(c, status, "text/plain; charset=utf-8", body, n);
}

void localapi_web_reply_json(struct web_conn *c, const struct json_w *w, const char *cookie)
{
    if (w->overflow || w->len >= w->cap) {
        localapi_web_reply_error(c, 500, "response too large");
        return;
    }
    w->buf[w->len] = '\n';
    reply_bytes(c, 200, "application/json", w->buf, w->len + 1, cookie);
}

void localapi_web_reply_steps(struct web_conn *c, const struct localapi_steps *steps,
                              const void *cursor, size_t len)
{
    localapi_steps_init(&c->progress, steps, cursor, len);
    begin_reply(c, localapi_web_response_head(c, 200, steps->type, NULL, NULL));
}

static void read_request(struct web_conn *c)
{
    for (unsigned i = 0; i < 8; i++) {
        uint8_t data[2048];
        ssize_t n = conn_read(&c->stream, data, sizeof data);
        if (n < 0 && errno == EAGAIN)
            return;
        if (n <= 0) {
            localapi_web_close(c);
            return;
        }
        size_t used;
        int rc = http1_feed(&c->parser, data, (size_t)n, &used);
        if (c->parser.headers > WEB_HEADERS_MAX || (rc != HTTP1_MORE && rc != HTTP1_DONE)) {
            localapi_web_reply_error(c, 400, "bad request");
            return;
        }
        if (rc == HTTP1_DONE) {
            localapi_web_handle(c);
            return;
        }
    }
    conn_wake(&c->stream);
}

static size_t next_asset(struct web_conn *c)
{
    struct web_asset_reply *r = &c->asset.reply;
    size_t cap = r->chunked ? sizeof c->out - 16 : sizeof c->out;
    ssize_t n = web_assets_read(r, c->out, cap);
    if (n < 0)
        return 0;
    if (!r->chunked)
        return (size_t)n;
    if (!n)
        r->chunked = 0;
    return http1_chunk_frame(c->out, (size_t)n, sizeof c->out);
}

static void write_reply(struct web_conn *c)
{
    for (unsigned i = 0; i < 8; i++) {
        if (c->out_sent != c->out_len) {
            ssize_t n = conn_write(&c->stream, c->out + c->out_sent, c->out_len - c->out_sent);
            if (n < 0 && errno == EAGAIN)
                return;
            if (n <= 0) {
                localapi_web_close(c);
                return;
            }
            c->out_sent += (size_t)n;
            continue;
        }
        c->out_sent = c->out_len = 0;
        if (c->state == WEB_PROXY_READ && !c->proxy_done) {
            conn_wake(&c->upstream);
            return;
        }
        if (c->state == WEB_REPLY && c->progress.how) {
            size_t n = localapi_steps_piece(&c->progress, c->out, sizeof c->out);
            if (n && n <= sizeof c->out) {
                c->out_len = n;
                continue;
            }
        }
        if (c->state == WEB_ASSET) {
            c->out_len = next_asset(c);
            if (c->out_len)
                continue;
        }
        localapi_web_close(c);
        return;
    }
    conn_wake(&c->stream);
}

static void ready(struct conn *stream, unsigned events)
{
    struct web_conn *c = container_of(stream, struct web_conn, stream);
    if (c->state == WEB_REQUEST)
        read_request(c);
    else if (c->state == WEB_REPLY || c->state == WEB_PROXY_READ || c->state == WEB_ASSET)
        write_reply(c);
    else if (events & CONN_HUP)
        localapi_web_close(c);
}

static struct web_conn *connection_slot(void)
{
    struct web_conn *oldest = NULL;
    for (unsigned i = 0; i < WEB_CONNECTIONS; i++) {
        struct web_conn *c = &web_connections[i];
        if (c->state == WEB_FREE)
            return c;
        if (c->state == WEB_REQUEST && (!oldest || c->deadline.when < oldest->deadline.when))
            oldest = c;
    }
    if (oldest)
        localapi_web_close(oldest);
    return oldest;
}

struct conn *localapi_web_accept(const struct netaddr *peer)
{
    struct web_conn *c = connection_slot();
    if (!c)
        return NULL;
    c->stream.ready = ready;
    c->peer = *peer;
    c->state = WEB_REQUEST;
    c->deadline.cb = expire;
    c->headers_done = c->proxy_head = c->proxy_done = 0;
    c->body_len = c->body_sent = c->out_len = c->out_sent = 0;
    c->method[0] = c->path[0] = c->host[0] = c->origin[0] = 0;
    c->fetch_site[0] = c->cookie[0] = c->type[0] = 0;
    c->progress.how = NULL;
    c->asset.request = (struct web_asset_request){0};
    http1_init_request(&c->parser, on_header, on_body, c);
    c->parser.headers_done = on_headers_done;
    loop_timer_set(&c->deadline, WEB_REQUEST_TIMEOUT_MS);
    if (!web_started) {
        localapi_web_metric("web_client_initialization");
        web_started = 1;
    }
    return &c->stream;
}
