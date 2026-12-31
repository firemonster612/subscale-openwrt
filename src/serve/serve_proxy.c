/* Rewrite complete HTTP heads and start system backend dials for serve proxies.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/hex.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include "base/stream.h"
#include "netmap/netmap.h"
#include "proto/http1.h"
#include "serve/serve_h2.h"
#include "serve/serve_http_internal.h"
#include "serve/serve_internal.h"
#include "serveconfig/serve_config.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>

/* The head a rewrite writes; serve_proxy_request and serve_proxy_response each fill it
 * and copy it to c->head before they return. */
static struct serve_head serve_proxy_out;
struct serve_head *serve_head_scratch(void)
{
    return &serve_proxy_out;
}
/* What a head rewrite's field callbacks need: the head whose Connection field names the
 * hop-by-hop fields, and the head they write. */
struct serve_rewrite {
    const struct serve_http_request *r;
    struct serve_head *out;
};

static int request_field(void *ctx, const char *name, const char *value)
{
    struct serve_rewrite *w = ctx;
    if (!strcmp(name, "te") && http1_header_token(value, "trailers")) {
        serve_head_field(w->out, "Te", "trailers");
        return w->out->error;
    }
    if (*name == ':' || !strcmp(name, "host") || http1_hop_header(name, w->r->connection) ||
        !strcmp(name, "content-length") || !strcmp(name, "transfer-encoding") ||
        !strcmp(name, "x-forwarded-for") || !strcmp(name, "x-forwarded-host") ||
        !strcmp(name, "x-forwarded-proto") || !strcmp(name, "forwarded") ||
        serve_proxy_identity_field(name))
        return 0;
    serve_head_field(w->out, name, value);
    return w->out->error;
}
static int response_field(void *ctx, const char *name, const char *value)
{
    struct serve_rewrite *w = ctx;
    if (!http1_hop_header(name, w->r->connection) && strcmp(name, "content-length") != 0 &&
        strcmp(name, "transfer-encoding") != 0)
        serve_head_field(w->out, name, value);
    return w->out->error;
}
static int finish_head(struct serve_http_conn *c, struct serve_head *h)
{
    if (h->error)
        return -1;
    if (!h->packed) {
        if (h->len + 2 >= sizeof h->data)
            return -1;
        memcpy(h->data + h->len, "\r\n", 2);
        h->len += 2;
    }
    memcpy(c->head, h->data, h->len);
    c->exchange.head_used = h->len;
    c->exchange.head_sent = 0;
    return 0;
}
static int framing_field(void *ctx, const char *name, const char *value)
{
    struct serve_head *h = ctx;
    serve_head_field(h, name, value);
    return h->error;
}
static size_t raw_prefix(const char *raw, size_t decoded)
{
    size_t at = 0;
    while (decoded-- && raw[at])
        at += raw[at] == '%' ? 3 : 1;
    return at;
}
static int noncanonical_path(const char *raw, const char *decoded)
{
    for (const unsigned char *s = (const unsigned char *)decoded; *s; s++) {
        unsigned c = *s;
        if (serve_path_plain(*s)) {
            if (*raw++ != (char)c)
                return 1;
        } else {
            if (*raw != '%' || raw[1] != hex_upper[c >> 4] || raw[2] != hex_upper[c & 15])
                return 1;
            raw += 3;
        }
    }
    return *raw != 0;
}
/* Write the backend's request-target for r into target, cap bytes, NUL-terminated when it
 * fits. Returns its length, which may exceed cap, or -1 (a 404) when the path leaves the
 * mount or the target alone would not fit a request head. */
static int proxy_path(char *target, size_t cap, const char *base, struct serve_http_request *r,
                      const char *mount)
{
    char *query = strchr(r->origin, '?');
    if (query)
        *query++ = 0;
    const char *raw = r->origin;
    if (strcmp(r->path, "/") != 0) {
        size_t n = strlen(mount);
        if (n && mount[n - 1] == '/')
            n--;
        if (strncmp(r->path, mount, n) != 0)
            return -1;
        if (noncanonical_path(raw, r->path) && strncmp(raw, mount, n) != 0)
            return -1;
        raw += raw_prefix(raw, n);
    }
    char *fixed = strchr(base, '?');
    size_t bn = fixed ? (size_t)(fixed - base) : strlen(base);
    if (fixed)
        fixed++;
    int slash = bn && base[bn - 1] == '/';
    if (*raw && slash && *raw == '/')
        raw++;
    size_t len = fmt(target, cap, "%.*s%s%s%s%s%s%s", (int)bn, base,
                     *raw && !slash && *raw != '/' ? "/" : "", raw, fixed || query ? "?" : "",
                     fixed ? fixed : "", fixed && *fixed && query ? "&" : "", query ? query : "");
    if (!bn && !*raw && (fixed || query)) {
        if (len + 1 >= SERVE_HEAD_MAX)
            return -1;
        if (len + 1 < cap) {
            memmove(target + 1, target, len + 1);
            target[0] = '/';
        }
        len++;
    }
    if (!len)
        len = fmt(target, cap, "/");
    return len >= SERVE_HEAD_MAX ? -1 : (int)len;
}
/* Splits a Proxy value into the backend host, left in value, and the base URL path. */
static int proxy_target(char *value, char base[SERVE_STRING_MAX + 1], struct serve_http_conn *c,
                        const char **authority)
{
    char *host = value;
    c->backend.scheme = SERVE_BACKEND_HTTP;
    c->stream.prefer_ipv6 = 0;
    if (!strncmp(host, LIT("unix:"))) {
        if (!c->exchange.grpc || !host[5])
            return -1;
        /* Go's cleartext transport dials its synthetic URL and skips DialTLSContext. */
        memcpy(value, "localhost", sizeof "localhost");
        memcpy(c->backend.name, "localhost", sizeof "localhost");
        *authority = value;
        *base = 0;
        c->backend.scheme = SERVE_BACKEND_H2C;
        c->stream.backend_port = 80;
        c->stream.prefer_ipv6 = 1;
        return 0;
    }
    if (!strncmp(host, LIT("http://"))) {
        host += 7;
        if (c->exchange.grpc)
            c->backend.scheme = SERVE_BACKEND_H2C;
    } else if (!strncmp(host, LIT("https://"))) {
        host += 8;
        c->backend.scheme = SERVE_BACKEND_HTTPS;
    } else if (!strncmp(host, LIT("https+insecure://"))) {
        host += 17;
        c->backend.scheme = SERVE_BACKEND_HTTPS_INSECURE;
    } else if (strstr(host, "://"))
        return -1;
    char *path = host + strcspn(host, "/?#");
    memcpy(base, path, strlen(path) + 1);
    *path = 0;
    c->stream.backend_port = c->backend.scheme <= SERVE_BACKEND_H2C ? 80 : 443;
    char *port = host[0] == '[' ? strchr(host, ']') : strrchr(host, ':');
    if (port && *port == ']') {
        *port++ = 0;
        host++;
        if (*port && *port != ':')
            return -1;
    }
    if (port && *port == ':') {
        uint64_t n;
        *port++ = 0;
        if (parse_u64(port, strlen(port), 10, &n) || !n || n > UINT16_MAX)
            return -1;
        c->stream.backend_port = (uint16_t)n;
    } else if (!strchr(host, '.') && strspn(host, "0123456789") == strlen(host)) {
        uint64_t n;
        if (parse_u64(host, strlen(host), 10, &n) || !n || n > UINT16_MAX)
            return -1;
        c->stream.backend_port = (uint16_t)n;
        host = "127.0.0.1";
    }
    if (!*host || strchr(host, '@') || strchr(host, '#'))
        return -1;
    if (fmt_copy(c->backend.name, sizeof c->backend.name, host) >= sizeof c->backend.name)
        return -1;
    memmove(value, host, strlen(host) + 1);
    return 0;
}
static int request_start(struct serve_head *h, struct serve_http_request *r, const char *authority,
                         const char *base, const char *mount)
{
    if (h->packed) {
        serve_head_field(h, ":method", r->method);
        serve_head_field(h, ":scheme", "http");
        serve_head_field(h, ":authority", authority);
        if (h->error || h->len + sizeof ":path" >= sizeof h->data)
            return -1;
        memcpy(h->data + h->len, ":path", sizeof ":path");
        h->len += sizeof ":path";
    } else
        h->len = fmt(h->data, sizeof h->data, "%s ", r->method);
    size_t cap = sizeof h->data - h->len;
    int path = proxy_path(h->data + h->len, cap, base, r, mount);
    if (path < 0)
        return -1;
    if ((size_t)path >= cap) {
        h->error = 1;
        return 0;
    }
    h->len += (size_t)path;
    if (h->packed)
        h->len++; /* path terminator */
    else {
        h->len += fmt(h->data + h->len, sizeof h->data - h->len, " HTTP/1.1\r\n");
        serve_head_field(h, "Host", authority);
    }
    return 0;
}
void serve_proxy_request(struct serve_http_conn *c, const struct netmap *map,
                         struct serve_http_request *r, struct serve_view handler, const char *mount)
{
    char target[SERVE_STRING_MAX + 1], base[SERVE_STRING_MAX + 1];
    const char *authority = r->host;
    size_t len;
    if (serve_config_string(serve_config_member(handler, SERVE_FIELD_PROXY), target, &len) ||
        proxy_target(target, base, c, &authority)) {
        serve_http_error(c, 502);
        return;
    }
    struct serve_head *h = &serve_proxy_out;
    h->len = 0;
    h->error = 0;
    h->packed = c->backend.scheme == SERVE_BACKEND_H2C;
    if (request_start(h, r, authority, base, mount)) {
        serve_http_error(c, 404);
        return;
    }
    struct serve_rewrite rewrite = {r, h};
    if (serve_http_parse(c, SERVE_CLIENT, request_field, &rewrite) < 0) {
        serve_http_error(c, 431);
        return;
    }
    /* A hop-by-hop Expect is dropped, and an HTTP/1.0 client cannot take a 100 Continue. */
    if (r->expect && !http1_hop_header("expect", r->connection) &&
        !c->exchange.done[SERVE_CLIENT] && c->exchange.parser[SERVE_CLIENT].minor)
        c->exchange.expect = SERVE_CONTINUE_WAIT;
    if (!h->packed || !c->exchange.parser[SERVE_CLIENT].chunked)
        (void)http1_write_framing(&c->exchange.parser[SERVE_CLIENT], framing_field, h);
    if (c->backend.scheme == SERVE_BACKEND_H2C && c->exchange.h2_content_length) {
        char length[21];
        fmt(length, sizeof length, "%llu", (unsigned long long)c->exchange.h2_content_length);
        serve_head_field(h, "Content-Length", length);
    }
    if (!c->exchange.parser[SERVE_CLIENT].has_length && !c->exchange.parser[SERVE_CLIENT].chunked &&
        (!strcmp(r->method, "POST") || !strcmp(r->method, "PUT") || !strcmp(r->method, "PATCH")))
        serve_head_field(h, "Content-Length", "0");
    char ip[NETADDR_TEXT_MAX];
    if (netaddr_format(&c->peer, ip, sizeof ip)) {
        serve_http_error(c, 500);
        return;
    }
    if (serve_http_sni(c))
        serve_head_field(h, "X-Forwarded-Proto", "https");
    serve_head_field(h, "X-Forwarded-Host", r->host);
    serve_head_field(h, "X-Forwarded-For", ip);
    serve_proxy_identity(h, map, c, serve_config_member(handler, SERVE_FIELD_ACCEPT_APP_CAPS));
    if (!h->packed && *r->upgrade && http1_header_token(r->connection, "upgrade")) {
        memcpy(c->exchange.upgrade, r->upgrade, strlen(r->upgrade) + 1);
        serve_head_field(h, "Connection", "Upgrade");
        serve_head_field(h, "Upgrade", r->upgrade);
    }
    if (finish_head(c, h)) {
        serve_http_error(c, 431);
        return;
    }
    serve_proxy_dial(c, target);
}
static int decode_chunk(void *ctx, const uint8_t *data, size_t n)
{
    struct serve_http_conn *c = ctx;
    struct stream_buffer *b = serve_stream_buffer(&c->stream, SERVE_BACKEND);
    memmove(b->data + b->used, data, n);
    b->used += n;
    return 0;
}
int serve_proxy_response(struct serve_http_conn *c)
{
    struct serve_http_request *r = serve_http_metadata(c, SERVE_BACKEND);
    if (!r)
        return -1;
    unsigned code = c->exchange.parser[SERVE_BACKEND].status;
    if (code == 101 &&
        (!*c->exchange.upgrade || strcasecmp(c->exchange.upgrade, r->upgrade) != 0 ||
         !http1_header_token(r->connection, "upgrade")))
        return -1;
    if (code >= 200 && c->exchange.expect != SERVE_CONTINUE_NONE &&
        (!c->exchange.done[SERVE_CLIENT] || c->exchange.valid[SERVE_CLIENT]))
        c->exchange.expect = SERVE_CONTINUE_ABANDONED;
    if (code >= 200 &&
        (c->exchange.expect == SERVE_CONTINUE_ABANDONED ||
         (!c->exchange.parser[SERVE_BACKEND].has_length &&
          !c->exchange.parser[SERVE_BACKEND].chunked && !c->exchange.is_head && code != 204 &&
          code != 304)))
        c->exchange.close_after = 1;
    struct serve_head *h = &serve_proxy_out;
    memset(h, 0, sizeof *h);
    /* An HTTP/1.0 client gets an HTTP/1.0 response, de-chunked and closed. */
    unsigned minor = serve_http_response_minor(c);
    h->len = http1_status_line(h->data, sizeof h->data, minor, code);
    struct serve_rewrite rewrite = {r, h};
    if (!h->len || serve_http_parse(c, SERVE_BACKEND, response_field, &rewrite) < 0)
        return -1;
    struct http1 *p = &c->exchange.parser[SERVE_BACKEND];
    if ((!minor || c->h2_stream) && p->chunked) {
        p->body = decode_chunk;
        p->ctx = c;
        if (c->h2_stream) {
            /* Once the head is sent, c->head holds the body's lines and the trailers kept. */
            p->header = serve_h2_response_trailer;
            p->line_buffer = c->head;
            p->line_cap = sizeof c->head;
        }
    } else if (code >= 200 && code != 204 && code != 304)
        (void)http1_write_framing(&c->exchange.parser[SERVE_BACKEND], framing_field, h);
    if (code == 101) {
        serve_head_field(h, "Connection", "Upgrade");
        serve_head_field(h, "Upgrade", r->upgrade);
    } else if (code >= 200 && c->exchange.close_after)
        serve_head_field(h, "Connection", "close");
    return finish_head(c, h);
}
