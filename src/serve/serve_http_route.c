/* Parse a request head, select the reference's host and longest ancestor mount, and dispatch.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/lit.h"
#include "base/url.h"
#include "netmap/netmap.h"
#include "proto/http1.h"
#include "serve/serve_http_internal.h"
#include "serve/serve_internal.h"
#include "serveconfig/serve_config.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>

/* The request record and the line scratch are shared by every connection: each head is
 * parsed and dispatched synchronously. */
static struct serve_http_request serve_http_in;
static char serve_http_mount[SERVE_HEAD_MAX];
static struct serve_scratch serve_http_scratch;

int serve_http_parse(struct serve_http_conn *c, enum serve_side side, http1_header_cb *cb,
                     void *ctx)
{
    struct http1 *p = &c->exchange.parser[side];
    if (side == SERVE_CLIENT)
        http1_init_request(p, cb, NULL, ctx);
    else {
        http1_init(p, cb, NULL, ctx);
        p->no_body = c->exchange.is_head;
        /* Go's ReverseProxy forwards an interim response's fields, as 103's Link. */
        p->informational = 1;
    }
    p->line_buffer = serve_http_scratch.line;
    p->line_cap = sizeof serve_http_scratch.line;
    size_t used;
    int result = http1_feed(p, (const uint8_t *)c->head, c->exchange.head_used, &used);
    p->line_buffer = NULL;
    p->line_cap = 0;
    p->header = NULL;
    p->ctx = NULL;
    c->exchange.done[side] = result == HTTP1_DONE;
    return result < 0 || used != c->exchange.head_used ? -1 : result;
}
static int metadata(void *ctx, const char *name, const char *value)
{
    struct serve_http_request *r = &serve_http_in;
    char *out = NULL;
    size_t cap = 0;
    if (!strcmp(name, ":method")) {
        out = r->method;
        cap = sizeof r->method;
    } else if (!strcmp(name, ":path")) {
        out = r->target;
        cap = sizeof r->target;
    } else if (!strcmp(name, "host")) {
        out = r->host;
        cap = sizeof r->host;
        r->hosts++;
    } else if (!strcmp(name, "connection")) {
        size_t n = strlen(r->connection);
        return fmt(r->connection + n, sizeof r->connection - n, "%s%s", n ? "," : "", value) >=
            sizeof r->connection - n;
    } else if (!strcmp(name, "expect")) {
        r->expect |= http1_header_token(value, "100-continue");
    } else if (!strcmp(name, "upgrade")) {
        int *seen_upgrade = ctx;
        if (*seen_upgrade)
            return 0;
        *seen_upgrade = 1;
        out = r->upgrade;
        cap = sizeof r->upgrade;
    } else if (!strcmp(name, "range")) {
        out = r->range;
        cap = sizeof r->range;
    } else if (!strcmp(name, "if-modified-since")) {
        out = r->modified;
        cap = sizeof r->modified;
    } else if (!strcmp(name, "if-unmodified-since")) {
        out = r->unmodified;
        cap = sizeof r->unmodified;
    } else if (!strcmp(name, "if-range")) {
        out = r->ifrange;
        cap = sizeof r->ifrange;
    } else if (!strcmp(name, "if-match")) {
        out = r->ifmatch;
        cap = sizeof r->ifmatch;
    } else if (!strcmp(name, "if-none-match")) {
        out = r->ifnone;
        cap = sizeof r->ifnone;
    }
    return out && fmt_copy(out, cap, value) >= cap;
}
struct serve_http_request *serve_http_metadata(struct serve_http_conn *c, enum serve_side side)
{
    int seen_upgrade = 0;
    memset(&serve_http_in, 0, sizeof serve_http_in);
    return serve_http_parse(c, side, metadata, &seen_upgrade) < 0 ? NULL : &serve_http_in;
}

void serve_http_clean_path(char *out, const char *path)
{
    size_t n = 1;
    out[0] = '/';
    while (*path) {
        while (*path == '/')
            path++;
        size_t len = strcspn(path, "/");
        if (len == 2 && !memcmp(path, LIT(".."))) {
            while (n > 1 && out[n - 1] != '/')
                n--;
            if (n > 1)
                n--;
        } else if (len && !(len == 1 && *path == '.')) {
            if (n > 1)
                out[n++] = '/';
            memcpy(out + n, path, len);
            n += len;
        }
        path += len;
    }
    out[n] = 0;
}
struct serve_view serve_http_handler(struct serve_view cfg, const struct netmap *map,
                                     const struct serve_http_request *r, uint16_t port,
                                     char mount[SERVE_HEAD_MAX])
{
    char key[SERVE_KEY_MAX];
    size_t n;
    struct serve_view web;
    if (r->service && *r->service)
        web = serve_vip_web(cfg, map, r->service, port);
    else if (r->sni) {
        if (fmt(key, sizeof key, "%s:%u", r->sni, port) >= sizeof key)
            return (struct serve_view){0};
        web = serve_config_web(cfg, key);
    } else {
        char host[SERVE_KEY_MAX], suffix[SERVE_KEY_MAX];
        if (fmt_copy(host, sizeof host, r->host) >= sizeof host)
            return (struct serve_view){0};
        char *colon = strrchr(host, ':');
        if (colon)
            *colon = 0;
        netmap_magic_dns_suffix(map, suffix, sizeof suffix);
        n = strlen(host);
        size_t sn = strlen(suffix);
        int qualified = n > sn && host[n - sn - 1] == '.' && !strcmp(host + n - sn, suffix);
        if (fmt(key, sizeof key, "%s%s%s:%u", host, qualified ? "" : ".", qualified ? "" : suffix,
                port) >= sizeof key)
            return (struct serve_view){0};
        web = serve_config_web(cfg, key);
    }
    struct serve_view handlers = serve_config_member(web, SERVE_FIELD_HANDLERS);
    struct serve_view h = serve_config_member(handlers, r->path);
    if (h.json) {
        memcpy(mount, r->path, strlen(r->path) + 1);
        return h;
    }
    if (*r->path != '/')
        return (struct serve_view){0};
    serve_http_clean_path(mount, r->path);
    for (;;) {
        n = strlen(mount);
        if (n + 2 >= SERVE_HEAD_MAX)
            return (struct serve_view){0};
        mount[n] = '/';
        mount[n + 1] = 0;
        h = serve_config_member(handlers, mount);
        if (h.json)
            return h;
        mount[n] = 0;
        h = serve_config_member(handlers, mount);
        if (h.json || n == 1)
            return h;
        char *slash = strrchr(mount, '/');
        slash[slash == mount ? 1 : 0] = 0;
    }
}

static char *request_origin(struct serve_http_request *r)
{
    char *authority;
    if (!strncasecmp(r->target, "http://", 7))
        authority = r->target + 7;
    else if (!strncasecmp(r->target, "https://", 8))
        authority = r->target + 8;
    else
        return r->target;
    char *origin = authority + strcspn(authority, "/?");
    for (char *p = authority; p < origin; p++)
        if (*p == '@')
            authority = p + 1;
    size_t n = (size_t)(origin - authority);
    if (!n || n >= sizeof r->host)
        return NULL;
    memcpy(r->host, authority, n);
    r->host[n] = 0;
    return origin;
}
/* Run the handler for a parsed request: the part a front end for another HTTP version shares. */
static void route(struct serve_http_conn *c, struct serve_http_request *r, const struct netmap *map,
                  struct serve_view cfg)
{
    r->service = c->stream.service;
    struct serve_view handler = serve_http_handler(cfg, map, r, c->stream.port, serve_http_mount);
    char value[SERVE_STRING_MAX + 1];
    size_t len;
    if (!serve_config_string(serve_config_member(handler, SERVE_FIELD_TEXT), value, &len) && len)
        serve_http_reply(c, 200, value, len);
    else if (!serve_config_string(serve_config_member(handler, SERVE_FIELD_REDIRECT), value,
                                  &len) &&
             len)
        serve_http_redirect(c, r, value, &serve_http_scratch);
    else if (!serve_config_string(serve_config_member(handler, SERVE_FIELD_PATH), value, &len) &&
             len)
        serve_file(c, r, value, serve_http_mount, &serve_http_scratch);
    else if (handler.json &&
             !serve_config_string(serve_config_member(handler, SERVE_FIELD_PROXY), value, &len) &&
             len)
        serve_proxy_request(c, map, r, handler, serve_http_mount);
    else
        serve_http_error(c, 404);
}
void serve_http_dispatch(struct serve_http_conn *c, const struct netmap *map, struct serve_view cfg)
{
    struct serve_http_request *r = serve_http_metadata(c, SERVE_CLIENT);
    int http10 = !c->exchange.parser[SERVE_CLIENT].minor;
    if (r)
        r->origin = request_origin(r);
    if (!r || !r->origin || (r->hosts != 1 && !(http10 && !r->hosts && r->origin != r->target))) {
        serve_http_error(c, 400);
        return;
    }
    size_t pn = strcspn(r->origin, "?");
    memcpy(r->path, r->origin, pn);
    r->path[pn] = 0;
    if (url_unescape(r->path, sizeof r->path, r->path)) {
        serve_http_error(c, 400);
        return;
    }
    c->exchange.is_head = !strcmp(r->method, "HEAD");
    c->exchange.close_after = http1_header_token(r->connection, "close");
    r->sni = serve_http_sni(c);
    route(c, r, map, cfg);
}
