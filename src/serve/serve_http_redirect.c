/* Expand serve redirects and write Go-compatible Location and HTML responses.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/html.h"
#include "base/lit.h"
#include "base/parse.h"
#include "proto/http1.h"
#include "serve/serve_http_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static char serve_redirect_url[SERVE_HEAD_MAX], serve_redirect_body[SERVE_HEAD_MAX];
static int expand(const struct serve_http_request *r, const char *target)
{
    char *out = serve_redirect_url;
    size_t n = 0;
    while (*target) {
        const char *value = target;
        size_t used = 1, count = 1;
        if (!strncmp(target, LIT("${HOST}"))) {
            value = r->host;
            count = strlen(value);
            used = 7;
        } else if (!strncmp(target, LIT("${REQUEST_URI}"))) {
            value = r->target;
            count = strlen(value);
            used = 14;
        }
        if (count >= sizeof serve_redirect_url - n)
            return -1;
        memcpy(out + n, value, count);
        n += count;
        target += used;
    }
    out[n] = 0;
    return 0;
}
static int absolute_path(const struct serve_http_request *r)
{
    char *url = serve_redirect_url, *scratch = serve_redirect_body;
    const char *colon = strchr(url, ':');
    if ((colon && colon < url + strcspn(url, "/?#")) || !strncmp(url, LIT("//")))
        return 0;
    size_t dir = 0;
    if (*url != '/') {
        const char *slash = strrchr(r->path, '/');
        dir = slash ? (size_t)(slash - r->path) + 1 : 1;
        if (dir + strlen(url) >= sizeof serve_redirect_body)
            return -1;
        memcpy(scratch, r->path, dir);
    }
    memcpy(scratch + dir, url, strlen(url) + 1);
    char *query = strchr(scratch, '?');
    if (query)
        *query++ = 0;
    size_t n = strlen(scratch);
    int trailing = n && scratch[n - 1] == '/';
    serve_http_clean_path(url, scratch);
    n = strlen(url);
    if (trailing && n > 1)
        url[n++] = '/';
    url[n] = 0;
    if (query)
        n += fmt(url + n, sizeof serve_redirect_url - n, "?%s", query);
    return n >= sizeof serve_redirect_url ? -1 : 0;
}
static size_t html_body(unsigned code)
{
    char *out = serve_redirect_body;
    size_t n = fmt(out, sizeof serve_redirect_body, "<a href=\"");
    for (const char *s = serve_redirect_url; *s; s++) {
        const char *escaped = html_entity((unsigned char)*s);
        n += fmt(out + n, sizeof serve_redirect_body - n, "%.*s",
                 escaped ? (int)strlen(escaped) : 1, escaped ? escaped : s);
        if (n + 80 >= sizeof serve_redirect_body)
            return 0;
    }
    n += fmt(out + n, sizeof serve_redirect_body - n, "\">%s</a>.\n\n", http1_reason(code));
    return n;
}
void serve_http_redirect(struct serve_http_conn *c, const struct serve_http_request *r,
                         const char *target, struct serve_scratch *scratch)
{
    uint64_t code = 302;
    if (strlen(target) >= 4 && target[3] == ':') {
        uint64_t n;
        if (!parse_u64(target, 3, 10, &n) && n >= 300 && n <= 399) {
            code = n;
            target += 4;
        }
    }
    if (expand(r, target) || absolute_path(r)) {
        serve_http_error(c, 500);
        return;
    }
    /* Only 3xx statuses can be configured. */
    int get = !strcmp(r->method, "GET");
    size_t body = get ? html_body((unsigned)code) : 0;
    char *location = scratch->line;
    size_t at = 0;
    for (const unsigned char *s = (const unsigned char *)serve_redirect_url; *s; s++) {
        if (at + 4 >= SERVE_HEAD_MAX) {
            serve_http_error(c, 500);
            return;
        }
        if (*s >= 128)
            at += fmt(location + at, SERVE_HEAD_MAX - at, "%%%02X", *s);
        else
            location[at++] = (char)(*s == '\r' || *s == '\n' ? ' ' : *s);
    }
    location[at] = 0;
    const struct http1_header h[] = {
        {"Location", location},
        {get || !strcmp(r->method, "HEAD") ? "Content-Type" : NULL, "text/html; charset=utf-8"}};
    serve_http_respond(c, (unsigned)code, h, 2, serve_redirect_body, body);
}
