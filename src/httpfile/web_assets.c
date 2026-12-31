/* Serve the pinned browser bundle and negotiate its zstd variants.
 * After Tailscale v1.104.7 client/web/assets.go and tsweb/compserve.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "httpfile/web_assets.h"
#include "base/ascii.h"
#include "base/fmt.h"
#include "httpfile/httpfile.h"
#include "proto/http1.h"
#include "proto/http_date.h"
#include "proto/json_value.h"
#include "web_assets.inc"
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>
#include <zstd.h>

/* vcs.time of the pinned Tailscale v1.104.7 source revision. */
static const int64_t web_asset_mtime = INT64_C(1794507752);

struct web_asset {
    const char *path, *type;
    const unsigned char *data;
    size_t size, decoded_size;
    unsigned char *decoded;
    int *ready;
};

/* Each process decodes on its event loop (or in its single CLI request child).
 * Decode trusted frames in one shot so slow clients retain no decoder state. */
static unsigned char js_plain[284557], css_plain[43541];
static int js_ready, css_ready;

static const struct web_asset index_page = {
    "/index.html", "text/html; charset=utf-8", web_asset_html, sizeof web_asset_html, 0, NULL, NULL,
};
static const struct web_asset assets[] = {
    {"/assets/index-BbgPCR4_.js", "text/javascript; charset=utf-8", web_asset_js,
     sizeof web_asset_js, sizeof js_plain, js_plain, &js_ready},
    {"/assets/index-UKv3Effy.css", "text/css; charset=utf-8", web_asset_css, sizeof web_asset_css,
     sizeof css_plain, css_plain, &css_ready},
    {"/assets/Inter.var.latin-Dxq58mVK.woff2", "font/woff2", web_asset_font, sizeof web_asset_font,
     0, NULL, NULL},
};

static const struct web_asset *find_asset(const char *path)
{
    for (size_t i = 0; i < sizeof assets / sizeof assets[0]; i++) {
        if (!strcmp(path, assets[i].path))
            return &assets[i];
        if (assets[i].decoded_size && !strncmp(path, assets[i].path, strlen(assets[i].path)) &&
            !strcmp(path + strlen(assets[i].path), ".zst"))
            return &assets[i];
    }
    return &index_page;
}

enum {
    QUALITY_FULL = 1000000
};

static int quality(const char *p, const char *end)
{
    while (p < end) {
        const char *next = memchr(p, ';', (size_t)(end - p));
        if (!next)
            next = end;
        while (p < next && ascii_is_blank(*p))
            p++;
        if (next - p >= 2 && ascii_to_lower(*p) == 'q' && p[1] == '=') {
            const char *value = p + 2;
            size_t len = ascii_trim_space(&value, (size_t)(next - value));
            uint64_t micros;
            return !json_value_micros(value, len, &micros) && micros <= QUALITY_FULL ? (int)micros
                                                                                     : 0;
        }
        p = next + (next < end);
    }
    return QUALITY_FULL;
}

static int accepts_zstd(const char *value)
{
    int zstd = -1, gzip = -1, wildcard = 0;
    for (const char *p = value; *p;) {
        const char *end = p + strcspn(p, ",");
        const char *separator = memchr(p, ';', (size_t)(end - p));
        const char *token = p;
        size_t n = ascii_trim_space(&token, (size_t)((separator ? separator : end) - p));
        int q = separator ? quality(separator + 1, end) : QUALITY_FULL;
        if (n == 4 && !strncasecmp(token, "zstd", n))
            zstd = q;
        else if (n == 4 && !strncasecmp(token, "gzip", n))
            gzip = q;
        else if (n == 1 && *token == '*')
            wildcard = q;
        p = end + (*end != 0);
    }
    zstd = zstd < 0 ? wildcard : zstd;
    gzip = gzip < 0 ? wildcard : gzip;
    return zstd > 0 && zstd >= gzip;
}

void web_assets_header(struct web_asset_request *r, const char *name, const char *value)
{
    if (!strcmp(name, "accept-encoding") && !r->encoding_seen) {
        r->encoding_seen = 1;
        r->zstd = accepts_zstd(value);
    } else if (!strcmp(name, "range") && !*r->range)
        fmt_copy(r->range, sizeof r->range, value);
    else if (!strcmp(name, "if-range") && !*r->ifrange)
        fmt_copy(r->ifrange, sizeof r->ifrange, value);
    else if (!strcmp(name, "if-modified-since") && !*r->modified)
        fmt_copy(r->modified, sizeof r->modified, value);
    else if (!strcmp(name, "if-unmodified-since") && !*r->unmodified)
        fmt_copy(r->unmodified, sizeof r->unmodified, value);
    else if (!strcmp(name, "if-match") && !*r->ifmatch)
        fmt_copy(r->ifmatch, sizeof r->ifmatch, value);
    else if (!strcmp(name, "if-none-match") && !*r->ifnone)
        fmt_copy(r->ifnone, sizeof r->ifnone, value);
}

void web_assets_open(struct web_asset_reply *reply, const struct web_asset_request *r,
                     const char *method, const char *path)
{
    const struct web_asset *asset = find_asset(path);
    const int raw = asset->decoded_size && strcmp(path, asset->path) != 0;
    *reply = (struct web_asset_reply){
        .asset = asset,
        .type = raw ? "application/zstd" : asset->type,
        .cache = asset != &index_page,
        .head = !strcmp(method, "HEAD"),
    };
    if (!strcmp(path, "/assets") || !strcmp(path, "/.")) {
        reply->status = 500;
        reply->type = "text/plain; charset=utf-8";
        reply->error = "internal error\n";
    } else {
        reply->encoded = !raw && asset->decoded_size && r->zstd;
        size_t size =
            asset->decoded_size && !raw && !reply->encoded ? asset->decoded_size : asset->size;
        const struct httpfile_request request = {
            method, r->range, r->modified, r->unmodified, r->ifrange, r->ifmatch, r->ifnone, NULL,
        };
        const struct httpfile_plan plan = httpfile_plan(&request, (int64_t)size, web_asset_mtime);
        reply->status = plan.status;
        reply->error = plan.error_body;
        if (plan.status != 416)
            (void)http_date_format(reply->modified, web_asset_mtime);
        fmt_copy(reply->content_range, sizeof reply->content_range, plan.content_range);
        if (plan.status == 304)
            return;
        if (!reply->error) {
            uint64_t len =
                httpfile_body_start(&reply->body, &plan, &reply->type, reply->multipart_type);
            if (reply->encoded && !plan.ranges.count)
                reply->chunked = !reply->head;
            else
                fmt(reply->length, sizeof reply->length, "%llu", (unsigned long long)len);
            return;
        }
        reply->type = *reply->error ? "text/plain; charset=utf-8" : NULL;
    }
    if (reply->status != 412)
        reply->encoded = reply->cache = 0;
    fmt(reply->length, sizeof reply->length, "%zu", strlen(reply->error));
}

size_t web_assets_headers(const struct web_asset_reply *r,
                          struct http1_header out[WEB_ASSET_HEADERS])
{
    size_t n = 0;
    out[n++] = (struct http1_header){"Vary", "Accept-Encoding"};
    if (r->cache)
        out[n++] = (struct http1_header){"Cache-Control", "public, max-age=31535996"};
    if (*r->modified)
        out[n++] = (struct http1_header){"Last-Modified", r->modified};
    if (r->status == 304)
        return n;
    if (!r->error)
        out[n++] = (struct http1_header){"Accept-Ranges", "bytes"};
    if (r->encoded)
        out[n++] = (struct http1_header){"Content-Encoding", "zstd"};
    if (r->type)
        out[n++] = (struct http1_header){"Content-Type", r->type};
    if (*r->length)
        out[n++] = (struct http1_header){"Content-Length", r->length};
    if (*r->content_range)
        out[n++] = (struct http1_header){"Content-Range", r->content_range};
    if (r->chunked)
        out[n++] = (struct http1_header){"Transfer-Encoding", "chunked"};
    return n;
}

static ssize_t read_asset(void *ctx, char *out, size_t n, int64_t offset)
{
    const struct web_asset_reply *r = ctx;
    const struct web_asset *a = r->asset;
    const unsigned char *data = a->data;
    if (r->body.ranges.size != (int64_t)a->size) {
        if (!*a->ready) {
            if (ZSTD_decompress(a->decoded, a->decoded_size, a->data, a->size) != a->decoded_size)
                return -1;
            *a->ready = 1;
        }
        data = a->decoded;
    }
    memcpy(out, data + offset, n);
    return (ssize_t)n;
}

ssize_t web_assets_read(struct web_asset_reply *r, char *out, size_t cap)
{
    if (r->head || r->status == 304)
        return 0;
    if (r->error) {
        const size_t n = strlen(r->error);
        if (n > cap)
            return -1;
        memcpy(out, r->error, n);
        r->error = "";
        return (ssize_t)n;
    }
    return httpfile_body_read(&r->body, read_asset, r, out, cap);
}
