/* One bounded log upload POST through httpc.
 * After logtail/logtail.go (Logger.upload), Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/parse.h"
#include "httpc/httpc.h"
#include "logtail/logtail.h"
#include "logtail/logtail_internal.h"
#include "proto/http1.h"
#include "proto/tls.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    TIMEOUT_MS = 45000, /* maxUploadTime */
    REPLY_MAX = 1024
};
/* The POST head's parts, which the request borrows until the upload is done. */
struct upload_head {
    char orig[24];
    struct http1_header zstd[2];
    struct http1_request request;
};
static struct logtail_upload {
    struct httpc http;
    struct upload_head head;
    size_t len, orig_len;
    logtail_done_fn *done;
    uint64_t retry_ms;
    size_t reply_len;
    char reply[REPLY_MAX];
    uint8_t tlsbuf[TLS_BUFFER_SIZE]; /* also the compressor's output while idle */
    uint8_t txbuf[HTTPC_TX_SIZE];
} upload;

static void build_head(struct upload_head *h, const struct logtail_url *u, size_t len,
                       size_t orig_len)
{
    fmt(h->orig, sizeof h->orig, "%zu", orig_len);
    h->zstd[0] = (struct http1_header){"Content-Encoding", "zstd"};
    h->zstd[1] = (struct http1_header){"Orig-Content-Length", h->orig};
    h->request = (struct http1_request){"POST",  u->path,          u->authority,
                                        h->zstd, orig_len ? 2 : 0, (int64_t)len};
}
struct collect {
    char *out;
    size_t len, cap;
};
static int collect(void *ctx, const uint8_t *p, size_t n)
{
    struct collect *c = ctx;
    if (n > c->cap - c->len)
        return -1;
    memcpy(c->out + c->len, p, n);
    c->len += n;
    return 0;
}
size_t logtail_upload_head(char *out, size_t cap, const struct logtail_url *u,
                           const struct logtail_body *b)
{
    struct upload_head h;
    build_head(&h, u, b->len, b->orig_len);
    struct collect c = {out, 0, cap};
    return http1_write_head(&h.request, collect, &c) ? 0 : c.len;
}

static int header(void *ctx, const char *name, const char *value)
{
    struct logtail_upload *c = ctx;
    uint64_t seconds;
    if (!strcmp(name, "retry-after") && !parse_u64(value, strlen(value), 10, &seconds))
        c->retry_ms = seconds < UINT64_MAX / 1000 ? seconds * 1000 : UINT64_MAX;
    return 0;
}
static int reply(void *ctx, const uint8_t *p, size_t n)
{
    struct logtail_upload *c = ctx;
    size_t k = n < sizeof c->reply - 1 - c->reply_len ? n : sizeof c->reply - 1 - c->reply_len;
    memcpy(c->reply + c->reply_len, p, k);
    c->reply_len += k;
    return 0;
}
static void finish(void *ctx, unsigned status, const char *failure)
{
    struct logtail_upload *c = ctx;
    const char *note = c->orig_len ? "compressed" : "not-compressed";
    char error[REPLY_MAX + 96] = "";
    while (c->reply_len && (unsigned char)c->reply[c->reply_len - 1] <= ' ')
        c->reply_len--;
    c->reply[c->reply_len] = 0;
    if (!status)
        fmt(error, sizeof error, "log upload of %zu bytes %s failed: %s", c->len, note, failure);
    else if (status != 200)
        fmt(error, sizeof error, "log upload of %zu bytes %s failed %u: %s", c->len, note, status,
            c->reply);
    logtail_done_fn *done = c->done;
    c->done = NULL;
    done(status, c->retry_ms, error);
}
static int start(struct logtail_upload *c, const struct logtail_url *u, const uint8_t *data,
                 size_t len, size_t orig_len, logtail_done_fn *done)
{
    build_head(&c->head, u, len, orig_len);
    c->len = len;
    c->orig_len = orig_len;
    c->done = done;
    c->retry_ms = 0;
    c->reply_len = 0;
    const struct httpc_request r = {.head = c->head.request,
                                    .body = data,
                                    .host = u->host,
                                    .port = u->port,
                                    .https = u->secure,
                                    .use_proxy = 1,
                                    .timeouts = {.total_ms = TIMEOUT_MS}};
    const struct httpc_handler h = {header, reply, finish, c};
    if (httpc_start(&c->http, &r, &h, c->tlsbuf, c->txbuf, sizeof c->txbuf)) {
        c->done = NULL;
        return -1;
    }
    return 0;
}

int logtail_upload_start(const struct logtail_url *u, struct logtail_body *b, logtail_done_fn *done)
{
    if (upload.done)
        return -1;
    logtail_body_compress(b, upload.tlsbuf, sizeof upload.tlsbuf);
    return start(&upload, u, b->data, b->len, b->orig_len, done);
}

#ifndef UTS_OMIT_NETLOG
static struct logtail_upload audit;
static struct logtail_url audit_url = {
    .port = 443, .secure = 1, .host = LOGTAIL_DEFAULT_HOST, .authority = LOGTAIL_DEFAULT_HOST};

int logtail_audit_post(const char *path, uint8_t *data, size_t *len, size_t *orig_len,
                       logtail_audit_done_fn *done)
{
    if (audit.done || strlen(path) >= sizeof audit_url.path)
        return -1;
    fmt_copy(audit_url.path, sizeof audit_url.path, path);
    if (!*orig_len) {
        size_t n = logtail_compress(data, *len, audit.tlsbuf, sizeof audit.tlsbuf);
        if (n != *len) {
            *orig_len = *len;
            *len = n;
        }
    }
    return start(&audit, &audit_url, data, *len, *orig_len, done);
}

void logtail_audit_cancel(void)
{
    httpc_cancel(&audit.http);
    audit.done = NULL;
}
#endif
