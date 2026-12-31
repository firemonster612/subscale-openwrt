/* LocalAPI replies: the output buffer, net/http's response heads and
 * Content-Length framing, and the reply functions handlers call. Streams and
 * sending are in localapi_stream.c. */
#define _POSIX_C_SOURCE 200809L
#include "base/fmt.h"
#include "base/loop.h"
#include "base/version.h"
#include "localapi/localapi_conn.h"
#include "localapi/localapi_internal.h"
#include "proto/http1.h"
#include "proto/http_date.h"
#include "proto/json_write.h"
#include "tailcfg/tailcfg.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

/* Where JSON is built before it is copied or indented into a connection's buffer. */
static char localapi_json_scratch[LOCALAPI_OUT_MAX];

/* A single large reply can stay queued across writes. In small builds the inline buffer
 * already has the full capacity. */
static char localapi_large_output[LOCALAPI_OUT_MAX > LOCALAPI_OUT_INLINE ? LOCALAPI_OUT_MAX : 1];
static struct localapi_req *localapi_output_owner;

void localapi_release_output(struct localapi_req *c)
{
    if (localapi_output_owner != c)
        return;
    localapi_output_owner = NULL;
    c->out = c->out_storage;
    c->out_cap = sizeof c->out_storage;
}

/* Moves unsent output to the front; returns the free space after it. */
size_t localapi_room(struct localapi_req *c)
{
    if (c->out_off) {
        memmove(c->out, c->out + c->out_off, c->out_len - c->out_off);
        c->out_len -= c->out_off;
        c->out_off = 0;
    }
    return c->out_cap - c->out_len;
}

/* Returns a status when there is no larger output buffer or another reply holds it. */
static unsigned expand_output(struct localapi_req *c)
{
    if (c->out != c->out_storage || LOCALAPI_OUT_MAX == LOCALAPI_OUT_INLINE)
        return 500;
    if (localapi_output_owner)
        return 503;
    localapi_room(c);
    memcpy(localapi_large_output, c->out, c->out_len);
    c->out = localapi_large_output;
    c->out_cap = LOCALAPI_OUT_MAX;
    localapi_output_owner = c;
    return 0;
}

int localapi_reserve_large_reply(struct localapi_req *r)
{
    if (r->out_cap >= LOCALAPI_OUT_MAX || !expand_output(r))
        return 1;
    localapi_reply_error(r, 503, "LocalAPI reply buffer is busy");
    return 0;
}

static unsigned output_space(struct localapi_req *c, size_t need)
{
    if (need <= localapi_room(c))
        return 0;
    if (need > LOCALAPI_OUT_MAX - c->out_len)
        return 500;
    return expand_output(c);
}

static void output_error(struct localapi_req *c, unsigned status)
{
    localapi_error_body(c, status,
                        status == 503 ? "LocalAPI reply buffer is busy" : "response too large");
}

/* Queues bytes; -1 if they do not fit behind what is still unsent. */
int localapi_queue(struct localapi_req *c, const char *s, size_t n)
{
    if (n > localapi_room(c))
        return -1;
    memcpy(c->out + c->out_len, s, n);
    c->out_len += n;
    return 0;
}

/* Inserts s in front of the last n queued bytes; -1 if it does not fit. */
int localapi_insert(struct localapi_req *c, size_t n, const char *s, size_t k)
{
    if (k > localapi_room(c))
        return -1;
    char *at = c->out + c->out_len - n;
    memmove(at + k, at, n);
    memcpy(at, s, k);
    c->out_len += k;
    return 0;
}

/* A head in net/http's order: the security policy, middle if named, the version
 * headers, then up to three tail headers. */
static size_t reply_head(const struct localapi_req *c, char h[LOCALAPI_HEAD_MAX], unsigned status,
                         struct http1_header middle, const struct http1_header *tail, size_t ntail)
{
    struct http1_header all[10] = {{"Content-Security-Policy",
                                    "default-src 'none'; frame-ancestors 'none'; script-src "
                                    "'none'; script-src-elem 'none'; script-src-attr 'none'"}};
    size_t n = 1;
    if (middle.name)
        all[n++] = middle;
    all[n++] = (struct http1_header){"Tailscale-Cap", TS_CAP_VERSION};
    all[n++] = (struct http1_header){"Tailscale-Version", TS_VERSION_LONG};
    all[n++] = (struct http1_header){"X-Content-Type-Options", "nosniff"};
    all[n++] = (struct http1_header){"X-Frame-Options", "DENY"};
    char date[30];
    if (!localapi_conn_remote(c) && !http_date_format(date, time(NULL)))
        all[n++] = (struct http1_header){"Date", date};
    for (size_t i = 0; i < ntail; i++)
        all[n++] = tail[i];
    if (localapi_conn_remote(c)) {
        all[n++] = (struct http1_header){"Connection", "close"};
        for (size_t i = 1; i < n; i++) {
            struct http1_header line = all[i];
            size_t j = i;
            for (; j && strcmp(all[j - 1].name, line.name) > 0; j--)
                all[j] = all[j - 1];
            all[j] = line;
        }
    }
    return http1_response_head_version(
        h, LOCALAPI_HEAD_MAX, localapi_conn_remote(c) ? 1 : c->exchange.minor, status, all, n);
}
/* length < 0 means chunked, or for HTTP/1.0 a body that ends at close; status 204 has no
 * body headers. */
size_t localapi_head(const struct localapi_req *c, char h[LOCALAPI_HEAD_MAX], unsigned status,
                     const char *type, long length)
{
    char text[24];
    struct http1_header framing = {"Transfer-Encoding", "chunked"};
    if (length >= 0) {
        fmt(text, sizeof text, "%ld", length);
        framing = (struct http1_header){"Content-Length", text};
    }
    int framed = localapi_conn_remote(c)
        ? c->raw_stream
        : status != 204 && (length >= 0 || (c->exchange.minor && !c->exchange.head_only));
    return reply_head(c, h, status, (struct http1_header){type ? "Content-Type" : NULL, type},
                      &framing, framed);
}

/* Puts the head in front of the last n queued bytes, the whole body, which a HEAD reply drops. */
void localapi_frame_body(struct localapi_req *c, unsigned status, const char *type, size_t n)
{
    char h[LOCALAPI_HEAD_MAX];
    localapi_insert(
        c, n, h,
        localapi_head(c, h, status, type,
                      c->exchange.head_only && n > LOCALAPI_CHUNKING_SIZE ? -1 : (long)n));
    if (c->exchange.head_only)
        c->out_len -= n;
}

void localapi_error_body(struct localapi_req *c, unsigned status, const char *msg)
{
    char body[600];
    size_t n = fmt(body, sizeof body, "%s\n", msg);
    if (n >= sizeof body)
        n = sizeof body - 1;
    if (!localapi_queue(c, body, n))
        localapi_frame_body(c, status, "text/plain; charset=utf-8", n);
}

static size_t json_body(struct localapi_req *c, const struct json_w *w, const char *indent)
{
    size_t free = localapi_room(c);
    size_t cap = free > LOCALAPI_HEAD_MAX ? free - LOCALAPI_HEAD_MAX - 1 : 0;
    char *body = c->out + c->out_len;
    if (indent)
        return json_indent(body, cap, w->buf, w->len, indent);
    if (w->len > cap)
        return (size_t)-1;
    memcpy(body, w->buf, w->len);
    return w->len;
}

/* The body goes straight into the output buffer and the head in front of it. */
static void json_reply(struct localapi_req *c, unsigned status, const struct json_w *w,
                       const char *indent, const char *suffix)
{
    if (w->overflow) {
        output_error(c, 500);
        return;
    }
    size_t n = json_body(c, w, indent);
    if (n == (size_t)-1) {
        unsigned error = expand_output(c);
        if (!error)
            n = json_body(c, w, indent);
        if (n == (size_t)-1) {
            output_error(c, error ? error : 500);
            return;
        }
    }
    char *body = c->out + c->out_len;
    while (*suffix)
        body[n++] = *suffix++;
    c->out_len += n;
    localapi_frame_body(c, status, "application/json", n);
}

void localapi_json_init(struct json_w *w)
{
    json_w_init(w, localapi_json_scratch, sizeof localapi_json_scratch);
}

/* Whether a handler's reply has a request to answer: the client of a
 * deferred reply may have gone, and its slot may now serve another. */
int localapi_replying(const struct localapi_req *r)
{
    return r->mode == LOCALAPI_MODE_HANDLING || r->mode == LOCALAPI_MODE_DEFERRED;
}

/* A deferred reply resumes the connection: send it and read again. */
static void replied(struct localapi_req *r)
{
    if (r->mode != LOCALAPI_MODE_DEFERRED)
        return;
    localapi_conn_enter(r, LOCALAPI_MODE_READING);
    loop_mod(&r->lf, EPOLLIN);
    localapi_flush(r);
}

void localapi_reply_json(struct localapi_req *r, unsigned status, const struct json_w *w)
{
    if (!localapi_replying(r))
        return;
    json_reply(r, status, w, NULL, "\n");
    replied(r);
}

void localapi_reply_member(struct localapi_req *r, unsigned status, const char *key,
                           const char *text)
{
    struct json_w w;
    localapi_json_init(&w);
    json_obj(&w);
    if (text)
        json_key_str(&w, key, text);
    json_obj_end(&w);
    localapi_reply_json(r, status, &w);
}

void localapi_reply_json_indented(struct localapi_req *r, unsigned status, const struct json_w *w)
{
    if (!localapi_replying(r))
        return;
    json_reply(r, status, w, "\t", "\n");
    replied(r);
}

void localapi_reply_json_marshaled(struct localapi_req *r, const struct json_w *w)
{
    if (!localapi_replying(r))
        return;
    json_reply(r, 200, w, "\t", "");
    replied(r);
}

void localapi_reply_error(struct localapi_req *r, unsigned status, const char *msg)
{
    if (!localapi_replying(r))
        return;
    localapi_error_body(r, status, msg);
    replied(r);
}

void localapi_reply_no_content(struct localapi_req *r)
{
    if (!localapi_replying(r))
        return;
    char h[LOCALAPI_HEAD_MAX];
    localapi_queue(r, h, localapi_head(r, h, 204, NULL, 0));
    replied(r);
}

int localapi_dial_reply(struct localapi_req *r, const char *direct, char head[LOCALAPI_HEAD_MAX],
                        size_t *len)
{
    const struct http1_header self[] = {
        {"Dial-Addr", direct}, {"Dial-Self", "true"}, {"Content-Length", "0"}};
    const struct http1_header upgrade = {"Upgrade", "ts-dial"};
    *len = direct
        ? reply_head(r, head, 200, (struct http1_header){0}, self, localapi_conn_remote(r) ? 2 : 3)
        : reply_head(r, head, 101, (struct http1_header){"Connection", "upgrade"}, &upgrade, 1);
    if (direct) {
        localapi_queue(r, head, *len);
        replied(r);
        return -1;
    }
    loop_del(&r->lf);
    localapi_conn_enter(r, LOCALAPI_MODE_FREE);
    int fd = r->lf.fd;
    r->lf.fd = -1;
    return fd;
}

void localapi_reply_bytes(struct localapi_req *r, unsigned status, const char *type,
                          const char *body, size_t len)
{
    if (!localapi_replying(r))
        return;
    unsigned error = output_space(r, LOCALAPI_HEAD_MAX + len);
    if (error)
        output_error(r, error);
    else {
        localapi_queue(r, body, len);
        localapi_frame_body(r, status, type, len);
    }
    replied(r);
}
#ifndef UTS_OMIT_TAILDROP
void localapi_reply_truncated(struct localapi_req *r, unsigned status, const char *type, long len)
{
    if (!localapi_replying(r))
        return;
    char head[LOCALAPI_HEAD_MAX];
    size_t size = localapi_head(r, head, status, type, len);
    r->close_after = 1;
    localapi_queue(r, head, size);
    replied(r);
}
#endif

void localapi_reply_header(struct localapi_req *r, unsigned status, struct http1_header extra,
                           const char *body, size_t len)
{
    if (!localapi_replying(r))
        return;
    char head[LOCALAPI_HEAD_MAX], length[24];
    fmt(length, sizeof length, "%zu", len);
    const struct http1_header tail[] = {
        {"Content-Type", status == 200 ? "application/json" : "text/plain; charset=utf-8"},
        {"Content-Length", length}};
    size_t n = reply_head(r, head, status, extra, tail, localapi_conn_remote(r) ? 1 : 2);
    unsigned error = output_space(r, n + len);
    if (error)
        output_error(r, error);
    else {
        localapi_queue(r, head, n);
        if (!r->exchange.head_only)
            localapi_queue(r, body, len);
    }
    replied(r);
}

void localapi_defer(struct localapi_req *r, void (*cancel)(void *ctx))
{
    localapi_conn_enter(r, LOCALAPI_MODE_DEFERRED);
    r->cancel = cancel;
}

void localapi_defer_with_body(struct localapi_req *r, void (*cancel)(void *ctx))
{
    localapi_defer(r, cancel);
    r->keep_body = 1;
}
