/* Incremental HTTP/1.1 request and response framing with bounded header storage, no sockets. */
#include "proto/http1.h"
#include "base/ascii.h"
#include "base/byte_sink.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/parse.h"
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <time.h>

enum {
    STATUS,
    HEADERS,
    FIXED,
    UNTIL_EOF,
    CHUNK_DATA,
    CHUNK_CR,
    CHUNK_LF,
    CHUNK_SIZE,
    TRAILERS,
    DONE,
    UPGRADE,
    FAILED
};
static int token(unsigned c)
{
    return ascii_is_alnum(c) || (c && strchr("!#$%&'*+-.^_`|~", (int)c) != 0);
}
/* A request's "METHOD target HTTP/1.x" line. */
static int request_line(struct http1 *p, char *s)
{
    char *target = strchr(s, ' '), *version = target ? strchr(target + 1, ' ') : 0;
    if (!target || target == s || !version || version == target + 1 ||
        (strcmp(version, " HTTP/1.1") != 0 && strcmp(version, " HTTP/1.0") != 0))
        return -1;
    p->minor = version[8] == '1';
    *target++ = 0;
    *version = 0;
    for (char *c = s; *c; c++)
        if (!token((unsigned char)*c))
            return -1;
    p->status = 200;
    p->state = HEADERS;
    return p->header && (p->header(p->ctx, ":method", s) || p->header(p->ctx, ":path", target)) ? -1
                                                                                                : 0;
}
/* A response's "HTTP/1.x NNN reason" line. */
static int status_line(struct http1 *p, const char *s)
{
    if (strlen(s) < 12 || (memcmp(s, LIT("HTTP/1.1 ")) != 0 && memcmp(s, LIT("HTTP/1.0 ")) != 0))
        return -1;
    unsigned code = 0;
    for (unsigned i = 9; i < 12; i++) {
        if (!ascii_is_digit((unsigned char)s[i]))
            return -1;
        code = code * 10 + (unsigned)(s[i] - '0');
    }
    if (code < 100 || (s[12] && s[12] != ' '))
        return -1;
    p->status = code;
    p->state = HEADERS;
    if (p->status_line)
        p->status_line(p->ctx, s + 9);
    return 0;
}
/* The blank line ending a header or trailer block: decides how the body is framed. */
static void headers_end(struct http1 *p)
{
    if (p->state == TRAILERS || (p->no_body && p->status >= 200) || p->status == 204 ||
        p->status == 304)
        p->state = DONE;
    else if (p->status == 101)
        p->state = UPGRADE;
    else if (p->status < 200) {
        p->state = STATUS;
        p->has_length = p->chunked = 0;
        p->remaining = 0;
    } else if (p->chunked)
        p->state = CHUNK_SIZE;
    else if (p->has_length)
        p->state = p->remaining ? FIXED : DONE;
    else
        p->state = p->request ? DONE : UNTIL_EOF;
}
/* Records the framing headers; trailers may not carry them. */
static int framing(struct http1 *p, const char *name, char *value)
{
    if (p->state != HEADERS)
        return !strcmp(name, "content-length") || !strcmp(name, "transfer-encoding") ? -1 : 0;
    if (!strcmp(name, "content-length")) {
        uint64_t length;
        if (parse_u64(value, strlen(value), 10, &length) ||
            (p->has_length && length != p->remaining))
            return -1;
        p->remaining = length;
        p->has_length = 1;
    } else if (!strcmp(name, "transfer-encoding")) {
        ascii_lower_in_place(value);
        if (strcmp(value, "chunked") != 0 || p->chunked)
            return -1;
        p->chunked = 1;
    }
    return p->has_length && p->chunked ? -1 : 0;
}
/* A "name: value" header or trailer line, passed on with the name lowercased. */
static int field(struct http1 *p, char *s)
{
    char *colon = strchr(s, ':');
    if (!colon || colon == s)
        return -1;
    for (char *c = s; c < colon; c++) {
        if (!token((unsigned char)*c))
            return -1;
        *c = ascii_to_lower(*c);
    }
    *colon++ = 0;
    if (p->cut) {
        if (!strcmp(s, "content-length") || !strcmp(s, "transfer-encoding"))
            return -1;
        if (p->skip_long_headers)
            return 0;
    }
    while (ascii_is_blank((unsigned char)*colon))
        colon++;
    char *end = colon + strlen(colon);
    while (end > colon && ascii_is_blank((unsigned char)end[-1]))
        *--end = 0;
    if (framing(p, s, colon))
        return -1;
    return p->header && (p->status >= 200 || p->status == 101 || p->informational)
        ? p->header(p->ctx, s, colon)
        : 0;
}
static int line(struct http1 *p, char *s)
{
    if (p->state == STATUS)
        return p->request ? request_line(p, s) : status_line(p, s);
    if (p->state == CHUNK_SIZE) {
        /* Chunk extensions after ';' are ignored. */
        if (parse_u64(s, strcspn(s, ";"), 16, &p->remaining))
            return -1;
        p->state = p->remaining ? CHUNK_DATA : TRAILERS;
        return 0;
    }
    if (!*s) {
        if (p->state == HEADERS && p->status >= 200 && p->headers_done && p->headers_done(p->ctx))
            return -1;
        headers_end(p);
        return 0;
    }
    return field(p, s);
}
/* Kept out of line: inlined, the zeroing expands into stores at every caller. */
__attribute__((noinline)) void http1_init(struct http1 *p, http1_header_cb *header,
                                          byte_sink_fn *body, void *ctx)
{
    memset(p, 0, sizeof *p);
    p->header = header;
    p->body = body;
    p->ctx = ctx;
}
void http1_init_request(struct http1 *p, http1_header_cb *header, byte_sink_fn *body, void *ctx)
{
    http1_init(p, header, body, ctx);
    p->request = 1;
}
int http1_feed(struct http1 *p, const uint8_t *in, size_t n, size_t *used)
{
    *used = 0;
    if (p->state == FAILED)
        return HTTP1_ERROR;
    if (!n && p->state == UNTIL_EOF)
        p->state = DONE;
    else if (!n && p->state != DONE && p->state != UPGRADE)
        goto fail;
    while (*used < n && p->state != DONE && p->state != UPGRADE) {
        if (p->state == FIXED || p->state == CHUNK_DATA || p->state == UNTIL_EOF) {
            size_t take = n - *used;
            if (p->state != UNTIL_EOF && p->remaining < take)
                take = (size_t)p->remaining;
            if (p->body && p->body(p->ctx, in + *used, take))
                goto fail;
            *used += take;
            if (p->state != UNTIL_EOF) {
                p->remaining -= take;
                if (!p->remaining)
                    p->state = p->state == FIXED ? DONE : CHUNK_CR;
            }
            continue;
        }
        char *text = p->line_buffer ? p->line_buffer : p->line;
        size_t cap = p->line_buffer ? p->line_cap : sizeof p->line;
        int target = p->request && p->state == STATUS && p->target_line;
        if (target) {
            text = p->target_line;
            cap = p->target_cap;
        }
        unsigned c = in[(*used)++];
        if (p->state == CHUNK_CR || p->state == CHUNK_LF) {
            if (c != (p->state == CHUNK_CR ? '\r' : '\n'))
                goto fail;
            p->state++; /* CR, then LF, then the next size line */
            continue;
        }
        if (p->state != CHUNK_SIZE &&
            ++p->headers > (p->headers_max ? p->headers_max : HTTP1_HEADERS_MAX))
            goto fail;
        if (p->cr) {
            if (c != '\n')
                goto fail;
            if (p->used >= cap)
                goto fail;
            text[p->used] = 0;
            p->cr = 0;
            if (line(p, text))
                goto fail;
            p->used = 0;
            p->cut = 0;
            continue;
        }
        if (c == '\r') {
            p->cr = 1;
            continue;
        }
        if (c == '\n' || (c < 32 && c != '\t') || c == 127)
            goto fail;
        if (p->used + 1 >= cap && target && p->target_grow) {
            text = p->target_grow(p->ctx, p->used, &cap);
            if (!text)
                goto fail;
            p->target_line = text;
            p->target_cap = cap;
        }
        if (p->used + 1 >= cap) {
            if ((!p->headers_max && !p->skip_long_headers) || p->state != HEADERS)
                goto fail;
            p->cut = 1;
            continue;
        }
        text[p->used++] = (char)c;
    }
    if (p->state == DONE)
        return HTTP1_DONE;
    if (p->state == UPGRADE)
        return HTTP1_UPGRADE;
    return HTTP1_MORE;
fail:
    p->state = FAILED;
    return HTTP1_ERROR;
}
static size_t put_headers(char *out, size_t cap, size_t len, const struct http1_header *h, size_t n)
{
    for (size_t i = 0; i < n && len < cap; i++)
        len += fmt(out + len, cap - len, "%s: %s\r\n", h[i].name, h[i].value);
    return len;
}
size_t http1_status_line(char *out, size_t cap, unsigned minor, unsigned status)
{
    size_t len = fmt(out, cap, "HTTP/1.%u %u %s\r\n", minor, status, http1_reason(status));
    return len < cap ? len : 0;
}
size_t http1_response_head_version(char *out, size_t cap, unsigned minor, unsigned status,
                                   const struct http1_header *h, size_t n)
{
    size_t len = http1_status_line(out, cap, minor, status);
    if (!len)
        return 0;
    len = put_headers(out, cap, len, h, n);
    if (len < cap)
        len += fmt(out + len, cap - len, "\r\n");
    return len < cap ? len : 0;
}
int http1_write_head_in(const struct http1_request *r, char *head, size_t cap, byte_sink_fn *write,
                        void *ctx)
{
    /* The caller must pass a validated host. An empty origin path is '/'. */
    const char *slash = !*r->target || *r->target == '?' ? "/" : "";
    size_t len =
        fmt(head, cap, "%s %s%s HTTP/1.1\r\nHost: %s\r\n", r->method, slash, r->target, r->host);
    len = put_headers(head, cap, len, r->headers, r->count);
    if (len >= cap)
        return -1;
    if (r->length == HTTP1_NO_LENGTH)
        len += fmt(head + len, cap - len, "\r\n");
    else if (r->length < 0)
        len += fmt(head + len, cap - len, "Transfer-Encoding: chunked\r\n\r\n");
    else
        len += fmt(head + len, cap - len, "Content-Length: %lld\r\n\r\n", (long long)r->length);
    if (len >= cap)
        return -1;
    return write(ctx, (const uint8_t *)head, len);
}
int http1_write_head(const struct http1_request *r, byte_sink_fn *write, void *ctx)
{
    char head[1024];
    return http1_write_head_in(r, head, sizeof head, write, ctx);
}
int http1_request(const struct http1_request *r, const uint8_t *body, byte_sink_fn *write,
                  void *ctx)
{
    return (r->length < 0 && r->length != HTTP1_NO_LENGTH) || http1_write_head(r, write, ctx) ||
            (r->length > 0 && write(ctx, body, (size_t)r->length))
        ? -1
        : 0;
}
size_t http1_chunk_frame(char *data, size_t n, size_t cap)
{
    char size[24];
    size_t k = fmt(size, sizeof size, "%zx\r\n", n);
    if (cap < k + 2 || n > cap - k - 2)
        return 0;
    memmove(data + k, data, n);
    memcpy(data, size, k);
    data[k + n] = '\r';
    data[k + n + 1] = '\n';
    return k + n + 2;
}
int http1_write_chunk(byte_sink_fn *write, void *ctx, const uint8_t *data, size_t n)
{
    char size[24];
    size_t len = fmt(size, sizeof size, "%zx\r\n", n);
    return write(ctx, (const uint8_t *)size, len) || (n && write(ctx, data, n)) ||
            write(ctx, (const uint8_t *)"\r\n", 2)
        ? -1
        : 0;
}

int http1_header_token(const char *list, const char *token)
{
    size_t len = strlen(token);
    while (*list) {
        while (*list == ',' || ascii_is_blank((unsigned char)*list))
            list++;
        size_t n = strcspn(list, ",");
        const char *end = list + n;
        while (end > list && ascii_is_blank((unsigned char)end[-1]))
            end--;
        if ((size_t)(end - list) == len && !strncasecmp(list, token, len))
            return 1;
        list += n;
    }
    return 0;
}

int http1_hop_header(const char *name, const char *connection)
{
    static const char *const hop[] = {
        "connection", "proxy-connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
        "te",         "upgrade"};
    for (unsigned i = 0; i < sizeof hop / sizeof *hop; i++)
        if (!strcmp(name, hop[i]))
            return 1;
    return http1_header_token(connection, name);
}

int http1_write_framing(const struct http1 *p, http1_header_cb *header, void *ctx)
{
    if (p->chunked)
        return header(ctx, "Transfer-Encoding", "chunked");
    if (!p->has_length)
        return 0;
    char length[21];
    fmt(length, sizeof length, "%llu", (unsigned long long)p->remaining);
    return header(ctx, "Content-Length", length);
}

struct http1_request http1_captive_request(struct http1_captive *c, const char *host,
                                           const char *challenge)
{
    fmt(c->target, sizeof c->target, "/generate_204?t=%lld", (long long)time(NULL));
    c->headers[0] = (struct http1_header){
        "Cache-Control", "no-cache, no-store, must-revalidate, no-transform, max-age=0"};
    c->headers[1] = (struct http1_header){"X-Tailscale-Challenge", challenge};
    return (struct http1_request){.method = "GET",
                                  .target = c->target,
                                  .host = host,
                                  .headers = c->headers,
                                  .count = challenge ? 2 : 1};
}
