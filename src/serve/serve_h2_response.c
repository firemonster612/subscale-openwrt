/* Translate Serve's HTTP/1-shaped response into HTTP/2 headers, DATA and trailers. */
#define _GNU_SOURCE
#include "base/ascii.h"
#include "base/lit.h"
#include "proto/http1.h"
#include "serve/serve_h2.h"
#include "serve/serve_h2_alloc.h"
#include "serve/serve_h2_internal.h"
#include "serve/serve_http_internal.h"
#include "serve/serve_internal.h"
#include <errno.h>
#include <nghttp2/nghttp2.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

/* The fields of the head or trailers being submitted; nghttp2 copies them. */
static nghttp2_nv serve_h2_nv[SERVE_H2_FIELDS];

nghttp2_nv *serve_h2_fields(void)
{
    return serve_h2_nv;
}

nghttp2_nv serve_h2_field(char *name, char *value)
{
    return (nghttp2_nv){(uint8_t *)name, (uint8_t *)value, strlen(name), strlen(value), 0};
}

/* Point nv at a validated HTTP/1 head's fields, lowercasing each name and ending each part
 * in place. */
int serve_h2_text_fields(char *line, size_t count)
{
    for (; *line;) {
        char *end = strstr(line, "\r\n");
        if (!end)
            return -1;
        if (end == line)
            break;
        *end = 0;
        char *value = strchr(line, ':');
        if (!value)
            return -1;
        *value++ = 0;
        while (ascii_is_blank((unsigned char)*value))
            value++;
        ascii_lower_in_place(line);
        if ((!http1_hop_header(line, "") && strcmp(line, "transfer-encoding") != 0) ||
            (!strcmp(line, "te") && !strcmp(value, "trailers"))) {
            if (count == SERVE_H2_FIELDS)
                return -1;
            serve_h2_nv[count++] = serve_h2_field(line, value);
        }
        line = end + 2;
    }
    return (int)count;
}

int serve_h2_packed_fields(char *head, size_t len)
{
    size_t count = 0;
    for (char *name = head; name < head + len;) {
        char *value = name + strlen(name) + 1;
        if (count == SERVE_H2_FIELDS)
            return -1;
        serve_h2_nv[count++] = serve_h2_field(name, value);
        name = value + strlen(value) + 1;
    }
    return (int)count;
}

static int submit_trailers(struct serve_h2_stream *s)
{
    int count = serve_h2_packed_fields(s->trailers, s->trailers_len);
    int result = count < 0
        ? -1
        : nghttp2_submit_trailer(s->session->io.wire, s->id, serve_h2_nv, (size_t)count);
    serve_h2_release(s->trailers, s->session->io.arena);
    s->trailers = NULL;
    s->trailers_len = 0;
    return result;
}

/* Copy up to cap of the lent bytes nghttp2 has not taken; the exchange wakes once all are. */
static size_t take_lent(struct serve_h2_stream *s, uint8_t *out, size_t cap)
{
    size_t n = s->lent_len - s->lent_sent;
    if (n > cap)
        n = cap;
    if (n) {
        memcpy(out, s->lent + s->lent_sent, n);
        s->lent_sent += n;
        if (s->lent_sent == s->lent_len && s->http)
            serve_http_wake(s->http);
    }
    return n;
}
static ssize_t read_response_data(nghttp2_session *wire, int32_t id, uint8_t *out, size_t cap,
                                  uint32_t *flags, nghttp2_data_source *source, void *user)
{
    (void)wire;
    (void)id;
    (void)user;
    struct serve_h2_stream *s = source->ptr;
    size_t n = take_lent(s, out, cap);
    if (s->lent_sent < s->lent_len || !s->response_end)
        return n ? (ssize_t)n : NGHTTP2_ERR_DEFERRED;
    *flags |= NGHTTP2_DATA_FLAG_EOF;
    if (s->trailers_len) {
        if (submit_trailers(s))
            return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
        *flags |= NGHTTP2_DATA_FLAG_NO_END_STREAM;
    }
    return (ssize_t)n;
}

int serve_h2_submit_response(struct serve_http_conn *c, size_t count, uint8_t flags)
{
    struct serve_h2_stream *s = c->h2_stream;
    nghttp2_session *wire = s->session->io.wire;
    const char *status = (const char *)serve_h2_nv[0].value;
    if (s->response_head)
        return -1;
    if (status[0] == '1') {
        if (!strcmp(status, "101") ||
            nghttp2_submit_headers(wire, 0, s->id, NULL, serve_h2_nv, count, NULL))
            return -1;
    } else {
        nghttp2_data_provider provider = {{.ptr = s}, read_response_data};
        if (nghttp2_submit_response(wire, s->id, serve_h2_nv, count,
                                    flags & NGHTTP2_FLAG_END_STREAM ? NULL : &provider))
            return -1;
        s->response_head = 1;
        s->response_end = !!(flags & NGHTTP2_FLAG_END_STREAM);
    }
    serve_http_wake(c);
    return 0;
}

/* The head in data is c->head or another writable copy; it is tokenised in place. */
ssize_t serve_h2_write_head(struct serve_http_conn *c, char *data, size_t len)
{
    char *end = memmem(data, len, LIT("\r\n\r\n"));
    if (!end || end - data < 12)
        return -1;
    size_t used = (size_t)(end - data) + 4;
    end[2] = 0;
    char *fields = strstr(data, "\r\n") + 2;
    char *status = data + 9;
    status[3] = 0;
    serve_h2_nv[0] = serve_h2_field(":status", status);
    int count = serve_h2_text_fields(fields, 1);
    return count < 0 || serve_h2_submit_response(c, (size_t)count, 0) ? -1 : (ssize_t)used;
}

/* Lend nghttp2 the caller's bytes rather than copy them: they stay in place until a later
 * call with the same bytes reports them written, as a write after EAGAIN would. */
ssize_t serve_h2_write(struct serve_http_conn *c, const void *data, size_t len)
{
    struct serve_h2_stream *s = c->h2_stream;
    if (s->lent_len && s->lent_sent == s->lent_len) {
        size_t n = s->lent_len;
        s->lent_len = s->lent_sent = 0;
        return (ssize_t)n;
    }
    if (!s->lent_len) {
        s->lent = data;
        s->lent_len = len;
        s->lent_sent = 0;
        nghttp2_session_resume_data(s->session->io.wire, s->id);
        serve_http_wake(c);
    }
    errno = EAGAIN;
    return -1;
}

/* Keep each trailer where the parser read it in c->head, packed after the previous ones as
 * "name\0value\0", and read the next line after it. */
int serve_h2_response_trailer(void *ctx, const char *name, const char *value)
{
    struct serve_http_conn *c = ctx;
    if (!strcmp(name, "trailer") || http1_hop_header(name, ""))
        return 0;
    size_t nn = strlen(name) + 1, vn = strlen(value) + 1;
    memmove(c->head + c->exchange.head_used + nn, value, vn);
    c->exchange.head_used += nn + vn;
    struct http1 *p = &c->exchange.parser[SERVE_BACKEND];
    p->line_buffer = c->head + c->exchange.head_used;
    p->line_cap = sizeof c->head - c->exchange.head_used;
    return 0;
}

/* The response is complete. Its trailers, if any, outlive c until nghttp2 sends them. */
void serve_h2_finish(struct serve_http_conn *c, size_t trailers)
{
    struct serve_h2_stream *s = c->h2_stream;
    if (s->response_end)
        return;
    if (trailers) {
        s->trailers = serve_h2_alloc(trailers, s->session->io.arena);
        if (!s->trailers) {
            if (serve_h2_reset(s, NGHTTP2_INTERNAL_ERROR) == NGHTTP2_ERR_CALLBACK_FAILURE)
                s->session->failed = 1;
            return;
        }
        memcpy(s->trailers, c->head, trailers);
        s->trailers_len = trailers;
    }
    s->response_end = 1;
    nghttp2_session_resume_data(s->session->io.wire, s->id);
    serve_http_wake(c);
}
