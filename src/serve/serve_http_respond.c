/* Write the responses the server makes itself: errors, Text, redirects and files. */
#include "base/fmt.h"
#include "base/loop.h"
#include "base/resolve.h"
#include "proto/http1.h"
#include "proto/http_date.h"
#include "serve/serve_http_internal.h"
#include "serve/serve_internal.h"
#include "serve/serve_tls.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

unsigned serve_http_response_minor(struct serve_http_conn *c)
{
    unsigned minor =
        c->exchange.parser[SERVE_CLIENT].status ? c->exchange.parser[SERVE_CLIENT].minor : 1;
    c->exchange.close_after |= !minor;
    return minor;
}

/* Builds the head and any inline body in c->head; -1 when they do not fit. */
static int respond(struct serve_http_conn *c, unsigned code, const struct http1_header *h, size_t n,
                   const char *body, uint64_t len)
{
    struct http1_header all[SERVE_RESPONSE_FIELDS + 3];
    char length[24], date[30];
    int bodiless = code < 200 || code == 204 || code == 304, unknown = len == SERVE_BODY_UNKNOWN;
    size_t count = 0;
    if (n > SERVE_RESPONSE_FIELDS)
        return -1;
    /* As Go's server: a 304 carries no Content-Type, a bodiless status no framing. */
    for (size_t i = 0; i < n; i++)
        if (h[i].name && !(code == 304 && !strcmp(h[i].name, "Content-Type")))
            all[count++] = h[i];
    unsigned minor = serve_http_response_minor(c);
    c->exchange.chunked = !bodiless && unknown && !c->exchange.is_head && minor && !c->h2_stream;
    if (c->exchange.chunked)
        all[count++] = (struct http1_header){"Transfer-Encoding", "chunked"};
    else if (!bodiless && !unknown) {
        fmt(length, sizeof length, "%llu", (unsigned long long)len);
        all[count++] = (struct http1_header){"Content-Length", length};
    }
    if (!http_date_format(date, time(NULL)))
        all[count++] = (struct http1_header){"Date", date};
    /* Unread or unwritten upload bytes would run into the next request, so close. */
    c->exchange.close_after |= !c->exchange.done[SERVE_CLIENT] || c->exchange.valid[SERVE_CLIENT];
    if (c->exchange.close_after)
        all[count++] = (struct http1_header){"Connection", "close"};
    size_t inline_len = body && !bodiless && !c->exchange.is_head ? (size_t)len : 0;
    c->exchange.head_used =
        http1_response_head_version(c->head, sizeof c->head, minor, code, all, count);
    if (!c->exchange.head_used || inline_len > sizeof c->head - c->exchange.head_used)
        return -1;
    if (inline_len)
        memcpy(c->head + c->exchange.head_used, body, inline_len);
    c->exchange.head_used += inline_len;
    c->exchange.head_sent = 0;
    serve_http_enter(c, SERVE_HTTP_LOCAL);
    loop_timer_set(&c->stream.timer, SERVE_IDLE_MS);
    serve_http_wake(c);
    return 0;
}
void serve_http_respond(struct serve_http_conn *c, unsigned code, const struct http1_header *h,
                        size_t n, const char *body, uint64_t len)
{
    if (respond(c, code, h, n, body, len))
        serve_http_error(c, 500);
}
void serve_http_error(struct serve_http_conn *c, unsigned code)
{
    resolve_cancel(&c->stream);
    serve_close(&c->stream, SERVE_BACKEND);
    int missing = code == 404;
    const char *body = missing ? "404 page not found\n" : "";
    const struct http1_header h[] = {{missing ? "Content-Type" : NULL, "text/plain; charset=utf-8"},
                                     {missing ? "X-Content-Type-Options" : NULL, "nosniff"}};
    c->exchange.close_after |= code != 404 && code != 502;
    if (respond(c, code, h, 2, body, strlen(body)))
        serve_http_close(c);
}
void serve_http_reply(struct serve_http_conn *c, unsigned code, const char *text, size_t len)
{
    const struct http1_header h[] = {{"Content-Type", "text/plain; charset=utf-8"},
                                     {code >= 400 ? "X-Content-Type-Options" : NULL, "nosniff"}};
    serve_http_respond(c, code, h, 2, text, len);
}
