/* One ACME HTTP exchange through httpc: its URL, headers, and the nonce and location it returns. */
#include "acme/acme_http.h"
#include "acme/acme_crypto.h"
#include "acme/acme_order.h"
#include "base/fmt.h"
#include "base/url.h"
#include "httpc/httpc.h"
#include "proto/http1.h"
#include "proto/http_retry.h"
#include "proto/tls.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

enum {
    ACME_DIAL_TIMEOUT_MS = 30000,
    ACME_TLS_TIMEOUT_MS = 10000
};
struct acme_http {
    struct httpc http;
    acme_http_cb *cb;
    void *ctx;
    unsigned secure;
    uint16_t port;
    size_t bodylen;
    uint64_t retry_ms;
    char host[256], authority[256], path[ACME_URL_MAX];
    char nonce[ACME_NONCE_MAX], location[ACME_URL_MAX];
    char body[ACME_BODY_MAX];
    uint8_t tlsbuf[TLS_BUFFER_SIZE], txbuf[HTTPC_TX_SIZE];
};
static struct acme_http acme_http;

size_t acme_http_size(void)
{
    return sizeof(struct acme_http);
}
void acme_http_cancel(void)
{
    if (!acme_http.cb)
        return;
    httpc_cancel(&acme_http.http);
    acme_http.cb = NULL;
}
static void finish(void *ctx, unsigned status, const char *error)
{
    (void)error;
    struct acme_http *c = ctx;
    struct acme_response r = {status, c->body, c->nonce, c->location, c->bodylen, c->retry_ms};
    acme_http_cb *cb = c->cb;
    c->cb = NULL;
    cb(c->ctx, &r);
}
static int header(void *ctx, const char *name, const char *value)
{
    struct acme_http *c = ctx;
    if (!strcmp(name, "replay-nonce"))
        return fmt_copy(c->nonce, sizeof c->nonce, value) >= sizeof c->nonce ? -1 : 0;
    if (!strcmp(name, "location"))
        return fmt_copy(c->location, sizeof c->location, value) >= sizeof c->location ? -1 : 0;
    if (!strcmp(name, "retry-after")) {
        struct timespec now;
        int64_t ms = timespec_get(&now, TIME_UTC)
            ? (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000
            : (int64_t)time(NULL) * 1000;
        c->retry_ms = http_retry_after(value, strlen(value), ms);
    }
    return 0;
}
static int body(void *ctx, const uint8_t *p, size_t n)
{
    struct acme_http *c = ctx;
    if (n > sizeof c->body - c->bodylen)
        return -1;
    memcpy(c->body + c->bodylen, p, n);
    c->bodylen += n;
    return 0;
}
static int parse_url(struct acme_http *c, const char *url)
{
    for (const unsigned char *p = (const unsigned char *)url; *p; p++)
        if (*p <= 32 || *p == 127 || *p == '#' || *p == '@' || *p == '\\')
            return -1;
    struct url_http u;
    if (url_http_split(&u, url) || u.authority_len >= sizeof c->authority ||
        u.host_len >= sizeof c->host)
        return -1;
    memcpy(c->authority, u.authority, u.authority_len);
    c->authority[u.authority_len] = 0;
    memcpy(c->host, u.host, u.host_len);
    c->host[u.host_len] = 0;
    c->secure = u.https;
    c->port = u.port;
    /* An empty path, or one that starts with the query, is "/" as url.Parse leaves it. */
    return fmt(c->path, sizeof c->path, "%s%s", *u.rest == '/' ? "" : "/", u.rest) >= sizeof c->path
        ? -1
        : 0;
}
int acme_http_start(const struct acme_action *a, acme_http_cb *cb, void *ctx)
{
    struct acme_http *c = &acme_http;
    if (c->cb)
        return -1;
    memset(c, 0, offsetof(struct acme_http, body));
    if (parse_url(c, a->url))
        return -1;
    c->cb = cb;
    c->ctx = ctx;
    static const struct http1_header h[] = {
        {"Content-Type", "application/jose+json"},
        {"Accept", "application/json, application/pem-certificate-chain"},
        {"User-Agent", "tailscaled/1.104.7"},
        {"Connection", "close"}};
    const struct httpc_request r = {
        .head = {a->method, c->path, c->authority, h, 4, (int64_t)a->len},
        .body = (const uint8_t *)a->body,
        .host = c->host,
        .port = c->port,
        .https = (uint8_t)c->secure,
        .timeouts = {.dial_ms = ACME_DIAL_TIMEOUT_MS, .handshake_ms = ACME_TLS_TIMEOUT_MS}};
    const struct httpc_handler handler = {header, body, finish, c};
    if (httpc_start(&c->http, &r, &handler, c->tlsbuf, c->txbuf, sizeof c->txbuf)) {
        c->cb = NULL;
        return -1;
    }
    return 0;
}
