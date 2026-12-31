/* Wrap an existing TCP stream in proxy TLS and handle its CONNECT exchange. */
#define _GNU_SOURCE
#include "base/ascii.h"
#include "base/byte_sink.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "outproxy/outproxy.h"
#include "proto/http1.h"
#include "proto/tls.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>

enum {
    AUTHORITY_CAP = 264,
    REQUEST_CAP = 1024,
    FORWARD_CAP = 4096,
    CONNECT_HEADERS_CAP = 8192
};
enum proxy_phase {
    PROXY_TLS,
    PROXY_CONNECT,
    PROXY_READY
};
struct outproxy_stream {
    struct tls_conn tls;
    struct http1 response;
    const struct outproxy *proxy;
    const struct outproxy_io *io;
    void *ctx;
    const char *error;
    enum proxy_phase phase;
    char target[AUTHORITY_CAP];
    char status[128];
    uint8_t tls_buffer[];
};

static size_t map_size(const struct outproxy *p)
{
    return sizeof(struct outproxy_stream) + (p->https ? TLS_BUFFER_SIZE : 0);
}

int outproxy_forward(const struct outproxy *proxy, const char *host, const uint8_t *head,
                     size_t len, byte_sink_fn *write, void *ctx)
{
    if (!proxy)
        return write(ctx, head, len);
    const char *text = (const char *)head;
    const char *space = memchr(text, ' ', len);
    if (!space || len >= FORWARD_CAP || len < 3 || (size_t)(space - text) >= len - 3 ||
        memcmp(head + len - 2, LIT("\r\n")) != 0)
        return -1;
    char out[FORWARD_CAP];
    int method = (int)(space + 1 - text);
    const char *auth = proxy->auth;
    size_t n = fmt(out, sizeof out, "%.*shttp://%s%.*s%s%s%s\r\n", method, text, host,
                   (int)len - method - 2, space + 1, *auth ? "Proxy-Authorization: " : "", auth,
                   *auth ? "\r\n" : "");
    return n >= sizeof out ? -1 : write(ctx, (const uint8_t *)out, n);
}

static int proxy_wire_write(void *ctx, const uint8_t *p, size_t n)
{
    struct outproxy_stream *s = ctx;
    return s->io->write(s->ctx, p, n);
}
int outproxy_write(struct outproxy_stream *s, const uint8_t *p, size_t n)
{
    return s->proxy->https ? tls_write(&s->tls, p, n) : proxy_wire_write(s, p, n);
}
static int fail(struct outproxy_stream *s, const char *err)
{
    s->error = err;
    return -1;
}

static void record_status(void *ctx, const char *status)
{
    struct outproxy_stream *s = ctx;
    fmt_copy(s->status, sizeof s->status, status);
}
static int proxy_data(void *ctx, const uint8_t *p, size_t n)
{
    struct outproxy_stream *s = ctx;
    if (s->phase == PROXY_READY)
        return s->io->read(s->ctx, p, n);
    if (s->phase != PROXY_CONNECT)
        return fail(s, "unexpected data from HTTPS proxy");
    size_t used;
    int rc = http1_feed(&s->response, p, n, &used);
    if (rc < 0 || !n)
        return fail(s, "malformed proxy CONNECT response");
    if (rc == HTTP1_MORE)
        return 0;
    if (rc != HTTP1_DONE || s->response.status != 200)
        return fail(s, s->status[3] == ' ' && s->status[4] ? s->status + 4 : "unknown status code");
    if (used != n)
        return fail(s, "unexpected data after proxy CONNECT response");
    s->phase = PROXY_READY;
    return 0;
}
static int start_connect(struct outproxy_stream *s)
{
    if (!s->target[0]) {
        s->phase = PROXY_READY;
        return 0;
    }
    const char *auth = s->proxy->auth;
    char request[REQUEST_CAP];
    size_t n =
        fmt(request, sizeof request, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s%s%s\r\n", s->target,
            s->target, *auth ? "Proxy-Authorization: " : "", auth, *auth ? "\r\n" : "");
    s->phase = PROXY_CONNECT;
    http1_init(&s->response, NULL, NULL, s);
    s->response.no_body = 1;
    s->response.status_line = record_status;
    s->response.headers_max = CONNECT_HEADERS_CAP;
    if (n >= sizeof request || outproxy_write(s, (const uint8_t *)request, n))
        return fail(s, "proxy CONNECT write failed");
    return 0;
}
static int set_target(struct outproxy_stream *s, const char *host, uint16_t port)
{
    if (!host)
        return 0;
    for (const char *p = host; *p; p++)
        if (!(ascii_is_alnum((uint8_t)*p) || strchr("._-:%", *p)))
            return fail(s, "invalid proxy CONNECT host");
    size_t n = fmt(s->target, sizeof s->target, strchr(host, ':') ? "[%s]:%u" : "%s:%u", host,
                   (unsigned)port);
    return !*host || n >= sizeof s->target ? fail(s, "invalid proxy CONNECT host") : 0;
}

int outproxy_open(struct outproxy_stream **stream, const struct outproxy *proxy, const char *target,
                  uint16_t port, const struct outproxy_io *io, void *ctx)
{
    if (!proxy->https && !target)
        return 0;
    struct outproxy_stream *s =
        mmap(NULL, map_size(proxy), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (s == MAP_FAILED)
        return -1;
    *stream = s;
    s->proxy = proxy;
    s->io = io;
    s->ctx = ctx;
    if (set_target(s, target, port))
        return -1;
    if (!proxy->https)
        return start_connect(s);
    static const struct tls_callbacks cb = {proxy_wire_write, proxy_data};
    const struct tls_options options = tls_https_options(proxy->host, NULL, 0);
    if (tls_init(&s->tls, &options, &cb, s, s->tls_buffer, TLS_BUFFER_SIZE))
        return fail(s, "HTTPS proxy TLS handshake failed");
    return 0;
}

int outproxy_ready(const struct outproxy_stream *s)
{
    return !s || s->phase == PROXY_READY;
}

int outproxy_feed(struct outproxy_stream *s, const uint8_t *p, size_t n)
{
    if (!s->proxy->https)
        return proxy_data(s, p, n);
    int rc = n ? tls_feed(&s->tls, p, n) : tls_feed_eof(&s->tls);
    if (rc || (tls_closed(&s->tls) && s->phase != PROXY_READY))
        return fail(s, s->error ? s->error : "HTTPS proxy TLS connection failed");
    return s->phase == PROXY_TLS && tls_ready(&s->tls) ? start_connect(s) : 0;
}

const char *outproxy_error(const struct outproxy_stream *s)
{
    return s ? s->error : NULL;
}

void outproxy_close(struct outproxy_stream **stream)
{
    struct outproxy_stream *s = *stream;
    if (!s)
        return;
    if (s->proxy->https)
        tls_destroy(&s->tls);
    (void)munmap(s, map_size(s->proxy));
    *stream = NULL;
}
