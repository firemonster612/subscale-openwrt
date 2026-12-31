/* Blocking HTTP transport for public APIs, with one bounded response buffer. */
#include "cli/cli_https.h"
#include "base/byte_sink.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/url.h"
#include "cli/cli.h"
#include "cli/cli_http.h"
#include "cli/cli_poll.h"
#include "cli/cli_target.h"
#include "crypto/crypto.h"
#include "proto/http1.h"
#include "proto/tls.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    TIMEOUT_MS = 15000, /* each wait: connect, send, receive */
    REMOTE_HEAD_MAX = 8192
};
struct remote_http {
    int fd, done, timeout_ms;
    uint64_t deadline;
    struct http1 http;
    struct tls_conn tls;
    size_t length;
    const char *wanted_header;
    char content_type[128], header_value[128];
    char body[65536];
    uint8_t scratch[TLS_BUFFER_SIZE];
};
static struct remote_http cli_https_state;

void cli_remote_response_clear(void)
{
    crypto_wipe(&cli_https_state, sizeof cli_https_state);
}

static int remote_wait(struct remote_http *u, short events)
{
    if (!UTS_HAS_IDENTITYFEDERATION || !u->deadline)
        return cli_poll(u->fd, events, u->timeout_ms);
    struct pollfd fd = {u->fd, events, 0};
    return loop_poll_until(&fd, 1, u->deadline) < 0 ? errno : 0;
}

static int wire(void *ctx, const uint8_t *p, size_t n)
{
    struct remote_http *u = ctx;
    while (n) {
        if (UTS_HAS_IDENTITYFEDERATION && u->deadline && loop_now() >= u->deadline)
            return -1;
        ssize_t k = send(u->fd, p, n, MSG_NOSIGNAL);
        if (k < 0 && errno == EINTR)
            continue;
        if (k < 0 && errno == EAGAIN && !remote_wait(u, POLLOUT))
            continue;
        if (k <= 0)
            return -1;
        p += k;
        n -= (size_t)k;
    }
    return 0;
}
static int body(void *ctx, const uint8_t *p, size_t n)
{
    struct remote_http *u = ctx;
    if (n >= sizeof u->body - u->length)
        return -1;
    memcpy(u->body + u->length, p, n);
    u->length += n;
    u->body[u->length] = 0;
    return 0;
}
static int header(void *ctx, const char *name, const char *value)
{
    struct remote_http *u = ctx;
    if (!strcmp(name, "content-type"))
        fmt_copy(u->content_type, sizeof u->content_type, value);
    if (u->wanted_header && !strcmp(name, u->wanted_header))
        fmt_copy(u->header_value, sizeof u->header_value, value);
    return 0;
}
static int received(void *ctx, const uint8_t *p, size_t n)
{
    struct remote_http *u = ctx;
    size_t used;
    int code = http1_feed(&u->http, p, n, &used);
    u->done = code == HTTP1_DONE;
    return code == HTTP1_ERROR ? -1 : 0;
}
static int send_tls(void *ctx, const uint8_t *p, size_t n)
{
    struct remote_http *u = ctx;
    return tls_write(&u->tls, p, n);
}
static int send_request(struct remote_http *u, const struct http1_request *request,
                        const char *body, byte_sink_fn *send_bytes)
{
    char head[REMOTE_HEAD_MAX];
    int failed = http1_write_head_in(request, head, sizeof head, send_bytes, u);
    crypto_wipe(head, sizeof head);
    return failed ||
        (request->length && send_bytes(u, (const uint8_t *)body, (size_t)request->length));
}
static int exchange(struct remote_http *u, const struct cli_remote_request *q,
                    const struct http1_request *request, const char *tls_host)
{
    http1_init(&u->http, header, body, u);
    if (tls_host) {
        struct tls_options options = tls_https_options(tls_host, NULL, 0);
        const struct tls_callbacks callbacks = {wire, received};
        if (tls_init(&u->tls, &options, &callbacks, u, u->scratch, sizeof u->scratch))
            return -1;
        if (UTS_HAS_OAUTHKEY || UTS_HAS_IDENTITYFEDERATION)
            tls_cleanse_plaintext(&u->tls);
    }
    uint8_t incoming[2048];
    int sent = 0, error = -1;
    while (!u->done) {
        if (!sent && (!tls_host || tls_ready(&u->tls))) {
            if (send_request(u, request, q->body, tls_host ? send_tls : wire))
                goto done;
            sent = 1;
        }
        if (remote_wait(u, POLLIN))
            goto done;
        ssize_t n = recv(u->fd, incoming, sizeof incoming, 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            size_t used;
            u->done = http1_feed(&u->http, NULL, 0, &used) == HTTP1_DONE;
            break;
        }
        if ((tls_host ? tls_feed(&u->tls, incoming, (size_t)n) : received(u, incoming, (size_t)n)))
            goto done;
    }
    error = u->done ? 0 : -1;
done:
    if (UTS_HAS_OAUTHKEY || UTS_HAS_IDENTITYFEDERATION)
        crypto_wipe(incoming, sizeof incoming);
    return error;
}
int cli_remote_request(const struct cli_remote_request *q, struct cli_remote_response *r)
{
    if (UTS_HAS_OAUTHKEY || UTS_HAS_IDENTITYFEDERATION)
        cli_remote_response_clear();
    struct url_http url;
    char host[256], authority[272];
    char target[REMOTE_HEAD_MAX];
    if (url_http_split(&url, q->url) || url.host_len >= sizeof host ||
        url.authority_len >= sizeof authority || memchr(url.authority, '@', url.authority_len) ||
        strpbrk(q->url, " \t\r\n"))
        return cli_fail("fetching %s: invalid URL", q->description);
    for (size_t i = 0; i < q->count; i++)
        if (strpbrk(q->headers[i].value, "\r\n"))
            return cli_fail("fetching %s: invalid header", q->description);
    fmt(host, sizeof host, "%.*s", (int)url.host_len, url.host);
    fmt(authority, sizeof authority, "%.*s", (int)url.authority_len, url.authority);
    size_t path_len = strcspn(url.rest, "#");
    if (path_len >= sizeof target - 1)
        return cli_fail("fetching %s: URL too long", q->description);
    fmt(target, sizeof target, "%s%.*s", *url.rest != '/' ? "/" : "", (int)path_len, url.rest);
    struct remote_http *u = &cli_https_state;
    if (!UTS_HAS_OAUTHKEY && !UTS_HAS_IDENTITYFEDERATION)
        memset(u, 0, sizeof *u);
    u->timeout_ms = q->timeout_ms ? q->timeout_ms : TIMEOUT_MS;
    if (UTS_HAS_IDENTITYFEDERATION && q->total_timeout_ms)
        u->deadline = loop_now() + (unsigned)q->total_timeout_ms;
    u->wanted_header = q->response_header;
    struct netaddr address;
    if (cli_resolve_host_until(host, &address, u->deadline))
        return cli_fail("fetching %s: DNS lookup failed", q->description);
    address.port = url.port;
    int timeout = u->timeout_ms;
    if (UTS_HAS_IDENTITYFEDERATION && u->deadline) {
        uint64_t now = loop_now();
        if (now >= u->deadline)
            return cli_fail("fetching %s: request timed out", q->description);
        timeout = (int)(u->deadline - now);
    }
    int fd;
    int error = cli_tcp_connect(&address, timeout, &fd);
    if (fd < 0)
        return cli_fail("fetching %s: socket failed", q->description);
    u->fd = fd;
    const struct http1_request request = {.method = q->method,
                                          .target = target,
                                          .host = authority,
                                          .headers = q->headers,
                                          .count = q->count,
                                          .length = (int64_t)q->length};
    if (!error)
        error = exchange(u, q, &request, url.https ? host : NULL);
    if (UTS_HAS_IDENTITYFEDERATION && u->deadline && loop_now() >= u->deadline)
        error = ETIMEDOUT;
    tls_destroy(&u->tls);
    close(fd);
    u->fd = -1;
    if (error) {
        if (UTS_HAS_OAUTHKEY || UTS_HAS_IDENTITYFEDERATION)
            cli_remote_response_clear();
        return cli_fail("fetching %s: %s request failed", q->description,
                        url.https ? "HTTPS" : "HTTP");
    }
    *r = (struct cli_remote_response){u->body, u->content_type, u->header_value, u->length,
                                      u->http.status};
    return 0;
}

int cli_https(const char *host, const char *path, const char *description,
              struct lc_response *response)
{
    char url[1024];
    if (fmt(url, sizeof url, "https://%s%s", host, path) >= sizeof url)
        return cli_fail("fetching %s: URL too long", description);
    const struct http1_header connection = {"Connection", "close"};
    const struct cli_remote_request q = {.method = "GET",
                                         .url = url,
                                         .description = description,
                                         .headers = &connection,
                                         .count = 1};
    struct cli_remote_response r = {0};
    if (cli_remote_request(&q, &r))
        return 1;
    *response = (struct lc_response){r.status, r.len, (char *)r.body};
    return 0;
}
