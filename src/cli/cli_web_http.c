/* Adapt the login client to a TCP (optionally TLS) connection or CGI stdio. */
#define _POSIX_C_SOURCE 200809L
#include "base/fmt.h"
#include "base/lit.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include "base/sock.h"
#include "base/url.h"
#include "cli/cli_http.h"
#include "cli/cli_web.h"
#include "httpfile/web_assets.h"
#include "proto/http1.h"
#include "proto/http_date.h"
#include <openssl/ssl.h>
#include <openssl/types.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    EXPECT_UNSEEN,
    EXPECT_EMPTY,
    EXPECT_CONTINUE,
    EXPECT_UNSUPPORTED
};

struct cli_web_io {
    SSL *tls;
    int in, out;
};

static ssize_t web_read(struct cli_web_io *io, void *buf, size_t len)
{
    return io->tls ? SSL_read(io->tls, buf, (int)len) : read(io->in, buf, len);
}

static int web_write(void *arg, const uint8_t *p, size_t len)
{
    struct cli_web_io *io = arg;
    if (io->tls)
        return SSL_write(io->tls, p, (int)len) != (int)len;
    return io->in == io->out ? lc_write(&io->out, p, len) : write_all(io->out, p, len);
}

static const char *env(const char *name)
{
    const char *text = getenv(name);
    return text ? text : "";
}

static int request_header(void *ctx, const char *name, const char *value)
{
    struct cli_web_request *r = ctx;
    if (r->headers_done)
        return 0;
    if (!strcmp(name, ":path"))
        return fmt_copy(r->target, sizeof r->target, value) >= sizeof r->target;
    if (!strcmp(name, ":method"))
        return fmt_copy(r->method, sizeof r->method, value) >= sizeof r->method;
    if (!strcmp(name, "host"))
        return *r->host || fmt_copy(r->host, sizeof r->host, value) >= sizeof r->host;
    if (!strcmp(name, "origin"))
        return *r->origin || fmt_copy(r->origin, sizeof r->origin, value) >= sizeof r->origin;
    if (!strcmp(name, "sec-fetch-site"))
        return *r->fetch_site ||
            fmt_copy(r->fetch_site, sizeof r->fetch_site, value) >= sizeof r->fetch_site;
    if (!strcmp(name, "expect") && r->expect == EXPECT_UNSEEN) {
        r->expect = EXPECT_EMPTY;
        if (*value)
            r->expect =
                http1_header_token(value, "100-continue") ? EXPECT_CONTINUE : EXPECT_UNSUPPORTED;
    }
    web_assets_header(&r->asset, name, value);
    return 0;
}

static int request_body(void *ctx, const uint8_t *data, size_t len)
{
    struct cli_web_request *r = ctx;
    if (len > sizeof r->body - r->body_len)
        return -1;
    memcpy(r->body + r->body_len, data, len);
    r->body_len += len;
    return 0;
}

static int headers_done(void *ctx)
{
    struct cli_web_request *r = ctx;
    r->headers_done = 1;
    const struct http1 *p = r->parser;
    if ((p->minor && !*r->host) || p->remaining > sizeof r->body) {
        r->reject = 400;
        return -1;
    }
    if (r->expect == EXPECT_UNSUPPORTED) {
        r->reject = 417;
        return -1;
    }
    if (r->expect == EXPECT_CONTINUE && p->minor && (p->remaining || p->chunked))
        return web_write(r->io, (const uint8_t *)"HTTP/1.1 100 Continue\r\n\r\n",
                         sizeof "HTTP/1.1 100 Continue\r\n\r\n" - 1);
    return 0;
}

static int cgi_head(char *buf, size_t cap, unsigned status, struct http1_header *h, size_t n)
{
    size_t len = fmt(buf, cap, "Status: %u %s\r\n", status, http1_reason(status));
    for (size_t i = 0; i < n && len < cap; i++) {
        size_t first = i;
        for (size_t j = i + 1; j < n; j++)
            if (strcmp(h[j].name, h[first].name) < 0)
                first = j;
        struct http1_header tmp = h[i];
        h[i] = h[first];
        h[first] = tmp;
        len += fmt(buf + len, cap - len, "%s: %s\r\n", h[i].name, h[i].value);
    }
    if (len < cap)
        len += fmt(buf + len, cap - len, "\r\n");
    return len < cap ? (int)len : 0;
}

static int response_head(struct cli_web_request *r, unsigned status,
                         const struct http1_header *extra, size_t count)
{
    char buf[2048], date[30];
    struct http1_header h[WEB_ASSET_HEADERS + 3];
    for (size_t i = 0; i < count; i++)
        h[i] = extra[i];
    size_t n = count;
    if (status >= 400 && status != 412)
        for (size_t i = 0; i < count; i++)
            if (!strcmp(h[i].name, "Content-Type") &&
                !strcmp(h[i].value, "text/plain; charset=utf-8"))
                h[n++] = (struct http1_header){"X-Content-Type-Options", "nosniff"};
    if (!r->server->cgi) {
        h[n++] = (struct http1_header){"Connection", "close"};
        if (!http_date_format(date, loop_wall_clock().tv_sec))
            h[n++] = (struct http1_header){"Date", date};
    }
    size_t len = r->server->cgi
        ? (size_t)cgi_head(buf, sizeof buf, status, h, n)
        : http1_response_head_version(buf, sizeof buf, r->minor, status, h, n);
    return !len || web_write(r->io, (const uint8_t *)buf, len);
}

void cli_web_reply(struct cli_web_request *r, unsigned status, const char *type, const char *data,
                   size_t len)
{
    char length[24];
    struct http1_header h[2] = {0};
    size_t n = 0;
    if (type)
        h[n++] = (struct http1_header){"Content-Type", type};
    if (!r->server->cgi && status != 204) {
        fmt(length, sizeof length, "%zu", len);
        h[n++] = (struct http1_header){"Content-Length", length};
    }
    if (!response_head(r, status, h, n) && strcmp(r->method, "HEAD") != 0 && len)
        (void)web_write(r->io, (const uint8_t *)data, len);
}

void cli_web_error(struct cli_web_request *r, unsigned status, const char *error)
{
    char body[2048];
    size_t len = fmt(body, sizeof body, "%s\n", error);
    if (len >= sizeof body)
        len = sizeof body - 1;
    cli_web_reply(r, status, "text/plain; charset=utf-8", body, len);
}

static void reply_asset(struct cli_web_request *r, const char *path)
{
    struct web_asset_reply asset;
    web_assets_open(&asset, &r->asset, r->method, path);
    asset.chunked &= !r->server->cgi && r->minor != 0;
    struct http1_header h[WEB_ASSET_HEADERS] = {0};
    size_t count = web_assets_headers(&asset, h);
    if (response_head(r, asset.status, h, count))
        return;
    char buf[2048];
    ssize_t n;
    while ((n = web_assets_read(&asset, buf, sizeof buf)) > 0) {
        int error = asset.chunked
            ? http1_write_chunk(web_write, r->io, (const uint8_t *)buf, (size_t)n)
            : web_write(r->io, (const uint8_t *)buf, (size_t)n);
        if (error) {
            n = -1;
            break;
        }
    }
    if (!n && asset.chunked)
        (void)http1_write_chunk(web_write, r->io, NULL, 0);
}

static void redirect_prefix(struct cli_web_request *r)
{
    char location[CLI_WEB_TARGET_MAX + 1], body[2 * CLI_WEB_TARGET_MAX];
    fmt(location, sizeof location, "%s/", r->server->prefix);
    int get = !strcmp(r->method, "GET"), head = !strcmp(r->method, "HEAD");
    size_t n = get ? fmt(body, sizeof body, "<a href=\"%s\">Found</a>.\n\n", location) : 0;
    char length[24];
    fmt(length, sizeof length, "%zu", n);
    struct http1_header h[3] = {{"Location", location}};
    size_t count = 1;
    if (get || head)
        h[count++] = (struct http1_header){"Content-Type", "text/html; charset=utf-8"};
    if (!r->server->cgi)
        h[count++] = (struct http1_header){"Content-Length", length};
    if (!response_head(r, 302, h, count) && n)
        (void)web_write(r->io, (const uint8_t *)body, n);
}

static void dispatch(struct cli_web_request *r)
{
    char path[sizeof r->target];
    size_t n = strcspn(r->target, "?");
    memcpy(path, r->target, n);
    path[n] = 0;
    if (*path != '/' || url_unescape(path, sizeof path, path)) {
        cli_web_error(r, 400, "bad request");
        return;
    }
    const char *target = path;
    const char *prefix = r->server->prefix;
    n = strlen(prefix);
    if (r->server->cgi && n && strcmp(prefix, "/") != 0) {
        if (strncmp(path, prefix, n) != 0 || path[n] != '/') {
            redirect_prefix(r);
            return;
        }
        target += n;
    }
    if (!strncmp(target, LIT("/api/")) || !strcmp(target, "/metrics"))
        cli_web_api(r, target);
    else
        reply_asset(r, target);
}

static void serve_http(struct cli_web_request *r, struct http1 *p)
{
    uint8_t buf[2048];
    http1_init_request(p, request_header, request_body, r);
    p->headers_done = headers_done;
    ssize_t n;
    while ((n = web_read(r->io, buf, sizeof buf)) > 0) {
        size_t used;
        int result = http1_feed(p, buf, (size_t)n, &used);
        r->minor = p->minor;
        if (result == HTTP1_DONE) {
            dispatch(r);
            return;
        }
        if (result != HTTP1_MORE || p->remaining > sizeof r->body) {
            if (r->reject == 417)
                cli_web_reply(r, 417, NULL, NULL, 0);
            else if (r->reject == 400 && p->minor && !*r->host)
                cli_web_error(r, 400, "400 Bad Request: missing required Host header");
            else
                cli_web_error(r, 400, "400 Bad Request");
            return;
        }
    }
}

void cli_web_connection(int fd, void *ctx)
{
    const struct cli_web_server *server = ctx;
    struct cli_web_io io = {.in = fd, .out = fd};
    struct http1 parser;
    struct cli_web_request req = {.server = server, .io = &io, .parser = &parser};
    /* The listener forks one child per connection. The alarm also bounds
     * TLS's internal reads and requests blocked in LocalAPI. */
    alarm(CLI_WEB_TIMEOUT_SECONDS);
    union sockaddr_inet peer;
    socklen_t size = sizeof peer;
    if (!getpeername(fd, &peer.sa, &size)) {
        req.peer = netaddr_from_sockaddr(&peer);
        netaddr_unmap(&req.peer);
    }
    if (server->tls) {
        io.tls = SSL_new(server->tls);
        if (!io.tls || !SSL_set_fd(io.tls, fd) || SSL_accept(io.tls) != 1) {
            SSL_free(io.tls);
            return;
        }
    }
    serve_http(&req, &parser);
    if (io.tls)
        (void)SSL_shutdown(io.tls);
    SSL_free(io.tls);
}

static int cgi_request(struct cli_web_request *r)
{
    static const char *const fields[][2] = {
        {":method", "REQUEST_METHOD"},
        {"host", "HTTP_HOST"},
        {"origin", "HTTP_ORIGIN"},
        {"sec-fetch-site", "HTTP_SEC_FETCH_SITE"},
        {"accept-encoding", "HTTP_ACCEPT_ENCODING"},
        {"range", "HTTP_RANGE"},
        {"if-match", "HTTP_IF_MATCH"},
        {"if-none-match", "HTTP_IF_NONE_MATCH"},
        {"if-range", "HTTP_IF_RANGE"},
        {"if-modified-since", "HTTP_IF_MODIFIED_SINCE"},
        {"if-unmodified-since", "HTTP_IF_UNMODIFIED_SINCE"},
    };
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; i++)
        if (request_header(r, fields[i][0], env(fields[i][1])))
            return -1;
    const char *uri = env("REQUEST_URI");
    if (*uri) {
        if (request_header(r, ":path", uri))
            return -1;
    } else if (fmt(r->target, sizeof r->target, "%s%s", env("SCRIPT_NAME"), env("PATH_INFO")) >=
               sizeof r->target) {
        return -1;
    }
    (void)netaddr_parse(&r->peer, env("REMOTE_ADDR"));
    const char *port = env("REMOTE_PORT");
    uint64_t number = 0;
    if (!parse_u64(port, strlen(port), 10, &number) && number <= UINT16_MAX)
        r->peer.port = (uint16_t)number;
    uint64_t length = 0;
    const char *text = env("CONTENT_LENGTH");
    if (*text && (parse_u64(text, strlen(text), 10, &length) || length > sizeof r->body))
        return -1;
    while (r->body_len < length) {
        ssize_t n = web_read(r->io, r->body + r->body_len, (size_t)length - r->body_len);
        if (n <= 0)
            return -1;
        r->body_len += (size_t)n;
    }
    return *r->method && *r->target ? 0 : -1;
}

void cli_web_cgi(const struct cli_web_server *server)
{
    struct cli_web_io io = {.in = STDIN_FILENO, .out = STDOUT_FILENO};
    struct cli_web_request r = {.server = server, .io = &io};
    if (cgi_request(&r)) {
        cli_web_log("tailscale.cgi: invalid CGI environment");
        return;
    }
    dispatch(&r);
}
