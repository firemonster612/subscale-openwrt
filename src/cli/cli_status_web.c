/* Accept HTTP requests and fetch a fresh LocalAPI status for each request to /. */
/* Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "cli/cli_status_web.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "base/sock.h"
#include "cli/cli.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_http_server.h"
#include "cli/cli_scratch.h"
#include "cli/cli_status.h"
#include "cli/cli_webbrowser.h"
#include "proto/http1.h"
#include "proto/http_date.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    WEB_URL_MAX = 64,
    WEB_HEADERS_MAX = (1 << 20) + 4096,
    WEB_DRAIN_MAX = 256 << 10,
    WEB_AUTO_LENGTH = 2048,
    WEB_READ_SIZE = 4096
};

static int listener_ip(struct nlmsghdr *h, void *ctx)
{
    struct netlink_address address;
    struct netaddr *best = ctx;
    if (netlink_ifaddr(h, &address) && !netaddr_is_private(best))
        *best = prefix_addr(&address.prefix);
    return 0;
}

static void listener_url(int fd, char url[WEB_URL_MAX])
{
    union sockaddr_inet bound;
    socklen_t size = sizeof bound;
    if (getsockname(fd, &bound.sa, &size)) {
        fmt_copy(url, WEB_URL_MAX, "http://localhost/");
        return;
    }
    struct netaddr address = netaddr_from_sockaddr(&bound);
    uint16_t port = address.port;
    if (netaddr_is_unspecified(&address)) {
        address.family = 0;
        netlink_dump(RTM_GETADDR, sizeof(struct ifaddrmsg), listener_ip, &address);
    }
    address.port = port;
    char endpoint[NETADDR_PORT_TEXT_MAX];
    if (address.family) {
        netaddr_format_port(&address, endpoint, sizeof endpoint);
        fmt(url, WEB_URL_MAX, "http://%s/", endpoint);
    } else
        fmt(url, WEB_URL_MAX, "http://localhost:%u/", (unsigned)port);
}

struct web_request {
    struct http1 parser;
    size_t drained;
    int root, head, host, close, keep_alive, expect, headers_done;
};

static int request_field(void *ctx, const char *name, const char *value)
{
    struct web_request *r = ctx;
    if (r->headers_done)
        return 0;
    if (!strcmp(name, ":path"))
        r->root = !strcmp(value, "/");
    else if (!strcmp(name, ":method"))
        r->head = !strcmp(value, "HEAD");
    else if (!strcmp(name, "host"))
        r->host = *value != 0;
    else if (!strcmp(name, "connection")) {
        r->close |= http1_header_token(value, "close");
        r->keep_alive |= http1_header_token(value, "keep-alive");
    } else if (!strcmp(name, "expect") && *value)
        r->expect = http1_header_token(value, "100-continue") ? 100 : 417;
    return 0;
}

static int request_headers_done(void *ctx)
{
    struct web_request *r = ctx;
    struct http1 *p = &r->parser;
    r->headers_done = 1;
    r->close |= p->minor ? !r->host : !r->keep_alive;
    r->close |= r->expect == 417 || (r->expect && (p->remaining || p->chunked));
    r->close |= p->remaining >= WEB_DRAIN_MAX;
    return r->close;
}

static int discard_body(void *ctx, const uint8_t *data, size_t n)
{
    (void)data;
    struct web_request *r = ctx;
    r->drained += n;
    if (r->drained <= WEB_DRAIN_MAX)
        return 0;
    r->close = 1;
    return -1;
}

static void answer_web(int fd, struct web_request *req, unsigned status, const char *body,
                       size_t len)
{
    unsigned minor = req->parser.minor;
    int long_body = len > WEB_AUTO_LENGTH;
    int chunked = minor && long_body && !req->head;
    if (!minor && long_body && !req->head)
        req->close = 1;
    const char *type = "";
    if (status != 417)
        type = status == 200 ? "Content-Type: text/html; charset=utf-8\r\n"
                             : "Content-Type: text/plain; charset=utf-8\r\n"
                               "X-Content-Type-Options: nosniff\r\n";
    const char *connection = "";
    if (minor && req->close)
        connection = "Connection: close\r\n";
    else if (!minor && !req->close)
        connection = "Connection: keep-alive\r\n";
    char date[30] = "", head[384];
    http_date_format(date, loop_wall_clock().tv_sec);
    size_t n = fmt(head, sizeof head, "HTTP/1.%u %u %s\r\nDate: %s\r\n%s%s%s", minor, status,
                   http1_reason(status), date, type, connection,
                   chunked ? "Transfer-Encoding: chunked\r\n" : "");
    n += fmt(head + n, sizeof head - n, long_body ? "\r\n" : "Content-Length: %zu\r\n\r\n", len);
    if (lc_write(&fd, (const uint8_t *)head, n)) {
        req->close = 1;
        return;
    }
    if (req->head)
        return;
    if (chunked)
        req->close |= http1_write_chunk(lc_write, &fd, (const uint8_t *)body, len) ||
            http1_write_chunk(lc_write, &fd, NULL, 0);
    else
        req->close |= lc_write(&fd, (const uint8_t *)body, len) != 0;
}

static void reject_request(int fd, unsigned code, const char *detail)
{
    char msg[192];
    size_t n = fmt(msg, sizeof msg,
                   "HTTP/1.1 %u %s%s\r\nContent-Type: text/plain; charset=utf-8\r\n"
                   "Connection: close\r\n\r\n%u %s%s",
                   code, http1_reason(code), detail, code, http1_reason(code), detail);
    (void)lc_write(&fd, (const uint8_t *)msg, n);
}

static void serve_request(int fd, struct web_request *req)
{
    if (req->parser.minor && !req->host) {
        reject_request(fd, 400, ": missing required Host header");
    } else if (req->expect == 417) {
        answer_web(fd, req, 417, "", 0);
    } else if (!req->root) {
        const char body[] = "404 page not found\n";
        answer_web(fd, req, 404, body, sizeof body - 1);
    } else {
        const struct cli_status *st = cli_get_status(CLI_STATUS_WITH_PEERS);
        if (st) {
            char *body = cli_scratch_take();
            size_t n = cli_status_html(body, CLI_SCRATCH_MAX, st);
            if (n < CLI_SCRATCH_MAX)
                answer_web(fd, req, 200, body, n);
            cli_scratch_give();
        } else {
            char body[CLI_ERROR_MAX + 2];
            size_t n = fmt(body, sizeof body, "%s\n", cli_error_text());
            answer_web(fd, req, 500, body, n);
            cli_clear_error();
        }
    }
}

static void serve_connection(int fd)
{
    uint8_t buf[WEB_READ_SIZE];
    size_t pos = 0, end = 0;
    for (;;) {
        struct web_request req = {0};
        struct http1 *p = &req.parser;
        http1_init_request(p, request_field, discard_body, &req);
        p->headers_max = WEB_HEADERS_MAX;
        p->headers_done = request_headers_done;
        int result = HTTP1_MORE;
        while (result == HTTP1_MORE) {
            if (pos == end) {
                ssize_t n = read(fd, buf, sizeof buf);
                if (n <= 0)
                    return;
                pos = 0;
                end = (size_t)n;
            }
            size_t used;
            result = http1_feed(p, buf + pos, end - pos, &used);
            pos += used;
        }
        if (result == HTTP1_DONE || req.close)
            serve_request(fd, &req);
        else if (p->headers > WEB_HEADERS_MAX)
            reject_request(fd, 431, "");
        else if (!req.headers_done)
            reject_request(fd, 400, "");
        if (req.close || result != HTTP1_DONE)
            return;
    }
}

static void serve_status(int fd, void *ctx)
{
    (void)ctx;
    serve_connection(fd);
}

int cli_status_web(void)
{
    int listener = cli_http_listen(cli_flag_str("listen", "127.0.0.1:8384"));
    if (listener < 0)
        return 1;
    if (loop_init() || loop_stop_on_shutdown()) {
        int error = errno;
        close(listener);
        return cli_fail("listen tcp: %s", go_errno_text(error));
    }
    char url[WEB_URL_MAX];
    listener_url(listener, url);
    fd_printf_stdout("Serving Tailscale status at %s ...\n", url);
    if (cli_flag_bool("browser", 1))
        cli_open_browser(url);
    int error = cli_http_serve(listener, serve_status, NULL);
    return error ? cli_fail("accept tcp: %s", go_errno_text(error)) : cli_fail("context canceled");
}
