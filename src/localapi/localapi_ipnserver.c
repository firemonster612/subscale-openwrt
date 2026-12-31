/* ipnserver's layer in front of LocalAPI (ipn/ipnserver/server.go serveHTTP): CONNECT,
 * /server-status, the reason header, the socket's root page and its 404 elsewhere. */
#include "base/base64.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "localapi/localapi_conn.h"
#include "localapi/localapi_internal.h"
#include "proto/http1.h"
#include "proto/http_date.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

static void reply_root(struct localapi_req *c)
{
    static const char body[] = "<html><title>Tailscale</title><body><h1>Tailscale</h1>This is the "
                               "local Tailscale daemon.\n";
    char date[30] = "", length[24], head[LOCALAPI_HEAD_MAX];
    http_date_format(date, time(NULL));
    fmt(length, sizeof length, "%zu", sizeof body - 1);
    const struct http1_header h[] = {
        {"Date", date}, {"Content-Length", length}, {"Content-Type", "text/html; charset=utf-8"}};
    localapi_queue(c, head,
                   http1_response_head_version(head, sizeof head, c->exchange.minor, 200, h, 3));
    if (!c->exchange.head_only)
        localapi_queue(c, body, sizeof body - 1);
}

/* Whether the backend is up, which here it always is (server.go:120-147); a build
 * without debug has no such page. */
static void serve_server_status(struct localapi_req *c)
{
    if (!UTS_HAS_DEBUG) {
        localapi_reply_plain(c, 404, LOCALAPI_UNAVAILABLE);
        return;
    }
    char date[30] = "", head[LOCALAPI_HEAD_MAX];
    http_date_format(date, time(NULL));
    const struct http1_header h[] = {
        {"Content-Type", "application/json"}, {"Date", date}, {"Content-Length", "3"}};
    localapi_queue(c, head,
                   http1_response_head_version(head, sizeof head, c->exchange.minor, 200, h, 3));
    localapi_queue(c, "{}\n", 3);
}

/* An http.Error written before LocalAPI's headers are set. net/http says Connection:
 * close when it will close an HTTP/1.1 connection. */
void localapi_reply_plain(struct localapi_req *c, unsigned status, const char *msg)
{
    char body[64], date[30] = "", length[24], head[LOCALAPI_HEAD_MAX];
    size_t n = fmt(body, sizeof body, "%s\n", msg);
    if (localapi_conn_remote(c)) {
        const struct http1_header h[] = {{"Connection", "close"},
                                         {"Content-Type", "text/plain; charset=utf-8"},
                                         {"X-Content-Type-Options", "nosniff"}};
        localapi_queue(c, head, http1_response_head_version(head, sizeof head, 1, status, h, 3));
        localapi_queue(c, body, n);
        return;
    }
    http_date_format(date, time(NULL));
    fmt(length, sizeof length, "%zu", n);
    const struct http1_header h[] = {{"Content-Type", "text/plain; charset=utf-8"},
                                     {"X-Content-Type-Options", "nosniff"},
                                     {"Date", date},
                                     {"Content-Length", length},
                                     {"Connection", "close"}};
    localapi_queue(c, head,
                   http1_response_head_version(head, sizeof head, c->exchange.minor, status, h,
                                               c->close_after && c->exchange.minor ? 5 : 4));
    if (!c->exchange.head_only)
        localapi_queue(c, body, n);
}

int localapi_decode_reason(struct localapi_req *c, const char *value)
{
    size_t len = strlen(value), kept = 0;
    if (c->parser.cut)
        len -= len % 4;
    for (size_t at = 0; at < len; at += 256) {
        uint8_t block[192];
        size_t n, room = sizeof c->exchange.reason - 1 - kept;
        if (base64_decode(block, sizeof block, value + at, len - at < 256 ? len - at : 256, &n))
            return -1;
        memcpy(c->exchange.reason + kept, block, n < room ? n : room);
        kept += n < room ? n : room;
    }
    c->exchange.reason[kept] = 0;
    return 0;
}

int localapi_ipnserver(struct localapi_req *c)
{
    if (!strcmp(c->exchange.method, "CONNECT")) {
        c->close_after = 1;
        localapi_reply_plain(c, 405, "bad method for platform");
    } else if (!strcmp(c->exchange.method, "GET") && !strcmp(c->exchange.path, "/server-status"))
        serve_server_status(c);
    else if (!strncmp(c->exchange.path, LIT("/localapi/"))) {
        if (!c->exchange.invalid_reason)
            return 0;
        localapi_reply_plain(c, 400, "invalid reason header");
    } else if (!strcmp(c->exchange.path, "/"))
        reply_root(c);
    else
        localapi_reply_plain(c, 404, "404 page not found");
    return 1;
}
