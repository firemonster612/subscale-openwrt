/* Parse and frame bounded PeerAPI HTTP/1 connections on the shared event loop. */
#define _DEFAULT_SOURCE
#include "base/feature.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "netmap/netmap.h"
#include "peerapi/peerapi_drive.h"
#include "peerapi/peerapi_internal.h"
#include "prefs/ipn_prefs.h"
#include "proto/http1.h"
#include "proto/http_date.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>

enum {
    PEERAPI_TOTAL_CONNECTIONS = PEERAPI_CONNECTIONS + UTS_HAS_DRIVE * PEERAPI_DRIVE_CONNECTIONS
};
static struct peerapi_conn peerapi_connections[PEERAPI_TOTAL_CONNECTIONS];
static const struct netmap *peerapi_map;
static const struct ipn_prefs *peerapi_prefs;
static void ready(struct conn *stream, unsigned events);
void peerapi_close(struct peerapi_conn *c)
{
    peerapi_route_close(c);
    loop_timer_stop(&c->timer);
    conn_close(&c->stream);
    if (c->reply_body)
        munmap(c->reply_body, c->reply_capacity);
    c->reply_body = NULL;
    c->active = 0;
    peerapi_admit_next();
}
const struct netmap *peerapi_current_map(void)
{
    return peerapi_map;
}
const struct ipn_prefs *peerapi_current_prefs(void)
{
    return peerapi_prefs;
}
int peerapi_reconfig(const struct netmap *map, const struct ipn_prefs *prefs)
{
    peerapi_map = map;
    peerapi_prefs = prefs;
    if (!peerapi_drive_access(map))
        peerapi_drive_cache_invalidate();
    int changed = peerapi_server_reconfig(map);
    peerapi_admit_reconfig();
    for (unsigned i = 0; i < PEERAPI_TOTAL_CONNECTIONS; i++) {
        struct peerapi_conn *c = &peerapi_connections[i];
        if (c->active &&
            (peerapi_drive_local(c) ? !peerapi_drive_access(peerapi_current_map())
                                    : !peerapi_peer(&c->remote)))
            peerapi_close(c);
    }
    return changed;
}
static void timeout(struct loop_timer *t)
{
    struct peerapi_conn *c = container_of(t, struct peerapi_conn, timer);
    if (c->pending) {
        peerapi_cancel_pending(c);
        peerapi_error(c, 500, "context deadline exceeded");
    } else
        peerapi_close(c);
}
/* Note a header that marks the request as a browser's, as the reference's
 * peerAPIRequestShouldGetSecurityHeaders reads them. 0 when it is not such a header. */
static int browser_header(struct peerapi_conn *c, const char *name, const char *value)
{
    if (!strcmp(name, "accept-language"))
        c->browser |= *value != 0;
    else if (!strcmp(name, "accept-encoding") && http1_header_token(value, "deflate"))
        c->browser = 1;
    else if (!strcmp(name, "user-agent")) {
        unsigned spaces = 0;
        for (const char *p = value; *p; p++)
            spaces += *p == ' ';
        c->browser |= !strncmp(value, LIT("Mozilla/")) || spaces > 2;
    } else
        return 0;
    return 1;
}
static void request_target(struct peerapi_conn *c, const char *target)
{
    size_t len = strcspn(target, "?");
    fmt(c->path, sizeof c->path, "%.*s", (int)len, target);
    if (len >= sizeof c->path)
        c->path[0] = 0;
    fmt_copy(c->query, sizeof c->query, target[len] ? target + len + 1 : "");
}
static int header(void *ctx, const char *name, const char *value)
{
    struct peerapi_conn *c = ctx;
    if (c->head_done) /* a trailer: net/http keeps those out of the request's Header */
        return 0;
    if (!strcmp(name, ":method")) {
        fmt_copy(c->method, sizeof c->method, value);
        c->head = !strcmp(value, "HEAD");
    } else if (!strcmp(name, ":path"))
        request_target(c, value);
    else if (!peerapi_drive_local(c) && !strcmp(name, "host"))
        c->host_valid = peerapi_host_valid(c, value);
    else if (!strcmp(name, "origin") || !strcmp(name, "referer"))
        c->foreign |= *value != 0;
    else if (!peerapi_drive_local(c) && !browser_header(c, name, value))
        peerapi_route_header(c, name, value);
    peerapi_drive_header(c, name, value);
    return 0;
}
static int headers_done(void *ctx)
{
    struct peerapi_conn *c = ctx;
    c->head_done = 1;
    if (peerapi_drive_headers_done(c))
        return -1;
    return peerapi_drive_local(c) ? 0 : peerapi_route_headers_done(ctx);
}
static int body(void *ctx, const uint8_t *p, size_t n)
{
    struct peerapi_conn *c = ctx;
    int drive = peerapi_drive_body(c, p, n);
    if (drive)
        return drive < 0 ? -1 : 0;
    if (c->length)
        return 0;
    if (c->read_body) {
        c->read_body(c, p, n);
        return 0;
    }
    if (n > sizeof c->buf - c->used)
        return -1;
    memcpy(c->buf + c->used, p, n);
    c->used += n;
    return 0;
}
/* Write what is left of the reply's current piece: 1 once it is all sent, 0 when the stream
 * cannot take more yet or failed, which closes c. */
static int write_piece(struct peerapi_conn *c)
{
    while (c->sent < c->length) {
        const uint8_t *p;
        size_t left = c->length - c->sent;
        if (c->sent < c->used) {
            p = c->buf + c->sent;
            left = c->used - c->sent;
        } else {
            p = c->reply_body + (c->sent - c->used);
        }
        ssize_t sent = conn_write(&c->stream, p, left);
        if (sent < 0 && errno == EAGAIN)
            return 0;
        if (sent <= 0) {
            peerapi_close(c);
            return 0;
        }
        c->sent += (size_t)sent;
        /* Go's http.Server sets no write deadline; time out only without progress. */
        loop_timer_set(&c->timer, PEERAPI_IDLE_MS);
    }
    return 1;
}
static void resume_reply(struct loop_timer *t);
/* Whether a built route's reply_next may return PEERAPI_REPLY_PAUSE. */
#define REPLY_CAN_PAUSE (UTS_HAS_PEERAPISERVER && (UTS_HAS_DOCTOR || UTS_HAS_TAILDROP))

/* Write the reply, piece by piece while reply_next makes more, then close c. */
static void flush(struct peerapi_conn *c)
{
    while (write_piece(c)) {
        size_t n = c->reply_next ? c->reply_next(c) : 0;
        if (REPLY_CAN_PAUSE && n == PEERAPI_REPLY_PAUSE) {
            c->timer.cb = resume_reply;
            loop_timer_set(&c->timer, 1);
            return;
        }
        if (!n) {
            peerapi_close(c);
            return;
        }
        c->sent = 0;
        c->used = c->length = n;
    }
}
static void resume_reply(struct loop_timer *t)
{
    struct peerapi_conn *c = container_of(t, struct peerapi_conn, timer);
    t->cb = timeout;
    loop_timer_set(t, PEERAPI_IDLE_MS);
    flush(c);
}

size_t peerapi_security_headers(struct http1_header *h, int browser, int nosniff)
{
    size_t nh = 0;
    if (browser) {
        h[nh++] = (struct http1_header){
            "Content-Security-Policy",
            "default-src 'none'; frame-ancestors 'none'; script-src 'none'; script-src-elem "
            "'none'; script-src-attr 'none'; style-src 'unsafe-inline'"};
        h[nh++] = (struct http1_header){"X-Frame-Options", "DENY"};
    }
    if (browser || nosniff)
        h[nh++] = (struct http1_header){"X-Content-Type-Options", "nosniff"};
    return nh;
}
static void reply(struct peerapi_conn *c, unsigned status, const char *type, const void *p,
                  size_t n, int nosniff)
{
    char head[768], length[24], date[30];
    struct http1_header h[7];
    size_t nh = 0;
    if (!UTS_HAS_DRIVE || type)
        h[nh++] = (struct http1_header){"Content-Type", type};
    int doctor = peerapi_is_doctor(c);
    if ((doctor || c->reply_date) && !http_date_format(date, loop_wall_clock().tv_sec))
        h[nh++] = (struct http1_header){"Date", date};
    if (!c->reply_next) {
        fmt(length, sizeof length, "%zu", n);
        h[nh++] = (struct http1_header){"Content-Length", length};
    } else if (doctor && c->parser.minor && !c->head)
        h[nh++] = (struct http1_header){"Transfer-Encoding", "chunked"};
    h[nh++] = (struct http1_header){"Connection", "close"};
    size_t dav = peerapi_drive_reply_headers(c, h + nh);
    nh += dav ? dav : peerapi_security_headers(h + nh, c->browser, nosniff);
    size_t head_len =
        http1_response_head_version(head, sizeof head, doctor ? c->parser.minor : 1, status, h, nh);
    if (!c->head && !c->reply_body && n > sizeof c->buf - head_len) {
        c->reply_body = n <= PEERAPI_COPY_LIMIT
            ? mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)
            : MAP_FAILED;
        if (c->reply_body == MAP_FAILED) {
            c->reply_body = NULL;
            peerapi_close(c);
            return;
        }
        memcpy(c->reply_body, p, n);
        c->reply_capacity = n;
    }
    if (!c->head && !c->reply_body)
        memmove(c->buf + head_len, p, n);
    memcpy(c->buf, head, head_len);
    c->sent = 0;
    c->length = head_len + (c->head ? 0 : n);
    c->used = c->reply_body ? head_len : c->length;
    c->pending = 0;
    if (UTS_HAS_DRIVE)
        c->stream.ready = ready;
    c->timer.cb = timeout;
    loop_timer_set(&c->timer, PEERAPI_IDLE_MS);
    flush(c);
}
void peerapi_reply(struct peerapi_conn *c, unsigned status, const char *type, const void *p,
                   size_t n)
{
    reply(c, status, type, p, n, 0);
}
void peerapi_reply_owned(struct peerapi_conn *c, const char *type, struct peerapi_mapping body,
                         size_t n)
{
    if (!body.addr) {
        peerapi_close(c);
        return;
    }
    c->reply_body = body.addr;
    c->reply_capacity = body.len;
    peerapi_reply(c, 200, type, body.addr, n);
}
void peerapi_error(struct peerapi_conn *c, unsigned status, const char *message)
{
    char text[sizeof c->path + 64];
    size_t n = fmt(text, sizeof text, "%s\n", message);
    reply(c, status, "text/plain; charset=utf-8", text, n, 1);
}
static void ready(struct conn *stream, unsigned events)
{
    struct peerapi_conn *c = container_of(stream, struct peerapi_conn, stream);
    if (events == CONN_HUP && peerapi_is_doctor(c)) {
        peerapi_close(c);
        return;
    }
    if (c->length) {
        if (!REPLY_CAN_PAUSE || c->timer.cb != resume_reply)
            flush(c);
        return;
    }
    if (c->pending || !(events & (CONN_IN | CONN_HUP | CONN_WAKE)))
        return;
    while (c->active && !c->length && !c->pending) {
        uint8_t input[1024];
        ssize_t n = conn_read(stream, input, sizeof input);
        if (n < 0 && errno == EAGAIN)
            return;
        if (n <= 0) {
            peerapi_close(c);
            return;
        }
        size_t used;
        int rc = http1_feed(&c->parser, input, (size_t)n, &used);
        if (peerapi_drive_feed(c, rc))
            return;
        if (rc == HTTP1_ERROR && !c->length)
            peerapi_error(c, 400, "400 Bad Request");
        else if (rc == HTTP1_DONE && !c->length) {
            c->pending = 1;
            peerapi_dispatch(c);
        }
    }
}
struct peerapi_conn *peerapi_slot(const struct nm_node *peer)
{
    struct peerapi_conn *free = NULL;
    unsigned held = 0;
    unsigned first = peer ? 0 : PEERAPI_CONNECTIONS;
    unsigned end = peer ? PEERAPI_CONNECTIONS : PEERAPI_TOTAL_CONNECTIONS;
    for (unsigned i = first; i < end; i++) {
        struct peerapi_conn *c = &peerapi_connections[i];
        if (!c->active)
            free = free ? free : c;
        else if (peer)
            held += peerapi_peer(&c->remote) == peer;
    }
    return held < PEERAPI_PEER_CONNECTIONS ? free : NULL;
}
struct conn *peerapi_start(struct peerapi_conn *c, const struct netaddr *remote, uint64_t deadline)
{
    memset(c, 0, sizeof *c);
    c->active = 1;
    c->remote = *remote;
    c->stream.ready = ready;
    c->timer.cb = timeout;
    http1_init_request(&c->parser, header, body, c);
    c->parser.headers_done = headers_done;
    uint64_t now = loop_now();
    loop_timer_set(&c->timer, deadline > now ? deadline - now : 0);
    return &c->stream;
}
