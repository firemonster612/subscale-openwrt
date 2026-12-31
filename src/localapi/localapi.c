#define _GNU_SOURCE
/* LocalAPI server: parses each connection's requests and enforces each
 * route's methods and permissions before its handler runs. Handlers see a
 * connection only as the opaque request of localapi_internal.h. */
#include "base/fmt.h"
#include "base/lifecycle.h"
#include "base/lit.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/url.h"
#include "crypto/crypto.h"
#include "localapi/localapi_c2n.h"
#include "localapi/localapi_conn.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "localapi/localapi_profile_data.h"
#include "metrics/metrics.h"
#include "proto/http1.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

/* One large input may wait between reads while the independent output buffer drains. */
static char localapi_large_body[LOCALAPI_BODY_MAX];
static struct localapi_req *localapi_body_owner;

/* Wipes the request's query and body: tka/disable and tka/init carry a disablement secret,
 * and handlers copy what they keep before the request ends. */
static void wipe_request(struct localapi_req *c)
{
    size_t used = c->parser.status ? c->body_off + c->body_len : c->parser.used;
    crypto_wipe(c->body, used);
    c->body_off = c->body_len = 0;
    c->parser.used = 0;
    if (c->exchange.query_text == c->body) {
        c->body_storage[0] = 0;
        c->exchange.query_text = c->body_storage;
    }
    if (localapi_body_owner == c) {
        localapi_body_owner = NULL;
        c->body = c->body_storage;
    }
}

static char *grow_body(void *ctx, size_t used, size_t *cap)
{
    struct localapi_req *c = ctx;
    if (localapi_body_owner == c)
        return NULL;
    /* A client that may write takes the buffer from one that may not, which cannot then hold
     * it by stalling mid-request. */
    if (localapi_body_owner && !localapi_permit_write(localapi_body_owner) &&
        localapi_permit_write(c))
        localapi_conn_close(localapi_body_owner);
    if (localapi_body_owner) {
        c->body_busy = 1;
        return NULL;
    }
    memcpy(localapi_large_body, c->body, used);
    crypto_wipe(c->body, used);
    if (c->exchange.query_text == c->body)
        c->exchange.query_text = localapi_large_body;
    localapi_body_owner = c;
    c->body = localapi_large_body;
    *cap = sizeof localapi_large_body;
    return c->body;
}

static void next_request(struct localapi_req *c);

/* A handler that is not done when it returns leaves its request deferred, streaming or
 * receiving; a reply goes back to reading, and a close is possible from any open mode. */
static const uint16_t mode_successors[] = {
    [LOCALAPI_MODE_FREE] = TO(LOCALAPI_MODE_READING),
    [LOCALAPI_MODE_READING] = TO(LOCALAPI_MODE_HANDLING) | TO(LOCALAPI_MODE_FREE),
    [LOCALAPI_MODE_HANDLING] = TO(LOCALAPI_MODE_READING) | TO(LOCALAPI_MODE_DEFERRED) |
        TO(LOCALAPI_MODE_STREAMING) | TO(LOCALAPI_MODE_RECEIVING) | TO(LOCALAPI_MODE_FREE),
    [LOCALAPI_MODE_DEFERRED] = TO(LOCALAPI_MODE_DEFERRED) | TO(LOCALAPI_MODE_READING) |
        TO(LOCALAPI_MODE_STREAMING) | TO(LOCALAPI_MODE_FREE),
    [LOCALAPI_MODE_STREAMING] =
        TO(LOCALAPI_MODE_SUBSCRIBED) | TO(LOCALAPI_MODE_READING) | TO(LOCALAPI_MODE_FREE),
    [LOCALAPI_MODE_SUBSCRIBED] =
        TO(LOCALAPI_MODE_STREAMING) | TO(LOCALAPI_MODE_READING) | TO(LOCALAPI_MODE_FREE),
    [LOCALAPI_MODE_RECEIVING] = TO(LOCALAPI_MODE_DEFERRED) | TO(LOCALAPI_MODE_FREE),
};

void localapi_conn_enter(struct localapi_req *c, enum localapi_mode next)
{
    lifecycle_check(mode_successors, c->mode, next);
    if (next == LOCALAPI_MODE_FREE) {
        wipe_request(c);
        localapi_release_output(c);
    }
    c->mode = next;
    if (c->keep_body && next != LOCALAPI_MODE_DEFERRED) {
        c->keep_body = 0;
        if (next != LOCALAPI_MODE_FREE)
            next_request(c);
    }
}

void localapi_conn_close(struct localapi_req *c)
{
    if ((c->mode == LOCALAPI_MODE_DEFERRED || c->mode == LOCALAPI_MODE_RECEIVING ||
         c->mode == LOCALAPI_MODE_STREAMING || c->mode == LOCALAPI_MODE_SUBSCRIBED) &&
        c->cancel) {
        void (*cancel)(void *) = c->cancel;
        c->cancel = NULL;
        cancel(c);
    }
    if (c->raw_stream)
        close(c->file_fd);
    loop_del(&c->lf);
    close(c->lf.fd);
    c->lf.fd = -1;
    localapi_conn_enter(c, LOCALAPI_MODE_FREE);
}

static const char api_prefix[] = "/localapi/v0/";

const char *localapi_method(const struct localapi_req *r)
{
    return r->exchange.method;
}
const char *localapi_path_rest(const struct localapi_req *r)
{
    return r->exchange.path + sizeof api_prefix - 1 + strlen(r->exchange.route->path);
}
void localapi_receive(struct localapi_req *r, localapi_upload_fn *body, void (*cancel)(void *))
{
    localapi_conn_enter(r, LOCALAPI_MODE_RECEIVING);
    r->upload = body;
    r->cancel = cancel;
    loop_mod(&r->lf, EPOLLRDHUP);
}
void localapi_receive_resume(struct localapi_req *r)
{
    if (r->mode == LOCALAPI_MODE_RECEIVING)
        loop_mod(&r->lf, EPOLLIN);
}
int64_t localapi_receive_length(const struct localapi_req *r)
{
    return r->parser.chunked || r->parser.remaining > INT64_MAX ? -1 : (int64_t)r->parser.remaining;
}
void localapi_close_after_reply(struct localapi_req *r)
{
    r->close_after = 1;
}

const char *localapi_query(const struct localapi_req *r, const char *name,
                           char out[LOCALAPI_QUERY_MAX])
{
    return url_query(localapi_query_text(r), name, out, LOCALAPI_QUERY_MAX);
}

const char *localapi_query_text(const struct localapi_req *r)
{
    return r->exchange.query_text;
}

const char *localapi_body(const struct localapi_req *r, size_t *len)
{
    *len = r->body_len;
    return r->body + r->body_off;
}

int localapi_is_form(const struct localapi_req *r)
{
    return r->exchange.form;
}

uid_t localapi_uid(const struct localapi_req *r)
{
    return r->uid;
}
int localapi_is_remote(const struct localapi_req *r)
{
    return localapi_conn_remote(r);
}
void *localapi_state_area(struct localapi_req *r)
{
    return r->exchange.state.bytes;
}

static const struct localapi_route *find_route(const char *path)
{
    if (strncmp(path, api_prefix, sizeof api_prefix - 1) != 0)
        return NULL;
    const char *route = path + sizeof api_prefix - 1;
    for (size_t i = 0; i < localapi_route_count; i++) {
        const char *p = localapi_routes[i].path;
        size_t n = strlen(p);
        if (!strcmp(route, p) || (n && p[n - 1] == '/' && !strncmp(route, p, n)))
            return &localapi_routes[i];
    }
    return NULL;
}

static void dispatch(struct localapi_req *c)
{
    unsigned method = localapi_method_bit(c->exchange.method);
    int remote = localapi_conn_remote(c);
    c->exchange.head_only = method == LOCALAPI_HEAD && !remote;
    c->close_after |= remote || !c->exchange.minor;
    if (!remote && localapi_ipnserver(c))
        return;
    const struct localapi_route *r = c->exchange.route;
    if (c->exchange.foreign) { /* a browser, not the CLI */
        metric_inc(LOCALAPI_INVALID);
        localapi_reply_plain(c, 403, "invalid localapi request");
        return;
    }
    if (r && r->serve == localapi_serve_metrics)
        metric_inc(LOCALAPI_DEBUG);
    if (r && r->serve && method != LOCALAPI_GET && method != LOCALAPI_HEAD &&
        strcmp(c->exchange.method, "OPTIONS") != 0)
        log_printf("localapi: [%s] %s%s", c->exchange.method, api_prefix, r->path);
    localapi_conn_enter(c, LOCALAPI_MODE_HANDLING);
    c->cancel = NULL;
    if (c->exchange.body_overflow) {
        localapi_reply_error(c, 413, "request body too large");
        c->close_after = 1;
    } else if (c->exchange.invalid_path)
        localapi_reply_error(c, 500, "misconfigured");
    else if (!r || !r->serve)
        localapi_reply_error(c, 404, "404 page not found");
    else if (c->exchange.denied)
        localapi_reply_error(c, 403, r->denied);
    else if (!(r->methods & method))
        localapi_reply_error(c, localapi_wrong_method_status(r), localapi_wrong_method_text(r));
    else
        r->serve(c);
    if (c->mode == LOCALAPI_MODE_HANDLING)
        localapi_conn_enter(c, LOCALAPI_MODE_READING);
}

static int remote_path(struct localapi_exchange *e)
{
    char decoded[sizeof e->path];
    if (url_unescape(decoded, sizeof decoded, e->path) ||
        strncmp(decoded, LIT(LOCALAPI_REMOTE_PREFIX "/localapi/")) != 0)
        return -1;
    const size_t prefix = sizeof LOCALAPI_REMOTE_PREFIX - 1;
    e->route = find_route(decoded + prefix);
    const char *path = decoded;
    if (e->route && strchr(e->route->path, '/') && strcmp(e->route->path, "cert/") != 0) {
        e->invalid_path = strncmp(e->path, LIT(LOCALAPI_REMOTE_PREFIX)) != 0 ||
            find_route(e->path + prefix) != e->route;
        path = e->path;
    }
    memmove(e->path, path + prefix, strlen(path + prefix) + 1);
    return 0;
}

static int on_header(void *ctx, const char *name, const char *value)
{
    struct localapi_req *c = ctx;
    if (!strcmp(name, ":method")) {
        c->exchange =
            (struct localapi_exchange){.minor = localapi_conn_remote(c) ? 0 : c->parser.minor};
        fmt_copy(c->exchange.method, sizeof c->exchange.method, value);
    } else if (!strcmp(name, ":path")) {
        size_t n = strcspn(value, "?");
        const char *query = value[n] ? value + n + 1 : "";
        fmt(c->exchange.path, sizeof c->exchange.path, "%.*s", (int)n, value);
        size_t len = strlen(query);
        if (len < sizeof c->exchange.query) {
            memcpy(c->exchange.query, query, len + 1);
            c->exchange.query_text = c->exchange.query;
        } else {
            memmove(c->body, query, len + 1);
            c->body_off = len + 1;
            c->exchange.query_text = c->body;
        }
        if (n >= sizeof c->exchange.path)
            c->exchange.path[0] = 0;
        if (localapi_conn_remote(c)) {
            if (remote_path(&c->exchange))
                return 1;
        } else
            c->exchange.route = find_route(c->exchange.path);
    } else if (!strcmp(name, "x-tailscale-reason") && !localapi_conn_remote(c))
        c->exchange.invalid_reason = localapi_decode_reason(c, value) != 0;
    else if (!strcmp(name, "host"))
        c->exchange.foreign |= *value && strcmp(value, "local-tailscaled.sock") != 0;
    else if ((!strcmp(name, "referer") || !strcmp(name, "origin")) &&
             (*value || !localapi_conn_remote(c)))
        c->exchange.foreign = 1;
    else if (!strcmp(name, "connection"))
        c->close_after = !strcmp(value, "close") || !strcmp(value, "Close");
    else if (!strcmp(name, "content-type"))
        c->exchange.form = url_form_type(value);
    switch (c->exchange.route ? c->exchange.route->header_hook : LOCALAPI_HEADER_NONE) {
    case LOCALAPI_HEADER_DEBUG:
        localapi_debug_header(c, name, value);
        break;
    case LOCALAPI_HEADER_DIAL:
        localapi_dial_header(c, name, value);
        break;
    case LOCALAPI_HEADER_SERVE:
        localapi_serve_header(c, name, value);
        break;
    case LOCALAPI_HEADER_FILE_PUT:
        localapi_file_put_header(c, name, value);
        break;
    default:
        break;
    }
    return 0;
}

const char *localapi_reason(const struct localapi_req *r)
{
    return r->exchange.reason;
}

static int on_body(void *ctx, const uint8_t *p, size_t n)
{
    struct localapi_req *c = ctx;
    if (c->exchange.upload_handled) {
        if (c->mode == LOCALAPI_MODE_RECEIVING) {
            loop_mod(&c->lf, EPOLLRDHUP);
            c->upload(c, p, n);
        }
        return 0;
    }
    if (c->exchange.body_overflow || c->exchange.denied)
        return 0;
    size_t used = c->body_off + c->body_len;
    if (n > LOCALAPI_BODY_MAX - used) {
        c->exchange.body_overflow = 1;
        return 0;
    }
    size_t cap = c->body == c->body_storage ? sizeof c->body_storage : LOCALAPI_BODY_MAX;
    if (n > cap - used && !grow_body(c, used, &cap))
        return -1;
    memcpy(c->body + used, p, n);
    c->body_len += n;
    return 0;
}
static int headers_done(void *ctx)
{
    struct localapi_req *c = ctx;
    const struct localapi_route *r = c->exchange.route;
    /* Decided before the body arrives, so one the client may not send is never buffered. */
    c->exchange.denied = r && r->serve &&
        (r->write_methods & localapi_method_bit(c->exchange.method)) && !localapi_permit_write(c);
    int streams = 0;
    switch (r ? r->body_kind : LOCALAPI_BODY_BUFFERED) {
    case LOCALAPI_BODY_BUGREPORT:
        streams = localapi_bugreport_streams(c);
        break;
    case LOCALAPI_BODY_UPLOAD:
        streams = 1;
        break;
    case LOCALAPI_BODY_PROFILE_DATA:
        streams = localapi_profile_data_streams(c->exchange.method);
        break;
    default:
        break;
    }
    if (streams) {
        c->exchange.upload_handled = 1;
        dispatch(c);
        if (c->mode != LOCALAPI_MODE_RECEIVING)
            c->close_after = 1;
    }
    return 0;
}

static void next_request(struct localapi_req *c)
{
    wipe_request(c);
    c->body_busy = 0;
    http1_init_request(&c->parser, on_header, on_body, c);
    c->parser.headers_done = headers_done;
    c->parser.target_line = c->body;
    c->parser.target_cap = sizeof c->body_storage;
    c->parser.target_grow = grow_body;
    c->parser.headers_max = 1 << 20; /* net/http's DefaultMaxHeaderBytes */
}

static void parse_error(struct localapi_req *c)
{
    static const char bad[] =
        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\n"
        "Connection: close\r\n\r\n400 Bad Request";
    c->close_after = 1;
    if (c->body_busy) {
        c->exchange.minor = c->parser.minor || !c->parser.status;
        c->exchange.head_only = c->parser.status && !strcmp(c->exchange.method, "HEAD");
        localapi_reply_plain(c, 503, "LocalAPI request buffer is busy");
    } else
        localapi_queue(c, bad, sizeof bad - 1);
}

static void on_conn(struct loop_fd *lf, uint32_t revents)
{
    struct localapi_req *c = container_of(lf, struct localapi_req, lf);
    if (revents & EPOLLOUT)
        localapi_flush(c);
    if (localapi_conn_deadline(c) <= loop_now())
        localapi_remote_conn_expire(c);
    if (c->mode == LOCALAPI_MODE_FREE || !(revents & (EPOLLIN | EPOLLHUP | EPOLLERR | EPOLLRDHUP)))
        return;
    uint8_t buf[LOCALAPI_RECEIVE_BATCH];
    ssize_t n = read(lf->fd, buf, sizeof buf);
    if (n < 0 && (errno == EINTR || errno == EAGAIN))
        return;
    if (n <= 0) {
        localapi_conn_close(c);
        return;
    }
    c->last_active = loop_now();
    for (size_t off = 0; off < (size_t)n &&
         (c->mode == LOCALAPI_MODE_READING || c->mode == LOCALAPI_MODE_RECEIVING);) {
        size_t used;
        int r = http1_feed(&c->parser, buf + off, (size_t)n - off, &used);
        off += used;
        if (r == HTTP1_ERROR) {
            parse_error(c);
            break;
        }
        if (r != HTTP1_DONE)
            continue;
        if (c->exchange.upload_handled) {
            if (c->mode == LOCALAPI_MODE_RECEIVING) {
                c->upload(c, NULL, 0);
                if (c->mode == LOCALAPI_MODE_RECEIVING)
                    localapi_conn_enter(c, LOCALAPI_MODE_DEFERRED);
            }
        } else
            dispatch(c);
        if (c->mode != LOCALAPI_MODE_FREE && !c->keep_body)
            next_request(c);
        if (localapi_conn_remote(c))
            break;
    }
    crypto_wipe(buf, (size_t)n);
    /* Only a queued response may flush: an empty buffer with Connection: close
     * would close a request whose body is still arriving. */
    if (c->mode != LOCALAPI_MODE_FREE && c->mode != LOCALAPI_MODE_DEFERRED && c->out_len)
        localapi_flush(c);
    if (localapi_conn_deadline(c) <= loop_now())
        localapi_remote_conn_expire(c);
}

int localapi_conn_open(struct localapi_req *c, int fd, uid_t uid)
{
    localapi_conn_enter(c, LOCALAPI_MODE_READING);
    c->raw_stream = 0;
    c->close_after = 0;
    c->out_off = c->out_len = 0;
    c->body = c->body_storage;
    c->out = c->out_storage;
    c->out_cap = sizeof c->out_storage;
    c->uid = uid;
    c->last_active = loop_now();
    c->lf = (struct loop_fd){.fd = fd, .events = EPOLLIN, .cb = on_conn};
    next_request(c);
    if (loop_add(&c->lf)) {
        localapi_conn_enter(c, LOCALAPI_MODE_FREE);
        return -1;
    }
    return 0;
}
