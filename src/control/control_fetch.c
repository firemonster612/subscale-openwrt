/* Bounded requests over the existing control Noise connection: delegated SSH
 * actions, ipn's control calls, and PingRequest replies.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/loop.h"
#include "control/control.h"
#include "control/control_dial.h"
#include "control/control_internal.h"
#include "proto/h2.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    FETCH_TIMEOUT_MS = 30 * 60 * 1000,
    RPC_TIMEOUT_MS = 30 * 1000,
    FEATURE_DIAL_TIMEOUT_MS = 10 * 1000,
    RETRY_USED = 1,
    RETRY_NEXT_CONN
};
/* What a slot holds: nothing, a control_noise_get, or a control_noise_request or _post. */
enum fetch_kind {
    FETCH_FREE,
    FETCH_GET,
    FETCH_RPC
};
union fetch_done {
    control_fetch_cb *get;
    control_rpc_cb *rpc;
};
struct control_fetch {
    struct loop_timer timer;
    union fetch_done done_cb;
    void *ctx;
    uint64_t deadline;
    uint32_t sid;
    unsigned failures;
    size_t length;
    /* The request body: the slot's copy or the caller's borrowed bytes. */
    const uint8_t *send;
    size_t request_len, sent;
    control_post_read_fn *read;
    /* control_rpc.reply: the caller's buffer for the response, or NULL for body. */
    char *reply_buf;
    size_t reply_cap;
    int status;
    enum control_request_style style;
    enum fetch_kind kind;
    char method[8];
    uint8_t done, retry, waiting, http, stream_end;
    char authority[CONTROL_AUTHORITY_CAP];
    char path[2048], body[CONTROL_FETCH_BODY];
};
static struct control_fetch control_fetches[CONTROL_FETCH_MAX];

static void cancel_stream(struct control_fetch *f)
{
    uint32_t sid = f->sid;
    if (sid && control_h2_started() && h2_cancel(control_h2(), sid))
        control_problem("control request cancel failed");
    f->sid = 0;
}
/* Frees one slot without running its callback. */
static void release(struct control_fetch *f)
{
    f->kind = FETCH_FREE;
    loop_timer_stop(&f->timer);
    cancel_stream(f);
}
void control_noise_cancel(void *ctx)
{
    for (unsigned i = 0; i < CONTROL_FETCH_MAX; i++) {
        struct control_fetch *f = &control_fetches[i];
        if (f->kind != FETCH_FREE && f->ctx == ctx)
            release(f);
    }
}
int control_feature_pending(void)
{
    for (unsigned i = 0; i < CONTROL_FETCH_MAX; i++)
        if (control_fetches[i].kind == FETCH_RPC &&
            control_fetches[i].style == CONTROL_REQUEST_FEATURE && !control_fetches[i].done)
            return 1;
    return 0;
}
static int session_ready(const struct control_fetch *f)
{
    return control_session_up() && control_settled(f->style) && !control_failure();
}
void control_fetch_wake(void)
{
    for (unsigned i = 0; i < CONTROL_FETCH_MAX; i++) {
        struct control_fetch *f = &control_fetches[i];
        if (f->kind != FETCH_FREE && f->waiting && session_ready(f))
            loop_timer_set(&f->timer, 0);
    }
}
static void feature_failure(struct control_fetch *f, const char *reason)
{
    char error[192];
    size_t len = fmt(error, sizeof error, "Post \"https://unused%s\": %s", f->path, reason);
    f->done_cb.rpc(f->ctx, 0, error, len < sizeof error ? len : sizeof error - 1);
}
/* The deadline passed or no request may go out: end the slot with no response. */
static void fetch_expire(struct control_fetch *f)
{
    enum fetch_kind kind = f->kind;
    union fetch_done done = f->done_cb;
    void *ctx = f->ctx;
    int sent = f->sid != 0;
    release(f); /* only this slot: other requests may share ctx, even NULL */
    if (UTS_HAS_SERVE && f->style == CONTROL_REQUEST_FEATURE) {
        const char *reason = "connection attempts aborted by context: context deadline exceeded";
        if (f->done)
            reason = "unexpected EOF";
        else if (sent)
            reason = "context deadline exceeded";
        feature_failure(f, reason);
    } else if (kind == FETCH_RPC)
        done.rpc(ctx, 0, NULL, 0);
    else
        (void)done.get(ctx, NULL, 0);
}
/* The response ended: hand it over. A GET whose callback refuses it, or that did not get a
 * 200, tries again after a backoff, within its deadline. */
static void fetch_deliver(struct control_fetch *f)
{
    f->done = 0;
    enum fetch_kind kind = f->kind;
    f->kind = FETCH_FREE; /* the callback may reuse the slot */
    if (kind == FETCH_RPC) {
        if (UTS_HAS_SERVE && f->style == CONTROL_REQUEST_FEATURE && f->status <= 0) {
            feature_failure(f, "unexpected EOF");
            return;
        }
        f->done_cb.rpc(f->ctx, f->status > 0 ? (unsigned)f->status : 0,
                       UTS_HAS_TAILNETLOCK && f->reply_buf ? f->reply_buf : f->body, f->length);
        return;
    }
    union fetch_done done = f->done_cb;
    if (f->status == 200 && !done.get(f->ctx, f->body, f->length))
        return;
    if (f->kind != FETCH_FREE)
        return; /* the callback took this slot for a new request: that one replaces the retry */
    f->kind = FETCH_GET;
    f->done_cb = done;
    uint64_t now = loop_now();
    uint64_t left = f->deadline > now ? f->deadline - now : 0;
    uint64_t delay = loop_backoff(&f->failures, 10000);
    loop_timer_set(&f->timer, delay < left ? delay : left);
}
static int streamed(const struct control_fetch *f)
{
    return UTS_HAS_C2N && f->read;
}
static int sending(const struct control_fetch *f)
{
    return f->sent < f->request_len || (streamed(f) && !f->stream_end);
}
static int send_piece(struct control_fetch *f)
{
    size_t len;
    const char *data;
    if (f->sent < f->request_len) {
        data = (const char *)f->send + f->sent;
        len = f->request_len - f->sent;
    } else
        len = f->read(f->ctx, f->sent - f->request_len, &data);
    if (len == CONTROL_POST_WAIT)
        return 0;
    if (len == SIZE_MAX) {
        f->deadline = 0;
        loop_timer_set(&f->timer, 0);
        return -1;
    }
    int n = h2_send_data(control_h2(), f->sid, len ? (const uint8_t *)data : NULL, len,
                         CONTROL_H2_DATA_MAX, !streamed(f) || !len);
    if (n < 0) {
        control_problem("control request write failed");
        return -1;
    }
    f->sent += (size_t)n;
    f->stream_end = !len;
    return n;
}
/* Open the request's stream once the session is ready and the socket has room, send its body
 * in Noise-sized DATA frames as the queue drains, and wake again for the rest or the
 * deadline. */
static void fetch_send(struct control_fetch *f)
{
    enum {
        STREAM_BODY_PRESENT = 1
    };
    int ready = session_ready(f);
    if (ready && !f->sid && control_conn_has_room()) {
        const char *authority = f->authority[0] ? f->authority : "unused";
        if (f->style == CONTROL_REQUEST_JSON)
            authority = control_conn_host();
        if (f->style == CONTROL_REQUEST_REGISTER)
            authority = control_conn_authority();
        int sid = control_open_request(f->kind == FETCH_RPC ? f->method : "GET", f->path, authority,
                                       f->http ? "http" : "https", f->style,
                                       streamed(f) ? STREAM_BODY_PRESENT : f->request_len);
        if (sid > 0) {
            f->sid = (uint32_t)sid;
            if (f->retry == RETRY_NEXT_CONN)
                f->retry = RETRY_USED;
            f->length = 0;
            f->status = 0;
            f->sent = 0;
            f->stream_end = 0;
            if (UTS_HAS_SERVE && f->style == CONTROL_REQUEST_FEATURE)
                f->deadline = loop_now() + RPC_TIMEOUT_MS;
        }
    }
    while (ready && f->sid && sending(f) && control_conn_has_room()) {
        int n = send_piece(f);
        if (n < 0)
            return;
        if (!n)
            break;
    }
    uint64_t now = loop_now();
    uint64_t remaining = f->deadline > now ? f->deadline - now : 0;
    if (!f->sid || sending(f)) {
        if (ready && !control_conn_has_room())
            remaining = remaining < 10 ? remaining : 10;
        else
            f->waiting = 1;
    }
    loop_timer_set(&f->timer, remaining);
}
static void fetch_work(struct loop_timer *timer)
{
    struct control_fetch *f = container_of(timer, struct control_fetch, timer);
    f->waiting = 0;
    if (loop_now() >= f->deadline || !control_accepting_requests())
        fetch_expire(f);
    else if (f->done)
        fetch_deliver(f);
    else
        fetch_send(f);
}
static int fetch_target(struct control_fetch *f, const char *url)
{
    const char *authority = NULL, *path = url;
    f->http = !strncmp(url, LIT("http://"));
    if (f->http)
        authority = url + 7;
    else if (!strncmp(url, LIT("https://")))
        authority = url + 8;
    else if (*url != '/')
        return -1;
    f->authority[0] = 0;
    if (authority) {
        path = strchr(authority, '/');
        if (!path || path == authority || (size_t)(path - authority) >= sizeof f->authority)
            return -1;
        memcpy(f->authority, authority, (size_t)(path - authority));
        f->authority[path - authority] = 0;
    }
    size_t n = strcspn(path, "#");
    if (n >= sizeof f->path)
        return -1;
    memcpy(f->path, path, n);
    f->path[n] = 0;
    return 0;
}
/* What a new slot does: its kind, target URL, request style, deadline and callback. */
struct fetch_spec {
    enum fetch_kind kind;
    const char *target;
    enum control_request_style style;
    uint64_t timeout_ms;
    union fetch_done done_cb;
    void *ctx;
};
/* Take a free slot for s, with no request body yet, and start working it. NULL when no request
 * may start, s->target is not one fetch_target takes, or every slot is busy. */
static struct control_fetch *claim(const struct fetch_spec *s)
{
    if (!control_accepting_requests())
        return NULL;
    for (unsigned i = 0; i < CONTROL_FETCH_MAX; i++) {
        struct control_fetch *f = &control_fetches[i];
        if (f->kind != FETCH_FREE)
            continue;
        if (fetch_target(f, s->target))
            return NULL;
        f->kind = s->kind;
        f->done_cb = s->done_cb;
        f->style = s->style;
        f->ctx = s->ctx;
        f->sid = f->failures = 0;
        f->done = f->retry = f->waiting = 0;
        f->length = f->request_len = 0;
        f->read = NULL;
        f->deadline = loop_now() + s->timeout_ms;
        f->timer.cb = fetch_work;
        loop_timer_set(&f->timer, 0);
        return f;
    }
    return NULL;
}
int control_noise_get(const char *url, control_fetch_cb *cb, void *ctx)
{
    for (unsigned i = 0; i < CONTROL_FETCH_MAX; i++)
        if (control_fetches[i].kind != FETCH_FREE && control_fetches[i].ctx == ctx)
            return -1;
    const struct fetch_spec s = {FETCH_GET,        url,         CONTROL_REQUEST_RAW,
                                 FETCH_TIMEOUT_MS, {.get = cb}, ctx};
    return claim(&s) ? 0 : -1;
}
static struct control_fetch *claim_rpc(const struct control_rpc *req, control_rpc_cb *cb, void *ctx)
{
    if (strlen(req->method) >= sizeof control_fetches[0].method)
        return NULL;
    int feature = UTS_HAS_SERVE && req->style == CONTROL_REQUEST_FEATURE;
    uint64_t timeout = req->timeout_ms ? req->timeout_ms : RPC_TIMEOUT_MS;
    const struct fetch_spec s = {FETCH_RPC,   req->path,
                                 req->style,  feature ? FEATURE_DIAL_TIMEOUT_MS : timeout,
                                 {.rpc = cb}, ctx};
    struct control_fetch *f = claim(&s);
    if (!f)
        return NULL;
    f->send = (const uint8_t *)req->body;
    f->request_len = req->len;
    f->read = req->read;
    if (UTS_HAS_TAILNETLOCK) { /* only tailnet lock takes replies too big for a slot */
        f->reply_buf = req->reply;
        f->reply_cap = req->reply_cap;
    }
    memcpy(f->method, req->method, strlen(req->method) + 1);
    if (feature)
        control_schedule();
    return f;
}
int control_noise_post(const struct control_rpc *req, control_rpc_cb *cb, void *ctx)
{
    return claim_rpc(req, cb, ctx) ? 0 : -1;
}
#ifndef UTS_OMIT_REMOTECONFIG
void control_noise_post_resume(void *ctx)
{
    for (unsigned i = 0; i < CONTROL_FETCH_MAX; i++) {
        struct control_fetch *f = &control_fetches[i];
        if (f->kind == FETCH_RPC && f->ctx == ctx && f->waiting)
            loop_timer_set(&f->timer, 0);
    }
}
#endif
int control_noise_request(const struct control_rpc *req, control_rpc_cb *cb, void *ctx)
{
    struct control_fetch *f =
        !req->read && req->len <= CONTROL_FETCH_BODY ? claim_rpc(req, cb, ctx) : NULL;
    if (!f)
        return -1;
    if (req->len)
        memcpy(f->body, req->body, req->len);
    f->send = (const uint8_t *)f->body;
    return 0;
}
static struct control_fetch *find(uint32_t sid)
{
    for (unsigned i = 0; i < CONTROL_FETCH_MAX; i++)
        if (sid && control_fetches[i].sid == sid)
            return &control_fetches[i];
    return NULL;
}
int control_fetch_headers(uint32_t sid, int status)
{
    struct control_fetch *f = find(sid);
    if (!f)
        return 0;
    if (status >= 200 && !f->status)
        f->status = status;
    return 1;
}
int control_fetch_data(uint32_t sid, const uint8_t *p, size_t n)
{
    struct control_fetch *f = find(sid);
    if (!f)
        return 0;
    int exchange = UTS_HAS_TAILNETLOCK && f->kind == FETCH_RPC && f->reply_buf;
    char *buf = exchange ? f->reply_buf : f->body;
    size_t cap = exchange ? f->reply_cap : sizeof f->body;
    if (n > cap - f->length) {
        if (exchange)
            f->length = cap; /* too big: arrives as cap bytes with its status */
        else
            f->status = -1;
    } else if (f->status == 200 || f->kind == FETCH_RPC) {
        memcpy(buf + f->length, p, n);
        f->length += n;
    }
    return 1;
}
int control_fetch_end(uint32_t sid, int err)
{
    struct control_fetch *f = find(sid);
    if (!f)
        return 0;
    f->sid = 0;
    if (f->kind == FETCH_FREE)
        return 1;
    if (control_stream_unprocessed(err)) {
        if (!f->retry) {
            f->retry = err == H2_END_GOAWAY || h2_goaway_received(control_h2()) ? RETRY_NEXT_CONN
                                                                                : RETRY_USED;
            if (f->retry == RETRY_NEXT_CONN)
                control_problem("control HTTP/2 GOAWAY");
            loop_timer_set(&f->timer, 0);
            return 1;
        }
        if (f->kind != FETCH_GET)
            f->deadline = 0;
        else if (err == H2_END_GOAWAY || h2_goaway_received(control_h2()))
            control_problem("control HTTP/2 GOAWAY");
    }
    if (err)
        f->status = -1;
    f->done = 1;
    loop_timer_set(&f->timer, 0);
    return 1;
}
void control_fetch_end_all(enum control_fetch_end how)
{
    for (unsigned i = 0; i < CONTROL_FETCH_MAX; i++) {
        struct control_fetch *f = &control_fetches[i];
        if (f->kind == FETCH_FREE)
            continue;
        if (how == CONTROL_FETCH_END_DISCONNECTED &&
            ((!f->sid && !f->done) || f->retry == RETRY_NEXT_CONN))
            continue;
        f->sid = 0;
        f->status = -1;
        f->done = 1;
        if (how == CONTROL_FETCH_END_FOR_GOOD || f->kind == FETCH_RPC)
            f->deadline = 0;
        loop_timer_set(&f->timer, 0);
    }
}
