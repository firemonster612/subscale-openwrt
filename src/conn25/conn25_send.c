/* Send address assignments to the preferred connector's PeerAPI in FIFO order.
 * After feature/conn25/conn25.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/fmt.h"
#include "base/key.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "conn25/conn25.h"
#include "conn25/conn25_internal.h"
#include "proto/http1.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

enum {
    CONN25_SEND_QUEUE = 64,
    CONN25_SEND_TIMEOUT_MS = 10000,
    CONN25_SEND_BODY = 6 * CONN25_APP_NAME + 2 * NETADDR_TEXT_MAX + 64,
    CONN25_SEND_RESPONSE = 512
};

struct conn25_registration {
    struct netaddr transit, dst;
    char app[CONN25_APP_NAME];
};
struct conn25_sender {
    struct conn stream;
    struct node_public peer;
    struct loop_timer timer;
    struct http1 http;
    struct conn25_registration queue[CONN25_SEND_QUEUE];
    unsigned first, count;
    size_t len, sent, received;
    char request[CONN25_SEND_BODY + 256], response[CONN25_SEND_RESPONSE];
};

static struct conn25_sender conn25_sender;

static void send_next(struct loop_timer *timer);

static void finish(const char *error)
{
    struct conn25_sender *s = &conn25_sender;
    const struct conn25_registration *r = &s->queue[s->first];
    if (error)
        log_printf("conn25: register transit IP for %s: %s", r->app, error);
    else
        conn25_registration_done(&r->transit, &r->dst, r->app, &s->peer);
    conn_close(&s->stream);
    loop_timer_stop(&s->timer);
    s->first = (s->first + 1) % CONN25_SEND_QUEUE;
    if (--s->count) {
        s->timer.cb = send_next;
        loop_timer_set(&s->timer, 0);
    }
}

static int receive_body(void *ctx, const uint8_t *p, size_t n)
{
    struct conn25_sender *s = ctx;
    if (n > sizeof s->response - s->received)
        return -1;
    memcpy(s->response + s->received, p, n);
    s->received += n;
    return 0;
}

static const char *check_response(const struct conn25_sender *s)
{
    if (s->http.status != 200)
        return "unexpected HTTP status";
    if (!json_value_object_or_null(s->response, s->received))
        return "invalid response";
    size_t len, cursor = 0, n;
    const char *list = json_value_member(s->response, s->received, "transitIPs", &len);
    const char *item = list ? json_value_item(list, len, &cursor, &n) : NULL;
    const char *code = item ? json_value_member(item, n, "code", &len) : NULL;
    int64_t value;
    return code && (json_parse_i64(code, len, &value) || value) ? "connector declined assignment"
                                                                : NULL;
}

static void ready(struct conn *c, unsigned events)
{
    struct conn25_sender *s = &conn25_sender;
    if (events & CONN_OUT) {
        while (s->sent < s->len) {
            ssize_t n = conn_write(c, s->request + s->sent, s->len - s->sent);
            if (n < 0 && errno == EAGAIN)
                return;
            if (n <= 0) {
                finish("write failed");
                return;
            }
            s->sent += (size_t)n;
        }
    }
    if (!(events & (CONN_IN | CONN_HUP)))
        return;
    for (;;) {
        uint8_t buf[CONN25_SEND_RESPONSE];
        ssize_t n = conn_read(c, buf, sizeof buf);
        if (n < 0 && errno == EAGAIN && !(events & CONN_HUP))
            return;
        size_t used;
        int ret = n < 0 ? HTTP1_ERROR : http1_feed(&s->http, buf, (size_t)n, &used);
        if (ret == HTTP1_DONE) {
            finish(check_response(s));
            return;
        }
        if (n <= 0 || ret != HTTP1_MORE) {
            finish("read failed");
            return;
        }
    }
}

static size_t request(char *out, size_t cap, const struct conn25_registration *r,
                      const struct netaddr *addr)
{
    char body[CONN25_SEND_BODY], text[NETADDR_TEXT_MAX], host[NETADDR_PORT_TEXT_MAX];
    struct json_w w;
    json_w_init(&w, body, sizeof body);
    json_obj(&w);
    json_key(&w, "transitIPs");
    json_arr(&w);
    json_obj(&w);
    netaddr_format(&r->transit, text, sizeof text);
    json_key_str(&w, "transitIP", text);
    netaddr_format(&r->dst, text, sizeof text);
    json_key_str(&w, "destinationIP", text);
    json_key_str(&w, "app", r->app);
    json_obj_end(&w);
    json_arr_end(&w);
    json_obj_end(&w);
    netaddr_format_port(addr, host, sizeof host);
    size_t len = fmt(out, cap,
                     "POST " CONN25_TRANSIT_PATH " HTTP/1.1\r\nHost: %s\r\n"
                     "User-Agent: Go-http-client/1.1\r\nContent-Length: %zu\r\n"
                     "Connection: close\r\n\r\n",
                     host, w.len);
    if (w.overflow || len >= cap || w.len > cap - len)
        return 0;
    memcpy(out + len, body, w.len);
    return len + w.len;
}

static void timeout(struct loop_timer *timer)
{
    (void)timer;
    finish("request timed out");
}

static void send_next(struct loop_timer *timer)
{
    struct conn25_sender *s = &conn25_sender;
    const struct conn25_registration *r = &s->queue[s->first];
    struct netaddr addr;
    if (!UTS_HAS_PEERAPICLIENT || !conn25_select_connector(r->app, &addr, &s->peer)) {
        finish("no connector PeerAPI");
        return;
    }
    s->len = request(s->request, sizeof s->request, r, &addr);
    s->sent = s->received = 0;
    http1_init(&s->http, NULL, receive_body, s);
    s->stream.ready = ready;
    if (!s->len || conn_dial(&s->stream, &addr)) {
        finish("request setup failed");
        return;
    }
    timer->cb = timeout;
    loop_timer_set(timer, CONN25_SEND_TIMEOUT_MS);
}

int conn25_send_assignment(const char *app, const struct netaddr *transit,
                           const struct netaddr *dst)
{
    struct conn25_sender *s = &conn25_sender;
    for (unsigned i = 0; i < s->count; i++) {
        const struct conn25_registration *r = &s->queue[(s->first + i) % CONN25_SEND_QUEUE];
        if (netaddr_ip_equal(transit, &r->transit) && netaddr_ip_equal(dst, &r->dst) &&
            !strcmp(app, r->app))
            return 0;
    }
    if (s->count == CONN25_SEND_QUEUE)
        return -1;
    struct conn25_registration *r = &s->queue[(s->first + s->count) % CONN25_SEND_QUEUE];
    r->transit = *transit;
    r->dst = *dst;
    fmt_copy(r->app, sizeof r->app, app);
    if (!s->count++) {
        s->timer.cb = send_next;
        loop_timer_set(&s->timer, 0);
    }
    return 0;
}

void conn25_send_reset(void)
{
    struct conn25_sender *s = &conn25_sender;
    if (s->count) {
        loop_timer_stop(&s->timer);
        conn_close(&s->stream);
        s->count = s->first = 0;
    }
}
