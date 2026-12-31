/* Own Quad100 conn listeners and the basic port 80 status page.
 * After Tailscale v1.104.7 ipn/ipnlocal's Quad100 and Taildrive handlers.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/flag_integer.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "engine/engine.h"
#include "engine/engine_dns.h"
#include "engine/engine_internal.h"
#include "netmap/netmap.h"
#include "proto/http1.h"
#include "proto/packet.h"
#include "tailcfg/tailcfg.h"
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>

/* Quad100 serves TCP DNS, the status page and Taildrive on both addresses. */
enum {
    QUAD100_DNS_PORT = 53,
    QUAD100_HTTP_PORT = 80,
    QUAD100_DRIVE_PORT = TAILCFG_DRIVE_PORT
};
static const uint16_t quad100_ports[] = {QUAD100_DNS_PORT, QUAD100_HTTP_PORT, QUAD100_DRIVE_PORT};
static const struct netaddr quad100_ips[] = {{AF_INET, TAILCFG_SERVICE_IP4, 0},
                                             {AF_INET6, TAILCFG_SERVICE_IP6, 0}};
enum {
    QUAD100_IPS = sizeof quad100_ips / sizeof quad100_ips[0],
    QUAD100_LISTENERS = sizeof quad100_ports / sizeof quad100_ports[0] * QUAD100_IPS
};
static const struct netmap *quad100_map;
static int quad100_loopback_port = -1;
static quad100_web_accept_fn *quad100_web;
#ifndef UTS_OMIT_WEBCLIENT
void engine_quad100_web_set(quad100_web_accept_fn *accept)
{
    quad100_web = accept;
}
#endif
static struct conn_listener quad100_listeners[QUAD100_LISTENERS];
static struct quad100_http {
    struct conn stream;
    struct http1 parser;
    size_t length, sent;
    uint8_t active, head, method, host, close, drive, web_unbuilt;
    char output[1536];
} quad100_http[4];

void engine_quad100_init(void)
{
    const char name[] = "TS_DEBUG_NETSTACK_LOOPBACK_PORT";
    const char *value = getenv(name);
    int64_t port = -1;
    if (value && *value) {
        const char *error = flag_integer_atoi(value, &port);
        if (error) {
            log_printf("invalid integer environment variable %s: %s", name, error);
            exit(1);
        }
    }
    quad100_loopback_port = port >= 0 && port <= UINT16_MAX ? (int)port : -1;
}
int engine_quad100_loopback(const struct packet *q)
{
    if (q->dst.port != quad100_loopback_port || !tailcfg_service_ip(&q->dst) ||
        q->dst.port == QUAD100_DNS_PORT)
        return 0;
    if (q->proto == PROTO_TCP)
        return q->dst.port != QUAD100_HTTP_PORT && q->dst.port != QUAD100_DRIVE_PORT;
    return q->proto == PROTO_UDP;
}
struct netaddr engine_quad100_target(const struct netaddr *dst)
{
    if (dst->family == AF_INET6)
        return (struct netaddr){.family = AF_INET6, .ip = {[15] = 1}, .port = dst->port};
    return (struct netaddr){.family = AF_INET, .ip = {127, 0, 0, 1}, .port = dst->port};
}

static void close_http(struct quad100_http *c)
{
    conn_close(&c->stream);
    c->active = 0;
}
static int header(void *ctx, const char *name, const char *value)
{
    struct quad100_http *c = ctx;
    if (!strcmp(name, ":method")) {
        c->head = !strcmp(value, "HEAD");
        c->method = c->head || !strcmp(value, "GET");
    } else if (!strcmp(name, "host"))
        c->host = !*value || !strcmp(value, TAILCFG_SERVICE_IP4_TEXT) ||
            !strcmp(value, TAILCFG_SERVICE_IP6_TEXT) ||
            !strcmp(value, "[" TAILCFG_SERVICE_IP6_TEXT "]");
    else if (!strcmp(name, "connection"))
        c->close = !strcmp(value, "close");
    return 0;
}
static void reset_request(struct quad100_http *c)
{
    c->length = c->sent = 0;
    c->head = c->method = c->close = 0;
    c->host = 1;
    http1_init_request(&c->parser, header, NULL, c);
}
static size_t status_page(char *out, size_t cap)
{
    size_t n = fmt(out, cap, "<h1>Tailscale</h1>\n");
    if (!quad100_map)
        return n + fmt(out + n, cap - n, "No netmap.\n");
    const struct nm_node *self = netmap_self(quad100_map);
    const struct nm_prefix *a = self ? netmap_first(quad100_map, self->addresses) : NULL;
    if (!a)
        return n + fmt(out + n, cap - n, "No local addresses.\n");
    n += fmt(out + n, cap - n, "<p>Local addresses:</p><ul>\n");
    for (; a; a = netmap_next(quad100_map, a)) {
        struct netaddr addr = prefix_addr(&a->prefix);
        char ip[NETADDR_TEXT_MAX];
        if (netaddr_format(&addr, ip, sizeof ip) || cap - n < strlen(ip) + 16)
            return 0;
        n += fmt(out + n, cap - n, "<li>%s</li>\n", ip);
    }
    return n + fmt(out + n, cap - n, "</ul>\n");
}
static void reply(struct quad100_http *c, unsigned status)
{
    char body[1024], length[24];
    size_t n = status == 200
        ? status_page(body, sizeof body)
        : fmt(body, sizeof body, "%s\n", status == 405 ? "method not allowed" : "bad request");
    if (!n) {
        close_http(c);
        return;
    }
    fmt(length, sizeof length, "%zu", n);
    struct http1_header h[6] = {
        {"Content-Length", length},
        {"Content-Security-Policy", "default-src 'self';"},
        {"Content-Type", status == 200 ? "text/html; charset=utf-8" : "text/plain; charset=utf-8"},
        {"X-Frame-Options", "DENY"}};
    size_t count = 4;
    if (status != 200)
        h[count++] = (struct http1_header){"X-Content-Type-Options", "nosniff"};
    if (c->close)
        h[count++] = (struct http1_header){"Connection", "close"};
    size_t head = http1_response_head(c->output, sizeof c->output, status, h, count);
    if (!head || n > sizeof c->output - head) {
        close_http(c);
        return;
    }
    if (!c->head)
        memcpy(c->output + head, body, n);
    c->length = head + (c->head ? 0 : n);
}
static void ready(struct conn *stream, unsigned events)
{
    struct quad100_http *c = container_of(stream, struct quad100_http, stream);
    if (c->web_unbuilt) {
        if (events & CONN_HUP)
            close_http(c);
        return;
    }
    if (c->drive) {
        close_http(c);
        return;
    }
    for (unsigned batch = 0; c->active && batch < 2048; batch++) {
        if (c->length) {
            ssize_t n = conn_write(stream, c->output + c->sent, c->length - c->sent);
            if (n < 0 && errno == EAGAIN)
                return;
            if (n <= 0) {
                close_http(c);
                return;
            }
            c->sent += (size_t)n;
            if (c->sent != c->length)
                continue;
            if (c->close) {
                close_http(c);
                return;
            }
            reset_request(c);
        }
        uint8_t input;
        ssize_t n = conn_read(stream, &input, 1);
        if (n < 0 && errno == EAGAIN)
            return;
        if (n <= 0) {
            close_http(c);
            return;
        }
        size_t used;
        int rc = http1_feed(&c->parser, &input, 1, &used);
        if (rc == HTTP1_ERROR) {
            c->close = 1;
            reply(c, 400);
        } else if (rc == HTTP1_DONE) {
            unsigned status = 200;
            if (!c->method)
                status = 405;
            else if (!c->host)
                status = 400;
            reply(c, status);
        }
    }
    if (c->active)
        conn_wake(stream);
}
static struct conn *accept_http(struct conn_listener *l, const struct netaddr *peer)
{
    const struct nm_node *self = netmap_self(quad100_map);
    int web = l->addr.port == QUAD100_HTTP_PORT &&
        !netmap_node_has_cap(quad100_map, self, "disable-web-client");
    if (UTS_HAS_WEBCLIENT && web && quad100_web)
        return quad100_web(peer);
    for (unsigned i = 0; i < sizeof quad100_http / sizeof quad100_http[0]; i++) {
        struct quad100_http *c = &quad100_http[i];
        if (c->active)
            continue;
        memset(c, 0, sizeof *c);
        c->active = 1;
        c->drive = l->addr.port == QUAD100_DRIVE_PORT;
        c->web_unbuilt = web != 0;
        c->stream.ready = ready;
        reset_request(c);
        if (c->drive)
            conn_wake(&c->stream);
        return &c->stream;
    }
    return NULL;
}
#ifndef UTS_OMIT_DRIVE
static struct conn *accept_drive(struct conn_listener *l, const struct netaddr *peer)
{
    return engine.cb && engine.cb->drive_accept ? engine.cb->drive_accept(l, peer) : CONN_REFUSE;
}
#endif

static struct conn *(*const handlers[])(struct conn_listener *, const struct netaddr *) = {
    engine_dns_accept,
    accept_http,
#ifndef UTS_OMIT_DRIVE
    accept_drive,
#endif
};

int engine_quad100_config(const struct netmap *map)
{
    quad100_map = map;
    if (!map) {
        for (unsigned i = 0; i < QUAD100_LISTENERS; i++)
            conn_unlisten(&quad100_listeners[i]);
        for (unsigned i = 0; i < sizeof quad100_http / sizeof quad100_http[0]; i++)
            if (quad100_http[i].active)
                close_http(&quad100_http[i]);
        return 0;
    }
    for (unsigned i = 0; i < QUAD100_LISTENERS; i++) {
        struct conn_listener *l = &quad100_listeners[i];
        if (conn_listening(l))
            continue;
        l->addr = quad100_ips[i % QUAD100_IPS];
        l->addr.port = quad100_ports[i / QUAD100_IPS];
        l->accept = UTS_HAS_DRIVE              ? handlers[i / QUAD100_IPS]
            : l->addr.port == QUAD100_DNS_PORT ? engine_dns_accept
                                               : accept_http;
        if (conn_listen(l)) {
            log_printf("Quad100: listen: %s", go_errno_text(errno));
            (void)engine_quad100_config(NULL);
            return -1;
        }
    }
    return 0;
}
