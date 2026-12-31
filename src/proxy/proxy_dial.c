/* Resolve proxy destinations through MagicDNS and dial the appropriate conn backend. */
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include "base/resolve.h"
#include "base/stream.h"
#include "conn/conn.h"
#include "proto/http_date.h"
#include "proxy/proxy_internal.h"
#include "proxy/socks5.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#define PROXY_DIAL_ERROR "dial tcp: connection failed"

enum {
    PROXY_SOCKS_DIAL_MS = 5000,
    PROXY_HTTP_DIAL_MS = 30000
};
static unsigned proxy_pending;
int proxy_address(struct socks5_addr *dst, const char *text, uint16_t default_port)
{
    const char *host = text, *port = strrchr(text, ':');
    size_t n = port ? (size_t)(port - text) : strlen(text);
    if (*text == '[') {
        const char *end = strchr(text, ']');
        if (!end || (end[1] && end[1] != ':'))
            return -1;
        host++;
        n = (size_t)(end - host);
        port = end[1] ? end + 1 : NULL;
    } else if (memchr(host, ':', n))
        return -1;
    uint64_t number = default_port;
    if ((!port && !default_port) || (port && parse_u64(port + 1, strlen(port + 1), 10, &number)) ||
        number > 65535 || !n || n >= sizeof dst->host || memchr(host, '@', n))
        return -1;
    memcpy(dst->host, host, n);
    dst->host[n] = 0;
    dst->port = (uint16_t)number;
    return 0;
}
int proxy_pending_take(uint8_t *pending)
{
    if (proxy_pending == PROXY_PENDING_DIALS) {
        errno = ENOSPC;
        return -1;
    }
    proxy_pending++;
    *pending = 1;
    return 0;
}
void proxy_pending_drop(uint8_t *pending)
{
    if (!*pending)
        return;
    *pending = 0;
    if (proxy_pending-- == PROXY_PENDING_DIALS)
        proxy_dials_wake();
}

void proxy_dial_failed(struct proxy_client *c)
{
    proxy_resolve_cancel(c);
    conn_close(&c->relay.side[PROXY_TARGET]);
    loop_timer_stop(&c->timer);
    struct stream_buffer *out = proxy_handshake_out(c);
    proxy_pending_drop(&c->pending);
    char date[30];
    http_date_format(date, time(NULL));
    if (c->socks)
        out->used = socks5_reply(out->data, SOCKS5_GENERAL_FAILURE, NULL);
    else if (c->connect)
        out->used =
            fmt((char *)out->data, sizeof out->data,
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain; charset=utf-8\r\n"
                "Tailscale-Connect-Error: %s\r\nX-Content-Type-Options: nosniff\r\n"
                "Date: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s\n",
                PROXY_DIAL_ERROR, date, sizeof PROXY_DIAL_ERROR, PROXY_DIAL_ERROR);
    else
        out->used = fmt((char *)out->data, sizeof out->data,
                        "HTTP/1.1 502 Bad Gateway\r\nDate: %s\r\nContent-Length: 0\r\n"
                        "Connection: close\r\n\r\n",
                        date);
    proxy_reply(c, PROXY_FINISH);
}
static void expired(struct loop_timer *timer)
{
    proxy_dial_failed(container_of(timer, struct proxy_client, timer));
}
static void attempt(struct proxy_client *c);
static void connected(struct conn *stream, unsigned events)
{
    struct proxy_client *c = container_of(stream, struct proxy_client, relay.side[PROXY_TARGET]);
    if (c->stage != PROXY_DIAL)
        return;
    if (events == CONN_HUP) {
        conn_close(stream);
        attempt(c);
        return;
    }
    struct stream_buffer *out = proxy_handshake_out(c);
    if (c->socks) {
        struct netaddr local;
        struct socks5_addr bound = {0};
        if (conn_sockname(stream, &local) ||
            netaddr_format(&local, bound.host, sizeof bound.host)) {
            proxy_dial_failed(c);
            return;
        }
        bound.port = local.port;
        out->used = socks5_reply(out->data, SOCKS5_SUCCESS, &bound);
    } else if (c->connect)
        out->used = fmt((char *)out->data, sizeof out->data, "HTTP/1.1 200 OK\r\n\r\n");
    /* The deadline bounds only the dial, as in the reference: no reply and no relay has one. */
    loop_timer_stop(&c->timer);
    proxy_pending_drop(&c->pending);
    if (out->used)
        proxy_reply(c, PROXY_RELAY);
    else {
        proxy_enter(c, PROXY_RELAY);
        conn_wake(&c->relay.side[PROXY_CLIENT]);
    }
}
static void attempt(struct proxy_client *c)
{
    const struct resolve_result *r = &c->addresses;
    while (c->candidate < r->n4 + r->n6) {
        unsigned i = c->candidate++;
        struct netaddr dst = i < r->n4 ? r->v4[i] : r->v6[i - r->n4];
        dst.port = c->dst.port;
        c->relay.side[PROXY_TARGET].ready = connected;
        if (!conn_dial(&c->relay.side[PROXY_TARGET], &dst))
            return;
    }
    proxy_dial_failed(c);
}
static void resolved(void *ctx, int error, const struct resolve_result *result)
{
    struct proxy_client *c = ctx;
    if (error) {
        proxy_dial_failed(c);
        return;
    }
    c->addresses = *result;
    attempt(c);
}
int proxy_dial_start(struct proxy_client *c)
{
    if (proxy_pending_take(&c->pending))
        return -1;
    c->candidate = 0;
    proxy_resolve(&c->dst, resolved, c);
    return 0;
}

void proxy_dial(struct proxy_client *c)
{
    proxy_enter(c, PROXY_DIAL);
    c->timer.cb = expired;
    loop_timer_set(&c->timer, c->socks ? PROXY_SOCKS_DIAL_MS : PROXY_HTTP_DIAL_MS);
    (void)proxy_dial_start(c);
}
