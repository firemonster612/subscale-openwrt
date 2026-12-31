/* Dial TCPForward system targets and relay each accepted stream with bounded storage.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/lit.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include "base/resolve.h"
#include "base/sock.h"
#include "base/stream.h"
#include "conn/conn.h"
#include "netmap/netmap.h"
#include "serve/serve.h"
#include "serve/serve_internal.h"
#include "serve/serve_proxy_protocol.h"
#include "serve/serve_tls.h"
#include "serveconfig/serve_config.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

static struct serve_conn {
    struct serve_stream stream;
    struct netaddr src;
    uint8_t proxy;
} serve_conns[SERVE_CONNS];
static unsigned serve_conns_end;

/* The TCPForward target, kept in the client side's relay buffer until start() dials it:
 * nothing is read from the client before the backend connects, and connected() then puts
 * the PROXY header there. */
static char *forward_target(struct serve_conn *c)
{
    return (char *)serve_stream_buffer(&c->stream, SERVE_CLIENT)->data;
}
_Static_assert((size_t)STREAM_BUFFER_SIZE > (size_t)SERVE_STRING_MAX,
               "a relay buffer holds a target and its NUL");
static void close_conn(struct serve_conn *c)
{
    serve_stream_close(&c->stream);
    while (serve_conns_end && !serve_conns[serve_conns_end - 1].stream.active)
        serve_conns_end--;
}
static void expired(struct loop_timer *t)
{
    close_conn(container_of(t, struct serve_conn, stream.timer));
}
static void done(struct conn_splice *s)
{
    close_conn(container_of(s, struct serve_conn, stream.relay));
}
static struct netaddr proxy_destination(int family)
{
    struct serve_view config;
    const struct netmap *map = serve_current(&config);
    const struct nm_node *self = map ? netmap_self(map) : NULL;
    for (const struct nm_prefix *p = self ? netmap_first(map, self->addresses) : NULL; p;
         p = netmap_next(map, p))
        if (p->prefix.family == family && prefix_is_single(&p->prefix))
            return prefix_addr(&p->prefix);
    struct netaddr dest;
    (void)netaddr_parse(&dest, family == AF_INET ? "127.0.0.1" : "::1");
    return dest;
}
static void connected(struct conn *target, unsigned events)
{
    struct serve_conn *c =
        container_of(target, struct serve_conn, stream.relay.side[SERVE_BACKEND]);
    if (events == CONN_HUP) {
        serve_close(&c->stream, SERVE_BACKEND);
        if (serve_stream_dial(&c->stream))
            close_conn(c);
        return;
    }
    loop_timer_stop(&c->stream.timer);
    struct stream_buffer *b = serve_stream_buffer(&c->stream, SERVE_CLIENT);
    if (c->proxy) {
        struct netaddr dst = proxy_destination(c->src.family);
        dst.port = c->stream.backend_port;
        b->used = serve_proxy_header(b->data, c->proxy, &c->src, &dst);
    }
    serve_stream_splice(&c->stream, done);
}
static void resolved(void *ctx, int error, const struct resolve_result *result)
{
    struct serve_conn *c = container_of((struct serve_stream *)ctx, struct serve_conn, stream);
    if (serve_stream_resolved(&c->stream, error, result))
        close_conn(c);
}
static void waiting(struct conn *front, unsigned events)
{
    if (events == CONN_HUP)
        close_conn(container_of(front, struct serve_conn, stream.relay.side[SERVE_CLIENT]));
}
static int split_target(char *target, uint16_t *port)
{
    char *colon = strrchr(target, ':');
    uint64_t n;
    if (!colon || parse_u64(colon + 1, strlen(colon + 1), 10, &n) || n > UINT16_MAX)
        return -1;
    *colon = 0;
    if (*target == '[') {
        if (colon - target < 2 || colon[-1] != ']')
            return -1;
        colon[-1] = 0;
        memmove(target, target + 1, strlen(target));
    } else if (strchr(target, ':'))
        return -1;
    if (!*target)
        memcpy(target, "localhost", sizeof "localhost");
    *port = (uint16_t)n;
    return 0;
}
static void start(struct conn *front, unsigned events)
{
    struct serve_conn *c = container_of(front, struct serve_conn, stream.relay.side[SERVE_CLIENT]);
    if (events == CONN_HUP) {
        close_conn(c);
        return;
    }
    front->ready = waiting;
    struct conn *target = &c->stream.relay.side[SERVE_BACKEND];
    target->ready = connected;
    char *address = forward_target(c);
    c->stream.timer.cb = expired;
    loop_timer_set(&c->stream.timer, SERVE_DIAL_MS);
    if (!strncmp(address, LIT("unix:"))) {
        if (c->proxy) {
            close_conn(c);
            return;
        }
        int fd = sock_unix_connect(address + 5);
        if (fd < 0 || conn_adopt(target, fd))
            close_conn(c);
        else
            conn_wake(target);
        return;
    }
    if (split_target(address, &c->stream.backend_port)) {
        close_conn(c);
        return;
    }
    if (resolve_start(address, resolved, &c->stream))
        close_conn(c);
}
struct conn *serve_tcp_accept(struct conn_listener *l, const struct netaddr *peer, unsigned flags,
                              struct serve_view handler, const char *service)
{
    for (unsigned i = 0; i < SERVE_CONNS; i++) {
        struct serve_conn *c = &serve_conns[i];
        if (c->stream.active)
            continue;
        char target[SERVE_STRING_MAX + 1];
        size_t len;
        if (serve_config_string(serve_config_member(handler, SERVE_FIELD_TCP_FORWARD), target,
                                &len))
            return NULL;
        if (serve_stream_open(&c->stream, l->addr.port, service, serve_funnel_client(peer, flags)))
            return NULL;
        if (i == serve_conns_end)
            serve_conns_end++;
        memcpy(forward_target(c), target, len + 1);
        struct serve_view proxy = serve_config_member(handler, SERVE_FIELD_PROXY_PROTOCOL);
        c->proxy = proxy.len == 1 && *proxy.json >= '1' && *proxy.json <= '2'
            ? (uint8_t)(*proxy.json - '0')
            : 0;
        c->src = *peer;
        netaddr_unmap(&c->src);
        c->stream.relay.side[SERVE_CLIENT].ready = start;
        if (!serve_config_string(serve_config_member(handler, SERVE_FIELD_TERMINATE_TLS), target,
                                 &len) &&
            len && serve_tls_server(&c->stream, l->addr.port, target)) {
            close_conn(c);
            return NULL;
        }
        conn_wake(&c->stream.relay.side[SERVE_CLIENT]);
        return &c->stream.relay.side[SERVE_CLIENT];
    }
    return NULL;
}
void serve_tcp_close_all(void)
{
    for (unsigned i = 0; i < serve_conns_end; i++)
        if (serve_conns[i].stream.active)
            close_conn(&serve_conns[i]);
}
void serve_tcp_retire(uint16_t port)
{
    for (unsigned i = 0; i < serve_conns_end; i++)
        if (serve_stream_retired(&serve_conns[i].stream, port))
            close_conn(&serve_conns[i]);
}
