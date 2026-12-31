/* Own bounded proxy handshakes and relay their attached conn streams. */
#include "proxy/proxy.h"
#include "base/fmt.h"
#include "base/lifecycle.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/stream.h"
#include "conn/conn.h"
#include "proto/http_date.h"
#include "proxy/proxy_internal.h"
#include "proxy/socks5.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>

enum {
    PROXY_HANDSHAKE_MS = 30000
};

static struct proxy_client proxy_clients[PROXY_CONNECTIONS];
static struct loop_timer proxy_dials;

static void resume_dials(struct loop_timer *t)
{
    (void)t;
    for (unsigned i = 0; i < PROXY_CONNECTIONS; i++) {
        struct proxy_client *c = &proxy_clients[i];
        if (c->stage == PROXY_DIAL && !c->pending && loop_now() < c->timer.when &&
            proxy_dial_start(c))
            return;
    }
}

void proxy_dials_wake(void)
{
    proxy_dials.cb = resume_dials;
    loop_timer_set(&proxy_dials, 0);
}

/* The state diagram, one row per stage: the stages each may step to. A live stage may also
 * end in FREE when the client hangs up, the handshake times out or the proxy closes. */
#define OR_FREE TO(PROXY_FREE)
static const uint16_t proxy_successors[] = {
    /* by the listener's protocol */
    [PROXY_FREE] = TO(PROXY_DETECT) | TO(PROXY_GREETING) | TO(PROXY_HTTP_HEAD),
    /* by the client's first byte */
    [PROXY_DETECT] = TO(PROXY_GREETING) | TO(PROXY_HTTP_HEAD) | OR_FREE,
    [PROXY_GREETING] = TO(PROXY_REPLY) | OR_FREE,
    [PROXY_AUTH] = TO(PROXY_REPLY) | OR_FREE,
    [PROXY_REQUEST] = TO(PROXY_REPLY) | TO(PROXY_DIAL) | OR_FREE,
    [PROXY_HTTP_HEAD] = TO(PROXY_REPLY) | TO(PROXY_DIAL) | OR_FREE,
    [PROXY_DIAL] = TO(PROXY_REPLY) | TO(PROXY_RELAY) | OR_FREE,
    /* the stage proxy_reply named, once the reply is sent */
    [PROXY_REPLY] = TO(PROXY_AUTH) | TO(PROXY_REQUEST) | TO(PROXY_RELAY) | TO(PROXY_UDP) |
        TO(PROXY_FINISH) | OR_FREE,
    [PROXY_RELAY] = TO(PROXY_REPLY) | OR_FREE,
    [PROXY_UDP] = OR_FREE,
    [PROXY_FINISH] = OR_FREE,
};
#undef OR_FREE
void proxy_enter(struct proxy_client *c, enum proxy_stage next)
{
    lifecycle_check(proxy_successors, c->stage, next);
    c->stage = next;
}
static void proxy_forget(struct proxy_client *c)
{
    proxy_pending_drop(&c->pending);
    proxy_resolve_cancel(c);
    loop_timer_stop(&c->timer);
    proxy_udp_close(c);
    conn_close(&c->relay.side[PROXY_CLIENT]);
    conn_close(&c->relay.side[PROXY_TARGET]);
    proxy_enter(c, PROXY_FREE);
}
void proxy_connections_close(void)
{
    for (unsigned i = 0; i < PROXY_CONNECTIONS; i++)
        if (proxy_clients[i].stage != PROXY_FREE)
            proxy_forget(&proxy_clients[i]);
    loop_timer_stop(&proxy_dials);
}
static void expired(struct loop_timer *t)
{
    proxy_forget(container_of(t, struct proxy_client, timer));
}
void proxy_reply(struct proxy_client *c, enum proxy_stage next)
{
    proxy_handshake_out(c)->sent = 0;
    c->next = next;
    proxy_enter(c, PROXY_REPLY);
    conn_wake(&c->relay.side[PROXY_CLIENT]);
}
static void consume(struct proxy_client *c, size_t n)
{
    struct stream_buffer *b = &c->relay.buffer[PROXY_CLIENT];
    b->used -= n;
    memmove(b->data, b->data + n, b->used);
}
static void socks_reply(struct proxy_client *c, uint8_t code, enum proxy_stage next)
{
    struct stream_buffer *out = proxy_handshake_out(c);
    out->used = socks5_reply(out->data, code, NULL);
    proxy_reply(c, next);
}
static void negotiate(struct proxy_client *c)
{
    struct stream_buffer *b = &c->relay.buffer[PROXY_CLIENT], *out = proxy_handshake_out(c);
    const struct proxy_config *config = proxy_current_config();
    uint8_t method =
        *config->username || *config->password ? SOCKS5_PASSWORD_AUTH : SOCKS5_NO_AUTH_REQUIRED;
    int n = c->stage == PROXY_GREETING
        ? socks5_greeting(b->data, b->used, method)
        : socks5_auth(b->data, b->used, config->username, config->password);
    if (!n)
        return;
    if (c->stage == PROXY_GREETING) {
        out->data[0] = SOCKS5_VERSION;
        out->data[1] = n < 0 ? SOCKS5_NO_ACCEPTABLE_METHODS : method;
    } else {
        out->data[0] = SOCKS5_PASSWORD_AUTH_VERSION;
        out->data[1] = n < 0 ? SOCKS5_AUTH_FAILURE : SOCKS5_AUTH_SUCCESS;
    }
    out->used = 2;
    enum proxy_stage next = c->stage == PROXY_GREETING && method != SOCKS5_NO_AUTH_REQUIRED
        ? PROXY_AUTH
        : PROXY_REQUEST;
    if (n > 0)
        consume(c, (size_t)n);
    proxy_reply(c, n < 0 ? PROXY_FINISH : next);
}
static void request(struct proxy_client *c)
{
    struct stream_buffer *b = &c->relay.buffer[PROXY_CLIENT];
    struct socks5_request req;
    int n = socks5_parse(b->data, b->used, &req);
    if (!n)
        return;
    if (n < 0) {
        socks_reply(c, SOCKS5_GENERAL_FAILURE, PROXY_FINISH);
        return;
    }
    consume(c, (size_t)n);
    c->dst = req.dst;
    if (req.command == SOCKS5_CONNECT)
        proxy_dial(c);
    else if (req.command == SOCKS5_UDP_ASSOCIATE) {
        if (proxy_udp_start(c))
            socks_reply(c, SOCKS5_GENERAL_FAILURE, PROXY_FINISH);
    } else
        socks_reply(c, SOCKS5_COMMAND_NOT_SUPPORTED, PROXY_FINISH);
}
static void ready(struct conn *stream, unsigned events);
/* The relay ended. An absolute request whose origin hung up without a byte gets the failed
 * dial's 502, as httputil.ReverseProxy answers; any other end closes both sides. */
static void done(struct conn_splice *relay)
{
    struct proxy_client *c = container_of(relay, struct proxy_client, relay);
    if (c->socks || c->connect || relay->received & (1u << PROXY_TARGET)) {
        proxy_forget(c);
        return;
    }
    relay->side[PROXY_CLIENT].ready = ready;
    proxy_dial_failed(c);
}
/* The I/O steps drive takes return 1 when it may go on and 0 when it must stop until the
 * next readiness event. */

/* Write more of the pending reply, and once it is all sent move c to the stage after it.
 * Stops when the client cannot take more yet, or is gone. */
static int write_reply(struct proxy_client *c)
{
    struct stream_buffer *out = proxy_handshake_out(c);
    ssize_t n =
        conn_write(&c->relay.side[PROXY_CLIENT], out->data + out->sent, out->used - out->sent);
    if (n < 0 && errno == EAGAIN)
        return 0;
    if (n <= 0) {
        proxy_forget(c);
        return 0;
    }
    out->sent += (size_t)n;
    if (out->sent < out->used)
        return 1;
    out->used = out->sent = 0;
    proxy_enter(c, c->next);
    return 1;
}
#define PROXY_BAD_REQUEST "bogus RequestURI; must be absolute URL or CONNECT"
/* An HTTP proxy request: dial its target once its head is complete, or answer a malformed
 * one as Go's http.Server does. */
static void http_head(struct proxy_client *c)
{
    int result = proxy_http_request(c);
    if (result > 0)
        proxy_dial(c);
    else if (result < 0) {
        struct stream_buffer *out = proxy_handshake_out(c);
        char date[30];
        http_date_format(date, time(NULL));
        out->used = fmt((char *)out->data, sizeof out->data,
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\n"
                        "X-Content-Type-Options: nosniff\r\nDate: %s\r\nContent-Length: %zu\r\n"
                        "Connection: close\r\n\r\n%s\n",
                        date, sizeof PROXY_BAD_REQUEST, PROXY_BAD_REQUEST);
        proxy_reply(c, PROXY_FINISH);
    }
}
/* Act on the client's buffered bytes for the handshake stage c is in, if they are enough. */
static void parse_handshake(struct proxy_client *c)
{
    struct stream_buffer *in = &c->relay.buffer[PROXY_CLIENT];
    switch (c->stage) {
    case PROXY_DETECT:
        if (in->used) {
            c->socks = in->data[0] == SOCKS5_VERSION;
            proxy_enter(c, c->socks ? PROXY_GREETING : PROXY_HTTP_HEAD);
        }
        return;
    case PROXY_GREETING:
    case PROXY_AUTH:
        negotiate(c);
        return;
    case PROXY_REQUEST:
        request(c);
        return;
    case PROXY_HTTP_HEAD:
        http_head(c);
        return;
    default: /* drive runs the stages that wait on no client bytes */
        return;
    }
}
/* Read more of the client's bytes, which a UDP association discards. Stops when there is
 * nothing to read yet, or the client is gone or overflowed its buffer. */
static int read_client(struct proxy_client *c)
{
    struct stream_buffer *in = &c->relay.buffer[PROXY_CLIENT];
    if (in->used == sizeof in->data) {
        proxy_forget(c);
        return 0;
    }
    ssize_t n =
        conn_read(&c->relay.side[PROXY_CLIENT], in->data + in->used, sizeof in->data - in->used);
    if (n < 0 && errno == EAGAIN)
        return 0;
    if (n <= 0) {
        proxy_forget(c);
        return 0;
    }
    if (c->stage != PROXY_UDP)
        in->used += (size_t)n;
    return 1;
}
static void drive(struct proxy_client *c)
{
    struct stream_buffer *out = proxy_handshake_out(c);
    for (unsigned batch = 0; batch < PROXY_BATCH && c->stage != PROXY_FREE; batch++) {
        if (c->stage == PROXY_REPLY) {
            if (!write_reply(c))
                return;
            if (out->used) /* part of the reply is still unsent */
                continue;
        }
        if (c->stage == PROXY_FINISH) {
            proxy_forget(c);
            return;
        }
        if (c->stage == PROXY_RELAY) {
            if (c->socks)
                conn_splice_tcp(&c->relay, done);
            else
                conn_splice(&c->relay, done);
            return;
        }
        if (c->stage == PROXY_DIAL)
            return;
        enum proxy_stage before = c->stage;
        parse_handshake(c);
        if (c->stage == before && !read_client(c))
            return;
    }
    if (c->stage != PROXY_FREE)
        conn_wake(&c->relay.side[PROXY_CLIENT]);
}
static void ready(struct conn *stream, unsigned events)
{
    (void)events;
    drive(container_of(stream, struct proxy_client, relay.side[PROXY_CLIENT]));
}
void proxy_accept(int fd, enum proxy_protocol protocol, const struct netaddr *peer)
{
    for (unsigned i = 0; i < PROXY_CONNECTIONS; i++) {
        struct proxy_client *c = &proxy_clients[i];
        if (c->stage != PROXY_FREE)
            continue;
        memset(c, 0, sizeof *c);
        c->peer = *peer;
        c->socks = protocol == PROXY_SOCKS;
        if (protocol == PROXY_MUX)
            proxy_enter(c, PROXY_DETECT);
        else
            proxy_enter(c, c->socks ? PROXY_GREETING : PROXY_HTTP_HEAD);
        c->timer.cb = expired;
        c->relay.side[PROXY_CLIENT].ready = ready;
        if (conn_adopt(&c->relay.side[PROXY_CLIENT], fd)) {
            proxy_enter(c, PROXY_FREE);
            return;
        }
        loop_timer_set(&c->timer, PROXY_HANDSHAKE_MS);
        conn_wake(&c->relay.side[PROXY_CLIENT]);
        return;
    }
    /* conn_adopt owns and closes fd on failure. */
    struct conn reject = {0};
    if (!conn_adopt(&reject, fd))
        conn_close(&reject);
}
