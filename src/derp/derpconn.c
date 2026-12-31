/* A DERP connection's lifecycle: resolve, race dials across families, TLS and the HTTP
 * upgrade, then inbound frames. derpconn_upgrade.c writes the upgrade request, and
 * derpconn_tx.c owns the output side. */

/* DIALING resolves the node and races its address families. HANDSHAKE runs TLS,
 * or nothing in plain-HTTP mode. UPGRADE waits for the HTTP 101, except on a fast
 * start, whose TLS certificate names the server's key. FRAMES speaks DERP until
 * ServerInfo makes the connection CONNECTED. CLOSING delivers nothing more,
 * writes nothing and refuses a start, keeping the stream and TLS until the feed returns. */
#define _GNU_SOURCE
#include "derp/derpconn.h"
#include "base/dnsmsg.h"
#include "base/feature.h"
#include "base/flag_env.h"
#include "base/fmt.h"
#include "base/key.h"
#include "base/lifecycle.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/sock.h"
#include "derp/derp_dial.h"
#include "derp/derpconn_internal.h"
#include "outproxy/outproxy.h"
#include "proto/derp.h"
#include "proto/http1.h"
#include "proto/tls.h"
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
_Static_assert(sizeof(void *) != 4 || sizeof(struct derpconn) < (size_t)24 * 1024,
               "ARM DERP connections must fit in 24 KiB");
enum {
    HANDSHAKE_TIMEOUT_MS = 10000, /* from connect to ServerInfo, renewed by each read */
    IDLE_TIMEOUT_MS = 120000      /* a connected stream that reads nothing */
};
/* The state diagram, one row per state: the states each may step to, and why. */
static const uint16_t derpconn_successors[] = {
    [DERPCONN_CLOSED] = TO(DERPCONN_DIALING), /* start */
    [DERPCONN_DIALING] =
        TO(DERPCONN_HANDSHAKE) | TO(DERPCONN_CLOSED), /* a dial connects, or close or failure */
    /* Each open state below: the next one, close or failure, or a close while feeding. */
    [DERPCONN_HANDSHAKE] = TO(DERPCONN_UPGRADE) | TO(DERPCONN_CLOSED) | TO(DERPCONN_CLOSING),
    [DERPCONN_UPGRADE] = TO(DERPCONN_FRAMES) | TO(DERPCONN_CLOSED) | TO(DERPCONN_CLOSING),
    [DERPCONN_FRAMES] = TO(DERPCONN_CONNECTED) | TO(DERPCONN_CLOSED) | TO(DERPCONN_CLOSING),
    [DERPCONN_CONNECTED] = TO(DERPCONN_CLOSED) | TO(DERPCONN_CLOSING),
    [DERPCONN_CLOSING] =
        TO(DERPCONN_CLOSING) | TO(DERPCONN_CLOSED), /* close again, or the feed returns */
};
static void stream_ready(struct loop_fd *f, uint32_t events);
static void timeout(struct loop_timer *t);
void derpconn_enter(struct derpconn *c, enum derpconn_state next)
{
    lifecycle_check(derpconn_successors, c->state, next);
    c->state = (uint8_t)next;
}
static bool tls_live(const struct derpconn *c)
{
    return c->state >= DERPCONN_HANDSHAKE && !c->node.plain_http;
}
int derpconn_busy(const struct derpconn *c)
{
    return c->state == DERPCONN_CLOSING ||
        (c->state == DERPCONN_DIALING && derp_dial_resolving(&c->dial));
}
void derpconn_close(struct derpconn *c)
{
    if (c->state == DERPCONN_CLOSED)
        return;
    if (c->feeding) {
        derp_destroy(&c->derp); /* the parser stops, and its automatic replies with it */
        derpconn_enter(c, DERPCONN_CLOSING);
        return;
    }
    bool tls = tls_live(c);
    if (c->state == DERPCONN_DIALING)
        derp_dial_cancel(&c->dial);
    loop_timer_stop(&c->timer);
    loop_close(&c->stream);
    outproxy_close(&c->proxy_stream);
    derpconn_enter(c, DERPCONN_CLOSED);
    if (c->produce) {
        c->produce(c->produce_ctx, NULL, 0, 0);
        c->produce = NULL;
    }
    c->tx_remaining = 0;
    c->packet_pending = 0;
    if (tls) {
        tls_discard_buffer(&c->tls);
        tls_destroy(&c->tls);
    }
    derp_destroy(&c->derp);
    c->tx_start = c->tx_end = 0;
}
struct derpconn_error derpconn_failed(const struct derpconn *c, int code)
{
    return derpconn_error_is_set(c->error) ? c->error : derpconn_error_protocol(code);
}
const char *derpconn_error_detail(const struct derpconn *c, char *out, size_t cap)
{
    if (c->dial_failed)
        return derp_dial_error_detail(&c->dial, out, cap);
    switch (derpconn_error_code(c->error)) {
    case DERPCONN_GREETING_INVALID:
        return "derp.Client: failed to receive server key: invalid server greeting";
    case DERPCONN_GREETING_SIZE:
        fmt(out, cap,
            "derp.Client: failed to receive server key: frame header size %u exceeds reader limit "
            "of %u",
            c->derp.length, DERP_MAX_SERVER_KEY_FRAME);
        return out;
    case DERPCONN_GREETING_EOF:
        fmt(out, cap, "derp.Client: failed to receive server key: %sEOF",
            c->derp.used || (c->derp.head_used && c->derp.head_used < DERP_FRAME_HEADER)
                ? "unexpected "
                : "");
        return out;
    case DERPCONN_UPGRADE_EOF:
        return "unexpected EOF";
    default:
        return NULL;
    }
}

void derpconn_disconnect(struct derpconn *c, struct derpconn_error error)
{
    derpconn_packet_error(c);
    derpconn_close(c);
    c->error = error;
    if (c->cb.state)
        c->cb.state(c->ctx, 0, error);
}
static void message(void *ctx, const struct derp_frame *frame)
{
    struct derpconn *c = ctx;
    if (c->state == DERPCONN_CLOSING)
        return; /* the parser passes frames that follow a large packet's close */
    unsigned type = frame->type;
    if (type == DERP_SERVER_INFO) {
        c->tokens = c->derp.burst * 1000;
        c->rate_time = loop_now();
        if (c->state == DERPCONN_FRAMES) {
            derpconn_enter(c, DERPCONN_CONNECTED);
            if (c->cb.state)
                c->cb.state(c->ctx, 1, derpconn_error_none());
        }
    } else if (type == DERP_RECV_PACKET && c->cb.packet)
        c->cb.packet(c->ctx, frame->peer.key, frame->peer.packet, frame->peer.packet_len);
    else if (type == DERP_PEER_GONE && c->cb.peer_gone)
        c->cb.peer_gone(c->ctx, frame->peer.key, frame->peer.reason);
    else if (type == DERP_HEALTH && c->cb.health)
        c->cb.health(c->ctx, frame->body, frame->len);
    else if (type == DERP_RESTARTING && c->cb.restarting)
        c->cb.restarting(c->ctx, frame->restarting.reconnect_ms, frame->restarting.try_ms);
    if (c->cb.message && c->state != DERPCONN_CLOSING)
        c->cb.message(c->ctx, frame);
}
static void large(void *ctx, const uint8_t *p, size_t n, size_t offset, size_t total)
{
    struct derpconn *c = ctx;
    if (c->state != DERPCONN_CLOSING)
        c->cb.large(c->ctx, p, n, offset, total);
}
static int stream_data(void *ctx, const uint8_t *p, size_t n)
{
    struct derpconn *c = ctx;
    /* TLS hands over what arrives with the end of its handshake, before the upgrade is even
     * requested: frames there are a protocol error, and no frame handler runs before FRAMES. */
    if (c->state == DERPCONN_HANDSHAKE) {
        c->error = derpconn_error_protocol(DERP_PROTOCOL);
        return -1;
    }
    if (c->state == DERPCONN_UPGRADE) {
        size_t used;
        int rc = derpconn_upgrade_feed(c, p, n, &used);
        if (rc < 0)
            return -1;
        p += used;
        n -= used;
        if (rc != HTTP1_UPGRADE)
            return 0;
        derpconn_enter(c, DERPCONN_FRAMES);
    }
    int rc = derp_feed(&c->derp, p, n);
    if (rc) {
        if (UTS_HAS_DEBUG && c->cb.probe && c->derp.state == DERP_AWAIT_KEY) {
            if (rc == DERP_PROTOCOL)
                rc = DERPCONN_GREETING_INVALID;
            else if (rc == DERP_SIZE)
                rc = DERPCONN_GREETING_SIZE;
        }
        c->error = derpconn_error_protocol(rc);
        return -1;
    }
    if (derpconn_error_is_set(c->error))
        return -1;
    return 0;
}
static void timeout(struct loop_timer *t)
{
    derpconn_disconnect(container_of(t, struct derpconn, timer), derpconn_error_system(ETIMEDOUT));
}
/* TLS or HTTP upgrade on direct TCP or the established proxy stream. */
static void begin_origin(struct derpconn *c)
{
    if (c->node.plain_http) {
        if (derpconn_upgrade(c))
            derpconn_disconnect(c, derpconn_failed(c, DERP_IO));
    } else {
        struct tls_options options;
        if (derpconn_tls_options(&options, &c->node, c->cert_hash)) {
            derpconn_disconnect(c, derpconn_error_protocol(TLS_AUTH));
            return;
        }
        options.verify.track_health = c->cb.track_tls_health &&
            (!c->node.certname || !*c->node.certname ||
             !strcmp(c->node.certname, c->node.hostname));
        static const struct tls_callbacks callbacks = {derpconn_transport, stream_data};
        if (tls_init(&c->tls, &options, &callbacks, c, c->tls_buffer, sizeof c->tls_buffer))
            derpconn_disconnect(c, derpconn_error_protocol(c->tls.error));
    }
}
static int origin_data(void *ctx, const uint8_t *p, size_t n)
{
    struct derpconn *c = ctx;
    return c->node.plain_http ? stream_data(c, p, n) : tls_feed(&c->tls, p, n);
}
static void stream_open(struct derpconn *c, int fd)
{
    c->stream = (struct loop_fd){.fd = fd, .events = EPOLLIN, .cb = stream_ready};
    if (loop_add(&c->stream)) {
        close(fd);
        c->stream.fd = -1;
        derpconn_disconnect(c, derpconn_error_system(errno));
        return;
    }
    c->error = derpconn_error_none();
    derpconn_enter(c, DERPCONN_HANDSHAKE);
    loop_timer_set(&c->timer, HANDSHAKE_TIMEOUT_MS);
    const struct derp_node *node = &c->node;
    uint16_t port = derp_node_port(node);
    static const struct outproxy_io io = {derpconn_socket_write, origin_data};
    if (UTS_HAS_USEPROXY && c->proxy &&
        outproxy_open(&c->proxy_stream, c->proxy, node->hostname, port, &io, c)) {
        derpconn_disconnect(c, derpconn_failed(c, DERP_IO));
        return;
    }
    if (outproxy_ready(c->proxy_stream))
        begin_origin(c);
}
static void dial_done(void *ctx, int fd, int error)
{
    struct derpconn *c = ctx;
    if (error) {
        c->dial_failed = UTS_HAS_DEBUG && c->cb.probe;
        derpconn_disconnect(c, derpconn_error_system(error));
    } else
        stream_open(c, fd);
}
/* Go's diagnostic derphttp.Connect returns after sending ClientInfo, before reading
 * ServerInfo. */
static bool probe_finish(struct derpconn *c)
{
    if (!(UTS_HAS_DEBUG && c->cb.probe) || c->state != DERPCONN_FRAMES ||
        c->derp.state == DERP_AWAIT_KEY)
        return false;
    if (c->tx_end) {
        if (loop_mod(&c->stream, EPOLLOUT))
            derpconn_disconnect(c, derpconn_error_system(errno));
        return true;
    }
    derpconn_close(c);
    if (c->cb.state)
        c->cb.state(c->ctx, 1, derpconn_error_none());
    return true;
}
/* Reports client_info_sent once per derpconn_start, when ClientInfo has flushed: clearing
 * the callback disarms it. Returns whether the callback closed c. */
static bool client_info_flushed(struct derpconn *c)
{
    void (*notify)(void *) = c->cb.client_info_sent;
    if (!notify || c->state < DERPCONN_FRAMES || c->derp.state == DERP_AWAIT_KEY || c->tx_end)
        return false;
    c->cb.client_info_sent = NULL;
    notify(c->ctx);
    return c->state < DERPCONN_FRAMES;
}

static void stream_ready(struct loop_fd *f, uint32_t events)
{
    struct derpconn *c = container_of(f, struct derpconn, stream);
    if ((events & (EPOLLOUT | EPOLLERR | EPOLLHUP)) && c->tx_end && derpconn_flush(c)) {
        derpconn_disconnect(c, c->error);
        return;
    }
    if (probe_finish(c) || client_info_flushed(c))
        return;
    if (c->produce) {
        if (derpconn_produce_more(c)) {
            derpconn_disconnect(c, derpconn_failed(c, DERP_IO));
            return;
        }
        if (c->produce)
            return; /* Finish the frame before accepting automatic replies. */
    }
    if (!c->tx_end)
        c->packet_pending = 0;
    if (derpconn_note_pending(c))
        return;
    uint8_t in[2048];
    for (;;) {
        ssize_t n = read(f->fd, in, sizeof in);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return;
        if (n <= 0) {
            struct derpconn_error ended =
                n ? derpconn_error_system(errno) : derpconn_upgrade_eof_error(c);
            if (c->state == DERPCONN_UPGRADE && c->http.rejected) {
                size_t used;
                (void)derpconn_upgrade_feed(c, NULL, 0, &used);
                ended = c->error;
            }
            derpconn_disconnect(c, ended);
            return;
        }
        /* A close from a callback only marks c CLOSING; the teardown waits for the feed. */
        c->feeding = 1;
        int ready = outproxy_ready(c->proxy_stream);
        int rc = UTS_HAS_USEPROXY && c->proxy_stream ? outproxy_feed(c->proxy_stream, in, (size_t)n)
                                                     : origin_data(c, in, (size_t)n);
        c->feeding = 0;
        if (c->state == DERPCONN_CLOSING) {
            derpconn_close(c);
            return;
        }
        if (probe_finish(c) || client_info_flushed(c))
            return;
        if (rc || (!c->node.plain_http && c->tls.state == TLS_CLOSED)) {
            /* The failure recorded, else rc's, else the TLS close as a reset. */
            struct derpconn_error ended =
                rc ? derpconn_error_protocol(rc) : derpconn_upgrade_eof_error(c);
            derpconn_disconnect(c, derpconn_error_is_set(c->error) ? c->error : ended);
            return;
        }
        if (!ready && outproxy_ready(c->proxy_stream)) {
            begin_origin(c);
            if (c->state == DERPCONN_CLOSED)
                return;
        }
        if (c->state == DERPCONN_HANDSHAKE && tls_ready(&c->tls)) {
            if (derpconn_upgrade(c)) {
                derpconn_disconnect(c, derpconn_failed(c, DERP_IO));
                return;
            }
            if (probe_finish(c) || client_info_flushed(c))
                return;
        }
        loop_timer_set(&c->timer,
                       c->state == DERPCONN_CONNECTED ? IDLE_TIMEOUT_MS : HANDSHAKE_TIMEOUT_MS);
    }
}
static int valid_text(const char *s)
{
    if (!s)
        return 1;
    for (; *s; s++)
        if ((unsigned char)*s <= 32 || (unsigned char)*s >= 127)
            return 0;
    return 1;
}
int derpconn_start(struct derpconn *c, const struct derp_node *node,
                   const struct node_private *node_priv, const struct derpconn_cb *cb, void *ctx)
{
    /* THP=always would fault 2 MiB for an MTU-sized packet in the reserved
     * frame buffer. Advise before even reading state on its first BSS page. */
    uintptr_t page = (uintptr_t)sysconf(_SC_PAGESIZE);
    uintptr_t start = (uintptr_t)c / page * page;
    uintptr_t end = ((uintptr_t)c + sizeof *c + page - 1) / page * page;
    (void)madvise((void *)start, end - start, MADV_NOHUGEPAGE);
    if (c->state != DERPCONN_CLOSED) {
        errno = EBUSY;
        return -1;
    }
    if (node->stun_only || !node->hostname || !*node->hostname ||
        strlen(node->hostname) > DNSMSG_NAME_MAX || !valid_text(node->hostname) ||
        !valid_text(node->ideal_node)) {
        errno = EINVAL;
        return -1;
    }
    memset(c, 0, offsetof(struct derpconn, tls_buffer));
    c->stream.fd = -1;
    c->timer.cb = timeout;
    c->node = *node;
    /* derphttp useHTTPS: TS_DEBUG_USE_DERP_HTTP dials plain HTTP. */
    c->node.plain_http = node->plain_http || flag_env_bool("TS_DEBUG_USE_DERP_HTTP");
    c->cb = *cb;
    c->ctx = ctx;
    struct tls_options unused;
    if (!c->node.plain_http && derpconn_tls_options(&unused, node, c->cert_hash)) {
        errno = EINVAL;
        return -1;
    }
    if (outproxy_select(node->hostname, DERPCONN_PORT, OUTPROXY_DERP, &c->proxy)) {
        errno = EPROTONOSUPPORT;
        return -1;
    }
    static const struct derp_cb streaming = {derpconn_stream_write, message, large},
                                plain = {derpconn_stream_write, message, NULL};
    derp_init(&c->derp, node_priv, cb->large ? &streaming : &plain, c, c->frame_buffer,
              sizeof c->frame_buffer);
    c->derp.greeting_only = UTS_HAS_DEBUG && cb->probe;
    derpconn_enter(c, DERPCONN_DIALING);
    derp_dial_start(&c->dial, &c->node, 0, c->proxy, dial_done, c);
    return 0;
}

int derpconn_local_address(const struct derpconn *c, struct netaddr *local)
{
    union sockaddr_inet addr = {0};
    socklen_t len = sizeof addr;
    if (getsockname(c->stream.fd, &addr.sa, &len))
        return -1;
    *local = netaddr_from_sockaddr(&addr);
    return 0;
}
const struct node_public *derpconn_server_key(const struct derpconn *c)
{
    return derp_server_key(&c->derp);
}
