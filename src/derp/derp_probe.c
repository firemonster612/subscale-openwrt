/* Drive independent transport probes with bounded TLS and UDP buffers. */
#include "derp/derp_probe.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "base/resolve.h"
#include "base/sock.h"
#include "conn/conn.h"
#include "crypto/x509.h"
#include "derp/derpconn.h"
#include "proto/http1.h"
#include "proto/stun.h"
#include "proto/tls.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>

enum {
    PROBE_JOBS = 2
};
enum probe_phase {
    PROBE_START,
    PROBE_LOOKUP,
    PROBE_CONNECT,
    PROBE_READ,
    PROBE_DONE
};
struct derp_probe {
    const struct derp_node *node;
    derp_probe_cb *done;
    void *ctx;
    struct conn stream;
    struct loop_fd udp;
    struct loop_timer timer;
    struct tls_conn tls;
    struct http1 http;
    struct derp_probe_result result;
    const char *host;
    enum derp_probe_kind kind;
    enum probe_phase phase;
    uint16_t stun_port;
    uint8_t txid[STUN_TXID_SIZE], hash[32];
    size_t used, sent;
    char detail[512];
    uint8_t buffer[TLS_BUFFER_SIZE], tx[2048];
};
static struct derp_probe derp_probes[PROBE_JOBS];
static void tick(struct loop_timer *timer);

static void close_probe(struct derp_probe *p)
{
    resolve_cancel(p);
    conn_close(&p->stream);
    loop_close(&p->udp);
    tls_destroy(&p->tls);
    loop_timer_stop(&p->timer);
}

static void complete(struct derp_probe *p, int error, const char *detail)
{
    p->result.error = error;
    p->result.detail = detail;
    p->phase = PROBE_DONE;
    loop_timer_set(&p->timer, 0);
}

static unsigned tcp_family(const struct derp_probe *p)
{
    return p->kind == DERP_PROBE_TLS6 ? 6 : 4;
}

static void tcp_error(struct derp_probe *p, int error, const char *op)
{
    char target[NETADDR_PORT_TEXT_MAX], local[NETADDR_PORT_TEXT_MAX];
    netaddr_format_port(&p->result.target, target, sizeof target);
    if (!p->result.connected)
        fmt(p->detail, sizeof p->detail, "dial tcp%u %s: %s%s", tcp_family(p), target,
            error == ETIMEDOUT ? "" : "connect: ",
            error == ETIMEDOUT ? "i/o timeout" : go_errno_text(error));
    else {
        struct netaddr source = {0};
        (void)conn_sockname(&p->stream, &source);
        netaddr_format_port(&source, local, sizeof local);
        fmt(p->detail, sizeof p->detail, "%s tcp%u %s->%s: %s%s", op, tcp_family(p), local, target,
            error == ETIMEDOUT ? "" : "read: ",
            error == ETIMEDOUT ? "i/o timeout" : go_errno_text(error));
    }
    complete(p, error, p->detail);
}

static void lookup_error(struct derp_probe *p, int error, const struct netaddr *server)
{
    if (p->kind == DERP_PROBE_STUN4)
        p->result.stun_failure = DERP_STUN_DNS;
    size_t n = 0;
    if (p->kind == DERP_PROBE_TLS4 || p->kind == DERP_PROBE_TLS6)
        n = fmt(p->detail, sizeof p->detail, "dial tcp%u: ", tcp_family(p));
    struct netaddr literal;
    if (error == EADDRNOTAVAIL && !netaddr_parse(&literal, p->host))
        fmt(p->detail + n, sizeof p->detail - n, "address %s: no suitable address found", p->host);
    else
        resolve_format_error(p->detail + n, sizeof p->detail - n, p->host, error, server);
    complete(p, error, p->detail);
}

void derp_probe_cancel(void *ctx)
{
    for (unsigned i = 0; i < PROBE_JOBS; i++)
        if (derp_probes[i].done && derp_probes[i].ctx == ctx) {
            close_probe(&derp_probes[i]);
            derp_probes[i].done = NULL;
        }
}

static int flush(struct derp_probe *p)
{
    while (p->sent < p->used) {
        ssize_t n = conn_write(&p->stream, p->tx + p->sent, p->used - p->sent);
        if (n < 0)
            return errno == EAGAIN ? 0 : -1;
        p->sent += (size_t)n;
    }
    p->used = p->sent = 0;
    return 0;
}

static int write_tls(void *ctx, const uint8_t *s, size_t n)
{
    struct derp_probe *p = ctx;
    if (n > sizeof p->tx - p->used)
        return -1;
    memcpy(p->tx + p->used, s, n);
    p->used += n;
    return flush(p);
}

static int data_tls(void *ctx, const uint8_t *s, size_t n)
{
    (void)ctx;
    (void)s;
    (void)n;
    return 0;
}

static void udp_ready(struct loop_fd *io, uint32_t events)
{
    (void)events;
    struct derp_probe *p = container_of(io, struct derp_probe, udp);
    for (unsigned batch = 0; batch < 32; batch++) {
        uint8_t packet[2048], txid[STUN_TXID_SIZE];
        union sockaddr_inet from = {0};
        socklen_t size = sizeof from;
        ssize_t n = recvfrom(io->fd, packet, sizeof packet, MSG_TRUNC, &from.sa, &size);
        if (n < 0)
            return;
        struct netaddr source = netaddr_from_sockaddr(&from);
        if (!source.family)
            continue;
        if ((size_t)n <= sizeof packet &&
            !stun_parse(&p->result.mapped, txid, packet, (size_t)n, p->txid)) {
            complete(p, 0, NULL);
            return;
        }
    }
}

static void begin_tls(struct derp_probe *p)
{
    struct tls_options options;
    struct derp_node node = *p->node;
    node.insecure_for_tests = 0;
    if (derpconn_tls_options(&options, &node, p->hash)) {
        complete(p, EPROTO, "cert hash does not match expected cert hash");
        return;
    }
    struct netaddr ip;
    if (!options.verify.hostname && !netaddr_parse(&ip, node.hostname)) {
        options.verify.mode = X509_VERIFY_CHAIN_OPTIONAL_NAME;
        options.verify.hostname = "";
    }
    static const struct tls_callbacks cb = {write_tls, data_tls};
    if (tls_init(&p->tls, &options, &cb, p, p->buffer, sizeof p->buffer))
        complete(p, EPROTO, "tls: handshake failure");
}

static void connected(struct conn *stream, unsigned events)
{
    struct derp_probe *p = container_of(stream, struct derp_probe, stream);
    if (p->phase == PROBE_DONE)
        return;
    if (events & CONN_HUP && stream->err) {
        tcp_error(p, stream->err, "read");
        return;
    }
    if (p->phase == PROBE_CONNECT) {
        p->result.connected = 1;
        p->phase = PROBE_READ;
        if (p->kind == DERP_PROBE_HTTP) {
            struct http1_captive captive;
            const struct http1_request r = http1_captive_request(&captive, p->node->hostname, NULL);
            http1_init(&p->http, NULL, NULL, p);
            if (http1_request(&r, NULL, write_tls, p))
                complete(p, EIO, NULL);
        } else
            begin_tls(p);
        return;
    }
    if (flush(p)) {
        tcp_error(p, errno, "write");
        return;
    }
    for (unsigned batch = 0; batch < 32; batch++) {
        uint8_t data[2048];
        ssize_t n = conn_read(stream, data, sizeof data);
        if (n < 0 && errno == EAGAIN)
            return;
        if (n <= 0) {
            if (n)
                tcp_error(p, errno, "read");
            else
                complete(p, ECONNRESET, "EOF");
            return;
        }
        if (p->kind == DERP_PROBE_HTTP) {
            size_t used;
            int rc = http1_feed(&p->http, data, (size_t)n, &used);
            if (rc != HTTP1_MORE) {
                complete(p, rc == HTTP1_DONE ? 0 : EPROTO, NULL);
                return;
            }
        } else {
            if (tls_feed(&p->tls, data, (size_t)n)) {
                const char *reason = "tls: handshake failure";
                enum tls_error error = tls_failure(&p->tls);
                if (!tls_verify_error(&p->tls, p->detail, sizeof p->detail))
                    reason = p->detail;
                else if (error == TLS_RECORD || error == TLS_VERSION)
                    reason = "tls: first record does not look like a TLS handshake";
                complete(p, EPROTO, reason);
                return;
            }
            if (p->tls.state == TLS_READY) {
                complete(p, 0, NULL);
                return;
            }
        }
    }
}

static void resolved(void *ctx, int error, const struct resolve_result *r)
{
    struct derp_probe *p = ctx;
    const struct netaddr *a = NULL;
    if (r && p->kind == DERP_PROBE_TLS6)
        a = r->n6 ? &r->v6[0] : NULL;
    else if (r && r->n4)
        a = &r->v4[0];
    else if (r && p->kind == DERP_PROBE_HTTP && r->n6)
        a = &r->v6[0];
    if (error || !a) {
        lookup_error(p, error ? error : EADDRNOTAVAIL, r ? &r->error_server : NULL);
        return;
    }
    struct netaddr addr = *a;
    if (p->kind == DERP_PROBE_STUN4) {
        p->phase = PROBE_READ;
        p->udp.fd = sock_udp_bind(AF_INET, 0);
        if (p->udp.fd < 0) {
            p->result.stun_failure = DERP_STUN_LISTEN;
            complete(p, errno, NULL);
            return;
        }
        (void)sock_set_mark(p->udp.fd, SOCK_BYPASS_MARK);
        p->udp.events = EPOLLIN;
        p->udp.cb = udp_ready;
        addr.port = p->stun_port;
        p->result.target = addr;
        union sockaddr_inet sa;
        socklen_t local_len = sizeof sa;
        if (!getsockname(p->udp.fd, &sa.sa, &local_len))
            p->result.local = netaddr_from_sockaddr(&sa);
        socklen_t len = netaddr_sockaddr(&addr, &sa);
        uint8_t packet[STUN_REQUEST_SIZE];
        random_bytes(p->txid, sizeof p->txid);
        int n = stun_request(packet, sizeof packet, p->txid);
        if (loop_add(&p->udp) || n < 0 ||
            sendto(p->udp.fd, packet, (size_t)n, 0, &sa.sa, len) != n) {
            p->result.stun_failure = DERP_STUN_SEND;
            complete(p, errno, NULL);
        }
        return;
    }
    if (p->kind == DERP_PROBE_HTTP)
        addr.port = 80;
    else
        addr.port = p->node->port ? p->node->port : DERPCONN_PORT;
    p->stream.ready = connected;
    p->phase = PROBE_CONNECT;
    p->result.target = addr;
    if (conn_dial(&p->stream, &addr))
        tcp_error(p, errno, "connect");
}

static void tick(struct loop_timer *timer)
{
    struct derp_probe *p = container_of(timer, struct derp_probe, timer);
    if (p->phase == PROBE_DONE) {
        derp_probe_cb *done = p->done;
        struct derp_probe_result result = p->result;
        void *ctx = p->ctx;
        close_probe(p);
        p->done = NULL;
        done(ctx, &result);
    } else if (p->phase == PROBE_START) {
        int family = p->kind == DERP_PROBE_TLS6 ? AF_INET6 : AF_INET;
        p->host = p->kind == DERP_PROBE_HTTP || derp_node_looks_up(p->node, family)
            ? p->node->hostname
            : derp_node_field(p->node, family);
        struct netaddr addr;
        if (p->kind == DERP_PROBE_STUN4 && !derp_node_looks_up(p->node, AF_INET) &&
            netaddr_parse(&addr, p->host)) {
            p->result.stun_failure = DERP_STUN_SKIP;
            complete(p, EINVAL, NULL);
            return;
        }
        p->phase = PROBE_LOOKUP;
        loop_timer_set(timer, 5000);
        if (resolve_start(p->host, resolved, p))
            lookup_error(p, errno, NULL);
    } else if (p->phase == PROBE_LOOKUP)
        lookup_error(p, ETIMEDOUT, NULL);
    else if (p->kind == DERP_PROBE_TLS4 || p->kind == DERP_PROBE_TLS6)
        tcp_error(p, ETIMEDOUT, "read");
    else
        complete(p, ETIMEDOUT, NULL);
}

int derp_probe(const struct derp_node *node, enum derp_probe_kind kind, uint16_t stun_port,
               derp_probe_cb *done, void *ctx)
{
    for (unsigned i = 0; i < PROBE_JOBS; i++) {
        struct derp_probe *p = &derp_probes[i];
        if (p->done)
            continue;
        memset(p, 0, offsetof(struct derp_probe, buffer));
        p->node = node;
        p->done = done;
        p->ctx = ctx;
        p->kind = kind;
        p->stun_port = stun_port;
        p->udp.fd = -1;
        p->phase = PROBE_START;
        p->timer.cb = tick;
        loop_timer_set(&p->timer, 0);
        return 0;
    }
    errno = EBUSY;
    return -1;
}
