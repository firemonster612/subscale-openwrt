/* The control connection: resolve, TCP dial, optional TLS with the 500 ms HTTPS
 * fallback, the /key fetch over HTTP/1.1 or HTTP/2, and the ts2021 Noise upgrade.
 * Protocol behavior ported from Tailscale control/controlhttp and control/controlclient.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _POSIX_C_SOURCE 200809L
#include "base/feature.h"
#include "base/flag_env.h"
#include "base/fmt.h"
#include "base/key.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/pages.h"
#include "base/resolve.h"
#include "base/sock.h"
#include "base/stream.h"
#include "control/control.h"
#include "control/control_dial.h"
#include "control/control_internal.h"
#include "control/control_testing.h"
#include "outproxy/outproxy.h"
#include "proto/ctrlconn.h"
#include "proto/tls.h"
#include "proto/ts2021.h"
#include "tailcfg/tailcfg.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    CONNECT_TIMEOUT_MS = 10000,
    CONNECT_NEXT_ADDRESS_MS = 2000,
    TLS_HANDSHAKE_TIMEOUT_MS = 5000,
    /* tls_write splits at 1 KiB; each encrypted record adds 22 bytes. */
    TLS_OVERHEAD = 22 * (TS2021_MAX_MESSAGE / 1024 + 1)
};
/* How the current dial reaches the server, set by dial as it starts and cleared by close. The
 * port-80 kinds come last, so dial_port tests them with one comparison. */
enum control_dial {
    DIAL_NONE,     /* no connection */
    DIAL_PLAIN,    /* TCP to the URL's port: an http URL */
    DIAL_TLS,      /* TLS to the URL's port: an https URL's /key fetch, or its upgrade's */
    DIAL_PLAIN_80, /* an https URL's Noise upgrade over plain HTTP on port 80 */
    DIAL_PLAIN_80_LATE /* DIAL_PLAIN_80 past CONTROL_HTTPS_FALLBACK_MS: the next step redials over TLS */
};
/* The connection: socket, TLS, the /key fetch and the Noise upgrade, and the lifecycle phase.
 * Where an attempt is in its sequence is phase alone, and how it dials is dial.
 * key_ready: the first /key fetch (control_key.c) got the server's Noise key, kept for the
 * client's life, so later attempts go straight to the upgrade. */
static struct {
    struct loop_fd io;
    struct stream_queue tx; /* in control_conn_buf.tx */
    struct loop_timer fallback;
    struct tls_conn tls;
    struct resolve_result addresses;
    const struct outproxy *proxy;
    struct outproxy_stream *proxy_stream;
    struct ctrlconn noise;
    struct control_url url;
    const struct machine_private *machine_key;
    uint64_t last_noise_dial;
    unsigned address_index;
    enum control_dial dial;
    int key_ready;
} control_link;
/* The connection's buffers, outside control_link so control_conn_init's reset leaves their
 * pages untouched until used. */
static struct {
    _Alignas(PAGES_MIN_SIZE) uint8_t tls[TLS_BUFFER_SIZE]; /* aligned to discard whole pages */
    uint8_t rx[CONTROL_RX_CAP], noise_tx[TS2021_MAX_MESSAGE], tx[CONTROL_TX_CAP];
} control_conn_buf;

const char *control_conn_authority(void)
{
    return control_link.url.authority;
}
const char *control_conn_host(void)
{
    return control_link.url.host;
}
static int flush(void)
{
    if (stream_queue_flush(&control_link.tx, control_link.io.fd))
        return -1;
    uint32_t events = EPOLLIN | (control_link.tx.len ? EPOLLOUT : 0);
    return loop_mod(&control_link.io, events) ? -1 : 0;
}
static int socket_write(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    return stream_queue_push(&control_link.tx, p, n) || flush() ? -1 : 0;
}
static int transport_write(void *ctx, const uint8_t *p, size_t n)
{
    return UTS_HAS_USEPROXY && control_link.proxy_stream
        ? outproxy_write(control_link.proxy_stream, p, n)
        : socket_write(ctx, p, n);
}
static uint16_t dial_port(void)
{
    return control_link.dial >= DIAL_PLAIN_80 ? 80 : control_link.url.port;
}
static int over_tls(void)
{
    return control_link.dial == DIAL_TLS;
}
/* HTTP, then Noise, ride the same optional outer TLS connection. */
int control_conn_write(void *ctx, const uint8_t *p, size_t n)
{
    return over_tls() ? tls_write(&control_link.tls, p, n) : transport_write(ctx, p, n);
}
int control_head_write(void *ctx, const uint8_t *p, size_t n)
{
    if (!UTS_HAS_USEPROXY)
        return control_conn_write(ctx, p, n);
    const struct outproxy *proxy = over_tls() ? NULL : control_link.proxy;
    char authority[sizeof control_link.url.authority];
    const char *target = control_link.url.authority;
    if (proxy && control_link.dial >= DIAL_PLAIN_80) {
        control_dial_authority(authority, sizeof authority, control_link.url.host, dial_port());
        target = authority;
    }
    return outproxy_forward(proxy, target, p, n, control_conn_write, ctx);
}
/* h2 writes whole frames. Keep each frame within one authenticated Noise record. */
int control_noise_write(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    if (n > TS2021_MAX_PLAINTEXT)
        return -1;
    return ts2021_write(&control_link.noise.transport, p, n, control_conn_buf.noise_tx,
                        control_conn_write, NULL);
}
static int has_next_address(void)
{
    return control_link.address_index + 1 < control_link.addresses.n4 + control_link.addresses.n6;
}
static void proxy_error(const char *error)
{
    const char *scheme = over_tls() ? "https" : "http";
    if (!error)
        error = "proxy connect failed";
    char *message = control_problem_message();
    if (!control_link.key_ready)
        fmt(message, CONTROL_PROBLEM_MAX, "fetch control key: Get \"%s://%s/key?v=%u\": %s", scheme,
            control_link.url.authority, (unsigned)TS_CAP_VERSION_NUM, error);
    else
        fmt(message, CONTROL_PROBLEM_MAX, "Post \"%s://%s/ts2021\": %s", scheme,
            control_link.url.authority, error);
    control_problem(message);
}
static void connect_error(int error)
{
    if (!UTS_HAS_USEPROXY || !control_link.proxy) {
        control_problem("control TCP connect failed");
        return;
    }
    struct netaddr addr = control_dial_address(&control_link.addresses, control_link.address_index,
                                               control_link.proxy->port);
    char detail[128];
    control_dial_connect_error(detail, sizeof detail, &addr, error, "proxyconnect tcp: ");
    proxy_error(detail);
}
/* Dial the current address as kind. */
static void dial(enum control_dial kind)
{
    control_link.dial = kind;
    uint16_t port = UTS_HAS_USEPROXY && control_link.proxy ? control_link.proxy->port : dial_port();
    struct netaddr addr =
        control_dial_address(&control_link.addresses, control_link.address_index, port);
    union sockaddr_inet a;
    socklen_t n = netaddr_sockaddr(&addr, &a);
    control_link.io.fd = sock_tcp_connect_bypass(&a.sa, n);
    control_phase_enter(CONTROL_PHASE_CONNECTING);
    control_link.io.events = EPOLLIN | EPOLLOUT;
    if (control_link.io.fd < 0 || loop_add(&control_link.io)) {
        connect_error(errno);
        return;
    }
    control_watchdog_set(has_next_address() ? CONNECT_NEXT_ADDRESS_MS : CONNECT_TIMEOUT_MS);
}
/* One socket and one set of protocol buffers: abandon a stalled HTTP attempt
 * at Go controlhttp's 500 ms fallback deadline rather than retain a second job. */
static void fallback(struct loop_timer *t)
{
    (void)t;
    control_link.dial = DIAL_PLAIN_80_LATE;
    control_schedule();
}
/* The upgrade's dial: plain TCP for an http URL; for an https URL, TLS when a Noise dial in the
 * last CONTROL_WATCHDOG_MS or TS_FORCE_NOISE_443 asks for it, and port 80 otherwise. */
static enum control_dial upgrade_dial(uint64_t now)
{
    if (!control_link.url.https)
        return DIAL_PLAIN;
    int recent =
        control_link.last_noise_dial && now - control_link.last_noise_dial < CONTROL_WATCHDOG_MS;
    return recent || flag_env_bool("TS_FORCE_NOISE_443") ? DIAL_TLS : DIAL_PLAIN_80;
}
static void resolved(void *ctx, int error, const struct resolve_result *r)
{
    (void)ctx;
    if (error || (!r->n4 && !r->n6)) {
        if (UTS_HAS_USEPROXY && control_link.proxy) {
            char detail[384];
            size_t off = fmt(detail, sizeof detail, "proxyconnect tcp: dial tcp: ");
            resolve_format_error(detail + off, sizeof detail - off, control_link.proxy->host, error,
                                 &r->error_server);
            proxy_error(detail);
        } else
            control_problem("control hostname lookup failed");
        return;
    }
    if (r != &control_link.addresses) {
        control_link.addresses = *r;
        control_link.address_index = 0;
    }
    dial(control_link.dial);
}
static int lookup(enum control_dial kind)
{
    control_link.dial = kind;
    control_phase_enter(CONTROL_PHASE_RESOLVING);
    if (kind == DIAL_PLAIN_80)
        loop_timer_set(&control_link.fallback, CONTROL_HTTPS_FALLBACK_MS);
    if (UTS_HAS_USEPROXY) {
        const struct outproxy *previous = control_link.proxy;
        const char *error =
            outproxy_select(control_link.url.host, dial_port(),
                            over_tls() ? OUTPROXY_HTTPS : OUTPROXY_HTTP, &control_link.proxy);
        if (previous != control_link.proxy)
            control_link.addresses.n4 = control_link.addresses.n6 = 0;
        if (error) {
            proxy_error(error);
            return 0;
        }
    }
    if (control_link.addresses.n4 || control_link.addresses.n6) {
        resolved(NULL, 0, &control_link.addresses);
        return 0;
    }
    const char *host =
        UTS_HAS_USEPROXY && control_link.proxy ? control_link.proxy->host : control_link.url.host;
    return resolve_start(host, resolved, &control_link);
}
static int begin_upgrade(void)
{
    uint64_t now = loop_now();
    enum control_dial kind = upgrade_dial(now);
    control_link.last_noise_dial = now;
    return lookup(kind);
}
static int start_request(void)
{
    if (!control_link.key_ready)
        return control_key_request(control_link.url.authority,
                                   over_tls() && tls_alpn_is(&control_link.tls, "h2"));
    control_phase_enter(CONTROL_PHASE_UPGRADE);
    char authority[sizeof control_link.url.authority];
    control_dial_authority(authority, sizeof authority, control_link.url.host, dial_port());
    return control_dial_upgrade(
        &control_link.noise, control_link.url.https ? authority : control_link.url.authority,
        control_link.machine_key, control_key_server(), control_head_write, NULL);
}
/* Never close or reinitialize layers while a feed callback is on the stack. */
static int stream_data(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    if (control_phase_current() == CONTROL_PHASE_KEY_DONE)
        return 0;
    if (control_phase_current() == CONTROL_PHASE_KEY)
        return control_key_feed(p, n);
    if (ctrlconn_feed(&control_link.noise, p, n, control_plaintext, NULL))
        return -1;
    if (control_link.noise.transport.ready) {
        loop_timer_stop(&control_link.fallback);
        if (control_start_h2(control_noise_write))
            return -1;
    }
    return 0;
}
/* Start the origin protocol on direct TCP or the established proxy stream. */
static void begin_origin(void)
{
    if (!over_tls()) {
        if (start_request())
            control_problem("control request failed");
        return;
    }
    struct tls_options opts = control_link.key_ready ? control_noise_tls(control_link.url.host)
                                                     : control_key_tls(control_link.url.host);
    opts.verify.track_health = 1;
    static const struct tls_callbacks cb = {transport_write, stream_data};
    control_phase_enter(CONTROL_PHASE_TLS_HANDSHAKE);
    control_watchdog_set(TLS_HANDSHAKE_TIMEOUT_MS);
    if (tls_init(&control_link.tls, &opts, &cb, NULL, control_conn_buf.tls,
                 sizeof control_conn_buf.tls))
        control_problem("control TLS handshake failed");
}
static int origin_data(void *ctx, const uint8_t *p, size_t n)
{
    if (!over_tls())
        return stream_data(ctx, p, n);
    return n ? tls_feed(&control_link.tls, p, n) : -1;
}
static void connected(int fd)
{
    int error = sock_connect_result(fd);
    if (error) {
        connect_error(error);
        return;
    }
    static const struct outproxy_io io = {socket_write, origin_data};
    if (UTS_HAS_USEPROXY && control_link.proxy &&
        outproxy_open(&control_link.proxy_stream, control_link.proxy,
                      over_tls() ? control_link.url.host : NULL, dial_port(), &io, NULL)) {
        proxy_error(outproxy_error(control_link.proxy_stream));
        return;
    }
    if (outproxy_ready(control_link.proxy_stream))
        begin_origin();
}
static int receive_transport(const uint8_t *p, size_t n)
{
    if (!UTS_HAS_USEPROXY || !control_link.proxy_stream)
        return origin_data(NULL, p, n);
    int ready = outproxy_ready(control_link.proxy_stream);
    int rc = outproxy_feed(control_link.proxy_stream, p, n);
    if (!ready && rc)
        proxy_error(outproxy_error(control_link.proxy_stream));
    else if (!ready && outproxy_ready(control_link.proxy_stream))
        begin_origin();
    return rc;
}
static void receive(int fd)
{
    ssize_t n = recv(fd, control_conn_buf.rx, sizeof control_conn_buf.rx, 0);
    if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
        return;
    if (n < 0) {
        control_problem("control TCP read failed");
        return;
    }
    int rc = receive_transport(control_conn_buf.rx, (size_t)n);
    enum control_phase phase = control_phase_current();
    int origin_closed =
        phase != CONTROL_PHASE_CONNECTING && over_tls() && tls_closed(&control_link.tls);
    if (rc || (phase != CONTROL_PHASE_KEY_DONE && (!n || origin_closed))) {
        control_problem("control transport closed");
        return;
    }
    if (phase == CONTROL_PHASE_TLS_HANDSHAKE && tls_ready(&control_link.tls) && start_request())
        control_problem("control request failed");
    if (control_h2_started())
        control_schedule();
}
static void socket_ready(struct loop_fd *f, uint32_t events)
{
    if (control_failure())
        return;
    if (control_phase_current() == CONTROL_PHASE_CONNECTING &&
        (!UTS_HAS_USEPROXY || !control_link.proxy_stream))
        connected(f->fd);
    if (control_failure())
        return;
    if ((events & EPOLLOUT) && flush()) {
        control_problem("control TCP write failed");
        return;
    }
    if (control_request_sending() || (events & EPOLLOUT))
        control_schedule();
    if (events & (EPOLLIN | EPOLLHUP | EPOLLERR))
        receive(f->fd);
}
static void close_socket(void)
{
    outproxy_close(&control_link.proxy_stream);
    control_link.tx.len = 0;
    if (control_link.io.fd >= 0) {
        loop_del(&control_link.io);
        close(control_link.io.fd);
        control_link.io.fd = -1;
    }
}
void control_close_connection(void)
{
    control_map_disconnected();
    control_fetch_end_all(CONTROL_FETCH_END_DISCONNECTED);
    resolve_cancel(&control_link);
    control_watchdog_stop();
    control_requests_disconnected();
    loop_timer_stop(&control_link.fallback);
    tls_discard_buffer(&control_link.tls);
    tls_destroy(&control_link.tls);
    control_link.dial = DIAL_NONE;
    close_socket();
    ts2021_close(&control_link.noise.transport);
    control_mux_disconnected();
    control_session_disconnected();
    control_phase_enter(CONTROL_PHASE_IDLE);
}
int control_conn_has_room(void)
{
    return control_link.tx.len <=
        CONTROL_TX_CAP - TS2021_MAX_MESSAGE - (over_tls() ? TLS_OVERHEAD : 0);
}
int control_conn_init(const char *server_url, const struct machine_private *machine_key)
{
    memset(&control_link, 0, sizeof control_link);
    control_link.machine_key = machine_key;
    control_link.io.fd = -1;
    control_link.io.cb = socket_ready;
    control_link.tx = (struct stream_queue){control_conn_buf.tx, sizeof control_conn_buf.tx, 0};
    control_link.fallback.cb = fallback;
    return control_url_parse(&control_link.url, server_url);
}
int control_conn_connect(void)
{
    control_link.addresses.n4 = control_link.addresses.n6 = 0;
    return control_link.key_ready ? begin_upgrade()
                                  : lookup(control_link.url.https ? DIAL_TLS : DIAL_PLAIN);
}
/* The /key fetch succeeded: the upgrade dials afresh. */
static int key_fetch_done(void)
{
    return control_phase_current() == CONTROL_PHASE_KEY_DONE && !control_failure();
}
/* A dial failed and another address is left, unless the TLS fallback is already due. */
static int next_address_due(void)
{
    return control_failure() && control_phase_current() == CONTROL_PHASE_CONNECTING &&
        control_link.dial != DIAL_PLAIN_80_LATE && has_next_address();
}
/* The plain-HTTP upgrade on port 80 stalled past CONTROL_HTTPS_FALLBACK_MS, or failed while dialing or
 * upgrading: it is retried over TLS on the URL's port. */
static int tls_fallback_due(void)
{
    if (control_link.dial == DIAL_PLAIN_80_LATE)
        return 1;
    return control_link.dial == DIAL_PLAIN_80 && control_failure() &&
        (control_phase_current() == CONTROL_PHASE_RESOLVING ||
         control_phase_current() == CONTROL_PHASE_CONNECTING ||
         control_phase_current() == CONTROL_PHASE_UPGRADE);
}
int control_conn_advance(void)
{
    if (key_fetch_done()) {
        control_link.key_ready = 1;
        control_close_connection();
        if (begin_upgrade())
            control_problem("control hostname lookup failed");
        return 1;
    }
    if (next_address_due()) {
        close_socket();
        control_failure_clear();
        control_link.address_index++;
        dial(control_link.dial);
        return 1;
    }
    if (tls_fallback_due()) {
        control_failure_clear();
        control_close_connection();
        control_link.address_index = 0;
        if (lookup(DIAL_TLS))
            control_problem("control hostname lookup failed");
        return 1;
    }
    return 0;
}
struct loop_fd *control_test_adopt_socket(int fd)
{
    control_link.io.fd = fd;
    control_link.io.events = EPOLLIN;
    control_link.noise.transport = (struct ts2021){.ready = 1};
    control_test_reach_upgrade();
    return loop_add(&control_link.io) ? NULL : &control_link.io;
}
