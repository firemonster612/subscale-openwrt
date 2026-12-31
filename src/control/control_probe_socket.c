/* One nonblocking TCP path for a standalone control probe, optionally through TLS CONNECT.
 * Protocol behavior ported from Tailscale control/controlhttp and net/ace.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/resolve.h"
#include "base/sock.h"
#include "base/stream.h"
#include "control/control_dial.h"
#include "control/control_probe.h"
#include "control/control_probe_internal.h"
#include "outproxy/outproxy.h"
#include "proto/ctrlconn.h"
#include "proto/http1.h"
#include "proto/tls.h"
#include "proto/ts2021.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>

enum {
    ACE_PORT = 443,
    NEXT_IP_MS = 300
};

static void path_error(struct probe_path *p, const char *text)
{
    if (!p->error[0] && text != p->error)
        fmt_copy(p->error, sizeof p->error, text);
}
static void finish(struct probe_path *p, const char *error)
{
    if (error)
        path_error(p, error);
    control_probe_path_close(p);
    control_probe_path_finished(p);
}
void control_probe_path_close(struct probe_path *p)
{
    loop_timer_stop(&p->start);
    loop_timer_stop(&p->next_ip);
    resolve_cancel(p);
    loop_close(&p->io);
    outproxy_close(&p->proxy_stream);
    tls_destroy(&p->inner);
    tls_destroy(&p->outer);
    ts2021_close(&p->noise.transport);
    p->phase = PROBE_DONE;
}
static int flush(struct probe_path *p)
{
    if (stream_queue_flush(&p->tx, p->io.fd))
        return -1;
    return loop_mod(&p->io, EPOLLIN | (p->tx.len ? EPOLLOUT : 0));
}
static int socket_write(void *ctx, const uint8_t *bytes, size_t n)
{
    struct probe_path *p = ctx;
    return stream_queue_push(&p->tx, bytes, n) || flush(p) ? -1 : 0;
}
static int tunnel_write(void *ctx, const uint8_t *bytes, size_t n)
{
    struct probe_path *p = ctx;
    if (p->ace[0])
        return tls_write(&p->outer, bytes, n);
    return UTS_HAS_USEPROXY && p->proxy_stream ? outproxy_write(p->proxy_stream, bytes, n)
                                               : socket_write(p, bytes, n);
}
int control_probe_path_write(void *ctx, const uint8_t *bytes, size_t n)
{
    struct probe_path *p = ctx;
    return p->route == PROBE_HTTP ? tunnel_write(p, bytes, n) : tls_write(&p->inner, bytes, n);
}
static int upgrade_write(void *ctx, const uint8_t *bytes, size_t n)
{
    struct probe_path *p = ctx;
    return outproxy_forward(p->route == PROBE_HTTP ? p->proxy : NULL, p->authority, bytes, n,
                            control_probe_path_write, p);
}
static int begin_request(struct probe_path *p)
{
    p->phase = PROBE_REQUEST;
    if (p->route == PROBE_KEY)
        return control_probe_begin_key(p, tls_alpn_is(&p->inner, "h2"));
    int tls =
        p->route == PROBE_HTTPS || p->ace[0] || (UTS_HAS_USEPROXY && p->proxy && p->proxy->https);
    control_probe_log("GotConn: %s", tls ? "*tls.Conn" : "tsdial.sysConn");
    return control_dial_upgrade(&p->noise, p->authority, &p->probe->machine, &p->probe->server,
                                upgrade_write, p);
}
static int receive_request(void *ctx, const uint8_t *bytes, size_t n)
{
    struct probe_path *p = ctx;
    if (p->phase == PROBE_TLS && p->route == PROBE_KEY && tls_alpn_is(&p->inner, "h2") &&
        begin_request(p))
        return -1;
    if (p->phase != PROBE_REQUEST)
        return -1;
    if (p->route == PROBE_KEY)
        return control_probe_response_feed(p, bytes, n);
    if (!n)
        return -1;
    int rc = ctrlconn_feed(&p->noise, bytes, n, control_probe_whoami_feed, p);
    if (rc && p->noise.http.status && p->noise.http.status != 101)
        fmt(p->error, sizeof p->error, "unexpected HTTP response: %u %s", p->noise.http.status,
            http1_reason(p->noise.http.status));
    if (rc || !p->noise.transport.ready)
        return rc;
    return control_probe_path_won(p);
}
static int begin_origin(struct probe_path *p)
{
    if (p->route == PROBE_HTTP)
        return begin_request(p);
    p->phase = PROBE_TLS;
    const struct tls_options options = p->route == PROBE_KEY
        ? control_key_tls(p->probe->url.host)
        : control_noise_tls(p->probe->url.host);
    static const struct tls_callbacks callbacks = {tunnel_write, receive_request};
    return tls_init(&p->inner, &options, &callbacks, p, p->inner_scratch, sizeof p->inner_scratch);
}
static void connect_status(void *ctx, const char *status)
{
    struct probe_path *p = ctx;
    if (p->connect.status != 200)
        fmt(p->error, sizeof p->error, "ACE CONNECT response: %s", status);
}
static int receive_tunnel(void *ctx, const uint8_t *bytes, size_t n)
{
    struct probe_path *p = ctx;
    if (p->phase == PROBE_CONNECT) {
        size_t used;
        int rc = http1_feed(&p->connect, bytes, n, &used);
        if (rc == HTTP1_MORE)
            return 0;
        if (rc != HTTP1_DONE || p->connect.status != 200 || n != used)
            return -1;
        return begin_origin(p);
    }
    if (p->phase != PROBE_TLS && p->phase != PROBE_REQUEST)
        return -1;
    if (p->route == PROBE_HTTP)
        return receive_request(p, bytes, n);
    if (!n)
        return tls_feed_eof(&p->inner);
    return tls_feed(&p->inner, bytes, n);
}
static int begin_tunnel(struct probe_path *p)
{
    p->phase = PROBE_CONNECT;
    http1_init(&p->connect, NULL, NULL, p);
    p->connect.no_body = 1;
    p->connect.status_line = connect_status;
    const struct http1_request head = {
        .method = "CONNECT", .target = p->authority, .host = p->ace, .length = HTTP1_NO_LENGTH};
    return http1_write_head(&head, tunnel_write, p);
}
static int start_transport(struct probe_path *p)
{
    if (UTS_HAS_USEPROXY && p->proxy) {
        static const struct outproxy_io io = {socket_write, receive_tunnel};
        const char *target = p->route == PROBE_HTTP ? NULL : p->probe->url.host;
        p->phase = PROBE_PROXY;
        if (outproxy_open(&p->proxy_stream, p->proxy, target, p->port, &io, p))
            return -1;
        return outproxy_ready(p->proxy_stream) ? begin_origin(p) : 0;
    }
    if (!p->ace[0])
        return begin_origin(p);
    p->phase = PROBE_ACE_TLS;
    const struct tls_options options = tls_https_options(p->ace, NULL, 0);
    static const struct tls_callbacks callbacks = {socket_write, receive_tunnel};
    return tls_init(&p->outer, &options, &callbacks, p, p->outer_scratch, sizeof p->outer_scratch);
}
static void address_text(int fd, char local[NETADDR_PORT_TEXT_MAX],
                         char peer[NETADDR_PORT_TEXT_MAX])
{
    union sockaddr_inet addr;
    socklen_t len = sizeof addr;
    const struct netaddr l =
        getsockname(fd, &addr.sa, &len) ? (struct netaddr){0} : netaddr_from_sockaddr(&addr);
    len = sizeof addr;
    const struct netaddr r =
        getpeername(fd, &addr.sa, &len) ? (struct netaddr){0} : netaddr_from_sockaddr(&addr);
    netaddr_format_port(&l, local, NETADDR_PORT_TEXT_MAX);
    netaddr_format_port(&r, peer, NETADDR_PORT_TEXT_MAX);
}
void control_probe_path_log_addresses(const struct probe_path *p, const char *dial)
{
    char local[NETADDR_PORT_TEXT_MAX], peer[NETADDR_PORT_TEXT_MAX];
    address_text(p->io.fd, local, peer);
    if (dial)
        control_probe_log("Dial(\"tcp\", %s) = %s / %s", dial, local, peer);
    else
        control_probe_log("final underlying conn: %s / %s", local, peer);
}

static void tcp_next(struct probe_path *p);
static void tcp_failed(struct probe_path *p, int error)
{
    char address[CONTROL_AUTHORITY_CAP * 2 + 3], text[384];
    flag_quote(address, sizeof address, p->dial_to);
    struct netaddr endpoint = control_dial_address(&p->ips, p->address_index, p->dial_port);
    control_dial_connect_error(text, sizeof text, &endpoint, error, "");
    if (p->route != PROBE_KEY)
        control_probe_log("Dial(\"tcp\", %s) = %s", address, text);
    loop_close(&p->io);
    loop_timer_stop(&p->next_ip);
    if (++p->address_index < p->ips.n4 + p->ips.n6) {
        tcp_next(p);
        return;
    }
    if (UTS_HAS_USEPROXY && p->proxy)
        control_dial_connect_error(p->error, sizeof p->error, &endpoint, error,
                                   "proxyconnect tcp: ");
    finish(p, text);
}
static void tcp_timeout(struct loop_timer *t)
{
    tcp_failed(container_of(t, struct probe_path, next_ip), ETIMEDOUT);
}
static const char *transport_error(struct probe_path *p);
static void connected(struct probe_path *p)
{
    int error = sock_connect_result(p->io.fd);
    if (error) {
        tcp_failed(p, error);
        return;
    }
    loop_timer_stop(&p->next_ip);
    if (p->route != PROBE_KEY) {
        char quoted[CONTROL_AUTHORITY_CAP * 2 + 3];
        flag_quote(quoted, sizeof quoted, p->dial_to);
        control_probe_path_log_addresses(p, quoted);
    }
    if (start_transport(p) || flush(p))
        finish(p,
               p->phase == PROBE_PROXY ? transport_error(p) : "starting control transport failed");
}
static int receive_socket(struct probe_path *p)
{
    uint8_t input[2048];
    ssize_t n = recv(p->io.fd, input, sizeof input, 0);
    if (n < 0 && (errno == EAGAIN || errno == EINTR))
        return 0;
    if (n < 0)
        return -1;
    if (UTS_HAS_USEPROXY && p->proxy_stream) {
        int rc = outproxy_feed(p->proxy_stream, input, (size_t)n);
        if (!rc && p->phase == PROBE_PROXY && outproxy_ready(p->proxy_stream))
            return begin_origin(p);
        return rc || (!n && !control_probe_response_done()) ? -1 : 0;
    }
    struct tls_conn *tls = p->route == PROBE_HTTP ? NULL : &p->inner;
    if (p->ace[0])
        tls = &p->outer;
    if (n)
        return tls ? tls_feed(tls, input, (size_t)n) : receive_request(p, input, (size_t)n);
    int rc = tls ? tls_feed_eof(tls) : receive_request(p, NULL, 0);
    return rc || !control_probe_response_done() ? -1 : 0;
}
static const char *transport_error(struct probe_path *p)
{
    if (p->error[0])
        return p->error;
    if (p->phase == PROBE_PROXY) {
        const char *error = outproxy_error(p->proxy_stream);
        fmt_copy(p->error, sizeof p->error, error ? error : "proxy connect failed");
        return p->error;
    }
    struct tls_conn *tls = p->phase == PROBE_ACE_TLS ? &p->outer : &p->inner;
    char verify[384];
    if (!tls_verify_error(tls, verify, sizeof verify)) {
        fmt(p->error, sizeof p->error, "tls: failed to verify certificate: %s", verify);
        return p->error;
    }
    if (p->phase == PROBE_CONNECT)
        return "reading CONNECT response: unexpected EOF";
    return "unexpected EOF";
}
static void socket_ready(struct loop_fd *fd, uint32_t events)
{
    struct probe_path *p = container_of(fd, struct probe_path, io);
    if (p->phase == PROBE_TCP) {
        connected(p);
        return;
    }
    if (((events & EPOLLOUT) && flush(p)) ||
        ((events & (EPOLLIN | EPOLLHUP | EPOLLERR)) && receive_socket(p))) {
        finish(p, transport_error(p));
        return;
    }
    if (control_probe_response_done() && p->phase == PROBE_REQUEST &&
        (p->route == PROBE_KEY || p->noise.transport.ready)) {
        finish(p, NULL);
        return;
    }
    if (tls_closed(&p->outer) || tls_closed(&p->inner)) {
        finish(p, transport_error(p));
        return;
    }
    if ((p->phase == PROBE_ACE_TLS && tls_ready(&p->outer) && begin_tunnel(p)) ||
        (p->phase == PROBE_TLS && tls_ready(&p->inner) && begin_request(p)))
        finish(p, transport_error(p));
}
static void tcp_next(struct probe_path *p)
{
    struct netaddr target = control_dial_address(&p->ips, p->address_index, p->dial_port);
    if (!p->ace[0] || (p->candidate && p->candidate->ip.family && !p->probe->connect_ip[0]))
        netaddr_format_port(&target, p->dial_to, sizeof p->dial_to);
    if (p->route != PROBE_KEY) {
        char quoted[CONTROL_AUTHORITY_CAP * 2 + 3];
        flag_quote(quoted, sizeof quoted, p->dial_to);
        control_probe_log("Dial(\"tcp\", %s) ...", quoted);
    }
    p->phase = PROBE_TCP;
    union sockaddr_inet address;
    socklen_t length = netaddr_sockaddr(&target, &address);
    p->io = (struct loop_fd){.fd = sock_tcp_connect(&address.sa, length),
                             .events = EPOLLIN | EPOLLOUT,
                             .cb = socket_ready};
    if (p->io.fd < 0 || loop_add(&p->io)) {
        tcp_failed(p, errno);
        return;
    }
    if (p->address_index + 1 < p->ips.n4 + p->ips.n6)
        loop_timer_set(&p->next_ip, NEXT_IP_MS);
}
static void resolved(void *ctx, int error, const struct resolve_result *r)
{
    struct probe_path *p = ctx;
    if (error || (!r->n4 && !r->n6)) {
        char text[384];
        size_t off = UTS_HAS_USEPROXY && p->proxy
            ? fmt(text, sizeof text, "proxyconnect tcp: dial tcp: ")
            : 0;
        resolve_format_error(text + off, sizeof text - off, p->dial_to, error ? error : ENOENT,
                             &r->error_server);
        finish(p, text);
        return;
    }
    p->ips = *r;
    tcp_next(p);
}
static void start_path(struct loop_timer *t)
{
    struct probe_path *p = container_of(t, struct probe_path, start);
    control_probe_path_begin(p);
}
void control_probe_path_schedule(struct probe_path *p, uint64_t delay)
{
    p->phase = PROBE_WAIT;
    p->io.fd = -1;
    p->start.cb = start_path;
    p->next_ip.cb = tcp_timeout;
    loop_timer_set(&p->start, delay);
}
void control_probe_path_begin(struct probe_path *p)
{
    if (p->phase != PROBE_WAIT)
        return;
    loop_timer_stop(&p->start);
    p->phase = PROBE_RESOLVE;
    p->tx = (struct stream_queue){p->tx_buffer, sizeof p->tx_buffer, 0};
    p->ace = p->route == PROBE_KEY ? p->probe->ace : "";
    if (p->candidate)
        p->ace = p->candidate->ace;
    p->port = p->route == PROBE_HTTP ? 80 : p->probe->url.port;
    if (UTS_HAS_USEPROXY && !p->ace[0]) {
        enum outproxy_scheme scheme = p->route == PROBE_HTTP ? OUTPROXY_HTTP : OUTPROXY_HTTPS;
        const char *error = outproxy_select(p->probe->url.host, p->port, scheme, &p->proxy);
        if (error) {
            finish(p, error);
            return;
        }
    }
    p->dial_port = p->ace[0] ? ACE_PORT : UTS_HAS_USEPROXY && p->proxy ? p->proxy->port : p->port;
    if (p->route != PROBE_KEY && p->probe->force_port && p->dial_port != p->probe->force_port) {
        fmt(p->error, sizeof p->error, "dial to port %u disabled by --force-port=%u",
            (unsigned)p->dial_port, (unsigned)p->probe->force_port);
        finish(p, NULL);
        return;
    }
    control_dial_authority(p->authority, sizeof p->authority, p->probe->url.host, p->port);
    const char *host = p->ace[0]       ? p->ace
        : UTS_HAS_USEPROXY && p->proxy ? p->proxy->host
                                       : p->probe->url.host;
    if (p->route != PROBE_KEY && p->probe->connect_ip[0])
        host = p->probe->connect_ip;
    else if ((!UTS_HAS_USEPROXY || !p->proxy) && p->candidate && p->candidate->ip.family) {
        struct resolve_result ips = {0};
        resolve_result_add(&ips, &p->candidate->ip);
        resolved(p, 0, &ips);
        return;
    }
    control_dial_authority(p->dial_to, sizeof p->dial_to, host, p->dial_port);
    if (resolve_start(host, resolved, p))
        finish(p, "control hostname lookup failed");
}
