/* Fetch IGD descriptions and run bounded SOAP exchanges on nonblocking TCP.
 * Protocol behavior ported from Tailscale net/portmapper.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/feature.h"
#include "base/flag_env.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include "base/random.h"
#include "base/sock.h"
#include "metrics/metrics.h"
#include "portmap/portmap.h"
#include "portmap/portmap_igd.h"
#include "portmap/portmap_internal.h"
#include "proto/http1.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    ROOT_TIMEOUT_MS = 1000,
    DELETE_TIMEOUT_MS = 1000
};

const char *const portmap_soap_names[] = {"", "GetStatusInfo", "GetExternalIPAddress",
                                          "AddPortMapping", "DeletePortMapping"};

static void request(struct portmap_state *p, unsigned action);
static void select_service(struct portmap_state *p);

static int body(void *ctx, const uint8_t *b, size_t n)
{
    struct portmap_state *p = ctx;
    if (n > PORTMAP_XML_MAX - p->upnp.body_len)
        return -1;
    memcpy(p->upnp.body + p->upnp.body_len, b, n);
    p->upnp.body_len += n;
    return 0;
}
static int header(void *ctx, const char *name, const char *value)
{
    struct portmap_state *p = ctx;
    if (!strcmp(name, "content-length") && p->upnp.http.remaining > PORTMAP_XML_MAX)
        return -1;
    if (p->upnp.http.headers > 8192)
        return -1;
    /* Do not accumulate or decompress attacker-controlled content. */
    return !strcmp(name, "content-encoding") && strcmp(value, "identity") != 0 ? -1 : 0;
}
static int queue(void *ctx, const uint8_t *b, size_t n)
{
    struct portmap_state *p = ctx;
    if (n > sizeof p->upnp.tx - p->upnp.tx_len)
        return -1;
    memcpy(p->upnp.tx + p->upnp.tx_len, b, n);
    p->upnp.tx_len += n;
    return 0;
}
static int ip_valid(const struct netaddr *a)
{
    static const uint8_t zero[16];
    return memcmp(a->ip, zero, netaddr_ip_len(a->family)) != 0 && !netaddr_is_loopback(a);
}
static unsigned ip_score(const struct netaddr *a)
{
    return netaddr_is_private(a) ? 2 : 3;
}
static void next_service(struct portmap_state *p)
{
    if (p->pick.current_score > p->pick.score) {
        p->pick.score = p->pick.current_score;
        p->pick.best = p->pick.service;
        p->pick.best_ip = p->pending;
    }
    if (++p->pick.service < p->upnp.device.n) {
        request(p, PORTMAP_STATUS);
        return;
    }
    p->pick.service = p->pick.best;
    p->pick.current_score = 0;
    if (p->pick.score == 2)
        metric_inc(PORTMAP_UPNP_PRIVATE);
    else if (p->pick.score == 1)
        metric_inc(PORTMAP_UPNP_UP);
    else if (!p->pick.score)
        metric_inc(PORTMAP_UPNP_NONE);
    if (p->pick.score >= 2) {
        p->pending = p->pick.best_ip;
        if (!ip_valid(&p->pending)) {
            portmap_upnp_fail(p);
            return;
        }
        request(p, PORTMAP_ADD);
    } else
        request(p, PORTMAP_IP);
}
/* The handlers of a finished UPnP exchange take what portmap_igd_root or portmap_igd_soap
 * returned (rc), the HTTP status, and for SOAP the result or fault code (value). */
static void on_root(struct portmap_state *p, int rc, unsigned status)
{
    if (rc || status != 200) {
        portmap_upnp_fail(p);
        return;
    }
    portmap_trace_upnp(p, PORTMAP_TRACE_ROOT);
    select_service(p);
}
static void on_status(struct portmap_state *p, int rc, unsigned status, const char *value)
{
    p->pick.current_score = 0;
    if (!rc && status == 200 && (!strcmp(value, "Connected") || !strcmp(value, "Up"))) {
        p->pick.current_score = 1;
        request(p, PORTMAP_IP);
        return;
    }
    next_service(p);
}
/* While several connected services are compared, the address scores the one asked, and a
 * public one is mapped at once; otherwise it is the address to map. */
static void on_ip(struct portmap_state *p, int rc, unsigned status, const char *value)
{
    if (p->upnp.device.n > 1 && p->pick.service < p->upnp.device.n && p->pick.current_score) {
        struct netaddr a;
        if (!rc && status == 200 && !netaddr_parse(&a, value)) {
            p->pick.current_score = (uint8_t)ip_score(&a);
            p->pending = a;
            if (p->pick.current_score == 3) {
                if (!ip_valid(&a)) {
                    portmap_upnp_fail(p);
                    return;
                }
                metric_inc(PORTMAP_UPNP_PUBLIC);
                request(p, PORTMAP_ADD);
                return;
            }
        }
        next_service(p);
        return;
    }
    if (rc || status != 200 || netaddr_parse(&p->pending, value) || !ip_valid(&p->pending)) {
        portmap_upnp_fail(p);
        return;
    }
    portmap_trace_upnp(p, PORTMAP_TRACE_IP);
    request(p, PORTMAP_ADD);
}
static void on_add(struct portmap_state *p, int rc, unsigned status, const char *value)
{
    if (UTS_HAS_CLIENTMETRICS && rc == 1 && !p->permanent) {
        const char *digits = value + (*value == '-' || *value == '+');
        uint64_t magnitude;
        if (!parse_u64(digits, strlen(digits), 10, &magnitude) &&
            magnitude <= INT64_MAX + (uint64_t)(*value == '-'))
            metrics_upnp_fault(*value == '-' ? (int64_t)(0u - magnitude) : (int64_t)magnitude);
    }
    if (rc == 1 && (!strcmp(value, "402") || !strcmp(value, "725")) && !p->permanent) {
        p->permanent = 1;
        request(p, PORTMAP_ADD);
        return;
    }
    if (rc || status != 200) {
        portmap_upnp_fail(p);
        return;
    }
    if (!strcmp(p->upnp.device.services[p->pick.service].type, PORTMAP_WANIP2)) {
        uint64_t v;
        if (parse_u64(value, strlen(value), 10, &v) || !v || v > 65535) {
            portmap_upnp_fail(p);
            return;
        }
        p->proposed = (uint16_t)v;
    }
    portmap_trace_upnp(p, PORTMAP_TRACE_ADD);
    p->pending.port = p->proposed;
    p->upnp.lease_service = p->upnp.device.services[p->pick.service];
    portmap_complete(p, 0, PORTMAP_LEASE_SECONDS);
}
static void response(struct portmap_state *p)
{
    portmap_trace_http_response(p);
    if (p->stop_pending)
        return;
    if (p->phase == PORTMAP_RELEASE) {
        portmap_close_fd(p);
        portmap_route_ready(p);
        return;
    }
    char value[384];
    value[0] = 0;
    struct portmap_upnp *u = &p->upnp;
    u->body[u->body_len] = 0;
    int rc = p->action == PORTMAP_ROOT
        ? portmap_igd_root(u->body, u->body_len, &p->root, &u->device)
        : portmap_igd_soap(u->body, u->body_len, p->action, value, sizeof value);
    unsigned status = u->http.status;
    portmap_close_fd(p);
    if (p->phase == PORTMAP_STOPPING) {
        portmap_complete(p, 0, 0);
        return;
    }
    if (p->action == PORTMAP_ROOT)
        on_root(p, rc, status);
    else if (p->action == PORTMAP_STATUS)
        on_status(p, rc, status, value);
    else if (p->action == PORTMAP_IP)
        on_ip(p, rc, status, value);
    else if (p->action ==
             PORTMAP_ADD) /* a delete runs only in RELEASE or STOPPING, answered above */
        on_add(p, rc, status, value);
}
static void ready(struct loop_fd *f, uint32_t events)
{
    struct portmap_state *p = container_of(f, struct portmap_state, io);
    (void)events;
    if (!p->connected) {
        if (sock_connect_result(f->fd)) {
            portmap_upnp_fail(p);
            return;
        }
        p->connected = 1;
    }
    while (p->upnp.tx_sent < p->upnp.tx_len) {
        ssize_t n = send(f->fd, p->upnp.tx + p->upnp.tx_sent, p->upnp.tx_len - p->upnp.tx_sent,
                         MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return;
        if (n <= 0) {
            portmap_upnp_fail(p);
            return;
        }
        p->upnp.tx_sent += (size_t)n;
    }
    if (loop_mod(f, EPOLLIN)) {
        portmap_upnp_fail(p);
        return;
    }
    for (unsigned count = 0; count < 32; count++) {
        uint8_t buf[2048];
        ssize_t n = read(f->fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return;
        if (n < 0) {
            portmap_upnp_fail(p);
            return;
        }
        size_t used;
        int rc = http1_feed(&p->upnp.http, buf, (size_t)n, &used);
        if (rc == HTTP1_DONE) {
            response(p);
            return;
        }
        if (rc != HTTP1_MORE || !n) {
            portmap_upnp_fail(p);
            return;
        }
    }
}
/* How long action may take: a delete its own time, the rest what is left of the attempt,
 * the description fetch at most ROOT_TIMEOUT_MS. 0 once the attempt's deadline passed. */
static uint64_t request_timeout(const struct portmap_state *p, unsigned action)
{
    if (action == PORTMAP_DELETE)
        return DELETE_TIMEOUT_MS;
    uint64_t now = loop_now();
    if (now >= p->attempt_deadline)
        return 0;
    uint64_t left = p->attempt_deadline - now;
    return action == PORTMAP_ROOT && left > ROOT_TIMEOUT_MS ? ROOT_TIMEOUT_MS : left;
}
/* The external port AddPortMapping asks for: the lease's, else a random unprivileged one. */
static uint16_t propose_port(const struct portmap_state *p)
{
    if (p->lease.external.port >= 1024)
        return p->lease.external.port;
    uint32_t random;
    random_bytes(&random, sizeof random);
    return (uint16_t)(1024 + random % (65535 - 1024));
}
static int queue_root_request(struct portmap_state *p, const struct portmap_url *url)
{
    p->upnp.tx_len = fmt(p->upnp.tx, sizeof p->upnp.tx,
                         "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Go-http-client/1.1\r\n\r\n",
                         url->path, url->host);
    return p->upnp.tx_len < sizeof p->upnp.tx ? 0 : -1;
}
/* The arguments of an AddPortMapping or DeletePortMapping; the other actions take none. */
static void soap_args(const struct portmap_state *p, unsigned action, char args[640])
{
    *args = 0;
    if (action == PORTMAP_ADD) {
        char ip[NETADDR_TEXT_MAX];
        netaddr_format(&p->self, ip, sizeof ip);
        fmt(args, 640,
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>%u</NewExternalPort>"
            "<NewProtocol>UDP</NewProtocol><NewInternalPort>%u</NewInternalPort>"
            "<NewInternalClient>%s</NewInternalClient><NewEnabled>1</NewEnabled>"
            "<NewPortMappingDescription>tailscale-portmap</NewPortMappingDescription>"
            "<NewLeaseDuration>%u</NewLeaseDuration>",
            p->proposed, p->local_port, ip, p->permanent ? 0u : (unsigned)PORTMAP_LEASE_SECONDS);
    } else if (action == PORTMAP_DELETE) {
        fmt(args, 640,
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>%u</"
            "NewExternalPort><NewProtocol>UDP</NewProtocol>",
            p->lease.external.port);
    }
}
static int queue_soap_request(struct portmap_state *p, unsigned action,
                              const struct portmap_service *svc)
{
    const char *name = portmap_soap_names[action];
    if (action == PORTMAP_ADD && !strcmp(svc->type, PORTMAP_WANIP2))
        name = PORTMAP_SOAP_ADD_ANY;
    char args[640], xml[1200], soapaction[128];
    soap_args(p, action, args);
    size_t n = fmt(xml, sizeof xml,
                   "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                   "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
                   "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
                   "<s:Body><u:%s xmlns:u=\"%s\">%s</u:%s></s:Body></s:Envelope>",
                   name, svc->type, args, name);
    fmt(soapaction, sizeof soapaction, "\"%s#%s\"", svc->type, name);
    struct http1_header headers[] = {{"CONTENT-TYPE", "text/xml; charset=\"utf-8\""},
                                     {"SOAPACTION", soapaction},
                                     {"User-Agent", "Go-http-client/1.1"}};
    const struct http1_request r = {"POST", svc->url.path, svc->url.host, headers, 3, (int64_t)n};
    return n >= sizeof xml || http1_request(&r, (const uint8_t *)xml, queue, p) ? -1 : 0;
}
/* Connect to url and send the queued request once the socket is ready, within timeout. */
static void connect_request(struct portmap_state *p, const struct portmap_url *url,
                            uint64_t timeout)
{
    http1_init(&p->upnp.http, header, body, p);
    union sockaddr_inet sa;
    socklen_t len = netaddr_sockaddr(&url->addr, &sa);
    p->io = (struct loop_fd){
        .fd = sock_tcp_connect_bypass(&sa.sa, len), .events = EPOLLIN | EPOLLOUT, .cb = ready};
    if (p->io.fd < 0) {
        portmap_upnp_fail(p);
        return;
    }
    if (loop_add(&p->io)) {
        close(p->io.fd);
        p->io.fd = -1;
        portmap_upnp_fail(p);
        return;
    }
    loop_timer_set(&p->timer, timeout);
}
static void request(struct portmap_state *p, unsigned action)
{
    if (p->stop_pending)
        return;
    portmap_close_fd(p);
    uint64_t timeout = request_timeout(p, action);
    if (!timeout) {
        portmap_complete(p, ETIMEDOUT, 0);
        return;
    }
    if ((action == PORTMAP_IP &&
         (p->upnp.device.n == 1 || (!p->pick.current_score && p->pick.score < 2))) ||
        (action == PORTMAP_ADD && p->upnp.device.n > 1 &&
         (p->pick.score >= 2 || p->pick.current_score >= 2)))
        portmap_trace_upnp(p, PORTMAP_TRACE_SELECT);
    p->action = (uint8_t)action;
    /* A delete runs in RELEASE or STOPPING, entered by its caller, on the lease's service. */
    if (action != PORTMAP_DELETE)
        portmap_enter(p, PORTMAP_HTTP);
    p->upnp.tx_len = p->upnp.tx_sent = p->upnp.body_len = 0;
    p->connected = 0;
    if (action == PORTMAP_ADD && !p->proposed)
        p->proposed = propose_port(p);
    const struct portmap_service *svc = action == PORTMAP_DELETE
        ? &p->upnp.lease_service
        : &p->upnp.device.services[p->pick.service];
    const struct portmap_url *url = action == PORTMAP_ROOT ? &p->root : &svc->url;
    if (action == PORTMAP_ROOT ? queue_root_request(p, url) : queue_soap_request(p, action, svc)) {
        portmap_upnp_fail(p);
        return;
    }
    portmap_trace_http_request(p);
    if (!p->stop_pending)
        connect_request(p, url, timeout);
}
static void select_service(struct portmap_state *p)
{
    metric_change(PORTMAP_UPNP_LEGACY, p->upnp.device.nlegacy);
    p->pick = (struct portmap_upnp_pick){0};
    if (p->upnp.device.n == 1)
        metric_inc(PORTMAP_UPNP_SINGLE);
    else
        metric_inc(PORTMAP_UPNP_MULTIPLE);
    request(p, p->upnp.device.n == 1 ? PORTMAP_IP : PORTMAP_STATUS);
}
static void root(struct portmap_state *p)
{
    while (p->meta < p->nmeta) {
        if (!portmap_root_url(&p->root, p->upnp.metas[p->meta].location)) {
            /* Go repoints a floating root location at the discovered gateway. */
            memcpy(p->root.addr.ip, p->gateway.ip, 4);
            p->root.addr.family = AF_INET;
            char ip[NETADDR_TEXT_MAX];
            netaddr_format(&p->gateway, ip, sizeof ip);
            fmt(p->root.host, sizeof p->root.host, "%s:%u", ip, p->root.addr.port);
            portmap_trace_upnp(p, PORTMAP_TRACE_FETCH);
            request(p, PORTMAP_ROOT);
            return;
        }
        p->meta++;
    }
    portmap_complete(p, ENOENT, 0);
}
void portmap_upnp(struct portmap_state *p)
{
    if (!(portmap_protocols(p) & PORTMAP_UPNP) || flag_env_bool("TS_DISABLE_UPNP")) {
        portmap_complete(p, ENOENT, 0);
        return;
    }
    portmap_close_fd(p);
    p->attempt = PORTMAP_UPNP;
    p->meta = p->permanent = 0;
    p->proposed = 0;
    p->reuse_device = p->lease.protocol == PORTMAP_UPNP && p->upnp.device.n;
    if (p->reuse_device)
        select_service(p);
    else
        root(p);
}
void portmap_upnp_fail(struct portmap_state *p)
{
    portmap_close_fd(p);
    if (p->phase == PORTMAP_STOPPING) {
        portmap_complete(p, 0, 0);
        return;
    }
    if (p->phase == PORTMAP_RELEASE) {
        portmap_route_ready(p);
        return;
    }
    if (p->action == PORTMAP_STATUS ||
        (p->action == PORTMAP_IP && p->upnp.device.n > 1 && p->pick.current_score)) {
        p->pick.current_score = 0;
        next_service(p);
        return;
    }
    if (p->reuse_device)
        p->reuse_device = 0;
    else
        p->meta++;
    p->permanent = 0;
    p->proposed = 0;
    root(p);
}
void portmap_upnp_delete(struct portmap_state *p)
{
    request(p, PORTMAP_DELETE);
}
