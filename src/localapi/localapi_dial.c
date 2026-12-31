/* Resolve LocalAPI dial requests, dial the target and splice it to the client on conn.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include "base/resolve.h"
#include "conn/conn.h"
#include "dns/dns.h"
#include "dns/dns_os.h"
#include "ipn/ipn.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "os/router.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>

enum {
    LOCALAPI_MAX_DIALS = 4,
    DIAL_TIMEOUT_MS = 30000
};
/* The Dial-Network header: TCP or UDP, over IPv4, IPv6 or either (family 0). */
struct dial_network {
    uint8_t udp, family, unsupported;
};
/* relay.side[0] is the LocalAPI client and side[1] the dialed target. */
struct dial_conn {
    struct localapi_req *req;
    struct loop_timer timer;
    struct conn_splice relay;
    int active;
    uid_t uid;
    struct dial_network network;
    struct netaddr addr;
};
static struct dial_conn localapi_dials[LOCALAPI_MAX_DIALS];
struct localapi_dial_headers {
    char host[256], port[8];
    uint8_t upgrade, connection, port_too_long;
    struct dial_network network;
};
LOCALAPI_STATE(dial_headers_of, struct localapi_dial_headers);

static struct dial_network dial_network(const char *value)
{
    static const struct {
        char name[5];
        struct dial_network network;
    } networks[] = {{"", {0, 0, 0}},     {"tcp", {0, 0, 0}}, {"tcp4", {0, 4, 0}},
                    {"tcp6", {0, 6, 0}}, {"udp", {1, 0, 0}}, {"udp4", {1, 4, 0}},
                    {"udp6", {1, 6, 0}}};
    for (size_t i = 0; i < sizeof networks / sizeof networks[0]; i++)
        if (!strcmp(value, networks[i].name))
            return networks[i].network;
    return (struct dial_network){.unsupported = 1};
}

void localapi_dial_header(struct localapi_req *r, const char *name, const char *value)
{
    struct localapi_dial_headers *h = dial_headers_of(r);
    if (!strcmp(name, "dial-host")) {
        if (fmt_copy(h->host, sizeof h->host, value) >= sizeof h->host)
            h->host[0] = 0;
    } else if (!strcmp(name, "dial-port")) {
        h->port_too_long = fmt_copy(h->port, sizeof h->port, value) >= sizeof h->port;
    } else if (!strcmp(name, "upgrade"))
        h->upgrade = !strcmp(value, "ts-dial");
    else if (!strcmp(name, "connection"))
        h->connection = strstr(value, "upgrade") != NULL;
    else if (!strcmp(name, "dial-network"))
        h->network = dial_network(value);
}

static void dial_close(struct dial_conn *d)
{
    loop_timer_stop(&d->timer);
    conn_close(&d->relay.side[0]);
    conn_close(&d->relay.side[1]);
    d->req = NULL;
    d->active = 0;
}

static void dial_cancel(void *ctx)
{
    resolve_cancel(ctx);
    for (unsigned i = 0; i < LOCALAPI_MAX_DIALS; i++)
        if (localapi_dials[i].active && localapi_dials[i].req == ctx)
            dial_close(&localapi_dials[i]);
}

static void dial_error(struct dial_conn *d, const char *stage, const char *error)
{
    struct localapi_req *r = d->req;
    char msg[512];
    fmt(msg, sizeof msg, "%s failure: %s", stage, error);
    dial_close(d);
    localapi_reply_error(r, 502, msg);
}

static void dial_timeout(struct loop_timer *t)
{
    struct dial_conn *d = container_of(t, struct dial_conn, timer);
    dial_error(d, "dial", "i/o timeout");
}

static void dial_done(struct conn_splice *relay)
{
    dial_close(container_of(relay, struct dial_conn, relay));
}

/* The target connected (CONN_OUT), failed (CONN_HUP), or is a UDP socket (CONN_WAKE). */
static void dial_connected(struct conn *target, unsigned events)
{
    struct dial_conn *d = container_of(target, struct dial_conn, relay.side[1]);
    char byte;
    if (events == CONN_HUP) {
        int error = conn_read(target, &byte, 1) < 0 ? errno : ECONNRESET;
        char text[256], address[NETADDR_PORT_TEXT_MAX];
        netaddr_format_port(&d->addr, address, sizeof address);
        fmt(text, sizeof text, "dial %s %s: connect: %s", d->network.udp ? "udp" : "tcp", address,
            go_errno_text(error == ECONNREFUSED ? ECONNREFUSED : ENETUNREACH));
        dial_error(d, "dial", text);
        return;
    }
    char head[LOCALAPI_HEAD_MAX];
    size_t len;
    int fd = localapi_dial_reply(d->req, NULL, head, &len);
    d->req = NULL;
    loop_timer_stop(&d->timer);
    if (conn_adopt(&d->relay.side[0], fd)) {
        dial_close(d);
        return;
    }
    memcpy(d->relay.buffer[1].data, head, len);
    d->relay.buffer[1].used = len;
    conn_splice(&d->relay, dial_done);
}

/* Four relays, under localapi_slot_allowed's quota. Planning and caller-owned connections
 * never occupy a relay slot. */
static void dial_start(struct localapi_req *r, const struct netaddr *addr)
{
    if (localapi_is_remote(r)) {
        localapi_reply_error(r, 400, "make request over HTTP/1");
        return;
    }
    const struct localapi_dial_headers *h = dial_headers_of(r);
    unsigned family = h->network.family;
    if ((family == 4 && addr->family != AF_INET) || (family == 6 && addr->family != AF_INET6)) {
        char text[160], ip[NETADDR_TEXT_MAX];
        netaddr_format(addr, ip, sizeof ip);
        fmt(text, sizeof text, "dial failure: dial %s%u: address %s: no suitable address found",
            h->network.udp ? "udp" : "tcp", family, ip);
        localapi_reply_error(r, 502, text);
        return;
    }
    uid_t uid = localapi_uid(r);
    unsigned owned = 0;
    struct dial_conn *d = NULL;
    for (unsigned i = 0; i < LOCALAPI_MAX_DIALS; i++)
        owned += localapi_dials[i].active && localapi_dials[i].uid == uid;
    for (unsigned i = 0; i < LOCALAPI_MAX_DIALS && !d; i++)
        if (!localapi_dials[i].active && localapi_slot_allowed(uid, i, owned, LOCALAPI_MAX_DIALS))
            d = &localapi_dials[i];
    if (!d) {
        localapi_reply_error(r, 503, "too many active dials");
        return;
    }
    memset(d, 0, sizeof *d);
    d->active = 1;
    d->uid = uid;
    d->req = r;
    d->addr = *addr;
    d->network = h->network;
    d->timer.cb = dial_timeout;
    loop_timer_set(&d->timer, DIAL_TIMEOUT_MS);
    struct conn *target = &d->relay.side[1];
    target->ready = dial_connected;
    if (h->network.udp ? conn_dial_udp(target, addr) : conn_dial(target, addr))
        dial_error(d, "dial", "connection failed");
}

static void dial_resolved(void *ctx, int error, const struct resolve_result *result)
{
    struct localapi_req *r = ctx;
    struct localapi_dial_headers *h = dial_headers_of(r);
    if (error || (!result->n4 && !result->n6)) {
        char text[384];
        fmt(text, sizeof text,
            "resolve failure: failed to resolve %s: no DNS fallback candidates remain for \"%s\"",
            h->host, h->host);
        localapi_reply_error(r, 502, text);
        return;
    }
    struct netaddr literal;
    unsigned family = netaddr_parse(&literal, h->host) ? h->network.family : 0;
    struct netaddr addr = result->n4 && family != 6 ? result->v4[0] : result->v6[0];
    uint64_t port;
    if (h->port_too_long || parse_u64(h->port, strlen(h->port), 10, &port) || port > 65535 ||
        !addr.family || (family == 4 && addr.family != AF_INET)) {
        localapi_reply_error(r, 502, "resolve failure: invalid address");
        return;
    }
    addr.port = (uint16_t)port;
    if (conn_uses_netstack(&addr)) {
        dial_start(r, &addr);
        return;
    }
    if (!ipn_tun() && netaddr_is_tailscale(&addr)) {
        localapi_reply_error(r, 502, "dial failure: userspace networking requires netstack");
        return;
    }
    if (!router_uses_tun(&addr)) {
        char text[NETADDR_PORT_TEXT_MAX], head[LOCALAPI_HEAD_MAX];
        size_t len;
        netaddr_format_port(&addr, text, sizeof text);
        localapi_dial_reply(r, text, head, &len);
        return;
    }
    dial_start(r, &addr);
}

void localapi_serve_dial(struct localapi_req *r)
{
    struct localapi_dial_headers *h = dial_headers_of(r);
    if (!h->upgrade || !h->connection)
        localapi_reply_error(r, 400, "bad ts-dial upgrade");
    else if (!*h->host || !*h->port)
        localapi_reply_error(r, 400, "missing Dial-Host or Dial-Port header");
    else if (h->network.unsupported)
        localapi_reply_error(r, 502, "resolve failure: unsupported network");
    else {
        localapi_defer(r, dial_cancel);
        struct resolve_result result = {0};
        if (dns_lookup(dns_os_config(), h->host, &result))
            dial_resolved(r, 0, &result);
        else if (resolve_start(h->host, dial_resolved, r))
            localapi_reply_error(r, 502, "resolve failure: resolver busy");
    }
}

void localapi_dial_close(void)
{
    for (unsigned i = 0; i < LOCALAPI_MAX_DIALS; i++)
        if (localapi_dials[i].active)
            dial_close(&localapi_dials[i]);
}
