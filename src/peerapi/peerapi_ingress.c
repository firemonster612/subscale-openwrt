/* Accept Funnel connections relayed by ingress peers, as handleServeIngress.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "netmap/netmap.h"
#include "netmap/netmap_grants.h"
#include "peerapi/peerapi_internal.h"
#include "serve/serve.h"
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

void peerapi_ingress_header(struct peerapi_conn *c, const char *name, const char *value)
{
    if (!strcmp(name, "tailscale-ingress-src") && !*c->ingress.src)
        fmt_copy(c->ingress.src, sizeof c->ingress.src, value);
    else if (!strcmp(name, "tailscale-ingress-target") && !*c->ingress.target)
        fmt_copy(c->ingress.target, sizeof c->ingress.target, value);
}

/* net.SplitHostPort's validity: one port colon, brackets only around the host. */
static int valid_host_port(const char *s)
{
    const char *colon = strrchr(s, ':'), *close = strchr(s, ']');
    if (!colon)
        return 0;
    if (*s == '[')
        return close && close + 1 == colon && !strchr(s + 1, '[') && !strchr(close + 1, ']');
    return !memchr(s, ':', (size_t)(colon - s)) && !strpbrk(s, "[]");
}
static int ingress_allowed(const struct peerapi_conn *c)
{
    const struct nm_node *peer = peerapi_peer(&c->remote);
    return peer &&
        netmap_grants_has(peerapi_current_map(), peer, &c->remote,
                          "https://tailscale.com/cap/ingress");
}
void peerapi_ingress(struct peerapi_conn *c)
{
    static const char switching[] = "HTTP/1.1 101 Switching Protocols\r\n\r\n";
    struct netaddr src;
    if (!ingress_allowed(c)) {
        peerapi_error(c, 403, "denied; no ingress cap");
        return;
    }
    if (strcmp(c->method, "POST") != 0) {
        peerapi_error(c, 405, "only POST allowed");
        return;
    }
    if (!*c->ingress.src) {
        peerapi_error(c, 400, "Tailscale-Ingress-Src header not set");
        return;
    }
    if (netaddr_parse_port(&src, c->ingress.src)) {
        peerapi_error(c, 400, "Tailscale-Ingress-Src header invalid; want ip:port");
        return;
    }
    if (!*c->ingress.target) {
        peerapi_error(c, 400, "Tailscale-Ingress-Target header not set");
        return;
    }
    if (!valid_host_port(c->ingress.target)) {
        peerapi_error(c, 400, "Tailscale-Ingress-Target header invalid; want host:port");
        return;
    }
    struct conn *stream = serve_ingress(c->ingress.target, &src);
    if (!stream) {
        peerapi_error(c, 403, "denied");
        return;
    }
    /* The relay waits for this reply before its TLS bytes, so it fits the socket. */
    if (conn_write(&c->stream, switching, sizeof switching - 1) != (ssize_t)sizeof switching - 1)
        stream->ready(stream, CONN_HUP);
    else
        conn_move(stream, &c->stream);
    peerapi_close(c);
}
