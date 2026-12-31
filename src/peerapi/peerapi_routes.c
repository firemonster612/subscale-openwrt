/* Route PeerAPI requests and render the reference's small landing page.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/fmt.h"
#include "base/html.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "conn25/conn25.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "peerapi/peerapi_conn25.h"
#include "peerapi/peerapi_internal.h"
#include <string.h>

static void escape(char *dst, size_t cap, const char *src)
{
    size_t used = 0;
    for (; *src; src++) {
        const char *replacement = html_entity(*src);
        size_t n = replacement ? strlen(replacement) : 1;
        if (n >= cap - used)
            break;
        memcpy(dst + used, replacement ? replacement : src, n);
        used += n;
    }
    dst[used] = 0;
}
static void landing(struct peerapi_conn *c)
{
    const struct netmap *map = peerapi_current_map();
    const struct nm_node *peer = peerapi_peer(&c->remote);
    const struct nm_node *self = netmap_self(map);
    const struct nm_user *owner = netmap_user(map, peer->user);
    const char *display = owner ? netmap_string(map, owner->display) : "";
    char user[512], name[512], ip[NETADDR_TEXT_MAX], text[1536], computed[256];
    const struct nm_hostinfo *host = netmap_at(map, peer->hostinfo);
    if (peer->name.len)
        fmt(computed, sizeof computed, "%.*s", (int)strcspn(netmap_string(map, peer->name), "."),
            netmap_string(map, peer->name));
    else
        fmt_copy(computed, sizeof computed, host ? netmap_string(map, host->hostname) : "");
    escape(user, sizeof user, display);
    escape(name, sizeof name, computed);
    netaddr_format(&c->remote, ip, sizeof ip);
    size_t n =
        fmt(text, sizeof text,
            "<html>\n<meta name=\"viewport\" content=\"width=device-width, "
            "initial-scale=1\">\n<body>\n<h1>Hello, %s (%s)</h1>\nThis is my Tailscale device. "
            "Your device is %s.\n%s",
            user, ip, name, peer->user == self->user ? "<p>You are the owner of this node.\n" : "");
    peerapi_reply(c, 200, "text/html; charset=utf-8", text, n);
}
int peerapi_check_request(struct peerapi_conn *c)
{
    if (!c->foreign && c->host_valid)
        return 1;
    metric_inc(PEERAPI_INVALID);
    if (c->pending) /* dispatch, after the HTTP parser has finished */
        c->browser = 0;
    peerapi_error(c, 403, "invalid peerapi request");
    return 0;
}
void peerapi_route_header(struct peerapi_conn *c, const char *name, const char *value)
{
    peerapi_ingress_header(c, name, value);
    peerapi_dns_header(c, name, value);
    peerapi_put_header(c, name, value);
    peerapi_wol_header(c, name, value);
}

void peerapi_dispatch(struct peerapi_conn *c)
{
    if (!peerapi_check_request(c))
        return;
    /* Paths the reference serves only with a feature test its UTS_HAS_ constant;
     * without it they are unsupported. */
    if (UTS_HAS_DNS && !strncmp(c->path, LIT("/dns-query"))) {
        metric_inc(PEERAPI_DNS);
        peerapi_dns(c);
        return;
    }
    if (UTS_HAS_SERVE && !strcmp(c->path, "/v0/ingress")) {
        metric_inc(PEERAPI_INGRESS);
        peerapi_ingress(c);
        return;
    }
    if (peerapi_is_put(c)) {
        peerapi_put(c);
        return;
    }
    if (UTS_HAS_CONN25 && !strcmp(c->path, CONN25_TRANSIT_PATH)) {
        peerapi_conn25_register(c);
        return;
    }
    if (peerapi_is_wol(c)) {
        peerapi_wol(c);
        return;
    }
    if (peerapi_is_doctor(c)) {
        peerapi_doctor(c);
        return;
    }
    if (peerapi_debug_dispatch(c))
        return;
    if (!strcmp(c->path, "/"))
        landing(c);
    else
        peerapi_error(c, 404, "unsupported peerapi path");
}
