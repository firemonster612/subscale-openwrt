/* Route the daemon web API, enforce same-origin mutations and guard the LocalAPI allowlist.
 * After Tailscale v1.104.7 client/web/web.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "base/url.h"
#include "ipn/ipn.h"
#include "localapi/localapi_web_internal.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "proto/web_ui.h"
#include "tailcfg/tailcfg.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

void localapi_web_metric(const char *name)
{
    if (!UTS_HAS_CLIENTMETRICS)
        return;
    char error[256], body[128];
    size_t n = fmt(body, sizeof body, "[{\"name\":\"%s\",\"type\":\"counter\",\"value\":1}]", name);
    (void)metrics_upload(body, n, error);
}

void localapi_web_self_addresses(const struct netmap *map, const struct nm_node *peer,
                                 struct netaddr out[NETADDR_SLOTS])
{
    const struct nm_node *self = map ? netmap_self(map) : NULL;
    for (const struct nm_prefix *p = self ? netmap_first(map, self->addresses) : NULL; p;
         p = netmap_next(map, p)) {
        enum netaddr_slot i = netaddr_slot(p->prefix.family);
        if (!out[i].family)
            out[i] = prefix_addr(&p->prefix);
    }
    if (peer && peer->masq4.len)
        (void)netaddr_parse(&out[NETADDR_V4], netmap_string(map, peer->masq4));
    if (peer && peer->masq6.len)
        (void)netaddr_parse(&out[NETADDR_V6], netmap_string(map, peer->masq6));
}

static int allow_host(struct web_conn *c, const struct nm_node *peer)
{
    static const char *const service_hosts[] = {
        TAILCFG_SERVICE_IP4_TEXT,
        TAILCFG_SERVICE_IP4_TEXT ":80",
        "[" TAILCFG_SERVICE_IP6_TEXT "]",
        "[" TAILCFG_SERVICE_IP6_TEXT "]:80",
    };
    for (unsigned i = 0; i < sizeof service_hosts / sizeof service_hosts[0]; i++)
        if (!strcmp(c->host, service_hosts[i]))
            return 1;
    struct netaddr addrs[NETADDR_SLOTS] = {0};
    char host[NETADDR_SLOTS][NETADDR_PORT_TEXT_MAX] = {{0}};
    localapi_web_self_addresses(ipn_netmap(), peer, addrs);
    for (unsigned i = 0; i < NETADDR_SLOTS; i++) {
        if (!addrs[i].family)
            continue;
        addrs[i].port = WEB_PORT;
        netaddr_format_port(&addrs[i], host[i], sizeof host[i]);
        if (!strcmp(host[i], c->host))
            return 1;
    }
    if (!host[NETADDR_V4][0] && !host[NETADDR_V6][0]) {
        localapi_web_reply_error(c, 500, "internal error");
        return 0;
    }
    struct netaddr requested;
    int v6 = !netaddr_parse_port(&requested, c->host) && requested.family == AF_INET6;
    localapi_web_redirect(c,
                          host[NETADDR_V6][0] && (v6 || !host[NETADDR_V4][0]) ? host[NETADDR_V6]
                                                                              : host[NETADDR_V4]);
    return 0;
}

static int csrf(struct web_conn *c)
{
    if (!strcmp(c->method, "GET") || !strcmp(c->method, "HEAD") || !strcmp(c->method, "OPTIONS"))
        return 1;
    char error[512];
    struct url_http origin;
    if (!strcmp(c->fetch_site, "same-origin"))
        return 1;
    if (*c->fetch_site)
        fmt(error, sizeof error, "CSRF request denied with Sec-Fetch-Site \"%s\"", c->fetch_site);
    else if (!*c->origin)
        fmt_copy(error, sizeof error, "CSRF request denied with no Origin header");
    else if (url_http_split(&origin, c->origin))
        fmt(error, sizeof error, "CSRF request denied with invalid Origin \"%s\"", c->origin);
    else if (strlen(c->host) == origin.authority_len &&
             !memcmp(c->host, origin.authority, origin.authority_len))
        return 1;
    else
        fmt(error, sizeof error,
            "CSRF request denied with mismatched Origin \"%.*s\" and Host \"%s\"",
            (int)origin.authority_len, origin.authority, c->host);
    localapi_web_reply_error(c, 403, error);
    return 0;
}

static int matches(const struct web_conn *c, const char *method, const char *path)
{
    return !strcmp(c->method, method) && !strcmp(c->path, path);
}

static int authorize(struct web_conn *c, const struct web_identity *viewer)
{
    const char *error = NULL;
    int viewing = matches(c, "GET", "/api/data") || matches(c, "POST", "/api/device-details-click");
    if (!viewer->node)
        error = "must access over tailscale\nnot authorized";
    else if (!viewing && !localapi_web_authorized(c, viewer))
        error = "no valid session\nnot authorized";
    if (!error)
        return 1;
    localapi_web_reply_error(c, 401, error);
    return 0;
}

static void dispatch(struct web_conn *c, const struct web_identity *viewer)
{
    if (matches(c, "GET", "/api/data"))
        localapi_web_data(c, viewer->node);
    else if (matches(c, "GET", "/api/exit-nodes"))
        localapi_web_exit_nodes(c);
    else if (matches(c, "POST", "/api/routes"))
        localapi_web_routes(c, viewer->caps);
    else if (matches(c, "POST", "/api/device-details-click")) {
        localapi_web_metric("web_client_device_details_click");
        localapi_web_reply(c, 200, "text/plain; charset=utf-8", "{}", 2);
    } else if (matches(c, "PATCH", "/api/local/v0/prefs"))
        localapi_web_prefs(c, viewer->caps);
    else if (matches(c, "POST", "/api/local/v0/logout") ||
             matches(c, "POST", "/api/local/v0/update/check")) {
        if (viewer->caps & (WEB_CAP_ALL | WEB_CAP_ACCOUNT))
            localapi_web_proxy(c, c->path + sizeof "/api/local/v0/" - 1);
        else
            localapi_web_reply_error(c, 401, "not allowed");
    } else if (matches(c, "GET", "/api/local/v0/update/check") ||
               matches(c, "POST", "/api/local/v0/update/progress") ||
               matches(c, "POST", "/api/local/v0/upload-client-metrics"))
        localapi_web_proxy(c, c->path + sizeof "/api/local/v0/" - 1);
    else
        localapi_web_reply_error(c, 404, "invalid endpoint");
}

void localapi_web_handle(struct web_conn *c)
{
    char path[sizeof c->path];
    const size_t n = strcspn(c->path, "?");
    memcpy(path, c->path, n);
    path[n] = 0;
    if (url_unescape(path, sizeof path, path)) {
        localapi_web_reply_error(c, 400, "bad request");
        return;
    }
    struct web_identity viewer = localapi_web_identity(c);
    if (!allow_host(c, viewer.node))
        return;
    fmt_copy(c->path, sizeof c->path, path);
    if (matches(c, "GET", "/ok"))
        localapi_web_reply(c, 204, NULL, "", 0);
    else if (!strcmp(c->path, "/metrics"))
        localapi_web_proxy(c, "usermetrics");
    else if (matches(c, "GET", "/api/auth"))
        localapi_web_auth(c, &viewer);
    else if (matches(c, "GET", "/api/auth/session/new"))
        localapi_web_session_new(c, &viewer);
    else if (matches(c, "GET", "/api/auth/session/wait"))
        localapi_web_session_wait(c, &viewer);
    else if (strncmp(c->path, LIT("/api/")) != 0)
        localapi_web_asset(c);
    else if (authorize(c, &viewer) && csrf(c)) {
        if (!strcmp(c->method, "PATCH") && strcmp(c->type, "application/json") != 0)
            localapi_web_reply_error(c, 400, "invalid request");
        else if (viewer.invalid_grants)
            localapi_web_reply_error(c, 401, "failed to unmarshal capability");
        else
            dispatch(c, &viewer);
    }
}
