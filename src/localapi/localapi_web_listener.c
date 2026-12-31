/* Listen on self's addresses and retire management sessions when the web client stops.
 * After Tailscale v1.104.7 ipn/ipnlocal/web_client.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/log.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "localapi/localapi.h"
#include "localapi/localapi_web_internal.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include "tailcfg/tailcfg.h"
#include <stddef.h>

static struct conn_listener web_listeners[TAILCFG_MAX_LOCAL_ADDRS];

static struct conn *accept_remote(struct conn_listener *l, const struct netaddr *peer)
{
    (void)l;
    return localapi_web_accept(peer);
}

static int bind_remote(struct conn_listener *l)
{
    l->addr.port = WEB_PORT;
    l->mode = conn_userspace() ? CONN_LISTEN_NETSTACK : CONN_LISTEN_HOST_AND_NETSTACK;
    l->accept = accept_remote;
    return conn_listen(l);
}

int localapi_web_reconfig(const struct netmap *map, const struct ipn_prefs *prefs)
{
    static const struct conn_listener_set set = {
        web_listeners, sizeof web_listeners / sizeof web_listeners[0], bind_remote};
    const struct nm_node *self = map ? netmap_self(map) : NULL;
    if (!self || netmap_node_has_cap(map, self, "disable-web-client")) {
        localapi_web_stop();
        map = NULL;
    }
    const struct netmap *remote = map && prefs->run_web_client ? map : NULL;
    if (conn_listen_self(&set, remote) & CONN_LISTEN_FAILED)
        log_printf("webclient: could not listen on a Tailscale address");
    return 0;
}
