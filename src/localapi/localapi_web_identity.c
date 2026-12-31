/* Tailnet identity, grants and the browser auth status response.
 * After Tailscale v1.104.7 client/web/auth.go and client/web/web.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/netaddr.h"
#include "engine/engine.h"
#include "ipn/ipn.h"
#include "localapi/localapi_web_internal.h"
#include "netmap/netmap.h"
#include "netmap/netmap_grants.h"
#include "proto/json_write.h"
#include "proto/packet.h"
#include "proto/web_ui.h"
#include <string.h>

static void acl_caps(struct web_identity *who, struct web_conn *c, const struct netmap *map)
{
    struct json_w w;
    json_w_init(&w, c->out, sizeof c->out);
    if (!netmap_grants_values(&w, map, who->node, NULL, WEB_UI_CAP))
        return;
    who->invalid_grants = w.overflow || web_ui_caps_parse(w.buf, w.len, &who->caps);
}

struct web_identity localapi_web_identity(struct web_conn *c)
{
    const struct netmap *map = ipn_netmap();
    struct netaddr source = c->peer;
    (void)engine_forward_identity(&source, PROTO_TCP);
    const struct nm_node *node = netmap_source_node(map, &source);
    const struct nm_user *user = node ? netmap_user(map, node->user) : NULL;
    if (!user)
        return (struct web_identity){.error = "not-using-tailscale"};
    const struct nm_node *self = netmap_self(map);
    struct web_identity who = {.node = node, .user = user};
    if (!self)
        who.error = "missing self node in tailscale status";
    else if (node->tags.first.off)
        who.error = node == self ? "tagged-local-source" : "tagged-remote-source";
    else if (self->tags.first.off)
        acl_caps(&who, c, map);
    else if (self->user != user->id)
        who.error = "not-owner";
    else
        who.caps = WEB_CAP_ALL;
    return who;
}

void localapi_web_reply_auth_status(struct web_conn *c, const struct web_identity *viewer)
{
    const struct netmap *map = ipn_netmap();
    const struct nm_node *self = map ? netmap_self(map) : NULL;
    const int authorized = localapi_web_authorized(c, viewer);
    const char *metric;
    if (authorized)
        metric = viewer->node == self ? "web_client_managing_local" : "web_client_managing_remote";
    else if (!viewer->node || (!viewer->error && viewer->node == self))
        metric = "web_client_viewing_local";
    else if (!viewer->error)
        metric = "web_client_viewing_remote";
    else if (!strcmp(viewer->error, "not-owner"))
        metric = "web_client_viewing_not_owner";
    else
        metric =
            viewer->node == self ? "web_client_viewing_local_tag" : "web_client_viewing_remote_tag";
    localapi_web_metric(metric);
    char text[1152];
    struct json_w w;
    json_w_init(&w, text, sizeof text);
    json_obj(&w);
    json_key_str(&w, "serverMode", "manage");
    json_key_bool(&w, "authorized", viewer->caps && authorized);
    if (viewer->node) {
        const struct nm_prefix *a = netmap_first(map, viewer->node->addresses);
        char ip[NETADDR_TEXT_MAX] = "";
        if (a) {
            struct netaddr addr = prefix_addr(&a->prefix);
            (void)netaddr_format(&addr, ip, sizeof ip);
        }
        json_key(&w, "viewerIdentity");
        json_obj(&w);
        json_key_str(&w, "loginName", netmap_string(map, viewer->user->login));
        json_key_str(&w, "nodeName", netmap_string(map, viewer->node->name));
        json_key_str(&w, "nodeIP", ip);
        if (viewer->user->picture.len)
            json_key_str(&w, "profilePicUrl", netmap_string(map, viewer->user->picture));
        web_ui_caps_write(&w, viewer->caps);
        json_obj_end(&w);
    }
    json_obj_end(&w);
    localapi_web_reply_json(c, &w, NULL);
}
