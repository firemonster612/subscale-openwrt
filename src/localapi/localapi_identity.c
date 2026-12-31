/* Identity lookups, after ipn/localapi and ipn/ipnlocal.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/key.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include "engine/engine.h"
#include "ipn/ipn.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "netmap/netmap.h"
#include "netmap/netmap_grants.h"
#include "netmap/netmap_json.h"
#include "netmap/netmap_key.h"
#include "proto/json_write.h"
#include "proto/packet.h"
#include <stdint.h>
#include <string.h>

const struct nm_node *localapi_node_by_id(const struct netmap *m, int64_t id)
{
    if (!m)
        return NULL;
    const struct nm_node *self = netmap_self(m);
    if (self && self->id == id)
        return self;
    for (const struct nm_node *n = netmap_first(m, netmap_state(m)->peers); n;
         n = netmap_next(m, n))
        if (n->id == id)
            return n;
    return NULL;
}
static int query_id(struct localapi_req *r, int64_t *id)
{
    char text[LOCALAPI_QUERY_MAX];
    const char *v = localapi_form_value(r, "id", text, sizeof text);
    uint64_t value;
    if (!v || parse_u64(v + (*v == '+'), strlen(v) - (*v == '+'), 10, &value) || !value ||
        value > INT64_MAX) {
        localapi_reply_error(r, 400, "invalid 'id' parameter");
        return -1;
    }
    *id = (int64_t)value;
    return 0;
}
void localapi_serve_peer_by_id(struct localapi_req *r)
{
    int64_t id;
    if (query_id(r, &id))
        return;
    const struct netmap *m = ipn_netmap();
    const struct nm_node *node = localapi_node_by_id(m, id);
    if (!node) {
        localapi_reply_error(r, 404, "no peer with that NodeID");
        return;
    }
    struct json_w w;
    localapi_json_init(&w);
    netmap_json_node(&w, m, node);
    localapi_reply_json_indented(r, 200, &w);
}
void localapi_serve_user_profile(struct localapi_req *r)
{
    int64_t id;
    if (query_id(r, &id))
        return;
    const struct netmap *m = ipn_netmap();
    const struct nm_user *user = netmap_user(m, id);
    if (!user) {
        localapi_reply_error(r, 404, "no user with that UserID");
        return;
    }
    struct json_w w;
    localapi_json_init(&w);
    netmap_json_user(&w, m, user);
    localapi_reply_json_indented(r, 200, &w);
}

static int parse_address(struct netaddr *a, char *s)
{
    if (!netaddr_parse(a, s)) {
        netaddr_unmap(a);
        return 0;
    }
    char *host = s, *port;
    if (*s == '[') {
        host++;
        char *end = strchr(host, ']');
        if (!end || end[1] != ':')
            return -1;
        *end = 0;
        port = end + 2;
    } else {
        port = strrchr(s, ':');
        if (!port)
            return -1;
        *port++ = 0;
        if (strchr(host, ':'))
            return -1;
    }
    uint64_t p;
    if (netaddr_parse(a, host) || parse_u64(port, strlen(port), 10, &p) || p > 65535)
        return -1;
    netaddr_unmap(a);
    a->port = (uint16_t)p;
    return 0;
}
static const struct nm_node *find_node(struct localapi_req *r, const struct netmap *m)
{
    char text[LOCALAPI_QUERY_MAX];
    const char *v = localapi_form_value(r, "addr", text, sizeof text);
    struct netaddr a = {0};
    struct node_public key, *keyp = NULL;
    if (!v || !*v) {
        localapi_reply_error(r, 400, "missing 'addr' parameter");
        return NULL;
    }
    if (!strncmp(v, LIT("nodekey:"))) {
        if (parse_key_text(key.b, "nodekey:", v)) {
            localapi_reply_error(r, 400, "invalid nodekey in 'addr' parameter");
            return NULL;
        }
        keyp = &key;
    } else if (parse_address(&a, text)) {
        localapi_reply_error(r, 400, "invalid 'addr' parameter");
        return NULL;
    }
    if (!keyp) {
        const char *proto = localapi_form_value(r, "proto", text, sizeof text);
        uint8_t ip_proto = 0;
        if (!proto || !*proto || !strcmp(proto, "tcp"))
            ip_proto = PROTO_TCP;
        else if (!strcmp(proto, "udp"))
            ip_proto = PROTO_UDP;
        (void)engine_forward_identity(&a, ip_proto);
        const struct nm_node *node = netmap_source_node(m, &a);
        if (node)
            return node;
    }
    const struct nm_node *self = keyp && m ? netmap_self(m) : NULL;
    if (self && key_node_equal(netmap_node_key(self), keyp))
        return self;
    const struct nm_node *peer = keyp && m ? netmap_peer(m, keyp) : NULL;
    if (peer)
        return peer;
    localapi_reply_error(r, 404, "no match for IP:port");
    return NULL;
}
static int destination(struct localapi_req *r, const struct netmap *m, const struct nm_node *node,
                       struct netaddr *out)
{
    const struct nm_prefix *src = netmap_first(m, node->addresses);
    if (!src)
        return 0;
    char text[LOCALAPI_QUERY_MAX];
    const char *svc = localapi_form_value(r, "svc_name", text, sizeof text);
    if (svc && *svc) {
        size_t n = strlen(svc);
        int valid =
            n > 4 && n <= 67 && !strncmp(svc, LIT("svc:")) && svc[4] != '-' && svc[n - 1] != '-';
        for (size_t i = 4; i < n; i++)
            if (!(ascii_is_alnum(svc[i]) || svc[i] == '-'))
                valid = 0;
        if (!valid) {
            localapi_reply_error(r, 400, "invalid svc_name");
            return -1;
        }
        localapi_service_address(m, svc, src->prefix.family, out);
        return 1;
    }
    const char *dst = localapi_form_value(r, "dst_ip", text, sizeof text);
    if (!dst || !*dst)
        return 0;
    if (!netaddr_parse(out, dst))
        return 1;
    localapi_reply_error(r, 400, "invalid dst_ip");
    return -1;
}
void localapi_serve_whois(struct localapi_req *r)
{
    const struct netmap *m = ipn_netmap();
    const struct nm_node *node = find_node(r, m);
    if (!node)
        return;
    const struct nm_user *user = netmap_user(m, node->user);
    if (!user) {
        char addr[LOCALAPI_QUERY_MAX];
        const char *v = localapi_form_value(r, "addr", addr, sizeof addr);
        if (!v || strncmp(v, LIT("nodekey:")) != 0) {
            localapi_reply_error(r, 404, "no match for IP:port");
            return;
        }
    }
    struct netaddr dst;
    int have_dst = destination(r, m, node, &dst);
    if (have_dst < 0)
        return;
    struct json_w w;
    localapi_json_init(&w);
    json_obj(&w);
    json_key(&w, "Node");
    netmap_json_node(&w, m, node);
    json_key(&w, "UserProfile");
    netmap_json_user(&w, m, user);
    json_key(&w, "CapMap");
    netmap_grants_json(&w, m, node, have_dst ? &dst : NULL);
    json_obj_end(&w);
    localapi_reply_json_marshaled(r, &w);
}
