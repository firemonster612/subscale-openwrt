/* Taildrop's sorted file-targets LocalAPI view of tailcfg nodes.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/dnsmsg.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "ipn/ipn.h"
#include "ipn/ipn_state.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "netmap/netmap.h"
#include "netmap/netmap_json.h"
#include "proto/json_write.h"
#include "taildrop/taildrop.h"
#include <stdint.h>
#include <string.h>

const char *localapi_file_target_error(void)
{
    if (ipn_state() != IPN_RUNNING)
        return "not connected to the tailnet";
    if (!taildrop_enabled(ipn_netmap()))
        return "file sharing not enabled by Tailscale admin";
    return NULL;
}
struct targets_cursor {
    int64_t id;
    char name[DNSMSG_NAME_MAX + 2]; /* a fully qualified DNS name, with dot and NUL */
    uint8_t started;
};
_Static_assert(sizeof(struct targets_cursor) <= LOCALAPI_ARRAY_CURSOR_MAX,
               "the targets cursor fits the array reply");

static int target_before(const char *a, int64_t aid, const char *b, int64_t bid)
{
    int order = strcmp(a, b);
    return order < 0 || (!order && aid < bid);
}

static const struct nm_node *next_target(const struct netmap *m, const struct targets_cursor *c)
{
    const struct nm_node *next = NULL;
    for (const struct nm_node *n = m ? netmap_first(m, netmap_state(m)->peers) : NULL; n;
         n = netmap_next(m, n)) {
        const char *name = netmap_string(m, n->name);
        if ((!c->started || target_before(c->name, c->id, name, n->id)) &&
            (!next || target_before(name, n->id, netmap_string(m, next->name), next->id)) &&
            taildrop_target(m, n))
            next = n;
    }
    return next;
}

static void write_target(struct json_w *w, const struct netmap *m, const struct nm_node *node)
{
    struct netaddr a;
    netmap_peerapi(m, node, &a);
    char host[80], url[96];
    netaddr_format_port(&a, host, sizeof host);
    fmt(url, sizeof url, "http://%s", host);
    json_obj(w);
    json_key(w, "Node");
    netmap_json_node(w, m, node);
    json_key_str(w, "PeerAPIURL", url);
    json_obj_end(w);
}

static int write_target_step(struct json_w *w, void *cursor)
{
    struct targets_cursor *c = cursor;
    const struct netmap *m = ipn_netmap();
    const struct nm_node *n = next_target(m, c);
    if (!n)
        return 0;
    const char *name = netmap_string(m, n->name);
    size_t len = strlen(name);
    if (len >= sizeof c->name) {
        w->overflow = 1;
        return 0;
    }
    write_target(w, m, n);
    memcpy(c->name, name, len + 1);
    c->id = n->id;
    c->started = 1;
    return 1;
}

static size_t targets_piece(struct localapi_req *r, char *out, size_t cap)
{
    return localapi_array_steps_piece(r, out, cap, write_target_step);
}

void localapi_serve_file_targets(struct localapi_req *r)
{
    const char *err = localapi_file_target_error();
    if (err)
        localapi_reply_member(r, 500, "Error", err);
    else
        localapi_stream(r, targets_piece);
}
