/* Resolve a peer endpoint-history query through the installed address ownership. */
#include "base/fmt.h"
#include "base/key.h"
#include "base/netaddr.h"
#include "engine/engine.h"
#include "ipn/ipn.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "magic/magic_debug.h"
#include "netmap/netmap.h"
#include "netmap/netmap_key.h"
#include "proto/json_write.h"
#include <string.h>

/* One step from a copy of the peer's key. */
static int write_peer_changes(struct json_w *w, void *peer_key)
{
    if (magic_debug_peer_changes(w, peer_key))
        w->overflow = 1;
    return 0;
}
_Static_assert(sizeof(struct node_public) <= LOCALAPI_STEP_CURSOR_MAX,
               "a node key fits a stepped reply's cursor");
static const struct localapi_steps peer_changes = {.step = write_peer_changes,
                                                   .indent = "\t",
                                                   .type = "application/json",
                                                   .ending = JSON_WINDOW_NEWLINE};

void localapi_serve_debug_peer_changes(struct localapi_req *r)
{
    char text[LOCALAPI_QUERY_MAX], error[384];
    (void)localapi_form_value(r, "ip", text, sizeof text);
    if (!*text) {
        localapi_reply_error(r, 400, "missing 'ip' parameter");
        return;
    }
    struct netaddr ip;
    if (netaddr_parse(&ip, text)) {
        localapi_reply_error(r, 400, "invalid IP");
        return;
    }
    const struct netmap *m = ipn_netmap();
    const struct nm_node *peer = m ? engine_peer_for_ip(m, &ip) : NULL;
    if (!peer) {
        localapi_reply_error(r, 500, "no matching peer");
        return;
    }
    if (peer == netmap_self(m)) {
        fmt(error, sizeof error, "%s is local Tailscale IP", text);
        localapi_reply_error(r, 500, error);
        return;
    }
    struct json_w w;
    json_w_init(&w, NULL, 0);
    const char *message = magic_debug_peer_changes(&w, netmap_node_key(peer));
    if (message) {
        fmt(error, sizeof error, "getting endpoint changes: %s", message);
        localapi_reply_error(r, 500, error);
        return;
    }
    localapi_reply_steps(r, &peer_changes, netmap_node_key(peer), sizeof(struct node_public));
}
