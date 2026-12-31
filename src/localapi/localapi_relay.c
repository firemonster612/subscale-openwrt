/* debug-peer-relay-sessions: the peer relay server's status.ServerStatus, written as the
 * reference's handler writes json.Marshal output without a content type. */
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "proto/json_write.h"
#include "relay/relay.h"

void localapi_serve_peer_relay_sessions(struct localapi_req *r)
{
    struct json_w w;
    localapi_json_init(&w);
    relay_status(&w);
    localapi_reply_bytes(r, 200, "text/plain; charset=utf-8", w.buf, w.len);
}
