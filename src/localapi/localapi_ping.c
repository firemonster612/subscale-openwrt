/* Serve LocalAPI ping requests and encode ipnstate.PingResult.
 * Ported from Tailscale ipn/localapi and ipn/ipnlocal.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/flag_integer.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "engine/engine.h"
#include "ipn/ipn.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

static void ping_result(void *ctx, const struct engine_ping_result *r)
{
    struct json_w w;
    localapi_json_init(&w);
    json_obj(&w);
    json_key_str(&w, "IP", r->ip);
    json_key_str(&w, "NodeIP", r->node_ip);
    json_key_str(&w, "NodeName", r->node_name);
    json_key_str(&w, "Err", r->err);
    json_key_seconds(&w, "LatencySeconds", r->latency_us);
    json_key_str(&w, "Endpoint", r->endpoint);
    json_key_str(&w, "PeerRelay", r->peer_relay);
    json_key_u64(&w, "DERPRegionID", r->derp_region);
    json_key_str(&w, "DERPRegionCode", r->derp_code);
    if (r->peerapi_port)
        json_key_u64(&w, "PeerAPIPort", r->peerapi_port);
    if (*r->peerapi_url)
        json_key_str(&w, "PeerAPIURL", r->peerapi_url);
    if (r->local)
        json_key_bool(&w, "IsLocalIP", 1);
    json_obj_end(&w);
    localapi_reply_json(ctx, 200, &w);
}
void localapi_serve_ping(struct localapi_req *r)
{
    char ip_text[LOCALAPI_QUERY_MAX], type[LOCALAPI_QUERY_MAX], size_text[LOCALAPI_QUERY_MAX];
    struct netaddr ip;
    if (!localapi_form_value(r, "ip", ip_text, sizeof ip_text) || !*ip_text) {
        localapi_reply_error(r, 400, "missing 'ip' parameter");
        return;
    }
    if (netaddr_parse(&ip, ip_text)) {
        localapi_reply_error(r, 400, "invalid IP");
        return;
    }
    if (!localapi_form_value(r, "type", type, sizeof type) || !*type) {
        localapi_reply_error(r, 400, "missing 'type' parameter");
        return;
    }
    enum engine_ping_type ping_type = engine_ping_type_parse(type, strlen(type));
    int64_t size = 0;
    if (localapi_form_value(r, "size", size_text, sizeof size_text) && *size_text) {
        if (flag_integer_atoi(size_text, &size)) {
            localapi_reply_error(r, 400, "invalid 'size' parameter");
            return;
        }
        if (size && ping_type != ENGINE_PING_DISCO) {
            localapi_reply_error(r, 400, "'size' parameter is only supported with disco pings");
            return;
        }
        if (size > ENGINE_PING_MAX_SIZE) {
            char msg[80];
            fmt(msg, sizeof msg, "maximum value for 'size' is %u", ENGINE_PING_MAX_SIZE);
            localapi_reply_error(r, 400, msg);
            return;
        }
    }
    localapi_defer(r, engine_ping_cancel);
    engine_ping(ipn_netmap(), &ip, ping_type, size < 0 ? 0 : (int)size, ping_result, r);
}
