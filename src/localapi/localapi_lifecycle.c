/* LocalAPI lifecycle, mobile no-ops and Go profiling's unavailable-platform stub.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/loop.h"
#include "ipn/ipn.h"
#include "ipn/ipn_config.h"
#include "ipn/ipn_policy.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "os/udp_gro.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

void localapi_serve_shutdown(struct localapi_req *r)
{
    if (!ipn_policy_bool(IPN_POLICY_ALLOW_TAILSCALED_RESTART)) {
        localapi_reply_error(r, 403, "shutdown access denied by policy");
        return;
    }
    localapi_reply_bytes(r, 200, NULL, "", 0);
    loop_stop();
}

void localapi_serve_disconnect_control(struct localapi_req *r)
{
    ipn_disconnect_control();
    localapi_reply_bytes(r, 200, NULL, "", 0);
}

void localapi_serve_reload_config(struct localapi_req *r)
{
    int reloaded = ipn_config_reload();
    if (reloaded < 0) {
        /* v1.104.7 returns before encoding its error response. */
        localapi_reply_bytes(r, 200, NULL, "", 0);
        return;
    }
    struct json_w w;
    localapi_json_init(&w);
    json_obj(&w);
    json_key_bool(&w, "Reloaded", reloaded);
    json_key_str(&w, "Err", "");
    json_obj_end(&w);
    localapi_reply_json(r, 200, &w);
}

/* Whether the body is one JSON object or null, which is all the mobile handlers check. */
static int body_is_object(struct localapi_req *r)
{
    size_t len;
    const char *body = localapi_body(r, &len);
    return json_value_object_or_null(body, len);
}

void localapi_serve_push_message(struct localapi_req *r)
{
    if (body_is_object(r))
        localapi_reply_no_content(r);
    else
        localapi_reply_error(r, 400, "failed to decode JSON body: unexpected EOF");
}

void localapi_serve_push_device_token(struct localapi_req *r)
{
    if (body_is_object(r))
        localapi_reply_bytes(r, 200, NULL, "", 0);
    else
        localapi_reply_error(r, 400, "invalid JSON body");
}

void localapi_serve_pprof(struct localapi_req *r)
{
    localapi_reply_error(r, 503, "not implemented on this platform");
}

#ifndef UTS_OMIT_GRO
void localapi_serve_set_udp_gro(struct localapi_req *r)
{
    char warning[512];
    if (ipn_tun())
        udp_gro_set(warning, sizeof warning);
    else {
        static const char userspace[] = "UDP GRO forwarding cannot be enabled in userspace mode";
        memcpy(warning, userspace, sizeof userspace);
    }
    localapi_reply_member(r, 200, "Warning", warning);
}
#endif
