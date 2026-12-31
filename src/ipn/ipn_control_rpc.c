/* Identity, device attribute and expiry requests to control over the current Noise session. */
#include "ipn/ipn_control_rpc.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "control/control.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "netmap/netmap.h"
#include "netmap/netmap_key.h"
#include "proto/json_write.h"
#include "tailcfg/tailcfg.h"
#include <stdint.h>
#include <string.h>

/* Each operation's request: the version and value members (raw JSON or a string) after
 * NodeKey, whether Hostinfo follows, and where it goes. */
static const struct rpc_kind {
    const char *version_key, *value_key, *method, *path;
    enum control_request_style style;
    uint8_t raw_value, with_hostinfo;
} rpc_kinds[] = {
    [IPN_ID_TOKEN] = {.version_key = "CapVersion",
                      .value_key = "Audience",
                      .method = "POST",
                      .path = "/machine/id-token",
                      .style = CONTROL_REQUEST_RAW},
    [IPN_DEVICE_ATTRS] = {.version_key = "Version",
                          .value_key = "Update",
                          .method = "PATCH",
                          .path = "/machine/set-device-attr",
                          .style = CONTROL_REQUEST_JSON,
                          .raw_value = 1},
    [IPN_SET_EXPIRY] = {.version_key = "Version",
                        .value_key = "Expiry",
                        .method = "POST",
                        .path = "/machine/register",
                        .style = CONTROL_REQUEST_REGISTER,
                        .with_hostinfo = 1},
#ifndef UTS_OMIT_SERVE
    [IPN_QUERY_FEATURE] = {.value_key = "Feature",
                           .method = "POST",
                           .path = "/machine/feature/query",
                           .style = CONTROL_REQUEST_FEATURE},
#endif
};

void ipn_rpc_cancel(void *ctx)
{
    control_noise_cancel(ctx);
}

const char *ipn_rpc(enum ipn_rpc_operation operation, const char *value, size_t len,
                    control_rpc_cb *done, void *ctx)
{
    const int query_feature = UTS_HAS_SERVE && operation == IPN_QUERY_FEATURE;
    if (!ipn_control_running())
        return query_feature ? "no client" : "not running";
    if (!query_feature && !ipn_have_node_key())
        return "no node key";
    const struct rpc_kind *kind = &rpc_kinds[operation];
    char body[CONTROL_FETCH_BODY], key[73];
    struct json_w w;
    json_w_init(&w, body, sizeof body);
    json_obj(&w);
    if (query_feature) {
        const struct netmap *m = ipn_netmap();
        const struct nm_node *self = m ? netmap_self(m) : NULL;
        if (!self)
            return "no netmap";
        json_key(&w, kind->value_key);
        json_str(&w, value, len);
        fmt_key(key, "nodekey:", netmap_node_key(self)->b);
        json_key_str(&w, "NodeKey", key);
    } else {
        ipn_node_public_text(key);
        json_key_str(&w, "NodeKey", key);
        json_key(&w, kind->version_key);
        json_raw(&w, TS_CAP_VERSION, sizeof TS_CAP_VERSION - 1);
        json_key(&w, kind->value_key);
        if (kind->raw_value)
            json_raw(&w, value, len);
        else
            json_str(&w, value, len);
    }
    if (kind->with_hostinfo) {
        const char *hostinfo = ipn_hostinfo_json();
        json_key(&w, "Hostinfo");
        json_raw(&w, hostinfo, strlen(hostinfo));
    }
    json_obj_end(&w);
    if (w.overflow)
        return "control request too large";
    const struct control_rpc request = {.method = kind->method,
                                        .path = kind->path,
                                        .body = body,
                                        .len = w.len,
                                        .style = kind->style};
    return control_noise_request(&request, done, ctx) ? "control request unavailable" : NULL;
}
