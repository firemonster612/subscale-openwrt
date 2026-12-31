/* Bound LocalAPI identity, attribute and key-expiry control round trips.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/fmt.h"
#include "base/utf8.h"
#include "ipn/ipn.h"
#include "ipn/ipn_control_rpc.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "proto/http1.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include <stdint.h>
#include <string.h>

/* The ipn_rpc_operation in flight. */
LOCALAPI_STATE(pending_operation, unsigned);

/* Fits in the existing bounded Noise RPC, including the JSON wrapper. */
enum {
    ID_TOKEN_AUDIENCE_MAX = 3072,
    QUERY_FEATURE_MAX = 3072
};

static char *trim_space(char *text)
{
    char *first = NULL, *end = text;
    size_t len = strlen(text);
    for (size_t i = 0; i < len;) {
        uint32_t cp = 0xfffd;
        unsigned n = utf8_decode((const uint8_t *)text + i, len - i, &cp);
        if (!n)
            n = 1;
        /* Unicode White_Space, as Go's strings.TrimSpace. */
        int space = (cp >= 9 && cp <= 13) || cp == 0x20 || cp == 0x85 || cp == 0xa0 ||
            cp == 0x1680 || (cp >= 0x2000 && cp <= 0x200a) || cp == 0x2028 || cp == 0x2029 ||
            cp == 0x202f || cp == 0x205f || cp == 0x3000;
        if (!space) {
            if (!first)
                first = text + i;
            end = text + i + n;
        }
        i += n;
    }
    *end = 0;
    return first ? first : end;
}

static void completed(void *ctx, unsigned status, const char *body, size_t len)
{
    struct localapi_req *r = ctx;
    unsigned *operation = pending_operation(r);
    if (!status) {
        const char *err = UTS_HAS_SERVE && *operation == IPN_QUERY_FEATURE && body
            ? body
            : "control request failed";
        localapi_reply_error(r, *operation == IPN_SET_EXPIRY ? 400 : 500, err);
        return;
    }
    if (UTS_HAS_SERVE && *operation == IPN_QUERY_FEATURE) {
        localapi_reply_bytes(r, status, "application/json", body, len);
        return;
    }
    if (*operation == IPN_ID_TOKEN) {
        localapi_reply_bytes(r, status, "text/plain; charset=utf-8", body, len);
        return;
    }
    if (status != 200) {
        char error[1024];
        if (*operation == IPN_SET_EXPIRY)
            fmt(error, sizeof error, "register request: http %u: %.*s", status,
                (int)(len > 200 ? 200 : len), body);
        else
            fmt(error, sizeof error, "HTTP error from control plane: %u %s: %.*s", status,
                http1_reason(status), (int)len, body);
        localapi_reply_error(r, *operation == IPN_SET_EXPIRY ? 400 : 500, error);
        return;
    }
    if (*operation == IPN_SET_EXPIRY) {
        char error[512];
        size_t n;
        const char *v = json_value_member(body, len, "Error", &n);
        if (v && !json_value_string(v, n, error, sizeof error) && *error) {
            localapi_reply_error(r, 400, error);
            return;
        }
        localapi_reply_bytes(r, 200, "text/plain", "done\n", 5);
    } else
        localapi_reply_bytes(r, 200, "application/json", "{}\n", 3);
}

static void send_request(struct localapi_req *r, enum ipn_rpc_operation operation,
                         const char *value, size_t n)
{
    unsigned *saved = pending_operation(r);
    *saved = (unsigned)operation;
    const char *err = ipn_rpc(operation, value, n, completed, r);
    if (err)
        localapi_reply_error(r, operation == IPN_SET_EXPIRY ? 400 : 500, err);
    else
        localapi_defer(r, ipn_rpc_cancel);
}

#ifndef UTS_OMIT_SERVE
void localapi_serve_query_feature(struct localapi_req *r)
{
    char value[QUERY_FEATURE_MAX + 1];
    const char *feature = localapi_form_value(r, "feature", value, sizeof value);
    if (!feature || !*feature) {
        localapi_reply_error(r, 500, "missing feature");
        return;
    }
    if (!ipn_netmap()) {
        localapi_reply_error(r, 503, "no netmap");
        return;
    }
    send_request(r, IPN_QUERY_FEATURE, feature, strlen(feature));
}
#endif

void localapi_serve_id_token(struct localapi_req *r)
{
    if (!ipn_netmap()) {
        localapi_reply_error(r, 503, "no netmap");
        return;
    }
    char value[ID_TOKEN_AUDIENCE_MAX + 1];
    const char *audience = localapi_form_value(r, "aud", value, sizeof value);
    if (audience)
        audience = trim_space(value);
    if (!audience || !*audience) {
        localapi_reply_error(r, 400, "no audience requested");
        return;
    }
    send_request(r, IPN_ID_TOKEN, audience, strlen(audience));
}

void localapi_serve_device_attrs(struct localapi_req *r)
{
    size_t len;
    const char *body = localapi_body(r, &len);
    if (!json_value_object_or_null(body, len)) {
        localapi_reply_error(r, 400, "unexpected EOF");
        return;
    }
    send_request(r, IPN_DEVICE_ATTRS, body, len);
}

void localapi_serve_set_expiry(struct localapi_req *r)
{
    char value[LOCALAPI_QUERY_MAX];
    const char *expiry = localapi_form_value(r, "expiry", value, sizeof value);
    if (!expiry || !*expiry) {
        localapi_reply_error(r, 400, "missing 'expiry' parameter, a unix timestamp");
        return;
    }
    int64_t sec;
    if (*expiry == '+')
        expiry++;
    if (json_parse_i64(expiry, strlen(expiry), &sec)) {
        localapi_reply_error(r, 400, "can't parse expiry time, expects a unix timestamp");
        return;
    }
    char when[64];
    size_t n = fmt_time(when, sizeof when, sec, 0, 0);
    send_request(r, IPN_SET_EXPIRY, when, n);
}
