/* Tailnet lock's write endpoints, as ipn/localapi/tailnetlock.go: tka/init, tka/sign,
 * tka/modify, tka/affected-sigs, tka/disable, tka/force-local-disable,
 * tka/generate-recovery-aum, tka/cosign-recovery-aum, tka/submit-recovery-aum and
 * tka/wrap-preauth-key. The route table checks write
 * access and the method; the backend (ipn_tka_change.c) decodes the body and runs the
 * change. Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "ipn/ipn.h"
#include "ipn/ipn_tka.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <string.h>

/* How a route answers its change's success, kept in the request's state while it runs. */
typedef void change_reply(struct localapi_req *r, const char *text, size_t n);
LOCALAPI_STATE(pending_reply, change_reply *);

/* tka/init answers with the new status, as tka/status does. */
static void reply_status(struct localapi_req *r, const char *text, size_t n)
{
    (void)text;
    (void)n;
    localapi_serve_tka_status(r);
}
static void reply_empty(struct localapi_req *r, const char *text, size_t n)
{
    (void)text;
    (void)n;
    localapi_reply_bytes(r, 200, NULL, "", 0);
}
static void reply_no_content(struct localapi_req *r, const char *text, size_t n)
{
    (void)text;
    (void)n;
    localapi_reply_no_content(r);
}
static void reply_aum(struct localapi_req *r, const char *aum, size_t n)
{
    localapi_reply_bytes(r, 200, "application/octet-stream", aum, n);
}
static void reply_text(struct localapi_req *r, const char *text, size_t n)
{
    localapi_reply_bytes(r, 200, "text/plain; charset=utf-8", text, n);
}
static void reply_json(struct localapi_req *r, const char *text, size_t n)
{
    struct json_w w;
    localapi_json_init(&w);
    json_raw(&w, text, n);
    localapi_reply_json_marshaled(r, &w);
}

/* A failure's text carries the route's prefix (initialization failed: ...). */
static void answered(void *ctx, enum ipn_tka_result result, const char *text, size_t n)
{
    struct localapi_req *r = ctx;
    change_reply *reply = *pending_reply(r);
    char msg[640];
    switch (result) {
    case IPN_TKA_CHANGE_DONE:
        reply(r, text, n);
        break;
    case IPN_TKA_CHANGE_BAD_REQUEST:
        fmt(msg, sizeof msg, "%.*s", (int)n, text);
        localapi_reply_error(r, 400, msg);
        break;
    case IPN_TKA_CHANGE_FORBIDDEN:
        localapi_reply_error(r, 403, "Tailnet Lock is not supported on your pricing plan");
        break;
    default:
        fmt(msg, sizeof msg, "%.*s", (int)n, text);
        localapi_reply_error(r, result == IPN_TKA_CHANGE_REJECTED ? 400 : 500, msg);
    }
}

static void serve_change(struct localapi_req *r, enum ipn_tka_change_op op, change_reply *reply)
{
    size_t n;
    const char *body = localapi_body(r, &n);
    *pending_reply(r) = reply;
    localapi_defer(r, ipn_tka_change_cancel);
    ipn_tka_change(op, body, n, answered, r);
}

void localapi_serve_tka_init(struct localapi_req *r)
{
    serve_change(r, IPN_TKA_INIT, reply_status);
}

void localapi_serve_tka_sign(struct localapi_req *r)
{
    serve_change(r, IPN_TKA_SIGN, reply_empty);
}

void localapi_serve_tka_modify(struct localapi_req *r)
{
    serve_change(r, IPN_TKA_MODIFY, reply_no_content);
}

void localapi_serve_tka_affected_sigs(struct localapi_req *r)
{
    size_t n;
    localapi_body(r, &n);
    if (n > IPN_TKA_KEY_ID_MAX) /* the reference's text past its 2048 bytes */
        localapi_reply_error(r, 400, "reading body");
    else
        serve_change(r, IPN_TKA_AFFECTED_SIGS, reply_json);
}

void localapi_serve_tka_disable(struct localapi_req *r)
{
    serve_change(r, IPN_TKA_DISABLE, reply_empty);
}

void localapi_serve_tka_generate_recovery(struct localapi_req *r)
{
    serve_change(r, IPN_TKA_GENERATE_RECOVERY, reply_aum);
}

void localapi_serve_tka_cosign_recovery(struct localapi_req *r)
{
    serve_change(r, IPN_TKA_COSIGN_RECOVERY, reply_aum);
}

void localapi_serve_tka_submit_recovery(struct localapi_req *r)
{
    serve_change(r, IPN_TKA_SUBMIT_RECOVERY, reply_empty);
}

void localapi_serve_tka_wrap_preauth_key(struct localapi_req *r)
{
    serve_change(r, IPN_TKA_WRAP_PREAUTH_KEY, reply_text);
}

void localapi_serve_tka_local_disable(struct localapi_req *r)
{
    char msg[256];
    size_t n;
    const char *body = localapi_body(r, &n);
    if (!json_value_object_or_null(body, n)) { /* json.Decoder into struct{} */
        localapi_reply_error(r, 400, "invalid JSON body");
        return;
    }
    const char *err = ipn_tka_local_disable();
    if (err) {
        fmt(msg, sizeof msg, "tailnet-lock local disable failed: %s", err);
        localapi_reply_error(r, 400, msg);
    } else
        localapi_reply_bytes(r, 200, NULL, "", 0);
}
