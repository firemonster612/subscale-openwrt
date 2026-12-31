/* LocalAPI handlers that read and drive the backend: prefs, check-prefs,
 * start, login-interactive and logout. */
#include "control/control.h"
#include "crypto/crypto.h"
#include "ipn/ipn.h"
#include "ipn/ipn_appc.h"
#include "ipn/ipn_policy.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "prefs/ipn_prefs.h"
#include "proto/json.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static void respond_prefs(struct localapi_req *r)
{
    struct json_w w;
    localapi_json_init(&w);
    ipn_prefs_write(&w, ipn_current_prefs(), IPN_PREFS_SANITIZED, NULL);
    localapi_reply_json_indented(r, 200, &w);
}

void localapi_serve_prefs(struct localapi_req *r)
{
    if (!strcmp(localapi_method(r), "PATCH")) {
        size_t len;
        const char *body = localapi_body(r, &len);
        struct ipn_prefs p;
        ipn_prefs_mask mask = {0};
        ipn_prefs_clear(&p, IPN_ROUTES_INPUT); /* new(ipn.MaskedPrefs): zero, not defaults */
        if (ipn_prefs_parse(&p, mask, body, len)) {
            localapi_reply_error(r, 400, "invalid JSON body");
            return;
        }
        if (!localapi_reserve_large_reply(r))
            return;
        if (mask[IPF_ADVERTISE_ROUTES])
            ipn_appc_clear_routes();
        const char *err = mask[IPF_INTERNAL_EXIT_NODE_PRIOR]
            ? "can't set Internal fields"
            : ipn_edit_prefs_reason(&p, mask, localapi_reason(r));
        if (err) {
            localapi_reply_member(r, 400, "Error", err);
            return;
        }
    }
    respond_prefs(r);
}

void localapi_serve_check_prefs(struct localapi_req *r)
{
    struct ipn_prefs p;
    size_t len;
    const char *body = localapi_body(r, &len);
    ipn_prefs_clear(&p, IPN_ROUTES_INPUT);
    if (ipn_prefs_parse(&p, NULL, body, len)) {
        localapi_reply_error(r, 400, "invalid JSON body");
        return;
    }
    localapi_reply_member(r, 200, "Error", ipn_check_prefs(&p));
}

/* ipn.Options: {"FrontendLogID","UpdatePrefs","AuthKey"}. */
struct start_req {
    struct ipn_prefs_parser pp;
    struct json_path path;
    char authkey[CONTROL_AUTHKEY_MAX];
    int in_prefs, have_prefs;
    struct ipn_prefs prefs;
};
/* The request start parses, too large for the stack. */
static struct start_req localapi_start_request;
static int start_cb(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    struct start_req *r = ctx;
    if (r->in_prefs) {
        enum ipn_prefs_step step = ipn_prefs_token(&r->pp, t, s, n, truncated);
        if (step == IPN_PREFS_DONE)
            r->in_prefs = 0;
        return step == IPN_PREFS_FAILED;
    }
    if (truncated)
        return 1;
    int depth = r->path.depth; /* before this token */
    const char *key = r->path.key[1];
    if (depth == 1 && !strcmp(key, "UpdatePrefs") && (t == JSON_OBJ || t == JSON_NULL)) {
        r->have_prefs = t == JSON_OBJ;
        r->in_prefs = ipn_prefs_token(&r->pp, t, s, n, 0) == IPN_PREFS_MORE;
        return 0;
    }
    if (depth == 1 && !strcmp(key, "AuthKey") && t == JSON_STR) {
        if (n >= sizeof r->authkey)
            return 1;
        memcpy(r->authkey, s, n);
        r->authkey[n] = 0;
        return 0;
    }
    json_path_token(&r->path, t, s, n);
    return !depth && t != JSON_OBJ; /* the document must be an object */
}

void localapi_serve_start(struct localapi_req *r)
{
    struct start_req *s = &localapi_start_request;
    char scratch[IPN_PREFS_TOKEN_CAP];
    struct json_parser jp;
    size_t len;
    const uint8_t *body = (const uint8_t *)localapi_body(r, &len);
    memset(s, 0, offsetof(struct start_req, prefs));
    ipn_prefs_clear(&s->prefs, IPN_ROUTES_INPUT);
    ipn_prefs_parser_init(&s->pp, &s->prefs, NULL);
    json_init(&jp, scratch, sizeof scratch, start_cb, s);
    int bad = json_feed(&jp, body, len) < 0 || json_feed(&jp, NULL, 0) != JSON_DONE;
    const char *err = NULL;
    if (!bad)
        err = ipn_store_error() ? "cannot start backend when state store is unhealthy"
                                : ipn_start(s->have_prefs ? &s->prefs : NULL, s->authkey);
    /* The backend keeps its own copy of the key; a wrapped one holds a private key. */
    crypto_wipe(s->authkey, sizeof s->authkey);
    crypto_wipe(scratch, sizeof scratch);
    if (bad) {
        localapi_reply_error(r, 400, "invalid JSON body");
        return;
    }
    if (err) {
        localapi_reply_error(r, 500, err);
        return;
    }
    localapi_reply_no_content(r);
}

void localapi_serve_login_interactive(struct localapi_req *r)
{
    const char *err = ipn_login_interactive();
    if (err)
        localapi_reply_error(r, 500, err);
    else
        localapi_reply_no_content(r);
}

static void logout_done(void *ctx, const char *err)
{
    if (err)
        localapi_reply_error(ctx, 500, err);
    else
        localapi_reply_no_content(ctx);
}

void localapi_serve_logout(struct localapi_req *r)
{
    struct ipn_prefs p = *ipn_current_prefs(); /* shares the routes, which it leaves alone */
    ipn_prefs_mask mask = {0};
    mask[IPF_WANT_RUNNING] = 1;
    p.want_running = 0;
    const char *err = ipn_policy_check(&p, mask, localapi_reason(r));
    if (err) {
        localapi_reply_error(r, 500, err);
        return;
    }
    localapi_defer(r, ipn_logout_cancel);
    ipn_logout(logout_done, r);
}
