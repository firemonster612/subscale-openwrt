/* Tailnet lock's read endpoints, as ipn/localapi/tailnetlock.go (tka/status, tka/log,
 * tka/verify-deeplink) and
 * feature/tailnetlock's c2n /debug/tka/log. Ported from Tailscale v1.104.7,
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/flag_integer.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/log.h"
#include "base/url.h"
#include "ipn/ipn.h"
#include "ipn/ipn_tka.h"
#include "localapi/localapi_c2n.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

enum {
    LOG_LIMIT = 50,     /* tka/log's and c2n's default */
    C2N_LOG_MAX = 1000, /* c2n's maxC2NLogLimit */
};

/* json.MarshalIndent with a tab. */
static int write_status(struct json_w *w, void *cursor)
{
    (void)cursor;
    ipn_tka_status(w);
    return 0;
}
static const struct localapi_steps status = {
    .step = write_status, .indent = "\t", .type = "application/json"};

void localapi_serve_tka_status(struct localapi_req *r)
{
    localapi_reply_steps(r, &status, NULL, 0);
}

static int write_log(struct json_w *w, void *cursor)
{
    return ipn_tka_log_step(w, cursor);
}
_Static_assert(sizeof(struct ipn_tka_log_cursor) <= LOCALAPI_STEP_CURSOR_MAX,
               "the log cursor fits a stepped reply");
static const struct localapi_steps log_reply = {
    .step = write_log, .indent = "\t", .type = "application/json"};

void localapi_serve_tka_log(struct localapi_req *r)
{
    char text[LOCALAPI_QUERY_MAX];
    int64_t limit = LOG_LIMIT;
    const char *v = localapi_form_value(r, "limit", text, sizeof text);
    const char *bad = v && *v ? flag_integer_atoi(v, &limit) : NULL;
    if (bad) {
        char quoted[2 * LOCALAPI_QUERY_MAX], msg[3 * LOCALAPI_QUERY_MAX];
        flag_quote(quoted, sizeof quoted, v);
        fmt(msg, sizeof msg, "parsing 'limit' parameter: strconv.Atoi: parsing %s: %s", quoted,
            bad);
        localapi_reply_error(r, 400, msg);
    } else if (!ipn_tka_active())
        localapi_reply_error(r, 500, "reading log failed: tailnet-lock is not active");
    else {
        struct ipn_tka_log_cursor cursor;
        ipn_tka_log_start(&cursor, limit);
        localapi_reply_steps(r, &log_reply, &cursor, sizeof cursor);
    }
}

static int write_deeplink(struct json_w *w, void *cursor)
{
    (void)cursor;
    ipn_tka_verify_deeplink(w);
    return 0;
}
static const struct localapi_steps deeplink = {
    .step = write_deeplink, .indent = "\t", .type = "application/json"};

void localapi_serve_tka_verify_deeplink(struct localapi_req *r)
{
    size_t n;
    const char *body = localapi_body(r, &n);
    if (ipn_tka_deeplink_request(body, n))
        localapi_reply_error(r, 400, "invalid JSON for verifyRequest body");
    else
        localapi_reply_steps(r, &deeplink, NULL, 0);
}

#ifndef UTS_OMIT_C2N
void localapi_c2n_tka_log(const struct localapi_c2n_req *q, struct localapi_c2n_res *r)
{
    if (!UTS_HAS_DEBUG) {
        localapi_c2n_error(r, 501, LOCALAPI_UNAVAILABLE);
        return;
    }
    char text[64];
    int64_t limit = LOG_LIMIT, parsed;
    log_printf("c2n: %s %s received", q->method, q->path);
    if (url_form_value(q->query, strlen(q->query), "limit", text, sizeof text) > 0 && *text &&
        !flag_integer_atoi(text, &parsed))
        limit = parsed < C2N_LOG_MAX ? parsed : C2N_LOG_MAX;
    if (!ipn_tka_active()) {
        localapi_c2n_error(r, 400, "tailnet lock not active");
        return;
    }
    ipn_tka_log_v1(localapi_c2n_json(r), limit);
    localapi_c2n_json_end(r);
}
#endif
