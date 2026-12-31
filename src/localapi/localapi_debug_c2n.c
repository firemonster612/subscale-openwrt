/* c2n debug handlers, as ipn/ipnlocal/c2n.go registers them with the debug feature.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "ipn/ipn.h"
#include "ipn/ipn_health_watch.h"
#include "localapi/localapi_c2n.h"
#include "localapi/localapi_debug.h"
#include "localapi/localapi_internal.h"
#include "metrics/metrics.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <string.h>

void localapi_c2n_debug_prefs(const struct localapi_c2n_req *q, struct localapi_c2n_res *r)
{
    (void)q;
    ipn_prefs_write(localapi_c2n_json(r), ipn_current_prefs(), IPN_PREFS_SANITIZED, NULL);
    localapi_c2n_json_end(r);
}
void localapi_c2n_debug_health(const struct localapi_c2n_req *q, struct localapi_c2n_res *r)
{
    (void)q;
    ipn_health_snapshot_json(localapi_c2n_json(r), ipn_netmap(), 1);
    localapi_c2n_json_end(r);
}
void localapi_c2n_debug_metrics(const struct localapi_c2n_req *q, struct localapi_c2n_res *r)
{
    (void)q;
    /* Plain text, written straight into the reply body. */
    const struct json_w *body = localapi_c2n_json(r);
    size_t n = metrics_client(body->buf, body->cap);
    if (n == body->cap) {
        localapi_c2n_error(r, 500, "c2n response too large");
        return;
    }
    localapi_c2n_reply(r, 200, "text/plain", body->buf, n);
}
void localapi_c2n_debug_logging(const struct localapi_c2n_req *q, struct localapi_c2n_res *r)
{
    char name[256], secs[LOCALAPI_QUERY_MAX], error[512];
    if (!localapi_c2n_form(q, "component", name, sizeof name))
        name[0] = 0;
    const char *seconds = localapi_c2n_form(q, "secs", secs, sizeof secs);
    localapi_debug_component_log(name, seconds, error, sizeof error);
    struct json_w *w = localapi_c2n_json(r);
    json_obj(w);
    if (*error)
        json_key_str(w, "Error", error);
    json_obj_end(w);
    localapi_c2n_json_end(r);
}
/* Goroutine dumps and heap profiles need the Go runtime, as in LocalAPI. */
void localapi_c2n_debug_runtime(const struct localapi_c2n_req *q, struct localapi_c2n_res *r)
{
    (void)q;
    localapi_c2n_error(r, 501, LOCALAPI_UNAVAILABLE);
}
void localapi_c2n_debug_sockstats(const struct localapi_c2n_req *q, struct localapi_c2n_res *r)
{
    (void)q;
    localapi_c2n_error(r, 500, "no sockstatLogger");
}
