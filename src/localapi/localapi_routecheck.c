/* Serve reachability reports and defer POST probe requests until the probes complete.
 * After Tailscale feature/routecheck/localapi.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "localapi/localapi_routecheck.h"
#include "base/flag.h"
#include "base/flag_duration.h"
#include "base/loop.h"
#include "ipn/ipn_routecheck.h"
#include "localapi/localapi_internal.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct routecheck_state {
    struct ipn_routecheck_request probe;
    struct localapi_req *request;
    localapi_routecheck_reply *reply;
};
LOCALAPI_STATE(routecheck_state_of, struct routecheck_state);

LOCALAPI_STATE(report_offset, size_t);

static void release_report(void *ctx)
{
    (void)ctx;
    ipn_routecheck_release_report();
}

static size_t report_piece(struct localapi_req *r, char *out, size_t cap)
{
    size_t *offset = report_offset(r);
    if (*offset == SIZE_MAX)
        return LOCALAPI_STREAM_END;
    if (!cap)
        return LOCALAPI_STREAM_FULL;
    struct json_window window = {.buf = out, .cap = cap, .offset = *offset};
    struct json_w w;
    json_w_window(&w, &window);
    ipn_routecheck_report(&w);
    *offset += window.len;
    if (*offset == window.total) {
        *offset = SIZE_MAX;
        localapi_stream_cleanup(r, NULL);
        ipn_routecheck_release_report();
    }
    return window.len;
}

static void report(struct localapi_req *r)
{
    if (!ipn_routecheck_hold_report()) {
        localapi_reply_bytes(r, 204, "application/json", "", 0);
        return;
    }
    *report_offset(r) = 0;
    localapi_stream_cleanup(r, release_report);
    localapi_stream(r, report_piece);
}

static void cancel(void *ctx)
{
    ipn_routecheck_cancel(&routecheck_state_of(ctx)->probe);
}

static void done(struct ipn_routecheck_request *req, const char *error)
{
    struct routecheck_state *s = container_of(req, struct routecheck_state, probe);
    if (error)
        localapi_reply_member(s->request, 500, "error", error);
    else
        s->reply(s->request);
}

static uint64_t timeout_ms(struct localapi_req *r)
{
    enum {
        NS_PER_MS = 1000000
    };
    char text[LOCALAPI_QUERY_MAX];
    const char *s = localapi_form_value(r, "timeout", text, sizeof text);
    int64_t ns;
    if (!s || flag_duration_parse(s, &ns) || ns < 0)
        return ROUTECHECK_TIMEOUT_MS;
    if (ns >= (int64_t)ROUTECHECK_TIMEOUT_MAX_MS * NS_PER_MS)
        return ROUTECHECK_TIMEOUT_MAX_MS;
    return (uint64_t)((ns + NS_PER_MS - 1) / NS_PER_MS);
}

int localapi_routecheck_probe(struct localapi_req *r, localapi_routecheck_reply *reply)
{
    if (!ipn_routecheck_registered())
        return 0;
    char text[LOCALAPI_QUERY_MAX];
    const char *s = localapi_form_value(r, "probe", text, sizeof text);
    int probe = 0;
    if (!s || flag_parse_bool(s, &probe) || !probe)
        return 0;
    if (!ipn_routecheck_available()) {
        localapi_reply_member(r, 500, "error", "routecheck is not enabled");
        return 1;
    }
    struct routecheck_state *state = routecheck_state_of(r);
    *state = (struct routecheck_state){
        .probe = {.done = done, .timeout_ms = timeout_ms(r)}, .request = r, .reply = reply};
    localapi_defer(r, cancel);
    ipn_routecheck_refresh(&state->probe);
    return 1;
}

void localapi_serve_routecheck(struct localapi_req *r)
{
    if (!ipn_routecheck_registered())
        localapi_reply_error(r, 404, "404 page not found");
    else if (!ipn_routecheck_available())
        localapi_reply_error(r, 503, "routecheck is not enabled");
    else if (strcmp(localapi_method(r), "POST") != 0)
        localapi_reply_error(r, 405, "want POST");
    else if (!localapi_routecheck_probe(r, report))
        report(r);
}
