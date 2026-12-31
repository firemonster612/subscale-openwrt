/* Stream the current and optional candidate NetworkMap as c2n's JSON response.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/log.h"
#include "ipn/ipn.h"
#include "localapi/localapi_c2n.h"
#include "localapi/localapi_internal.h"
#include "netmap/netmap.h"
#include "netmap/netmap_debug.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    RESPONSE_OPEN,
    RESPONSE_CURRENT,
    RESPONSE_CANDIDATE
};
struct netmap_reply_cursor {
    struct ipn_debug_cursor map;
    uint8_t phase;
};
_Static_assert(sizeof(struct netmap_reply_cursor) <= LOCALAPI_STEP_CURSOR_MAX,
               "the c2n netmap cursor fits a stepped reply");

static struct {
    struct localapi_step_progress progress;
    const struct netmap *current, *candidate;
    uint32_t commit, omit;
    size_t offset, len;
    char piece[LOCALAPI_CHUNKING_SIZE];
} localapi_c2n_netmap;

static int netmap_step(struct json_w *w, void *cursor)
{
    struct netmap_reply_cursor *c = cursor;
    if (c->phase == RESPONSE_OPEN) {
        json_obj(w);
        json_key(w, "current");
        c->phase = RESPONSE_CURRENT;
        return 1;
    }
    const struct netmap *m =
        c->map.candidate ? localapi_c2n_netmap.candidate : localapi_c2n_netmap.current;
    if (m) {
        if (ipn_debug_netmap_step(w, &c->map, m))
            return 1;
    } else
        json_null(w);
    if (c->phase == RESPONSE_CURRENT && localapi_c2n_netmap.candidate) {
        json_key(w, "candidate");
        c->phase = RESPONSE_CANDIDATE;
        c->map = (struct ipn_debug_cursor){.omit = c->map.omit, .candidate = 1};
        return 1;
    }
    json_obj_end(w);
    return 0;
}
static const struct localapi_steps netmap_steps = {.step = netmap_step,
                                                   .ending = JSON_WINDOW_NEWLINE};

static size_t read_piece(void *ctx, size_t offset, const char **out)
{
    (void)ctx;
    const struct netmap *current = ipn_netmap();
    if (current != localapi_c2n_netmap.current ||
        netmap_commit_id(current) != localapi_c2n_netmap.commit)
        return SIZE_MAX;
    if (!offset && (!localapi_c2n_netmap.len || localapi_c2n_netmap.offset)) {
        struct netmap_reply_cursor c = {.map.omit = localapi_c2n_netmap.omit};
        localapi_steps_init(&localapi_c2n_netmap.progress, &netmap_steps, &c, sizeof c);
        localapi_c2n_netmap.offset = localapi_c2n_netmap.len = 0;
    }
    size_t end = localapi_c2n_netmap.offset + localapi_c2n_netmap.len;
    if (offset == end) {
        size_t n = localapi_steps_piece(&localapi_c2n_netmap.progress, localapi_c2n_netmap.piece,
                                        sizeof localapi_c2n_netmap.piece);
        if (n == LOCALAPI_STREAM_FULL)
            return SIZE_MAX;
        localapi_c2n_netmap.offset = offset;
        localapi_c2n_netmap.len = n;
        end = offset + n;
    }
    if (offset < localapi_c2n_netmap.offset || offset > end)
        return SIZE_MAX;
    *out = localapi_c2n_netmap.piece + (offset - localapi_c2n_netmap.offset);
    return end - offset;
}
void localapi_c2n_netmap_release(void)
{
    if (localapi_c2n_netmap.candidate) {
        netmap_debug_candidate_release();
        localapi_c2n_netmap.candidate = NULL;
    }
    localapi_c2n_netmap.offset = localapi_c2n_netmap.len = 0;
    localapi_c2n_netmap.omit = 0;
}
static const char *candidate(const char *raw, size_t n)
{
    size_t len;
    const char *node = json_value_member(raw, n, "Node", &len);
    if (!node || json_value_is_null(node, len))
        return "MapResponse lacks Node";
    if (!ipn_have_node_key())
        return "PersistView invalid";
    const char *error = NULL;
    localapi_c2n_netmap.candidate = netmap_debug_candidate(raw, n, &error);
    return error;
}
static const char *omit_fields(const char *raw, size_t n)
{
    if (!raw || json_value_is_null(raw, n))
        return NULL;
    if (*raw != '[')
        return "omitFields must be an array of strings";
    size_t at = 0, len;
    const char *item;
    while ((item = json_value_item(raw, n, &at, &len))) {
        if (json_value_is_null(item, len))
            continue;
        if (*item != '"')
            return "omitFields must be an array of strings";
        char field[32];
        if (!json_value_string(item, len, field, sizeof field))
            localapi_c2n_netmap.omit |= ipn_debug_netmap_field(field);
    }
    return NULL;
}
static int options(const struct localapi_c2n_req *q, struct localapi_c2n_res *r)
{
    const char *body = q->body + strspn(q->body, " \t\r\n");
    size_t len = json_value_end(body, q->len - (size_t)(body - q->body), 0);
    char error[256];
    const char *err = *body ? NULL : "EOF";
    if (!err && !json_go_error_valid(body, len, error, sizeof error))
        err = !strcmp(error, "unexpected end of JSON input") ? "unexpected EOF" : error;
    else if (!err && *body != '{' && !json_value_is_null(body, len))
        err = "expected a C2NDebugNetmapRequest object";
    size_t n = 0;
    if (!err) {
        const char *omit = json_value_member(body, len, "omitFields", &n);
        err = omit_fields(omit, n);
    }
    if (err) {
        char msg[384];
        fmt(msg, sizeof msg, "failed to decode request body: %s", err);
        localapi_c2n_error(r, 400, msg);
        return -1;
    }
    const char *raw = json_value_member(body, len, "candidate", &n);
    if (raw && !json_value_is_null(raw, n))
        err = candidate(raw, n);
    if (err) {
        char msg[192];
        fmt(msg, sizeof msg, "failed to convert candidate MapResponse: %s", err);
        localapi_c2n_error(r, 400, msg);
        return -1;
    }
    return 0;
}
void localapi_c2n_debug_netmap(const struct localapi_c2n_req *q, struct localapi_c2n_res *r)
{
    if (strcmp(q->method, "GET") != 0 && strcmp(q->method, "POST") != 0) {
        localapi_c2n_error(r, 405, "method not allowed");
        return;
    }
    log_printf("c2n: %s /debug/netmap received", q->method);
    if (!strcmp(q->method, "POST") && options(q, r))
        return;
    localapi_c2n_netmap.current = ipn_netmap();
    localapi_c2n_netmap.commit = netmap_commit_id(localapi_c2n_netmap.current);
    localapi_c2n_json_stream(r, read_piece);
}
