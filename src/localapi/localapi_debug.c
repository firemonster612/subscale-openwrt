/* LocalAPI debug actions, form parameters and backend snapshots.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "ipn/ipn.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "magic/magic_debug.h"
#include "netmap/netmap_debug.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int valid_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    (void)ctx;
    (void)t;
    (void)s;
    (void)n;
    return truncated;
}

static int localapi_debug_valid(const char *body, size_t len)
{
    struct json_parser p;
    char scratch[LOCALAPI_NOTIFY_TOKEN_MAX];
    json_init(&p, scratch, sizeof scratch, valid_token, NULL);
    return json_feed(&p, (const uint8_t *)body, len) >= 0 && json_feed(&p, NULL, 0) == JSON_DONE;
}

/* The body without the JSON whitespace (and NULs) around it, as json.Decoder skips it. */
static const char *trimmed_body(struct localapi_req *r, size_t *len)
{
    const char *body = localapi_body(r, len);
    while (*len && strchr(" \r\n\t", *body)) {
        body++;
        --*len;
    }
    while (*len && strchr(" \r\n\t", body[*len - 1]))
        --*len;
    return body;
}

static const char *debug_notify(struct localapi_req *r)
{
    size_t len;
    const char *body = trimmed_body(r, &len);
    if (!len)
        return "EOF";
    len = json_value_end(body, len, 0);
    if (!localapi_debug_valid(body, len))
        return "invalid JSON body";
    if (json_value_is_null(body, len)) {
        localapi_notify_raw("{}", 2);
        return NULL;
    }
    if (body[0] != '{' || !localapi_notify_injectable(body, len))
        return "invalid JSON body";
    localapi_notify_raw(body, len);
    return NULL;
}

static const char *debug_derp_id(struct localapi_req *r, int64_t *id, char *error, size_t cap)
{
    size_t len;
    const char *body = trimmed_body(r, &len);
    if (!len)
        return "EOF";
    len = json_value_end(body, len, 0);
    if (!json_valid(body, len))
        return "invalid JSON body";
    if (json_value_is_null(body, len) || !json_parse_i64(body, len, id))
        return NULL;
    const char *kind;
    switch (*body) {
    case '{':
        kind = "object";
        break;
    case '[':
        kind = "array";
        break;
    case '"':
        kind = "string";
        break;
    case 't':
    case 'f':
        kind = "bool";
        break;
    default:
        fmt(error, cap,
            "json: cannot unmarshal number %.*s into Go value of type tailcfg.DERPRegionID",
            (int)len, body);
        return error;
    }
    fmt(error, cap, "json: cannot unmarshal %s into Go value of type tailcfg.DERPRegionID", kind);
    return error;
}

static int peer_keys_step(struct json_w *w, void *cursor)
{
    return ipn_debug_peer_keys_step(w, cursor);
}
static int netmap_step(struct json_w *w, void *cursor)
{
    return ipn_debug_netmap_step(w, cursor, ipn_netmap());
}
static int relay_servers_step(struct json_w *w, void *cursor)
{
    (void)cursor;
    magic_debug_relay_servers(w);
    return 0;
}
_Static_assert(sizeof(struct ipn_debug_cursor) <= LOCALAPI_STEP_CURSOR_MAX,
               "the debug cursor fits a stepped reply");
static const struct localapi_steps peer_keys = {
    .step = peer_keys_step, .type = "application/json", .ending = JSON_WINDOW_NEWLINE};
static const struct localapi_steps current_netmap = {
    .step = netmap_step, .type = "application/json", .ending = JSON_WINDOW_NEWLINE};
static const struct localapi_steps relay_servers = {
    .step = relay_servers_step, .type = "text/plain; charset=utf-8", .ending = JSON_WINDOW_NEWLINE};

static int snapshot(struct localapi_req *r, const char *action)
{
    struct json_w w;
    localapi_json_init(&w);
    if (!strcmp(action, "control-knobs"))
        netmap_debug_knobs(&w, ipn_netmap());
    else if (!strcmp(action, "statedir"))
        json_str(&w, ipn_debug_dir(), strlen(ipn_debug_dir()));
    else if (!strcmp(action, "peer-relay-servers")) {
        localapi_reply_steps(r, &relay_servers, NULL, 0);
        return 1;
    } else if (!strcmp(action, "peer-disco-keys")) {
        localapi_reply_steps(r, &peer_keys, NULL, 0);
        return 1;
    } else if (!strcmp(action, "current-netmap")) {
        if (!ipn_netmap())
            localapi_reply_error(r, 400, "no netmap");
        else
            localapi_reply_steps(r, &current_netmap, NULL, 0);
        return 1;
    } else
        return 0;
    localapi_reply_json(r, 200, &w);
    return 1;
}

/* What /localapi/v0/debug records from its headers. */
struct localapi_debug_request {
    uint8_t notify; /* Debug-Action: notify */
};
LOCALAPI_STATE(debug_request_of, struct localapi_debug_request);
void localapi_debug_header(struct localapi_req *r, const char *name, const char *value)
{
    struct localapi_debug_request *s = debug_request_of(r);
    if (!strcmp(name, "debug-action"))
        s->notify = !strcmp(value, "notify");
}

void localapi_serve_debug(struct localapi_req *r)
{
    struct localapi_debug_request *s = debug_request_of(r);
    char action[LOCALAPI_QUERY_MAX] = "";
    if (s->notify)
        fmt(action, sizeof action, "notify");
    else
        (void)localapi_form_value(r, "action", action, sizeof action);
    if (snapshot(r, action))
        return;
    char message[1024];
    const char *error = NULL;
    int64_t id = 0;
    if (!*action)
        error = "missing parameter 'action'";
    else if (!strcmp(action, "notify"))
        error = debug_notify(r);
    else {
        if (!strcmp(action, "force-prefer-derp"))
            error = debug_derp_id(r, &id, message, sizeof message);
        if (!error)
            error = ipn_debug_action(action, id);
    }
    if (error && !strcmp(error, "unknown debug operation")) {
        char quoted[768];
        flag_quote(quoted, sizeof quoted, action);
        fmt(message, sizeof message, "unknown action %s", quoted);
        error = message;
    }
    if (error)
        localapi_reply_error(r, 400, error);
    else
        localapi_reply_bytes(r, 200, "text/plain", "done\n", 5);
}

void localapi_serve_debug_rotate(struct localapi_req *r)
{
    const char *error = ipn_debug_action("rotate-disco-key", 0);
    if (error)
        localapi_reply_error(r, 500, error);
    else
        localapi_reply_bytes(r, 200, "text/plain", "done\n", 5);
}
