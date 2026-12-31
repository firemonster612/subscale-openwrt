/* c2n: the HTTP request control sends in a PingRequest, its handler table, and the
 * response as Go's httprec recorder and Response.Write encode it.
 * Ported from Tailscale ipn/ipnlocal/c2n.go and feature/c2n.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "localapi/localapi_c2n.h"
#include "base/feature.h"
#include "base/flag_duration.h"
#include "base/flag_env.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/opt_bool.h"
#include "base/url.h"
#include "conn25/conn25.h"
#include "control/control.h"
#include "crypto/crypto.h"
#include "engine/engine.h"
#include "ipn/ipn.h"
#include "ipn/ipn_appc.h"
#include "ipn/ipn_serve.h"
#include "localapi/localapi.h"
#include "localapi/localapi_internal.h"
#include "logtail/logtail.h"
#include "os/wakeonlan.h"
#include "proto/http1.h"
#include "proto/json_write.h"
#include "proto/sniff.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>

enum {
    LOCALAPI_C2N_HEAD_MAX = 256, /* status line, Connection, Content-Type, nosniff */
    LOCALAPI_C2N_PATH_MAX = HTTP1_LINE_MAX,
    LOCALAPI_C2N_MAPPED_MAX = 4 * 1024 * 1024, /* fits the largest domain map the tables hold */
    LOCALAPI_C2N_DEFAULT_MAX = LOCALAPI_C2N_BODY_MAX
#ifndef UTS_OMIT_CONNREJECT
        + 176 * 1024 /* 512 events with IPv6 endpoints and nanosecond dates */
#endif
        ,
    LOCALAPI_C2N_OUTPUT_MAX = UTS_HAS_CONN25 && CONN25_STATE_MAX > LOCALAPI_C2N_DEFAULT_MAX
        ? (int)CONN25_STATE_MAX
        : (int)LOCALAPI_C2N_DEFAULT_MAX
};
struct localapi_c2n_res {
    unsigned status;
    const char *type;
    uint8_t nosniff, wrote;
    size_t len;
    control_post_read_fn *read;
    struct json_w w;
};
/* One request at a time: the caller holds the encoded reply, the head and body in out, until
 * it is sent. */
static struct localapi_c2n_res localapi_c2n_response;
static char localapi_c2n_out[LOCALAPI_C2N_HEAD_MAX + LOCALAPI_C2N_OUTPUT_MAX];
#define LOCALAPI_C2N_BODY (localapi_c2n_out + LOCALAPI_C2N_HEAD_MAX)
static void *localapi_c2n_mapped;
static size_t localapi_c2n_mapped_len;

/* The request's unescaped path, which the request borrows until it is answered. */
static char localapi_c2n_path[LOCALAPI_C2N_PATH_MAX];

/* Parse in place: the body moves to the front of the buffer, behind the parser. */
struct parse {
    char *buf;
    size_t at, consumed;
    char method[16], target[LOCALAPI_C2N_PATH_MAX];
    const char *query;
    uint64_t timeout;
    uint8_t form, remote;
};

static int parse_target(struct parse *p, const char *value)
{
    if (value[0] != '/' || fmt_copy(p->target, sizeof p->target, value) >= sizeof p->target)
        return 1;
    char *query = strchr(p->target, '?');
    if (query)
        *query++ = 0;
    p->query = query ? query : "";
    if (url_unescape(localapi_c2n_path, sizeof localapi_c2n_path, p->target))
        return 1;
    p->remote = UTS_HAS_REMOTECONFIG &&
        !strncmp(localapi_c2n_path, LIT(LOCALAPI_REMOTE_PREFIX "/localapi/"));
    return 0;
}

static int on_header(void *ctx, const char *name, const char *value)
{
    struct parse *p = ctx;
    if (!strcmp(name, ":method"))
        return fmt_copy(p->method, sizeof p->method, value) >= sizeof p->method;
    if (!strcmp(name, ":path"))
        return parse_target(p, value);
    if (!strcmp(name, "content-type"))
        p->form = url_form_type(value);
    if (p->remote && !strcmp(name, "c2n-handler-timeout") && *value) {
        int64_t ns;
        p->timeout =
            !flag_duration_parse(value, &ns) && ns > 0 ? ((uint64_t)ns + 999999) / 1000000 : 0;
    }
    return 0;
}
static int on_body(void *ctx, const uint8_t *data, size_t n)
{
    struct parse *p = ctx;
    if (!p->remote)
        memmove(p->buf + p->at, data, n);
    p->at += n;
    return 0;
}
/* http.ReadRequest of an origin-form request; -1 when Go would fail it. */
static int parse(struct localapi_c2n_req *q, struct parse *p, uint8_t *buf, size_t n)
{
    struct http1 h;
    http1_init_request(&h, on_header, on_body, p);
    p->buf = (char *)buf;
    int rc = http1_feed(&h, buf, n, &p->consumed);
    if (rc != HTTP1_DONE || !p->query || p->at >= n)
        return -1;
    if (!p->remote)
        p->buf[p->at] = 0;
    *q = (struct localapi_c2n_req){p->method, localapi_c2n_path, p->query, p->buf, p->at, p->form};
    return 0;
}

void localapi_c2n_reply(struct localapi_c2n_res *r, unsigned status, const char *type,
                        const void *body, size_t n)
{
    if (r->wrote)
        return;
    r->wrote = 1;
    r->status = status;
    r->type = type;
    if (!body)
        return;
    if (n > LOCALAPI_C2N_OUTPUT_MAX) {
        r->wrote = 0;
        localapi_c2n_error(r, 500, "c2n response too large");
        return;
    }
    if (!type)
        r->type = sniff_content_type(body, n);
    memmove(LOCALAPI_C2N_BODY, body, n);
    r->len = n;
}
void localapi_c2n_error(struct localapi_c2n_res *r, unsigned status, const char *msg)
{
    size_t n = strlen(msg);
    if (n >= LOCALAPI_C2N_BODY_MAX)
        n = LOCALAPI_C2N_BODY_MAX - 1;
    char *body = LOCALAPI_C2N_BODY; /* a body, which ends in its newline */
    memcpy(body, msg, n);
    body[n] = '\n';
    r->wrote = 0;
    localapi_c2n_reply(r, status, "text/plain; charset=utf-8", body, n + 1);
    r->nosniff = 1;
}
struct json_w *localapi_c2n_json(struct localapi_c2n_res *r)
{
    json_w_init(&r->w, LOCALAPI_C2N_BODY, LOCALAPI_C2N_OUTPUT_MAX - 1);
    return &r->w;
}
void localapi_c2n_json_end(struct localapi_c2n_res *r)
{
    if (r->w.overflow) {
        localapi_c2n_error(r, 500, "c2n response too large");
        return;
    }
    LOCALAPI_C2N_BODY[r->w.len] = '\n';
    localapi_c2n_reply(r, 200, "application/json", LOCALAPI_C2N_BODY, r->w.len + 1);
}
void localapi_c2n_json_stream(struct localapi_c2n_res *r, control_post_read_fn *read)
{
    localapi_c2n_reply(r, 200, "application/json", NULL, 0);
    r->read = read;
}
const char *localapi_c2n_form(const struct localapi_c2n_req *q, const char *key, char *out,
                              size_t cap)
{
    const struct localapi_form_request form = {
        .method = q->method, .query = q->query, .body = q->body, .len = q->len, .form = q->form};
    return localapi_form_lookup(&form, key, out, cap);
}

static void echo(const struct localapi_c2n_req *q, struct localapi_c2n_res *r)
{
    localapi_c2n_reply(r, 200, NULL, q->body, q->len);
}
#ifndef UTS_OMIT_CONNREJECT
static void rejects(const struct localapi_c2n_req *q, struct localapi_c2n_res *r)
{
    (void)q;
    engine_connreject_json(localapi_c2n_json(r));
    localapi_c2n_json_end(r);
}
#endif
#ifndef UTS_OMIT_SERVE
static void vip_services(const struct localapi_c2n_req *q, struct localapi_c2n_res *r)
{
    (void)q;
    ipn_serve_vip_response(localapi_c2n_json(r));
    localapi_c2n_json_end(r);
}
#endif
#ifndef UTS_OMIT_LOGTAIL
static void logtail_flush_c2n(const struct localapi_c2n_req *q, struct localapi_c2n_res *r)
{
    (void)q;
    logtail_flush();
    localapi_c2n_reply(r, 204, NULL, NULL, 0);
}
#endif

#ifndef UTS_OMIT_CLIENTUPDATE
static void update(const struct localapi_c2n_req *q, struct localapi_c2n_res *r)
{
    int enabled = flag_env_bool("TS_ALLOW_ADMIN_CONSOLE_REMOTE_UPDATE") ||
        ipn_current_prefs()->auto_update.apply == OPT_TRUE;
    struct json_w *w = localapi_c2n_json(r);
    json_obj(w);
    if (!strcmp(q->method, "POST"))
        json_key_str(w, "Err", enabled ? "not supported" : "not enabled");
    json_key_bool(w, "Enabled", enabled);
    json_key_bool(w, "Supported", 1);
    json_key_bool(w, "Started", 0);
    json_obj_end(w);
    localapi_c2n_json_end(r);
}
#endif

/* Response.Write's status and sorted headers for a body of unknown length. */
static size_t response_head(char head[LOCALAPI_C2N_HEAD_MAX], const struct localapi_c2n_res *r)
{
    return fmt(head, LOCALAPI_C2N_HEAD_MAX, "HTTP/1.1 %03u %s\r\nConnection: close\r\n%s%s%s%s\r\n",
               r->status, http1_reason(r->status), r->type ? "Content-Type: " : "",
               r->type ? r->type : "", r->type ? "\r\n" : "",
               r->nosniff ? "X-Content-Type-Options: nosniff\r\n" : "");
}

#ifndef UTS_OMIT_APPCONNECTORS
/* The domain map's reply, too big for the output buffer, is written into a mapping of
 * LOCALAPI_C2N_MAPPED_MAX bytes; pages it never reaches cost no RAM. */
static void appc_routes(const struct localapi_c2n_req *q, struct localapi_c2n_res *r)
{
    (void)q;
    r->type = "application/json";
    char head[LOCALAPI_C2N_HEAD_MAX];
    size_t n = response_head(head, r);
    char *reply = mmap(NULL, LOCALAPI_C2N_MAPPED_MAX, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (reply == MAP_FAILED) {
        localapi_c2n_error(r, 500, "could not serialize app connector routes");
        return;
    }
    memcpy(reply, head, n);
    struct json_window window = {.buf = reply + n, .cap = LOCALAPI_C2N_MAPPED_MAX - n};
    struct json_w w;
    json_w_window(&w, &window);
    ipn_appc_domain_routes(&w);
    json_window_end(&window, JSON_WINDOW_NEWLINE);
    if (w.overflow || window.total > window.cap) {
        munmap(reply, LOCALAPI_C2N_MAPPED_MAX);
        localapi_c2n_error(r, 500, "could not serialize app connector routes");
        return;
    }
    localapi_c2n_mapped = reply;
    localapi_c2n_mapped_len = n + window.total;
}
#endif
#ifndef UTS_OMIT_CONN25
static void c2n_conn25_state(const struct localapi_c2n_req *q, struct localapi_c2n_res *r)
{
    (void)q;
    conn25_state(localapi_c2n_json(r));
    localapi_c2n_json_end(r);
}
#endif

#ifndef UTS_OMIT_WAKEONLAN
static void wol(const struct localapi_c2n_req *q, struct localapi_c2n_res *r)
{
    if (wakeonlan_form(localapi_c2n_json(r), q->body, q->form ? q->len : 0, q->query) ==
        WAKEONLAN_BAD_MAC) {
        localapi_c2n_error(r, 400, "bad 'mac' param");
        return;
    }
    localapi_c2n_json_end(r);
}
#endif

/* method NULL serves every method. paths marks the rows in c2nHandlerPaths, which
 * c2n.go snapshots before cert.go and feature packages register theirs: only those
 * answer a wrong method with 405, the rest with 400. */
static const struct route {
    const char *method, *path;
    localapi_c2n_handler *serve;
    uint8_t paths;
} routes[] = {
    {NULL, "/echo", echo, 1},
#ifndef UTS_OMIT_WAKEONLAN
    {"POST", "/wol", wol, 0},
#endif
#ifndef UTS_OMIT_APPCONNECTORS
    {"GET", "/appconnector/routes", appc_routes, 0},
#endif
#ifndef UTS_OMIT_CONN25
    {"GET", "/conn25/state", c2n_conn25_state, 0},
#endif
#ifndef UTS_OMIT_CONNREJECT
    {"GET", "/debug/rejects", rejects, 0},
#endif
    {"GET", "/tls-cert-status", localapi_c2n_cert_status, 0},
#ifndef UTS_OMIT_POSTURE
    {"GET", "/posture/identity", localapi_c2n_posture_identity, 0},
#endif
#ifndef UTS_OMIT_CLIENTUPDATE
    {"GET", "/update", update, 0},
    {"POST", "/update", update, 0},
#endif
#ifndef UTS_OMIT_SERVE
    {"GET", "/vip-services", vip_services, 0},
#endif
#ifndef UTS_OMIT_LOGTAIL
    {"POST", "/logtail/flush", logtail_flush_c2n, 1},
#endif
#ifndef UTS_OMIT_DEBUG
    {"POST", "/sockstats", localapi_c2n_debug_sockstats, 1},
    {NULL, "/debug/pprof/heap", localapi_c2n_debug_runtime, 1},
    {NULL, "/debug/pprof/allocs", localapi_c2n_debug_runtime, 1},
    {NULL, "/debug/goroutines", localapi_c2n_debug_runtime, 1},
    {NULL, "/debug/prefs", localapi_c2n_debug_prefs, 1},
    {NULL, "/debug/metrics", localapi_c2n_debug_metrics, 1},
    {NULL, "/debug/component-logging", localapi_c2n_debug_logging, 1},
    {NULL, "/debug/logheap", localapi_c2n_debug_runtime, 1},
    {NULL, "/debug/netmap", localapi_c2n_debug_netmap, 1},
    {NULL, "/debug/health", localapi_c2n_debug_health, 1},
#endif
#ifndef UTS_OMIT_OSROUTER
    {"POST", "/netfilter-kind", localapi_c2n_netfilter_kind, 1},
#endif
#ifndef UTS_OMIT_SSH
    {NULL, "/ssh/usernames", localapi_c2n_ssh_usernames, 0},
#endif
#ifndef UTS_OMIT_TAILNETLOCK
    {NULL, "/debug/tka/log", localapi_c2n_tka_log, 0},
#endif
};
static void dispatch(const struct localapi_c2n_req *q)
{
    const size_t count = sizeof routes / sizeof *routes;
    int listed = 0;
    for (int pass = 0; pass < 2; pass++)
        for (size_t i = 0; i < count; i++) {
            if (strcmp(routes[i].path, q->path) != 0)
                continue;
            listed |= routes[i].paths;
            if (pass ? !routes[i].method
                     : routes[i].method && !strcmp(routes[i].method, q->method)) {
                routes[i].serve(q, &localapi_c2n_response);
                return;
            }
        }
    if (listed)
        localapi_c2n_error(&localapi_c2n_response, 405, "bad method");
    else
        localapi_c2n_error(&localapi_c2n_response, 400, "unknown c2n path");
}

/* Response.Write of the recorder's Result: no Content-Length, so Connection: close,
 * then the header map in sorted order. */
static struct ipn_c2n_reply encode(void)
{
    const struct localapi_c2n_res *r = &localapi_c2n_response;
    char head[LOCALAPI_C2N_HEAD_MAX];
    size_t n = response_head(head, r);
    char *start = LOCALAPI_C2N_BODY - n;
    memcpy(start, head, n);
    return (struct ipn_c2n_reply){.body = start, .len = n + r->len, .read = r->read};
}
void localapi_c2n_release(void)
{
    localapi_c2n_netmap_release();
    if (localapi_c2n_mapped) {
        munmap(localapi_c2n_mapped, LOCALAPI_C2N_MAPPED_MAX);
        localapi_c2n_mapped = NULL;
    }
}

struct ipn_c2n_reply localapi_c2n_handle(uint8_t *request, size_t n, const char *url)
{
    localapi_c2n_release();
    struct parse p = {.timeout = 60000};
    struct localapi_c2n_req q;
    if (parse(&q, &p, request, n))
        return (struct ipn_c2n_reply){0};
    localapi_c2n_response = (struct localapi_c2n_res){.status = 200};
    if (n > CONTROL_PING_PAYLOAD &&
        !(UTS_HAS_DEBUG && !strcmp(q.method, "POST") && !strcmp(q.path, "/debug/netmap")))
        localapi_c2n_reply(&localapi_c2n_response, 413, "text/plain; charset=utf-8",
                           LIT("c2n request payload too large or missing\n"));
    else if (p.remote) {
        if (!ipn_current_prefs()->remote_config)
            localapi_c2n_error(&localapi_c2n_response, 403,
                               "remote config not enabled by local machine");
        else if (url && !localapi_c2n_remote_start(request, p.consumed, p.timeout, url)) {
            crypto_wipe(request, n);
            return (struct ipn_c2n_reply){.pending = 1};
        } else
            localapi_c2n_error(&localapi_c2n_response, 503, "remote config request unavailable");
    } else
        dispatch(&q);
    if (localapi_c2n_mapped)
        return (struct ipn_c2n_reply){.body = localapi_c2n_mapped, .len = localapi_c2n_mapped_len};
    return encode();
}
