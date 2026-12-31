/* Bind browser sessions to the authenticated tailnet node and its user.
 * After Tailscale v1.104.7 client/web/auth.go and ipn/ipnlocal/web_client.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/base64.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/loop.h"
#include "base/random.h"
#include "base/url.h"
#include "control/control.h"
#include "crypto/crypto.h"
#include "ipn/ipn.h"
#include "localapi/localapi_web_internal.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include "proto/http_date.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

enum {
    WEB_SESSIONS = 16,
    WEB_PENDING_PER_IDENTITY = 2,
    WEB_AUTH_CLIENTS = WEB_CONNECTIONS - 1,
    WEB_SESSION_SECONDS = 30 * 24 * 60 * 60,
    WEB_AUTH_WAIT_MS = 5 * 60 * 1000,
};
enum web_auth_action {
    WEB_NEW,
    WEB_WAIT,
    WEB_STATUS,
};
static struct web_session {
    int64_t node, user;
    int64_t expires;
    uint8_t authorized : 1, initializing : 1, capless : 1;
    char cookie[WEB_SESSION_ID_SIZE], id[128], url[768];
} web_sessions[WEB_SESSIONS];

_Static_assert(WEB_AUTH_CLIENTS + 1 <= CONTROL_FETCH_MAX, "reserve a shared control RPC slot");
static struct web_auth_client {
    struct web_conn *conn;
    struct web_session *session;
} web_auth_clients[WEB_AUTH_CLIENTS];

static int auth_pending(const struct web_session *s)
{
    for (unsigned i = 0; i < WEB_AUTH_CLIENTS; i++)
        if (web_auth_clients[i].session == s)
            return 1;
    return 0;
}

static struct web_session *session_by_cookie(const char *cookie)
{
    size_t n = strlen(cookie);
    if (n)
        for (unsigned i = 0; i < WEB_SESSIONS; i++)
            if (strlen(web_sessions[i].cookie) == n &&
                crypto_equal(web_sessions[i].cookie, cookie, n))
                return &web_sessions[i];
    return NULL;
}

static struct web_session *session_for(const struct web_conn *c, const struct web_identity *who)
{
    if (who->error)
        return NULL;
    struct web_session *s = session_by_cookie(c->cookie);
    if (!s || s->node != who->node->id || s->user != who->user->id || s->initializing)
        return NULL;
    if (s->expires <= loop_wall_clock().tv_sec) {
        s->cookie[0] = 0;
        return NULL;
    }
    s->capless = !who->caps;
    return s;
}

int localapi_web_authorized(const struct web_conn *c, const struct web_identity *viewer)
{
    const struct web_session *session = session_for(c, viewer);
    return session && session->authorized;
}

static void reply_new(struct web_conn *c, const struct web_session *s, int set_cookie)
{
    char head[160], text[1152], expires[30];
    struct json_w w;
    json_w_init(&w, text, sizeof text);
    json_obj(&w);
    if (*s->url)
        json_key_str(&w, "authUrl", s->url);
    json_obj_end(&w);
    if (set_cookie && http_date_format(expires, s->expires)) {
        localapi_web_reply_error(c, 500, "invalid session expiration");
        return;
    }
    if (set_cookie)
        fmt(head, sizeof head,
            WEB_SESSION_COOKIE "=%s; Path=/; Expires=%s; HttpOnly; SameSite=Strict", s->cookie,
            expires);
    localapi_web_reply_json(c, &w, set_cookie ? head : NULL);
}

static struct web_session *session_slot(const struct web_identity *who, int64_t now)
{
    struct web_session *free = NULL, *own = NULL, *pending = NULL, *capless = NULL;
    unsigned own_pending = 0;
    for (unsigned i = 0; i < WEB_SESSIONS; i++) {
        struct web_session *s = &web_sessions[i];
        const int busy = auth_pending(s);
        if (!*s->cookie || s->expires <= now) {
            if (!busy && !free)
                free = s;
            continue;
        }
        if (!s->authorized && s->node == who->node->id && s->user == who->user->id) {
            own_pending++;
            if (!busy && (!own || s->expires < own->expires))
                own = s;
        }
        if (busy)
            continue;
        if (!s->authorized && (!pending || s->expires < pending->expires))
            pending = s;
        if (s->capless && (!capless || s->expires < capless->expires))
            capless = s;
    }
    if (own_pending >= WEB_PENDING_PER_IDENTITY)
        return own;
    if (free)
        return free;
    return capless ? capless : pending;
}

static struct web_session *session_alloc(const struct web_identity *viewer)
{
    int64_t now = loop_wall_clock().tv_sec;
    struct web_session *s = session_slot(viewer, now);
    if (!s)
        return NULL;
    *s = (struct web_session){.node = viewer->node->id,
                              .user = viewer->user->id,
                              .expires = now + WEB_SESSION_SECONDS,
                              .capless = !viewer->caps};
    char encoded[25];
    uint8_t entropy[16];
    random_bytes(entropy, sizeof entropy);
    base64_encode(encoded, entropy, sizeof entropy);
    for (unsigned i = 0; i < 22; i++)
        if (encoded[i] == '+')
            encoded[i] = '-';
        else if (encoded[i] == '/')
            encoded[i] = '_';
    fmt(s->cookie, sizeof s->cookie, "ts-web-%.22s", encoded);
    return s;
}

static int check_mode(void)
{
    const char *url = ipn_current_prefs()->control_url;
    if (!*url)
        url = TS_DEFAULT_CONTROL_URL;
    struct url_http u;
    if (url_http_split(&u, url))
        return 1;
    const char suffix[] = ".tailscale.com";
    return (u.authority_len >= sizeof suffix - 1 &&
            !memcmp(u.authority + u.authority_len - (sizeof suffix - 1), suffix,
                    sizeof suffix - 1)) ||
        (u.authority_len == sizeof "control.tailscale" - 1 &&
         !memcmp(u.authority, LIT("control.tailscale")));
}

static int response_string(const char *json, size_t len, const char *key, char *out, size_t cap)
{
    size_t n;
    const char *v = json_value_member(json, len, key, &n);
    return v ? json_value_string(v, n, out, cap) : 0;
}

static void reply_control_error(struct web_conn *c, unsigned status, const char *body, size_t len)
{
    char text[512] = "failed request: ";
    const size_t prefix = sizeof "failed request: " - 1;
    if (len > sizeof text - prefix - 1)
        len = sizeof text - prefix - 1;
    if (len)
        memcpy(text + prefix, body, len);
    text[prefix + len] = '\n';
    localapi_web_reply(c, status, "text/plain; charset=utf-8", text, prefix + len + 1);
}

static void auth_reply(struct web_conn *c, struct web_session *s, unsigned status, const char *body,
                       size_t len)
{
    struct web_identity viewer = localapi_web_identity(c);
    const int new = c->auth_action == WEB_NEW;
    loop_timer_set(&c->deadline, WEB_REQUEST_TIMEOUT_MS);
    if (viewer.error || s->node != viewer.node->id || s->user != viewer.user->id ||
        s->expires <= loop_wall_clock().tv_sec) {
        if (new)
            s->cookie[0] = 0;
        localapi_web_reply_error(c, new ? 500 : 401, "no-browser-session");
        return;
    }
    const unsigned error_status = new || c->auth_action == WEB_STATUS ? 500 : 401;
    if (status && status != 200) {
        s->cookie[0] = 0;
        reply_control_error(c, error_status, body, len);
        return;
    }
    while (len && ascii_is_json_space((unsigned char)*body)) {
        body++;
        len--;
    }
    if (status != 200 || !len || *body != '{' || !json_value_object_or_null(body, len) ||
        (new &&
         (response_string(body, len, "ID", s->id, sizeof s->id) ||
          response_string(body, len, "URL", s->url, sizeof s->url)))) {
        s->cookie[0] = 0;
        localapi_web_reply_error(c, error_status, "control web client request failed");
        return;
    }
    if (new) {
        s->initializing = 0;
        reply_new(c, s, 1);
        return;
    }
    size_t n;
    const char *complete = json_value_member(body, len, "Complete", &n);
    if (complete && n == 4 && !memcmp(complete, LIT("true")))
        s->authorized = 1;
    if (c->auth_action == WEB_STATUS) {
        if (viewer.invalid_grants)
            localapi_web_reply_error(c, 500, "failed to unmarshal capability");
        else
            localapi_web_reply_auth_status(c, &viewer);
    } else
        localapi_web_reply(c, 200, NULL, "", 0);
}

static void auth_done(void *ctx, unsigned status, const char *body, size_t len)
{
    struct web_session *s = ctx;
    for (unsigned i = 0; i < WEB_AUTH_CLIENTS; i++) {
        struct web_auth_client *slot = &web_auth_clients[i];
        if (slot->session != s)
            continue;
        struct web_conn *c = slot->conn;
        *slot = (struct web_auth_client){0};
        auth_reply(c, s, status, body, len);
    }
}

static void auth_request(struct web_conn *c, struct web_session *s, enum web_auth_action action)
{
    const struct netmap *m = ipn_netmap();
    const struct nm_node *self = m ? netmap_self(m) : NULL;
    if (!self) {
        if (action == WEB_NEW)
            s->cookie[0] = 0;
        localapi_web_reply_error(c, 500, "missing self node in tailscale status");
        return;
    }
    char path[384], id[3 * sizeof s->id];
    if (action == WEB_NEW)
        fmt(path, sizeof path, "/machine/webclient/init/%lld/to/%lld", (long long)s->node,
            (long long)self->id);
    else if (url_escape(id, sizeof id, s->id) ||
             fmt(path, sizeof path, "/machine/webclient/wait/%lld/to/%lld/%s", (long long)s->node,
                 (long long)self->id, id) >= sizeof path) {
        localapi_web_reply_error(c, 401, "invalid control auth ID");
        return;
    }
    struct web_auth_client *slot = NULL;
    for (unsigned i = 0; i < WEB_AUTH_CLIENTS && !slot; i++)
        if (!web_auth_clients[i].conn)
            slot = &web_auth_clients[i];
    if (!slot) {
        if (action == WEB_NEW)
            s->cookie[0] = 0;
        localapi_web_reply_error(c, 503, "too many pending web auth requests");
        return;
    }

    const int pending = auth_pending(s);
    *slot = (struct web_auth_client){c, s};
    c->auth_action = action;
    c->state = WEB_AUTH;
    struct control_rpc req = {.method = "POST", .path = path, .timeout_ms = WEB_AUTH_WAIT_MS};
    if (!pending && control_noise_request(&req, auth_done, s))
        auth_done(s, 0, NULL, 0);
    else
        loop_timer_set(&c->deadline, WEB_AUTH_WAIT_MS);
}

void localapi_web_auth(struct web_conn *c, const struct web_identity *viewer)
{
    struct web_session *session = session_for(c, viewer);
    if (viewer->invalid_grants)
        localapi_web_reply_error(c, 500,
                                 session ? "failed to unmarshal capability" : "no-browser-session");
    else if (session && !session->authorized)
        auth_request(c, session, WEB_STATUS);
    else
        localapi_web_reply_auth_status(c, viewer);
}

void localapi_web_session_new(struct web_conn *c, const struct web_identity *viewer)
{
    if (viewer->error) {
        localapi_web_reply_error(c, 401, viewer->error);
        return;
    }
    struct web_session *s = session_for(c, viewer);
    if (s) {
        reply_new(c, s, 0);
        return;
    }
    s = session_alloc(viewer);
    if (!s) {
        localapi_web_reply_error(c, 503, "too many browser sessions");
        return;
    }
    if (check_mode()) {
        memcpy(c->cookie, s->cookie, sizeof c->cookie);
        s->initializing = 1;
        auth_request(c, s, WEB_NEW);
    } else {
        s->authorized = 1;
        reply_new(c, s, 1);
    }
}

void localapi_web_session_wait(struct web_conn *c, const struct web_identity *viewer)
{
    struct web_session *session = session_for(c, viewer);
    if (!session)
        localapi_web_reply_error(c, 401, viewer->error ? viewer->error : "no-browser-session");
    else if (session->authorized)
        localapi_web_reply(c, 200, NULL, "", 0);
    else
        auth_request(c, session, WEB_WAIT);
}

void localapi_web_auth_cancel(struct web_conn *c)
{
    if (c->state != WEB_AUTH)
        return;
    for (unsigned i = 0; i < WEB_AUTH_CLIENTS; i++) {
        struct web_auth_client *slot = &web_auth_clients[i];
        if (slot->conn != c)
            continue;
        struct web_session *s = slot->session;
        *slot = (struct web_auth_client){0};
        if (!auth_pending(s)) {
            control_noise_cancel(s);
            if (c->auth_action == WEB_NEW)
                s->cookie[0] = 0;
        }
        return;
    }
}

void localapi_web_auth_clear(void)
{
    for (unsigned i = 0; i < WEB_SESSIONS; i++)
        web_sessions[i].cookie[0] = 0;
}
