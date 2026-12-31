/* Authenticate tailnet identities with SSHPolicy and reproduce tailssh's auth banners.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/loop.h"
#include "control/control.h"
#include "crypto/crypto.h"
#include "metrics/metrics.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "proto/ssh_wire.h"
#include "ssh/ssh_forward_internal.h"
#include "ssh/ssh_internal.h"
#include "ssh/ssh_policy.h"
#include "ssh/ssh_session_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

static int banner(struct ssh_conn *c, const char *message)
{
    struct ssh_writer w = ssh_conn_writer(c, SSH_MSG_USERAUTH_BANNER);
    if (ssh_conn_text(&w, message) || ssh_conn_text(&w, ""))
        return -1;
    return ssh_conn_commit(c, &w);
}
static int deny(struct ssh_conn *c, const char *message)
{
    c->closing = 1;
    return banner(c, message);
}
static int error_banner(struct ssh_conn *c, const char *message)
{
    char text[2048];
    fmt(text, sizeof text, "tailscale: %s\n", message);
    return deny(c, text);
}
static int action_message(struct ssh_conn *c, const struct ssh_action *a, const char *fallback)
{
    if (!a->message.p)
        return *fallback ? banner(c, fallback) : 0;
    struct ssh_writer w = ssh_conn_writer(c, SSH_MSG_USERAUTH_BANNER);
    if (w.cap < 5 ||
        json_value_string((const char *)a->message.p, a->message.n, (char *)w.p + 5, w.cap - 5))
        return -1;
    size_t length = strlen((const char *)w.p + 5);
    if (ssh_wire_put_string(&w, (struct ssh_slice){w.p + 5, length}) || ssh_conn_text(&w, ""))
        return -1;
    return ssh_conn_commit(c, &w);
}
static int snapshot_action(struct ssh_conn *c, const struct ssh_action *a);
static int snapshot_recording(struct ssh_conn *c, const struct ssh_action *a);
static int apply_action(struct ssh_conn *c, const struct ssh_action *a);
static int next_action(void *ctx, const char *body, size_t n);
static int evaluate(struct ssh_conn *c, const char *user)
{
    struct ssh_policy_result result;
    if (ssh_access_evaluate(c, user, &result))
        return error_banner(c, "failed to get connection info");
    char message[1800], quoted[1550];
    struct json_w q;
    json_w_init(&q, quoted, sizeof quoted - 1);
    json_str(&q, user, strlen(user));
    quoted[q.len] = 0;
    if (result.outcome == SSH_POLICY_REJECT_USER) {
        fmt(message, sizeof message, "tailnet policy does not permit you to SSH as user %s",
            quoted);
        return error_banner(c, message);
    }
    if (result.outcome != SSH_POLICY_MATCH)
        return error_banner(c, "tailnet policy does not permit you to SSH to this node");
    if (result.action.reject) {
        metric_inc(SSH_REJECT);
        c->closing = 1;
        return action_message(c, &result.action, "tailscale: access denied");
    }
    int lookup = ssh_access_latch(c, &result);
    if (lookup == -1) {
        json_w_init(&q, quoted, sizeof quoted - 1);
        json_str(&q, result.local_user, strlen(result.local_user));
        quoted[q.len] = 0;
        fmt(message, sizeof message, "failed to look up local user %s ", quoted);
        return error_banner(c, message);
    }
    if (lookup == -2)
        return error_banner(c, "failed to look up local user's group IDs");
    if (lookup || snapshot_action(c, &result.action) || snapshot_recording(c, &result.action))
        return -1;
    return apply_action(c, &result.action);
}
/* Session settings supplied by the terminal action. */
static int snapshot_action(struct ssh_conn *c, const struct ssh_action *a)
{
    if (a->bad_duration)
        return -1;
    c->duration_ns = a->duration_ns;
#ifndef UTS_NO_SSH_EXTRAS
    c->forwarding = a->forwarding;
#endif
    c->final_recorders = (uint8_t)(a->accept && a->recorders);
    return 0;
}
static int snapshot_recording(struct ssh_conn *c, const struct ssh_action *a)
{
    c->recorders = a->recorders;
    memcpy(c->grant.recording_hash, a->recording_hash, sizeof a->recording_hash);
    memcpy(c->recording_message, "can't start new recording", 26);
    if (a->recording_failure.p &&
        json_value_string((const char *)a->recording_failure.p, a->recording_failure.n,
                          c->recording_message, sizeof c->recording_message))
        return -1;
    return 0;
}
static int apply_action(struct ssh_conn *c, const struct ssh_action *a)
{
    if (a->accept) {
        metric_inc(SSH_ACCEPT);
        return action_message(c, a, "");
    }
    if (a->reject) {
        metric_inc(SSH_REJECT);
        c->closing = 1;
        return action_message(c, a, "tailscale: access denied");
    }
    char url[2048], expanded[2048];
    if (a->hold.p && !json_value_string((const char *)a->hold.p, a->hold.n, url, sizeof url)) {
        if (action_message(c, a, ""))
            return -1;
        metric_inc(SSH_HOLD);
        if (ssh_access_url(c, expanded, sizeof expanded, url) ||
            control_noise_get(expanded, next_action, c)) {
            metric_inc(SSH_FETCH_ERROR);
            return error_banner(c, "failed to fetch next SSH action");
        }
        c->auth = SSH_AUTH_HELD;
        loop_timer_set(&c->grace, SSH_HOLD_DELEGATE_GRACE_MS);
        return 0;
    }
    metric_inc(SSH_MALFORMED);
    return error_banner(c, "reached Action that had neither Accept, Reject, nor HoldAndDelegate");
}
static int auth_failure(struct ssh_conn *c, const char *methods, int partial)
{
    if (!partial && ++c->failures >= SSH_AUTH_FAILURES_MAX)
        return ssh_conn_disconnect(c, SSH_DISCONNECT_PROTOCOL_ERROR,
                                   "too many authentication failures");
    struct ssh_writer w = ssh_conn_writer(c, SSH_MSG_USERAUTH_FAILURE);
    if (ssh_conn_text(&w, methods) || w.n == w.cap)
        return -1;
    w.p[w.n++] = (uint8_t)partial;
    return ssh_conn_commit(c, &w);
}
int ssh_auth_flush(struct ssh_conn *c)
{
    if (!c->public_offer_n || c->auth != SSH_AUTH_REQUESTS || c->phase != SSH_READY || c->closing)
        return 0;
    struct ssh_writer w = ssh_conn_writer(c, SSH_MSG_USERAUTH_PK_OK);
    if (c->public_offer_n > w.cap - w.n)
        return c->tx_n ? 0 : -1;
    memcpy(w.p + w.n, c->io.early[0], c->public_offer_n);
    w.n += c->public_offer_n;
    c->public_offer_n = 0;
    c->public_key_cached = 1;
    return ssh_conn_commit(c, &w);
}
static int auth_complete(struct ssh_conn *c)
{
    if (c->closing || c->auth == SSH_AUTH_HELD)
        return 0;
    if (c->public_offer_n)
        return ssh_auth_flush(c);
    if (c->password_pending) {
        c->password_pending = 0;
        c->password_only = 1;
        return auth_failure(c, "password", 1);
    }
    c->auth = SSH_AUTH_DONE;
    if (!ssh_access_recheck(c))
        return 0;
    loop_timer_stop(&c->grace);
    struct ssh_writer w = ssh_conn_writer(c, SSH_MSG_USERAUTH_SUCCESS);
    return ssh_conn_commit(c, &w);
}
static int ignore_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    (void)ctx;
    (void)t;
    (void)s;
    (void)n;
    (void)truncated;
    return 0;
}
static int next_action(void *ctx, const char *body, size_t n)
{
    struct ssh_conn *c = ctx;
    struct json_parser parser;
    char scratch[1];
    json_init(&parser, scratch, sizeof scratch, ignore_token, NULL);
    size_t start = 0;
    while (body && start < n && strchr(" \t\r\n", body[start]))
        start++;
    if (body &&
        (json_feed(&parser, (const uint8_t *)body, n) < 0 ||
         json_feed(&parser, NULL, 0) != JSON_DONE || start == n || body[start] != '{'))
        return -1;
    struct ssh_action action;
    if (body) {
        ssh_action_parse(&action, (struct ssh_slice){(const uint8_t *)body, n});
        if (action.bad_duration)
            return -1;
    }
    c->auth = SSH_AUTH_REQUESTS;
    int failed;
    if (body) {
        failed = (action.accept &&
                  (snapshot_action(c, &action) ||
                   (action.recorders && snapshot_recording(c, &action)))) ||
            apply_action(c, &action);
    } else {
        metric_inc(SSH_FETCH_ERROR);
        failed = error_banner(c, "failed to fetch next SSH action");
    }
    if (failed || auth_complete(c))
        c->closing = 1;
    ssh_conn_wake(c);
    return 0;
}
static int publickey_request(struct ssh_conn *c, struct ssh_slice packet, struct ssh_slice body)
{
    struct ssh_slice key, offer = {0};
    int parsed = ssh_publickey_read(c, packet, body, &key, &offer);
    if (parsed <= 0)
        return parsed ? -1 : auth_failure(c, "password,publickey", 0);
    uint8_t hash[32];
    crypto_sha256(hash, key.p, key.n);
    int cached = c->public_key_cached && crypto_equal(hash, c->public_key_hash, sizeof hash);
    if (offer.n) {
        memcpy(c->io.early[0], offer.p, offer.n);
        c->public_offer_n = (uint16_t)offer.n;
        memcpy(c->public_key_hash, hash, sizeof hash);
    }
    if (!cached) {
        c->public_key_cached = 0;
        char requested[256];
        ssh_access_policy_user(c, requested);
        if (evaluate(c, requested))
            return -1;
    }
    return auth_complete(c);
}
static int auth_request(struct ssh_conn *c, struct ssh_slice packet)
{
    if (++c->attempts > SSH_AUTH_ATTEMPTS_MAX)
        return ssh_conn_disconnect(c, SSH_DISCONNECT_PROTOCOL_ERROR,
                                   "too many authentication attempts");
    struct ssh_slice body = {packet.p + 1, packet.n - 1}, user, service, method, password;
    if (ssh_wire_string(&body, &user) || user.n >= sizeof c->user || memchr(user.p, 0, user.n) ||
        ssh_wire_string(&body, &service) || !ssh_wire_is(service, "ssh-connection") ||
        ssh_wire_string(&body, &method))
        return -1;
    if (strlen(c->user) != user.n || memcmp(c->user, user.p, user.n) != 0) {
        if (c->password_only)
            return -1;
        c->public_key_cached = 0;
    }
    memcpy(c->user, user.p, user.n);
    c->user[user.n] = 0;
    if (!c->password_only && ssh_wire_is(method, "publickey"))
        return publickey_request(c, packet, body);
    int none = ssh_wire_is(method, "none");
    if (ssh_wire_is(method, "password")) {
        if (!body.n || body.p[0])
            return -1;
        body.p++;
        body.n--;
        if (ssh_wire_string(&body, &password) || body.n)
            return -1;
    } else if (!none || c->password_only) {
        return auth_failure(c, c->password_only ? "password" : "password,publickey", 0);
    } else if (body.n)
        return -1;
    char requested[256];
    ssh_access_policy_user(c, requested);
    c->public_key_cached = 0;
    c->password_pending = (uint8_t)(none && strlen(requested) != user.n);
    if (!c->password_only && evaluate(c, requested))
        return -1;
    return auth_complete(c);
}
static int connection_packet(struct ssh_conn *c, enum ssh_msg message, struct ssh_slice body)
{
    if (message == SSH_MSG_GLOBAL_REQUEST) {
#ifndef UTS_NO_SSH_EXTRAS
        return ssh_forward_request(c, body);
#else
        struct ssh_slice name;
        if (ssh_wire_string(&body, &name) || !body.n)
            return -1;
        if (!body.p[0])
            return 0;
        struct ssh_writer w = ssh_conn_writer(c, SSH_MSG_REQUEST_FAILURE);
        return ssh_conn_commit(c, &w);
#endif
    }
    return ssh_chan_packet(c, message, body);
}
int ssh_auth_packet(struct ssh_conn *c, struct ssh_slice packet)
{
    enum ssh_msg message = (enum ssh_msg)packet.p[0];
    struct ssh_slice body = {packet.p + 1, packet.n - 1};
    if (c->auth == SSH_AUTH_DONE)
        return connection_packet(c, message, body);
    if (c->auth == SSH_AUTH_SERVICE) {
        struct ssh_slice name;
        if (message != SSH_MSG_SERVICE_REQUEST || ssh_wire_string(&body, &name) || body.n ||
            !ssh_wire_is(name, "ssh-userauth"))
            return -1;
        c->auth = SSH_AUTH_REQUESTS;
        struct ssh_writer w = ssh_conn_writer(c, SSH_MSG_SERVICE_ACCEPT);
        return ssh_wire_put_string(&w, name) || ssh_conn_commit(c, &w) ? -1 : 0;
    }
    return message == SSH_MSG_USERAUTH_REQUEST && c->auth == SSH_AUTH_REQUESTS
        ? auth_request(c, packet)
        : -1;
}
