/* Match SSH principals, users, ordered rules and rule expiry against connection identity.
 * Ported from Tailscale v1.104.7 ssh/tailssh, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "ssh/ssh_policy.h"
#include "base/gotime.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "crypto/crypto.h"
#include "netmap/netmap_ssh.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/ssh_wire.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static struct ssh_slice member(const char *s, size_t n, const char *name)
{
    size_t len = 0;
    const char *v = json_value_member(s, n, name, &len);
    return (struct ssh_slice){(const uint8_t *)v, v ? len : 0};
}
static int text_is(struct ssh_slice s, const char *text)
{
    char decoded[2049];
    return !json_value_string((const char *)s.p, s.n, decoded, sizeof decoded) &&
        !strcmp(decoded, text);
}
static int is_true(struct ssh_slice s)
{
    return s.n == 4 && !memcmp(s.p, LIT("true"));
}
static int is_null(struct ssh_slice s)
{
    return json_value_is_null((const char *)s.p, s.n);
}
static int recorder_text(char out[NETADDR_PORT_TEXT_MAX], const char *s, size_t n)
{
    struct netaddr addr;
    if (json_value_string(s, n, out, NETADDR_PORT_TEXT_MAX) || netaddr_parse_port(&addr, out))
        return -1;
    netaddr_format_port(&addr, out, NETADDR_PORT_TEXT_MAX);
    return 0;
}
static void hash_recorders(crypto_sha256_ctx *hash, struct ssh_slice recorders)
{
    char ordered[SSH_POLICY_RECORDERS][NETADDR_PORT_TEXT_MAX] = {{0}};
    size_t cursor = 0, n, count = 0;
    const char *item;
    while ((item = json_value_item((const char *)recorders.p, recorders.n, &cursor, &n))) {
        char text[NETADDR_PORT_TEXT_MAX] = {0};
        if (count == SSH_POLICY_RECORDERS || recorder_text(text, item, n)) {
            crypto_sha256_update(hash, recorders.p, recorders.n);
            return;
        }
        size_t at = count++;
        while (at && strcmp(ordered[at - 1], text) > 0) {
            memcpy(ordered[at], ordered[at - 1], sizeof ordered[at]);
            at--;
        }
        memcpy(ordered[at], text, sizeof ordered[at]);
    }
    for (size_t i = 0; i < count; i++)
        crypto_sha256_update(hash, ordered[i], strlen(ordered[i]) + 1);
}
static void recording_hash(uint8_t out[32], struct ssh_slice recorders, struct ssh_slice failure)
{
    crypto_sha256_ctx hash;
    crypto_sha256_init(&hash);
    hash_recorders(&hash, recorders);
    static const char *const keys[] = {"RejectSessionWithMessage", "TerminateSessionWithMessage",
                                       "NotifyURL"};
    for (size_t i = 0; i < sizeof keys / sizeof keys[0]; i++) {
        struct ssh_slice v = member((const char *)failure.p, failure.n, keys[i]);
        char text[4096];
        size_t n = 0;
        const void *value = text;
        if (v.p && !is_null(v) &&
            json_value_string_n((const char *)v.p, v.n, text, sizeof text, &n)) {
            value = v.p;
            n = v.n;
        }
        crypto_sha256_update(&hash, &n, sizeof n);
        crypto_sha256_update(&hash, value, n);
    }
    crypto_sha256_final(&hash, out);
}
void ssh_action_parse(struct ssh_action *out, struct ssh_slice json)
{
    const char *s = (const char *)json.p;
    *out = (struct ssh_action){.accept = (uint8_t)is_true(member(s, json.n, "accept")),
                               .reject = (uint8_t)is_true(member(s, json.n, "reject"))};
#ifndef UTS_NO_SSH_EXTRAS
    out->forwarding =
        (uint8_t)((is_true(member(s, json.n, "allowLocalPortForwarding")) ? SSH_FORWARD_LOCAL : 0) |
                  (is_true(member(s, json.n, "allowRemotePortForwarding")) ? SSH_FORWARD_REMOTE
                                                                           : 0) |
                  (is_true(member(s, json.n, "allowAgentForwarding")) ? SSH_FORWARD_AGENT : 0));
#endif
    struct ssh_slice message = member(s, json.n, "message");
    if (message.n != 2)
        out->message = message;
    struct ssh_slice hold = member(s, json.n, "holdAndDelegate");
    if (hold.n > 2)
        out->hold = hold;
    struct ssh_slice failure = member(s, json.n, "onRecordingFailure");
    struct ssh_slice failure_message =
        member((const char *)failure.p, failure.n, "RejectSessionWithMessage");
    if (failure_message.n > 2)
        out->recording_failure = failure_message;
    struct ssh_slice duration = member(s, json.n, "sessionDuration");
    if (duration.p && json_parse_i64((const char *)duration.p, duration.n, &out->duration_ns)) {
        out->duration_ns = 0;
        out->bad_duration = 1;
    }
    struct ssh_slice recorders = member(s, json.n, "recorders");
    size_t cursor = 0, item;
    out->recorders =
        json_value_item((const char *)recorders.p, recorders.n, &cursor, &item) != NULL;
    recording_hash(out->recording_hash, recorders, failure);
}
static int principal_matches(const char *s, size_t n, const struct ssh_policy_conn *c)
{
    if (is_true(member(s, n, "any")))
        return 1;
    if (*c->node && text_is(member(s, n, "node"), c->node))
        return 1;
    if (*c->login && text_is(member(s, n, "userLogin"), c->login))
        return 1;
    struct ssh_slice ip = member(s, n, "nodeIP");
    char decoded[80];
    struct netaddr a;
    if (json_value_string((const char *)ip.p, ip.n, decoded, sizeof decoded) ||
        netaddr_parse(&a, decoded))
        return 0;
    a.port = c->src.port;
    return netaddr_equal(&a, &c->src);
}
static int any_principal(const char *rule, size_t n, const struct ssh_policy_conn *c)
{
    struct ssh_slice ps = member(rule, n, "principals");
    const char *v;
    size_t cursor = 0, len;
    while ((v = json_value_item((const char *)ps.p, ps.n, &cursor, &len)))
        if (principal_matches(v, len, c))
            return 1;
    return 0;
}
static int local_user(char out[256], const char *rule, size_t n, const struct ssh_policy_conn *c)
{
    struct ssh_slice users = member(rule, n, "sshUsers");
    struct ssh_slice value = member((const char *)users.p, users.n, c->ssh_user);
    if (!value.p)
        value = member((const char *)users.p, users.n, "*");
    if (json_value_string((const char *)value.p, value.n, out, 256) || !*out)
        return 0;
    if (!strcmp(out, "=")) {
        if (!c->lookup_nonroot || !c->lookup_nonroot(c->ctx, c->ssh_user) ||
            strlen(c->ssh_user) >= 256)
            return 0;
        memcpy(out, c->ssh_user, strlen(c->ssh_user) + 1);
    }
    return 1;
}
static int expired(struct gotime *expires, const char *rule, size_t n,
                   const struct ssh_policy_conn *c)
{
    struct ssh_slice raw = member(rule, n, "ruleExpires");
    if (!raw.p || is_null(raw))
        return 0;
    char text[80];
    if (json_value_string((const char *)raw.p, raw.n, text, sizeof text) ||
        gotime_parse(expires, text, strlen(text)))
        return 1;
    return ssh_policy_expired(*expires, c->now);
}
void ssh_policy_eval(struct ssh_policy_result *out, const char *policy, size_t n,
                     const struct ssh_policy_conn *c)
{
    *out = (struct ssh_policy_result){.rule = -1};
    if (!netmap_ssh_policy_valid(policy, n))
        return;
    struct ssh_slice rules = member(policy, n, "rules");
    const char *rule;
    size_t cursor = 0, len;
    int i = 0;
    while ((rule = json_value_item((const char *)rules.p, rules.n, &cursor, &len))) {
        struct ssh_slice action = member(rule, len, "action");
        int index = i++;
        struct gotime expiry = {0};
        if (!action.n || *action.p != '{' || expired(&expiry, rule, len, c) ||
            !any_principal(rule, len, c))
            continue;
        ssh_action_parse(&out->action, action);
        if (!out->action.reject && !local_user(out->local_user, rule, len, c)) {
            *out = (struct ssh_policy_result){.outcome = SSH_POLICY_REJECT_USER, .rule = -1};
            continue;
        }
        out->outcome = SSH_POLICY_MATCH;
        out->rule = index;
        out->accept_env = member(rule, len, "acceptEnv");
        out->expires = expiry;
        return;
    }
}
