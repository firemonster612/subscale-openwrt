/* Compare ordered policy matching and AcceptEnv with the Go tailssh oracle. */
#include "base/flag_integer.h"
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include "netmap/netmap_ssh.h"
#include "probe.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "proto/ssh_wire.h"
#include "ssh/ssh_policy.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static struct ssh_slice get(struct ssh_slice obj, const char *name)
{
    size_t n = 0;
    const char *s = json_value_member((const char *)obj.p, obj.n, name, &n);
    return (struct ssh_slice){(const uint8_t *)s, n};
}
static void text(struct ssh_slice obj, const char *name, char *out, size_t cap)
{
    struct ssh_slice v = get(obj, name);
    if (json_value_string((const char *)v.p, v.n, out, cap))
        out[0] = 0;
}
static int nonroot(void *ctx, const char *name)
{
    struct ssh_slice u = get(*(struct ssh_slice *)ctx, name);
    if (!u.p)
        return 0;
    char username[256], uid[64];
    text(u, "Username", username, sizeof username);
    text(u, "UID", uid, sizeof uid);
    int64_t id;
    return strcmp(username, "root") != 0 && (flag_integer_parse_i64(uid, &id) != NULL || id != 0);
}
void probe_ssh_policy_eval(const struct probe_req *r)
{
    size_t n;
    const uint8_t *raw = probe_field(r, "hex", &n);
    if (!raw || n > SSH_POLICY_MAX) {
        probe_err("invalid");
        return;
    }
    struct ssh_slice input = {raw, n}, policy = get(input, "policy"), users = get(input, "users");
    char node[256], login[256], user[256], ip[64], now[80];
    text(input, "node", node, sizeof node);
    text(input, "login", login, sizeof login);
    text(input, "sshUser", user, sizeof user);
    text(input, "nodeIP", ip, sizeof ip);
    text(input, "now", now, sizeof now);
    struct ssh_policy_conn c = {
        .node = node, .login = login, .ssh_user = user, .lookup_nonroot = nonroot, .ctx = &users};
    if (netaddr_parse(&c.src, ip) || gotime_parse(&c.now, now, strlen(now))) {
        probe_err("invalid");
        return;
    }
    struct ssh_policy_result result;
    ssh_policy_eval(&result, (const char *)policy.p, policy.n, &c);
    static char out[SSH_POLICY_MAX + 2048];
    struct json_w w;
    json_w_init(&w, out, sizeof out);
    json_obj(&w);
    const char *outcomes[] = {"rejected", "rejected user", "accept"};
    json_key_str(&w, "result", outcomes[result.outcome]);
    json_key_str(&w, "localUser", result.local_user);
    /* The matched rule, whose action and expiry the result decoded. */
    struct ssh_slice rule = {0};
    if (result.outcome == SSH_POLICY_MATCH) {
        struct ssh_slice rules = get(policy, "rules");
        size_t cursor = 0;
        for (int i = 0; i <= result.rule; i++)
            rule.p = (const uint8_t *)json_value_next((const char *)rules.p, rules.n, &cursor, NULL,
                                                      0, &rule.n);
    }
    struct ssh_slice action = get(rule, "action");
    json_key(&w, "action");
    if (action.n)
        json_raw(&w, (const char *)action.p, action.n);
    else
        json_null(&w);
    json_key(&w, "acceptEnv");
    if (result.accept_env.n)
        json_raw(&w, (const char *)result.accept_env.p, result.accept_env.n);
    else
        json_null(&w);
    json_key(&w, "rule");
    json_i64(&w, result.rule);
    json_key(&w, "expires");
    if (result.expires.present) {
        struct ssh_slice expires = get(rule, "ruleExpires");
        json_raw(&w, (const char *)expires.p, expires.n);
    } else
        json_null(&w);
    json_obj_end(&w);
    if (w.overflow)
        probe_err("overflow");
    else
        probe_hex((const uint8_t *)out, w.len);
}
void probe_ssh_env_accept(const struct probe_req *r)
{
    size_t pn, n;
    const uint8_t *patterns = probe_field(r, "patterns", &pn), *pair = probe_field(r, "pair", &n);
    int accepted = ssh_env_accept((const char *)patterns, pn, (const char *)pair, n);
    if (accepted < 0)
        probe_err("invalid");
    else {
        uint8_t out = (uint8_t)accepted;
        probe_hex(&out, 1);
    }
}
