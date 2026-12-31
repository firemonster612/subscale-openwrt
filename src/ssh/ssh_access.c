/* Re-evaluate live SSH grants, expire rules and expand delegated action URLs.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/gotime.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include "base/url.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "netmap/netmap_ssh.h"
#include "proto/ssh_wire.h"
#include "ssh/ssh_internal.h"
#include "ssh/ssh_policy.h"
#include "ssh/ssh_session_internal.h"
#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>
int ssh_user_lookup(const char *name, struct passwd *entry, char scratch[SSH_USER_SCRATCH])
{
    struct passwd *user = NULL;
    uint64_t uid;
    int rc = !parse_u64(name, strlen(name), 10, &uid) && uid <= UINT32_MAX
        ? getpwuid_r((uid_t)uid, entry, scratch, SSH_USER_SCRATCH, &user)
        : getpwnam_r(name, entry, scratch, SSH_USER_SCRATCH, &user);
    if (rc)
        return rc;
    return user ? 0 : ENOENT;
}
static int missing_user(int error)
{
    return error == ENOENT || error == ESRCH;
}
static int lookup_nonroot(void *ctx, const char *name)
{
    const struct ssh_grant *g = ctx;
    struct passwd p;
    char scratch[SSH_USER_SCRATCH];
    int error = ssh_user_lookup(name, &p, scratch);
    if (!error)
        return p.pw_uid && strcmp(p.pw_name, "root") != 0;
    return !missing_user(error) && g->uid && !strcmp(g->local_user, name) &&
        strcmp(g->account, "root") != 0;
}
static struct gotime access_now(void)
{
    struct timespec now = loop_wall_clock();
    return netmap_control_now(ssh_server_map(),
                              (struct gotime){.sec = now.tv_sec + GO_UNIX_OFFSET,
                                              .nsec = (uint32_t)now.tv_nsec,
                                              .present = 1});
}
int ssh_access_evaluate(struct ssh_conn *c, const char *user, struct ssh_policy_result *result)
{
    const struct netmap *map = ssh_server_map();
    if (!map || !netaddr_is_tailscale(&c->src) || !netaddr_is_tailscale(&c->dst))
        return -1;
    const struct nm_node *node = netmap_source_node(map, &c->src);
    if (!node)
        return -1;
    const struct nm_user *owner = netmap_user(map, node->user);
    const char *login = owner ? netmap_string(map, owner->login) : "";
    struct gotime now = access_now();
    if (!now.present)
        return -1;
    const struct ssh_policy_conn info = {.node = netmap_string(map, node->stable_id),
                                         .login = login,
                                         .ssh_user = user,
                                         .src = c->src,
                                         .now = now,
                                         .lookup_nonroot = lookup_nonroot,
                                         .ctx = &c->grant};
    size_t n;
    const char *policy = netmap_ssh_policy(map, &n);
    ssh_policy_eval(result, policy, n, &info);
    return 0;
}
void ssh_access_policy_user(const struct ssh_conn *c, char out[256])
{
    size_t n = strlen(c->user);
    if (n >= 9 && strcmp(c->user + n - 9, "+password") == 0)
        n -= 9;
    memcpy(out, c->user, n);
    out[n] = 0;
}
int ssh_access_url(struct ssh_conn *c, char *out, size_t cap, const char *url)
{
    const struct netmap *map = ssh_server_map();
    const struct nm_node *src = netmap_source_node(map, &c->src);
    const struct nm_node *dst = netmap_self(map);
    if (!src || !dst)
        return -1;
    char sip[64], dip[64], sid[24], did[24], user[256];
    netaddr_format(&c->src, sip, sizeof sip);
    netaddr_format(&c->dst, dip, sizeof dip);
    fmt(sid, sizeof sid, "%lld", (long long)src->id);
    fmt(did, sizeof did, "%lld", (long long)dst->id);
    ssh_access_policy_user(c, user);
    const char *keys[] = {"$SRC_NODE_IP", "$SRC_NODE_ID", "$DST_NODE_IP",
                          "$DST_NODE_ID", "$SSH_USER",    "$LOCAL_USER"};
    const char *values[sizeof keys / sizeof keys[0]] = {sip, sid, dip, did, user, c->grant.account};
    const unsigned count = sizeof keys / sizeof keys[0];
    size_t n = 0;
    while (*url) {
        unsigned i;
        for (i = 0; i < count; i++)
            if (strncmp(url, keys[i], strlen(keys[i])) == 0)
                break;
        char escaped[768];
        if (i < count) {
            if (url_escape(escaped, sizeof escaped, values[i]))
                return -1;
            size_t len = strlen(escaped);
            if (len >= cap - n)
                return -1;
            for (size_t j = 0; j < len; j++) {
                if (escaped[j] == '%' && j + 2 < len && escaped[j + 1] == '2' &&
                    escaped[j + 2] == '0') {
                    out[n++] = '+';
                    j += 2;
                } else
                    out[n++] = escaped[j];
            }
            url += strlen(keys[i]);
        } else {
            if (n + 1 >= cap)
                return -1;
            out[n++] = *url++;
        }
    }
    out[n] = 0;
    return 0;
}
int ssh_access_env(void)
{
    const struct netmap *map = ssh_server_map();
    return map && netmap_node_has_cap(map, netmap_self(map), "ssh-env-vars");
}
int ssh_access_latch(struct ssh_conn *c, const struct ssh_policy_result *granted)
{
    struct ssh_grant *g = &c->grant;
    struct passwd p;
    char scratch[SSH_USER_SCRATCH];
    if (ssh_user_lookup(granted->local_user, &p, scratch))
        return -1;
    int count = (int)(sizeof g->groups / sizeof g->groups[0]);
    if (getgrouplist(p.pw_name, p.pw_gid, g->groups, &count) < 0)
        return -2;
    g->group_count = (uint8_t)count;
    size_t env_n = granted->accept_env.n;
    if (env_n >= sizeof g->accept_env)
        return -3;
    if (fmt_copy(g->account, sizeof g->account, p.pw_name) >= sizeof g->account)
        return -3;
    g->uid = p.pw_uid;
    g->gid = p.pw_gid;
    memcpy(g->local_user, granted->local_user, sizeof g->local_user);
    g->expires = granted->expires;
    if (env_n)
        memcpy(g->accept_env, granted->accept_env.p, env_n);
    g->accept_env_n = (uint16_t)env_n;
    g->accept = granted->action.accept;
    memcpy(g->recording_hash, granted->action.recording_hash, sizeof g->recording_hash);
    return 0;
}
static int account_changed(const struct ssh_grant *g)
{
    struct passwd user;
    char scratch[SSH_USER_SCRATCH];
    int error = ssh_user_lookup(g->local_user, &user, scratch);
    if (error)
        return missing_user(error);
    return user.pw_uid != g->uid || user.pw_gid != g->gid || strcmp(user.pw_name, g->account) != 0;
}
static void expired_rule(struct loop_timer *timer)
{
    struct ssh_conn *c = container_of(timer, struct ssh_conn, expiry);
    (void)ssh_access_recheck(c);
}
static void arm_expiry(struct ssh_conn *c, struct gotime expiry)
{
    loop_timer_stop(&c->expiry);
    if (!expiry.present)
        return;
    struct gotime now = access_now();
    if (!now.present)
        return;
    int64_t ms = (expiry.sec - now.sec) * 1000 + ((int64_t)expiry.nsec - now.nsec) / 1000000;
    c->expiry.cb = expired_rule;
    loop_timer_set(&c->expiry, ms > 0 ? (uint64_t)ms + 1 : 1);
}
static int revoke(struct ssh_conn *c)
{
    metric_inc(SSH_REVOKE);
    c->revoked = 1;
    loop_timer_stop(&c->expiry);
    unsigned pending = 0;
    for (unsigned i = 0; i < SSH_SESSIONS; i++) {
        struct ssh_chan *ch = &c->channels[i];
        int gate = ch->phase == SSH_CHAN_STARTED && !ch->pgid;
        if (gate) {
            pending++;
            if (ssh_chan_text(ch, 1, "tailscale: access revoked\r\n"))
                c->closing = 1;
            ssh_chan_exit(ch, 255);
        }
    }
    ssh_chan_close_all(c);
    if (!pending)
        c->closing = 1;
    ssh_conn_wake(c);
    return 0;
}
int ssh_access_recheck(struct ssh_conn *c)
{
    if (c->revoked)
        return 0;
#if defined(__mips__)
    /* GCC 13 LTO can miss the result store through ssh_access_evaluate. */
    struct ssh_policy_result fresh = {0};
#else
    struct ssh_policy_result fresh;
#endif
    char user[256];
    ssh_access_policy_user(c, user);
    const struct ssh_grant *g = &c->grant;
    if (ssh_access_evaluate(c, user, &fresh) || fresh.outcome != SSH_POLICY_MATCH ||
        fresh.action.reject || strcmp(fresh.local_user, g->local_user) != 0 || account_changed(g))
        return revoke(c);
    struct gotime now = access_now();
    if (!now.present)
        return revoke(c);
    int expired = g->expires.present && ssh_policy_expired(g->expires, now);
    const struct ssh_action *a = &fresh.action;
    int holding = a->hold.p != NULL;
    if ((!a->accept && !holding) || (a->accept && holding) || (!a->accept && g->accept && !expired))
        return revoke(c);
    if ((a->accept || !c->final_recorders) &&
        memcmp(a->recording_hash, g->recording_hash, sizeof g->recording_hash) != 0)
        return revoke(c);
    struct ssh_slice old_env = {(const uint8_t *)g->accept_env, g->accept_env_n};
    if (ssh_env_narrowed(old_env, fresh.accept_env))
        return revoke(c);
#ifndef UTS_NO_SSH_EXTRAS
    if (a->accept && (c->forwarding & ~a->forwarding))
        return revoke(c);
#endif
    int64_t duration = a->duration_ns;
    if (a->bad_duration ||
        (a->accept && duration && (!c->duration_ns || duration < c->duration_ns)))
        return revoke(c);
    arm_expiry(c, fresh.expires);
    return 1;
}
