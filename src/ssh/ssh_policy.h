/* Evaluate the first matching SSH policy rule without performing account or network I/O. */
#ifndef SUBSCALE_SSH_POLICY_H
#define SUBSCALE_SSH_POLICY_H
#include "base/gotime.h"
#include "base/netaddr.h"
#include "proto/ssh_wire.h"
#include <stddef.h>
#include <stdint.h>

struct ssh_policy_conn {
    const char *node, *login, *ssh_user;
    struct netaddr src;
    struct gotime now;
    /* Returns true only for an existing account whose name and UID are non-root. */
    int (*lookup_nonroot)(void *ctx, const char *user);
    void *ctx;
};
#ifndef UTS_NO_SSH_EXTRAS
enum ssh_forward_permission {
    SSH_FORWARD_LOCAL = 1,
    SSH_FORWARD_REMOTE = 2,
    SSH_FORWARD_AGENT = 4,
};
#endif
/* A policy action decoded once where it enters: the matched rule's, or a holdAndDelegate
 * reply's. The strings are the action's JSON string values, borrowed from it (the
 * netmap's policy until its next update, a reply only during its callback). */
struct ssh_action {
    /* The banner; empty when absent or "". */
    struct ssh_slice message;
    /* holdAndDelegate's URL and onRecordingFailure's RejectSessionWithMessage; empty when
     * absent or "". */
    struct ssh_slice hold, recording_failure;
    int64_t duration_ns;
    /* sessionDuration is present but not an integer. */
    uint8_t bad_duration;
    uint8_t accept, reject, recorders;
#ifndef UTS_NO_SSH_EXTRAS
    uint8_t forwarding;
#endif
    /* Covers recorders and onRecordingFailure, so a recheck sees a change to either. */
    uint8_t recording_hash[32];
};
void ssh_action_parse(struct ssh_action *out, struct ssh_slice json);
enum ssh_policy_outcome {
    SSH_POLICY_REJECT,
    SSH_POLICY_REJECT_USER,
    SSH_POLICY_MATCH
};
struct ssh_policy_result {
    enum ssh_policy_outcome outcome;
    int rule;
    char local_user[256];
    /* The matched rule's action, and its AcceptEnv JSON borrowing the policy until its
     * next update. Reject takes precedence over accept; matched empty actions remain
     * matched, as in Go. */
    struct ssh_action action;
    struct ssh_slice accept_env;
    struct gotime expires;
};
/* Whether a rule that expires at expires has expired by now: strictly before now. */
static inline int ssh_policy_expired(struct gotime expires, struct gotime now)
{
    return expires.sec < now.sec || (expires.sec == now.sec && expires.nsec < now.nsec);
}
/* A missing policy or any exceeded table cap denies all; an expired rule is skipped. */
void ssh_policy_eval(struct ssh_policy_result *out, const char *policy, size_t n,
                     const struct ssh_policy_conn *conn);
/* Patterns is an AcceptEnv JSON array. Returns 1/0 for accept/deny, -1 for a pair
 * without '=' when patterns is nonempty. Names are capped at 256 decoded bytes. */
int ssh_env_default(const char *pair, size_t len);
int ssh_env_accept(const char *patterns, size_t n, const char *pair, size_t len);
int ssh_env_narrowed(struct ssh_slice old, struct ssh_slice fresh);
#endif
