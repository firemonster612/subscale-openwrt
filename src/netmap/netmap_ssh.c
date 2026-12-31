/* Bound SSH policy tables while retaining their wire JSON in the netmap arena. */
#include "netmap/netmap_ssh.h"
#include "netmap/netmap.h"
#include "proto/json_value.h"
#include <stddef.h>

static int count_ok(const char *s, size_t n, unsigned cap)
{
    size_t cursor = 0, len;
    unsigned count = 0;
    while (json_value_item(s, n, &cursor, &len))
        if (++count > cap)
            return 0;
    return 1;
}
static int member_ok(const char *s, size_t n, const char *name, unsigned cap)
{
    size_t len;
    const char *v = json_value_member(s, n, name, &len);
    return !v || count_ok(v, len, cap);
}
int netmap_ssh_policy_valid(const char *policy, size_t n)
{
    if (n > SSH_POLICY_MAX)
        return 0;
    size_t len, cursor = 0, rn;
    const char *rules = json_value_member(policy, n, "rules", &len), *rule;
    unsigned count = 0;
    while ((rule = json_value_item(rules, len, &cursor, &rn))) {
        if (++count > SSH_POLICY_RULES ||
            !member_ok(rule, rn, "principals", SSH_POLICY_PRINCIPALS) ||
            !member_ok(rule, rn, "sshUsers", SSH_POLICY_USERS) ||
            !member_ok(rule, rn, "acceptEnv", SSH_POLICY_ENV))
            return 0;
        size_t an;
        const char *action = json_value_member(rule, rn, "action", &an);
        if (action && !member_ok(action, an, "recorders", SSH_POLICY_RECORDERS))
            return 0;
    }
    return 1;
}
const char *netmap_ssh_policy(const struct netmap *m, size_t *n)
{
    struct nm_str s = netmap_state(m)->ssh_policy;
    *n = m->ssh_overflow ? 0 : s.len;
    return *n ? netmap_string(m, s) : "";
}
int netmap_ssh_overflow(const struct netmap *m)
{
    return m->ssh_overflow;
}
