/* Limits and access to the SSH policy retained in the netmap arena. */
#ifndef SUBSCALE_NETMAP_SSH_H
#define SUBSCALE_NETMAP_SSH_H
#include <stddef.h>

struct netmap;

enum {
    SSH_POLICY_MAX = 32 * 1024,
    SSH_POLICY_RULES = 64,
    SSH_POLICY_PRINCIPALS = 256,
    SSH_POLICY_USERS = 256,
    SSH_POLICY_ENV = 128,
    SSH_POLICY_RECORDERS = 16
};
/* Checks per-rule table caps on already validated JSON. Oversized policy denies all. */
int netmap_ssh_policy_valid(const char *policy, size_t n);
/* Borrowed raw policy, empty after a policy overflow until a valid replacement. */
const char *netmap_ssh_policy(const struct netmap *m, size_t *n);
int netmap_ssh_overflow(const struct netmap *m);
#endif
