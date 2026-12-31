/* Policy-rule state and operations private to the Linux router. */
#ifndef SUBSCALE_ROUTER_RULES_INTERNAL_H
#define SUBSCALE_ROUTER_RULES_INTERNAL_H
#include "os/os_change_internal.h"
#include <stdbool.h>
/* The policy rules' first priority: osrouter's, or below OpenWrt mwan3's rules at 2001-2004. */
enum {
    ROUTER_RULE_BASE = 5200,
    ROUTER_RULE_BASE_MWAN3 = 1300
};
struct router_rules {
    int base;
    bool policy, v6, ubnt;
};
/* Read one family and detect OpenWrt mwan3 priorities. Returns positive errno. */
int router_rules_query(int fd, struct router_rules *rules, int family);
/* Add or delete the reference policy rules, ignoring EEXIST/ENOENT respectively. */
int router_rules_change(int fd, const struct router_rules *rules, enum os_change change);
/* Restore externally deleted rules after a coalescing, rate-limited delay. */
int router_rules_monitor(int fd, struct router_rules *rules);
void router_rules_stop(void);
#endif
