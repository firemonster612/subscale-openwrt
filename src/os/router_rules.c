/* Linux policy-rule messages, shared by router setup and cleanup.
 * Ported from Tailscale wgengine/router/osrouter.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/go_errno.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netlink.h"
#include "base/sock.h"
#include "os/netmon.h"
#include "os/os_change_internal.h"
#include "os/router.h"
#include "os/router_internal.h"
#include "os/router_rules_internal.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* OpenWrt mwan3's policy rule priorities; FIB_RULE_INVERT from linux/fib_rules.h. The rules the
 * router owns sit at most RULE_SPAN above its base. */
enum {
    MWAN3_RULE_FIRST = 2001,
    MWAN3_RULE_LAST = 2004,
    FIB_RULE_INVERT = 2,
    RULE_SPAN = 100
};

static int rule_scan(struct nlmsghdr *h, void *ctx)
{
    struct router_rules *rules = ctx;
    if (h->nlmsg_type != RTM_NEWRULE || h->nlmsg_len < NLMSG_LENGTH(sizeof(struct fib_rule_hdr)))
        return 0;
    size_t n;
    uint32_t priority = 0, mark = 0;
    for (const struct rtattr *a = netlink_attrs(h, sizeof(struct fib_rule_hdr), &n); RTA_OK(a, n);
         a = RTA_NEXT(a, n)) {
        if (RTA_PAYLOAD(a) < 4)
            continue;
        if (a->rta_type == FRA_PRIORITY)
            memcpy(&priority, RTA_DATA(a), 4);
        if (a->rta_type == FRA_FWMARK)
            memcpy(&mark, RTA_DATA(a), 4);
    }
    if (priority >= MWAN3_RULE_FIRST && priority <= MWAN3_RULE_LAST && mark &&
        access("/etc/openwrt_version", F_OK) == 0 && access("/etc/config/mwan3", F_OK) == 0)
        rules->base = ROUTER_RULE_BASE_MWAN3;
    return 0;
}

int router_rules_query(int fd, struct router_rules *rules, int family)
{
    enum {
        RULE_DUMP_ATTEMPTS = 3
    };
    int err = EINTR;
    for (unsigned i = 0; i < RULE_DUMP_ATTEMPTS && err == EINTR; i++) {
        struct nlmsghdr *h = netlink_message(RTM_GETRULE, NLM_F_DUMP, sizeof(struct fib_rule_hdr));
        struct fib_rule_hdr *rule = NLMSG_DATA(h);
        rule->family = (uint8_t)family;
        struct router_rules next = *rules;
        err = netlink_exchange(fd, rule_scan, &next);
        if (!err)
            *rules = next;
    }
    return err;
}

int router_rules_change(int fd, const struct router_rules *rules, enum os_change change)
{
    bool add = change == OS_ADD;
    if (!rules->policy)
        return 0;
    static const uint8_t offsets[] = {10, 30, 50, 70},
                         tables[] = {RT_TABLE_MAIN, RT_TABLE_DEFAULT, 0, ROUTER_TABLE};
    int result = 0;
    for (unsigned f = 0; f < 2; f++) {
        int family = f ? AF_INET6 : AF_INET;
        if (family == AF_INET6 && !rules->v6)
            continue;
        for (size_t i = rules->ubnt ? 3 : 0; i < 4; i++) {
            struct nlmsghdr *h = netlink_message(add ? RTM_NEWRULE : RTM_DELRULE,
                                                 NLM_F_ACK | (add ? NLM_F_CREATE | NLM_F_EXCL : 0),
                                                 sizeof(struct fib_rule_hdr));
            struct fib_rule_hdr *r = NLMSG_DATA(h);
            r->family = (uint8_t)family;
            r->table = tables[i];
            /* netlink.Rule uses rtmsg, including RTPROT_BOOT in reserved1. */
            r->res1 = RTPROT_BOOT;
            if (rules->ubnt)
                r->flags = FIB_RULE_INVERT;
            if (i == 2)
                r->action = FR_ACT_UNREACHABLE;
            else
                r->action = add ? FR_ACT_TO_TBL : FR_ACT_UNSPEC;
            router_attr_u32(FRA_PRIORITY, (uint32_t)rules->base + offsets[i]);
            if (add) {
                router_attr_u32(FRA_FWMARK, i < 3 || rules->ubnt ? SOCK_BYPASS_MARK : 0);
                router_attr_u32(FRA_FWMASK, i < 3 || rules->ubnt ? SOCK_BYPASS_MASK : 0);
            } else
                router_attr_u32(FRA_FLOW, 0);
            int err = netlink_exchange(fd, NULL, NULL);
            if (err == (add ? EEXIST : ENOENT))
                err = 0;
            if (err && !result)
                result = err;
        }
    }
    return result;
}

/* Match osrouter's limiter: ten immediate repairs, then one per five seconds, each after a short
 * coalescing delay. Credit is measured in milliseconds, so reservations need no floating point. */
enum {
    REPAIR_COST_MS = 5000,
    REPAIR_BURST_MS = 10 * REPAIR_COST_MS,
    REPAIR_DELAY_MS = 250
};
static struct {
    struct loop_timer timer;
    struct router_rules *rules;
    int fd;
    int64_t credit;
    uint64_t updated;
    bool pending;
} restore;
static void restore_rules(struct loop_timer *timer)
{
    (void)timer;
    restore.pending = false;
    int error = router_rules_change(restore.fd, restore.rules, OS_ADD);
    if (error)
        log_printf("router: restoring IP rules: %s", go_errno_text(error));
}
static void rule_deleted(uint32_t priority)
{
    if (!restore.rules->policy || restore.pending ||
        (priority &&
         (priority < (uint32_t)restore.rules->base ||
          priority >= (uint32_t)restore.rules->base + RULE_SPAN)))
        return;
    uint64_t now = loop_now(), elapsed = now - restore.updated;
    restore.updated = now;
    if (elapsed >= REPAIR_BURST_MS || restore.credit + (int64_t)elapsed > REPAIR_BURST_MS)
        restore.credit = REPAIR_BURST_MS;
    else
        restore.credit += (int64_t)elapsed;
    restore.credit -= REPAIR_COST_MS;
    restore.pending = true;
    loop_timer_set(&restore.timer,
                   REPAIR_DELAY_MS + (restore.credit < 0 ? (uint64_t)-restore.credit : 0));
}
int router_rules_monitor(int fd, struct router_rules *rules)
{
    restore.rules = rules;
    restore.fd = fd;
    restore.credit = REPAIR_BURST_MS;
    restore.updated = loop_now();
    restore.pending = false;
    restore.timer.cb = restore_rules;
    return netmon_watch_rules(rule_deleted);
}
void router_rules_stop(void)
{
    netmon_unwatch_rules(rule_deleted);
    loop_timer_stop(&restore.timer);
    restore.pending = false;
}
