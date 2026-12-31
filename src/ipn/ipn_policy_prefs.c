/* Apply Linux device policy to preferences and reject managed exit-node edits.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/flag_duration.h"
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_policy.h"
#include "prefs/ipn_prefs.h"
#include <stdint.h>
#include <string.h>

static int ipn_policy_exit_override;
static int ipn_policy_always_override;
static struct loop_timer ipn_policy_reconnect;

void ipn_policy_stop_reconnect(void)
{
    loop_timer_stop(&ipn_policy_reconnect);
}

static void reconnect(struct loop_timer *timer)
{
    (void)timer;
    struct ipn_prefs p = *ipn_current_prefs(); /* shares the routes, which it leaves alone */
    ipn_prefs_mask mask = {0};
    p.want_running = 1;
    mask[IPF_WANT_RUNNING] = 1;
    (void)ipn_edit_prefs(&p, mask);
}
/* An "always" (1) or "never" (0) policy; -1 when unset or "user-decides". */
static int option(enum ipn_policy_key key)
{
    char text[32];
    const char *s = ipn_policy_string(key, text, sizeof text);
    if (s && !strcmp(s, "always"))
        return 1;
    if (s && !strcmp(s, "never"))
        return 0;
    return -1;
}

/* Sets field from an "always" or "never" policy; unset and "user-decides" leave it. */
static void apply_option(enum ipn_policy_key key, uint8_t *field)
{
    int value = option(key);
    if (value >= 0)
        *field = (uint8_t)value;
}

static int managed_exit(void)
{
    char text[128];
    return ipn_policy_string(IPN_POLICY_EXIT_NODE_ID, text, sizeof text) ||
        ipn_policy_string(IPN_POLICY_EXIT_NODE_IP, text, sizeof text);
}

static int disables_exit(const struct ipn_prefs *p)
{
    if (!ipn_current_prefs()->exit_node_id[0])
        return 0;
    struct ipn_prefs resolved = *p;
    (void)ipn_exit_resolve(&resolved);
    return !resolved.exit_node_id[0];
}

const char *ipn_policy_check(const struct ipn_prefs *p, const uint8_t *mask, const char *reason)
{
    if ((mask[IPF_EXIT_NODE_ID] || mask[IPF_EXIT_NODE_IP] || mask[IPF_AUTO_EXIT_NODE]) &&
        managed_exit() &&
        (!ipn_policy_bool(IPN_POLICY_EXIT_NODE_ALLOW_OVERRIDE) || disables_exit(p)))
        return "exit node cannot be changed: managed by policy";
    if (mask[IPF_WANT_RUNNING]) {
        if (!p->want_running && ipn_current_prefs()->want_running && reason &&
            ipn_policy_bool(IPN_POLICY_ALWAYS_ON_ENABLED)) {
            if (!ipn_policy_bool(IPN_POLICY_ALWAYS_ON_OVERRIDE_WITH_REASON))
                return "disconnect not allowed: always-on mode is enabled";
            if (!*reason)
                return "disconnect not allowed: reason required";
        }
        ipn_policy_always_override = !p->want_running;
        ipn_policy_stop_reconnect();
        char text[128];
        int64_t ns;
        if (!p->want_running && ipn_policy_string(IPN_POLICY_RECONNECT_AFTER, text, sizeof text) &&
            !flag_duration_parse(text, &ns) && ns > 0) {
            ipn_policy_reconnect.cb = reconnect;
            loop_timer_set(&ipn_policy_reconnect, (uint64_t)ns / 1000000);
        }
    }
    return NULL;
}

static void exit_policy(struct ipn_prefs *p)
{
    char text[128];
    if (!UTS_HAS_USEEXITNODE)
        return;
    if (ipn_policy_string(IPN_POLICY_EXIT_NODE_ID, text, sizeof text) && *text) {
        const char *expr = ipn_exit_auto_expr(text);
        fmt_copy(p->auto_exit_node, sizeof p->auto_exit_node, expr ? expr : "");
        fmt_copy(p->exit_node_id, sizeof p->exit_node_id, expr ? IPN_EXIT_AUTO_ANY : text);
        p->exit_node_ip[0] = 0;
    } else if (ipn_policy_string(IPN_POLICY_EXIT_NODE_IP, text, sizeof text) && *text) {
        struct netaddr addr;
        if (!netaddr_parse(&addr, text)) {
            p->auto_exit_node[0] = p->exit_node_id[0] = 0;
            netaddr_format(&addr, p->exit_node_ip, sizeof p->exit_node_ip);
        }
    }
}

void ipn_policy_apply(struct ipn_prefs *p, const uint8_t *mask)
{
    char text[256];
    if (ipn_policy_string(IPN_POLICY_LOGIN_URL, text, sizeof text))
        fmt_copy(p->control_url, sizeof p->control_url, text);
    if (ipn_policy_string(IPN_POLICY_HOSTNAME, text, sizeof text) &&
        strcmp(text, "HostnameDefaultValue") != 0)
        fmt_copy(p->hostname, sizeof p->hostname, text);
    if (!mask) {
        ipn_policy_exit_override = 0;
        ipn_policy_always_override = 0;
        ipn_policy_stop_reconnect();
    } else {
        if (p->want_running != ipn_current_prefs()->want_running)
            ipn_policy_exit_override = 0;
        if (mask[IPF_EXIT_NODE_ID] || mask[IPF_EXIT_NODE_IP] || mask[IPF_AUTO_EXIT_NODE]) {
            struct ipn_prefs managed = *p;
            exit_policy(&managed);
            ipn_policy_exit_override = ipn_policy_bool(IPN_POLICY_EXIT_NODE_ALLOW_OVERRIDE) &&
                (strcmp(p->exit_node_id, managed.exit_node_id) != 0 ||
                 strcmp(p->exit_node_ip, managed.exit_node_ip) != 0 ||
                 strcmp(p->auto_exit_node, managed.auto_exit_node) != 0);
        }
    }
    if (!ipn_policy_exit_override)
        exit_policy(p);
    if (ipn_policy_bool(IPN_POLICY_ALWAYS_ON_ENABLED) && !ipn_policy_always_override)
        p->want_running = 1;
    apply_option(IPN_POLICY_UNATTENDED_MODE, &p->force_daemon);
    apply_option(IPN_POLICY_EXIT_NODE_ALLOW_LAN_ACCESS, &p->exit_node_allow_lan_access);
    apply_option(IPN_POLICY_USE_TAILSCALE_DNS_SETTINGS, &p->corp_dns);
    apply_option(IPN_POLICY_USE_TAILSCALE_SUBNETS, &p->route_all);
    apply_option(IPN_POLICY_CHECK_UPDATES, &p->auto_update.check);
    int value = option(IPN_POLICY_ALLOW_INCOMING_CONNECTIONS);
    if (value >= 0)
        p->shields_up = !value;
    value = option(IPN_POLICY_INSTALL_UPDATES);
    if (value >= 0)
        p->auto_update.apply = value ? OPT_TRUE : OPT_FALSE;
    value = option(IPN_POLICY_ADVERTISE_EXIT_NODE);
    if (value >= 0 && ipn_prefs_advertises_exit(p) != value &&
        ipn_prefs_set_advertise_exit(p, value))
        log_printf("syspolicy: AdvertiseExitNode: too many advertised routes");
}
