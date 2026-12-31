/* Validate preference candidates before a backend update becomes visible. */
/* After Tailscale ipn/ipnlocal/local.go, BSD-3-Clause, Copyright Tailscale Inc & contributors. */
#include "base/feature.h"
#include "base/flag_env.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "ipn/ipn.h"
#include "ipn/ipn_config.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_policy.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include "ssh/ssh_server.h"
#include <stdint.h>
#include <string.h>

static void append(char *out, size_t cap, const char *message)
{
    size_t n = strlen(out);
    fmt(out + n, cap - n, "%s%s", n ? "\n" : "", message);
}

static void routes_check(char *out, size_t cap, const struct ipn_prefs *p)
{
    size_t cursor = 0;
    struct netprefix prefix;
    while (ipn_prefs_next_route(p, &cursor, &prefix)) {
        struct netprefix masked = prefix_masked(&prefix);
        if (!memcmp(masked.ip, prefix.ip, sizeof masked.ip))
            continue;
        char text[NETADDR_PREFIX_TEXT_MAX], network[NETADDR_PREFIX_TEXT_MAX], message[256];
        (void)prefix_format(&prefix, text, sizeof text);
        (void)prefix_format(&masked, network, sizeof network);
        fmt(message, sizeof message, "route %s has non-address bits set; expected %s", text,
            network);
        append(out, cap, message);
    }
}

static int ssh_allowed(const struct netmap *map)
{
    if (!map)
        return 1;
    const struct nm_node *self = netmap_self(map);
    return netmap_node_has_cap(map, self, "https://tailscale.com/cap/ssh");
}

static const char *check_prefs(const struct ipn_prefs *p, enum ipn_edit_source source)
{
    const char *locked = source == IPN_EDIT_CONFIG ? NULL : ipn_config_lock_error();
    if (locked)
        return locked;
    static char error[2048];
    error[0] = 0;
    const char *server = ipn_current_prefs()->control_url;
    if (!strcmp(p->hostname, "badhostname.tailscale."))
        append(error, sizeof error, "bad hostname [test]");
    if (*p->profile_name && ipn_profile_name_taken(p->profile_name, ipn_current_profile_id())) {
        char taken[256];
        fmt(taken, sizeof taken, "profile name \"%s\" already in use", p->profile_name);
        append(error, sizeof error, taken);
    }
    if (UTS_HAS_SSH && p->run_ssh && !flag_env_bool("TS_DISABLE_SSH_SERVER"))
        ssh_server_check_selinux();
    if (p->run_ssh && !ssh_allowed(ipn_netmap()))
        append(error, sizeof error,
               !*server || !strcmp(server, TS_DEFAULT_CONTROL_URL)
                   ? "Unable to enable local Tailscale SSH server; not enabled on Tailnet. See "
                     "https://tailscale.com/s/ssh"
                   : "Unable to enable local Tailscale SSH server; not enabled on Tailnet.");
    int uses_exit = *p->exit_node_ip || *p->exit_node_id;
    if (uses_exit && !UTS_HAS_USEEXITNODE)
        append(error, sizeof error, "feature not included in this build");
    if (uses_exit && UTS_HAS_USEEXITNODE && ipn_prefs_advertises_exit(p))
        append(error, sizeof error,
               "Cannot advertise an exit node and use an exit node at the same time.");
    routes_check(error, sizeof error, p);
    return *error ? error : NULL;
}

const char *ipn_check_prefs(const struct ipn_prefs *p)
{
    return check_prefs(p, IPN_EDIT_CLIENT);
}

const char *ipn_prepare_prefs(struct ipn_prefs *p, const uint8_t *mask, const char *reason,
                              enum ipn_edit_source source)
{
    const char *err = check_prefs(p, source);
    if (!err && mask)
        err = ipn_policy_check(p, mask, reason);
    if (!err)
        ipn_policy_apply(p, mask);
    return err;
}
