/* Device policy's always/never settings land in their prefs fields: AllowIncomingConnections
 * inverted into ShieldsUp, InstallUpdates as an opt.Bool, AdvertiseExitNode only when it
 * changes, and user-decides leaving a field. */
#define _GNU_SOURCE
#include "../prefs/routes_fixture.h"
#include "../support/check.h"
#include "../support/scratch.h"
#include "ipn/ipn_policy.h"
#include "prefs/ipn_prefs.h"
#include <string.h>

static void load(const char *path, const char *policy)
{
    write_file(path, policy);
    ipn_policy_load(path);
}

int main(void)
{
    char dir[256], path[256];
    scratch_unused_file(dir, path, sizeof path, "unit_ipn_policy.json");
    load(path,
         "{\"AllowIncomingConnections\":\"never\",\"UnattendedMode\":\"always\","
         "\"ExitNodeAllowLANAccess\":\"always\",\"UseTailscaleDNSSettings\":\"never\","
         "\"UseTailscaleSubnets\":\"always\",\"CheckUpdates\":\"always\","
         "\"InstallUpdates\":\"never\",\"AdvertiseExitNode\":\"always\"}");
    struct ipn_prefs p;
    ipn_prefs_default(&p, IPN_ROUTES_INPUT);
    ipn_policy_apply(&p, NULL);
    CHECK(p.shields_up == 1 && p.force_daemon == 1 && p.exit_node_allow_lan_access == 1);
    CHECK(p.corp_dns == 0 && p.route_all == 1 && p.auto_update.check == 1);
    CHECK(p.auto_update.apply == OPT_FALSE && ipn_prefs_advertises_exit(&p));

    load(path,
         "{\"AllowIncomingConnections\":\"always\",\"InstallUpdates\":\"always\","
         "\"UseTailscaleDNSSettings\":\"user-decides\",\"AdvertiseExitNode\":\"never\"}");
    ipn_policy_apply(&p, NULL);
    CHECK(p.shields_up == 0 && p.auto_update.apply == OPT_TRUE && p.corp_dns == 0);
    CHECK(p.force_daemon == 1 && !ipn_prefs_advertises_exit(&p));
    /* applySysPolicyLocked sets AdvertiseExitNode only when AdvertisesExitNode differs:
     * "never" keeps a lone default route, and "always" keeps both where they are. */
    routes_fixture_set(&p, "[\"0.0.0.0/0\"]");
    ipn_policy_apply(&p, NULL);
    CHECK_STR(routes_fixture_get(&p), "[\"0.0.0.0/0\"]");
    load(path, "{\"AdvertiseExitNode\":\"always\"}");
    routes_fixture_set(&p, "[\"0.0.0.0/0\",\"::/0\",\"10.0.0.0/8\"]");
    ipn_policy_apply(&p, NULL);
    CHECK_STR(routes_fixture_get(&p), "[\"0.0.0.0/0\",\"::/0\",\"10.0.0.0/8\"]");
    scratch_remove(dir);
    return 0;
}
