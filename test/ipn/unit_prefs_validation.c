/* MaskedPrefs merges and backend validation at their public interfaces. */
#define _GNU_SOURCE
#include "../prefs/routes_fixture.h"
#include "../support/check.h"
#include "../support/scratch.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void nested_masks(void)
{
    struct ipn_prefs cur, edit = {0};
    ipn_prefs_default(&cur, IPN_ROUTES_INPUT);
    ipn_prefs_mask mask = {0};
    const char json[] = "{\"AutoUpdate\":{\"Check\":false,\"Apply\":true},"
                        "\"AutoUpdateSet\":{\"ApplySet\":true},"
                        "\"AppConnector\":{\"Advertise\":true},\"AppConnectorSet\":true}";
    CHECK(!ipn_prefs_parse(&edit, mask, json, sizeof json - 1));
    ipn_prefs_apply(&cur, &edit, mask);
    CHECK(cur.auto_update.check == 1 && cur.auto_update.apply == OPT_TRUE);
    CHECK(cur.app_connector.advertise == 1);
    char out[IPN_PREFS_JSON];
    struct json_w w;
    json_w_init(&w, out, sizeof out);
    ipn_prefs_write(&w, &edit, IPN_PREFS_RAW, mask);
    out[w.len] = 0;
    CHECK(strstr(out, "\"AutoUpdateSet\":{\"ApplySet\":true}"));
    CHECK(strstr(out, "\"AppConnectorSet\":true"));
}

static void masks_only_in_mask_objects(void)
{
    struct ipn_prefs cur, edit = {0};
    ipn_prefs_default(&cur, IPN_ROUTES_INPUT);
    ipn_prefs_mask mask = {0};
    const char json[] = "{\"AutoUpdate\":{\"Check\":false,\"CheckSet\":true},"
                        "\"AppConnector\":{\"Advertise\":true,\"AdvertiseSet\":true}}";
    CHECK(!ipn_prefs_parse(&edit, mask, json, sizeof json - 1));
    ipn_prefs_apply(&cur, &edit, mask);
    CHECK(cur.auto_update.check == 1 && cur.app_connector.advertise == 0);
}

static void validation(void)
{
    CHECK(ipn_init("mem:", -1, NULL) == 0);
    struct ipn_prefs p;
    ipn_prefs_default(&p, IPN_ROUTES_INPUT);
    strcpy(p.hostname, "badhostname.tailscale.");
    strcpy(p.exit_node_ip, "100.64.0.9");
    routes_fixture_set(&p, "[\"0.0.0.0/0\",\"::/0\",\"10.1.2.3/16\"]");
    const char *error = ipn_check_prefs(&p);
    CHECK(error &&
          !strcmp(error,
                  "bad hostname [test]\n"
                  "Cannot advertise an exit node and use an exit node at the same time.\n"
                  "route 10.1.2.3/16 has non-address bits set; expected 10.1.0.0/16"));
    ipn_prefs_mask mask = {0};
    mask[IPF_HOSTNAME] = 1;
    CHECK_STR(ipn_edit_prefs(&p, mask), "bad hostname [test]");
    CHECK(!*ipn_current_prefs()->hostname);
    p.hostname[0] = p.exit_node_ip[0] = 0;
    routes_fixture_set(&p, "[\"10.1.0.0/16\"]");
    CHECK(!ipn_check_prefs(&p));
}

static void save_failure(void)
{
    char dir[256], path[256];
    scratch_unused_file(dir, path, sizeof path, "unit_prefs_full");
    CHECK(!ipn_store_open(path));
    static const char saved[] = "{\"Hostname\":\"saved-host\"}";
    static const char filler[IPN_STATE_MAX - 256];
    CHECK(!ipn_store_put("_current-profile", "profile-0001", 12));
    CHECK(!ipn_store_put("profile-0001", saved, sizeof saved - 1));
    CHECK(!ipn_store_put("opaque", filler, sizeof filler));
    CHECK(!ipn_init(path, 0, NULL));
    static const struct ipn_prefs edit = {.hostname = "new-host"};
    ipn_prefs_mask mask = {[IPF_HOSTNAME] = 1};
    const char *err = ipn_edit_prefs(&edit, mask);
    CHECK(err && !strcmp(err, "failed to save new controlclient state"));
    CHECK_STR(ipn_current_prefs()->hostname, "saved-host");
    CHECK(!ipn_store_open(path));
    CHECK_STR(ipn_store_get("profile-0001", NULL), saved);
    scratch_remove(dir);
}

/* Hostinfo lists the advertised routes and tags sorted and without duplicates, and omits
 * empty lists. */
static void hostinfo_lists(void)
{
    static struct ipn_prefs p = {
        .raw_advertise_tags = "[\"tag:z\",\"tag:a\",\"tag:\\u003ca\",\"tag:a\"]",
        .routes_slot = IPN_ROUTES_INPUT,
    };
    routes_fixture_set(&p,
                       "[\"2001:db8:1::/48\",\"10.0.0.0/16\",\"2001:db8::/32\","
                       "\"192.0.0.0/8\",\"10.0.0.0/8\",\"10.0.0.0/16\",\"::/0\"]");
    ipn_prefs_mask mask = {[IPF_ADVERTISE_ROUTES] = 1, [IPF_ADVERTISE_TAGS] = 1};
    CHECK(!ipn_init("mem:", 0, NULL));
    CHECK(!ipn_edit_prefs(&p, mask));
    static const char routes[] = "[\"10.0.0.0/8\",\"192.0.0.0/8\",\"10.0.0.0/16\","
                                 "\"::/0\",\"2001:db8::/32\",\"2001:db8:1::/48\"]";
    static const char tags[] = "[\"tag:\\u003ca\",\"tag:a\",\"tag:z\"]";
    const char *out = ipn_hostinfo_json();
    size_t n;
    const char *v = json_value_member(out, strlen(out), "RoutableIPs", &n);
    CHECK(v && n == sizeof routes - 1 && !memcmp(v, routes, n));
    v = json_value_member(out, strlen(out), "RequestTags", &n);
    CHECK(v && n == sizeof tags - 1 && !memcmp(v, tags, n));
    static struct ipn_prefs empty = {.raw_advertise_tags = "[]", .routes_slot = IPN_ROUTES_INPUT};
    routes_fixture_set(&empty, "[]");
    CHECK(!ipn_edit_prefs(&empty, mask));
    out = ipn_hostinfo_json();
    CHECK(!json_value_member(out, strlen(out), "RoutableIPs", &n));
    CHECK(!json_value_member(out, strlen(out), "RequestTags", &n));
}

static void ssh_admin_disable(void)
{
    CHECK(!ipn_init("mem:", 0, NULL));
    CHECK(!setenv("TS_DISABLE_SSH_SERVER", "1", 1));
    static const struct ipn_prefs edit = {.run_ssh = 1, .hostname = "kept"};
    ipn_prefs_mask mask = {[IPF_RUN_SSH] = 1};
    const char *err = ipn_edit_prefs(&edit, mask);
    CHECK(err && !strcmp(err, "Tailscale SSH server administratively disabled"));
    CHECK(!ipn_current_prefs()->run_ssh);
    mask[IPF_RUN_SSH] = 0;
    mask[IPF_HOSTNAME] = 1;
    CHECK(!ipn_edit_prefs(&edit, mask));
    CHECK_STR(ipn_current_prefs()->hostname, "kept");
    CHECK(!unsetenv("TS_DISABLE_SSH_SERVER"));
}

/* Sanitized prefs drop the attestation key as stripKeysFromPrefs does. */
static void sanitize_attestation_key(void)
{
    struct ipn_prefs p = {0};
    const char json[] = "{\"Config\":{\"AttestationKey\":{\"tpm\":\"blob\"}}}";
    CHECK(!ipn_prefs_parse(&p, NULL, json, sizeof json - 1));
    char out[IPN_PREFS_JSON];
    for (int sanitize = 0; sanitize < 2; sanitize++) {
        struct json_w w;
        json_w_init(&w, out, sizeof out);
        ipn_prefs_write(&w, &p, sanitize ? IPN_PREFS_SANITIZED : IPN_PREFS_RAW, NULL);
        out[w.len] = 0;
        CHECK((strstr(out, "\"AttestationKey\"") == NULL) == sanitize);
    }
}

int main(void)
{
    struct ipn_prefs parsed = {.routes_slot = IPN_ROUTES_INPUT};
    const char raw[] = "{\"AdvertiseRoutes\":[\"2001:0db8:0000::/32\",\"::ffff:a00:1/"
                       "128\"],\"ExitNodeIP\":\"2001:0db8::1\"}";
    CHECK(!ipn_prefs_parse(&parsed, NULL, raw, sizeof raw - 1));
    CHECK_STR(routes_fixture_get(&parsed), "[\"2001:db8::/32\",\"::ffff:10.0.0.1/128\"]");
    CHECK_STR(parsed.exit_node_ip, "2001:db8::1");
    nested_masks();
    masks_only_in_mask_objects();
    validation();
    save_failure();
    hostinfo_lists();
    ssh_admin_disable();
    sanitize_attestation_key();
    return 0;
}
