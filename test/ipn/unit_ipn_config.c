/* Declarative and managed preferences at the backend boundary. */
#define _GNU_SOURCE
#include "../prefs/routes_fixture.h"
#include "../support/check.h"
#include "../support/scratch.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "control/control.h"
#include "ipn/ipn.h"
#include "ipn/ipn_config.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_policy.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char path[256];

static void config(const char *text)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0 && !write_all(fd, text, strlen(text)));
    close(fd);
}

static void locked_start(void)
{
    static const char index[] = "{\"aaaa\":{\"Name\":\"saved\",\"Key\":\"profile-aaaa\"}}";
    static const char prefs[] = "{\"Hostname\":\"saved\",\"WantRunning\":false}";
    CHECK(!ipn_store_put("_profiles", index, sizeof index - 1));
    CHECK(!ipn_store_put("profile-aaaa", prefs, sizeof prefs - 1));
    CHECK(!ipn_switch_profile("aaaa"));
    config("{\"version\":\"alpha0\",\"enabled\":false,\"acceptDNS\":false,"
           "\"hostname\":\"managed\",\"operatorUser\":\"nobody\"}");
    CHECK(!ipn_configure(path));
    struct ipn_prefs p = *ipn_current_prefs();
    memcpy(p.hostname, "attacker", 9);
    CHECK(!seteuid(65534));
    CHECK(ipn_start(&p, NULL));
    CHECK_STR(ipn_current_prefs()->hostname, "managed");
    CHECK(ipn_check_prefs(&p));
    ipn_prefs_mask mask = {[IPF_HOSTNAME] = 1};
    const char *err = ipn_edit_prefs(&p, mask);
    CHECK(err && strstr(err, "config file is locked"));
    CHECK(ipn_reset_auth());
    CHECK_STR(ipn_current_prefs()->hostname, "managed");
    CHECK(!seteuid(0));
    CHECK(!ipn_switch_profile(NULL));
    CHECK(!*ipn_current_profile_id());
    CHECK(!ipn_switch_profile("aaaa"));
    CHECK(!ipn_delete_profile("aaaa"));
    CHECK(!*ipn_current_profile_id() && !ipn_profile_get("aaaa").json);
    CHECK(ipn_config_lock_error());
}

static void empty_login_url(void)
{
    config("{\"LoginURL\":\"\"}");
    ipn_policy_load(path);
    CHECK(!ipn_configure(NULL));
    struct ipn_prefs p = *ipn_current_prefs();
    memcpy(p.control_url, "https://custom.example", 23);
    ipn_prefs_mask mask = {0};
    mask[IPF_CONTROL_URL] = 1;
    CHECK(!ipn_edit_prefs(&p, mask));
    CHECK(!*ipn_current_prefs()->control_url);
}

static void exit_override(void)
{
    config("{\"ExitNodeID\":\"managed\",\"ExitNode.AllowOverride\":true}");
    ipn_policy_load(path);
    CHECK(!ipn_configure(NULL));
    struct ipn_prefs p = *ipn_current_prefs();
    ipn_prefs_mask mask = {0};
    p.want_running = 1;
    mask[IPF_WANT_RUNNING] = 1;
    CHECK(!ipn_edit_prefs(&p, mask));
    p = *ipn_current_prefs();
    memcpy(p.exit_node_id, "override", 9);
    memset(mask, 0, sizeof mask);
    mask[IPF_EXIT_NODE_ID] = 1;
    CHECK(!ipn_edit_prefs(&p, mask));
    CHECK_STR(ipn_current_prefs()->exit_node_id, "override");
    memset(mask, 0, sizeof mask);
    mask[IPF_WANT_RUNNING] = 1;
    p.want_running = 0;
    CHECK(!ipn_edit_prefs(&p, mask));
    CHECK_STR(ipn_current_prefs()->exit_node_id, "managed");
    p.want_running = 1;
    CHECK(!ipn_edit_prefs(&p, mask));
    CHECK_STR(ipn_current_prefs()->exit_node_id, "managed");
    /* Seeded event sequences compare the public prefs with the policy model. */
    unsigned seed = 64149;
    const char *expected = "managed";
    for (unsigned i = 0; i < 64; i++) {
        seed = seed * 1664525u + 1013904223u;
        p = *ipn_current_prefs();
        memset(mask, 0, sizeof mask);
        if (seed & 1) {
            p.want_running = !p.want_running;
            mask[IPF_WANT_RUNNING] = 1;
            expected = "managed";
        } else {
            expected = seed & 2 ? "override" : "managed";
            fmt(p.exit_node_id, sizeof p.exit_node_id, "%s", expected);
            mask[IPF_EXIT_NODE_ID] = 1;
        }
        CHECK(!ipn_edit_prefs(&p, mask));
        CHECK_STR(ipn_current_prefs()->exit_node_id, expected);
    }
}

static void named_profile(void)
{
    ipn_policy_load(NULL);
    CHECK(!ipn_configure(NULL));
    const char index[] = "{\"bbbb\":{\"Name\":\"named\",\"Key\":\"profile-bbbb\"}}";
    const char prefs[] = "{\"ProfileName\":\"named\",\"WantRunning\":false}";
    CHECK(!ipn_store_put("_profiles", index, sizeof index - 1));
    CHECK(!ipn_store_put("profile-bbbb", prefs, sizeof prefs - 1));
    CHECK(!ipn_switch_profile("bbbb"));
    CHECK_STR(ipn_current_prefs()->profile_name, "named");
}

static void atomic_reload(void)
{
    ipn_policy_load(NULL);
    config("{\"version\":\"alpha0\",\"enabled\":false,\"hostname\":\"managed\"}");
    CHECK(!ipn_configure(path));
    char text[1024];
    size_t n = fmt(text, sizeof text, "{\"version\":\"alpha0\",\"hostname\":\"attacker\",\"");
    memset(text + n, 'x', 128);
    memcpy(text + n + 128, "\":true}", 8);
    config(text);
    struct ipn_prefs before = *ipn_current_prefs();
    CHECK(ipn_config_reload() == -1);
    CHECK(!memcmp(&before, ipn_current_prefs(), sizeof before));
    CHECK(ipn_config_lock_error());
    config("{\"version\":\"alpha0\",\"hostname\":\"attacker\","
           "\"autoUpdate\":{\"future\":true}}");
    CHECK(ipn_config_reload() == -1);
    CHECK(!memcmp(&before, ipn_current_prefs(), sizeof before));
    config("{\"version\":\"alpha0\",\"enabled\":false,\"autoUpdate\":{},\"appConnector\":{}}");
    CHECK(ipn_config_reload() == 1);
}

/* An auth key in the config file, inline or from a file: path, or in policy is used whole up
 * to 1023 bytes (a wrapped key is about 300); a longer one fails the load, never cut short. */
static void long_auth_keys(void)
{
    static const size_t lengths[] = {255, 256, 1023, 1024};
    static char key[1100], text[1300], file[256];
    close(scratch_file(file, sizeof file, "ipn-config-key"));
    for (unsigned i = 0; i < 4; i++) {
        size_t n = lengths[i];
        int fits = n < CONTROL_AUTHKEY_MAX;
        memset(key, 'k', n);
        key[n] = 0;
        fmt(text, sizeof text, "{\"version\":\"alpha0\",\"enabled\":false,\"authKey\":\"%s\"}",
            key);
        config(text);
        const char *err = ipn_configure(path);
        CHECK(fits ? !err && !strcmp(ipn_config_authkey(), key)
                   : !strcmp(err, "error loading config file"));

        int fd = open(file, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        CHECK(fd >= 0 && !write_all(fd, " ", 1) && !write_all(fd, key, n) &&
              !write_all(fd, "\n", 1) && !close(fd));
        fmt(text, sizeof text, "{\"version\":\"alpha0\",\"enabled\":false,\"authKey\":\"file:%s\"}",
            file);
        config(text);
        err = ipn_configure(path);
        CHECK(fits ? !err && !strcmp(ipn_config_authkey(), key)
                   : !strcmp(err, "error loading config file"));

        CHECK(!ipn_configure(NULL));
        if (!UTS_HAS_SYSPOLICY)
            continue;
        fmt(text, sizeof text, "{\"AuthKey\":\"%s\"}", key);
        config(text);
        ipn_policy_load(path);
        CHECK(!ipn_start(NULL, NULL));
        CHECK_STR(ipn_login_authkey(), fits ? key : "");
    }
    ipn_policy_load(NULL);
    unlink(file);
}

static void nullable(void)
{
    CHECK(!ipn_configure(NULL));
    static struct ipn_prefs saved = {
        .control_url = "https://control.example",
        .operator_user = "saved-user",
        .hostname = "saved-host",
        .exit_node_id = "saved-exit",
        .netfilter_mode = 1,
        .raw_advertise_services = "[\"svc:test\"]",
        .relay_server_port = {.value = 12345, .set = 1},
        .raw_relay_server_static_endpoints = "[\"192.0.2.2:12345\"]",
        .route_all = 1,
        .corp_dns = 1,
        .exit_node_allow_lan_access = 1,
        .no_snat = 1,
        .posture_checking = 1,
        .run_ssh = 1,
        .run_web_client = 1,
        .shields_up = 1,
        .remote_config = 1,
        .no_stateful_filtering = OPT_TRUE,
        .auto_update = {.check = 1, .apply = OPT_TRUE},
        .app_connector = {.advertise = 1},
        .routes_slot = IPN_ROUTES_INPUT,
    };
    routes_fixture_set(&saved, "[\"10.0.0.0/8\"]");
    CHECK(!ipn_start(&saved, NULL));
    config("{\"version\":\"alpha0\",\"locked\":null,\"enabled\":false,\"authKey\":null,"
           "\"serverURL\":null,\"operatorUser\":null,\"hostname\":null,\"exitNode\":null,"
           "\"netfilterMode\":null,\"advertiseRoutes\":null,\"advertiseExitNode\":null,"
           "\"serveConfigTemp\":null,\"staticEndpoints\":null,\"acceptDNS\":null,"
           "\"acceptRoutes\":null,\"allowLANWhileUsingExitNode\":null,\"disableSNAT\":null,"
           "\"postureChecking\":null,\"runSSHServer\":null,\"runWebClient\":null,"
           "\"shieldsUp\":null,\"remoteConfig\":null,\"noStatefulFiltering\":null,"
           "\"autoUpdate\":null,\"appConnector\":null,\"advertiseServices\":null,"
           "\"relayServerPort\":null,\"relayServerStaticEndpoints\":null}");
    CHECK(!ipn_configure(path));
    CHECK(ipn_config_lock_error() && !ipn_config_authkey());
    const struct ipn_prefs *p = ipn_current_prefs();
    CHECK(!strcmp(p->control_url, saved.control_url) && !strcmp(p->hostname, saved.hostname));
    CHECK_STR(p->operator_user, saved.operator_user);
    CHECK(!strcmp(p->exit_node_id, saved.exit_node_id) && p->netfilter_mode == 1);
    CHECK_STR(routes_fixture_get(p), "[\"10.0.0.0/8\"]");
    CHECK(!p->raw_advertise_services[0] && !p->relay_server_port.set &&
          !p->raw_relay_server_static_endpoints[0]);
    CHECK(!p->route_all && !p->corp_dns && !p->exit_node_allow_lan_access && !p->no_snat);
    CHECK(!p->posture_checking && !p->run_ssh && !p->run_web_client && !p->shields_up);
    /* null is opt.Bool's ExplicitlyUnset, which ToPrefs copies and Prefs marshals as null. */
    CHECK(!p->remote_config && p->no_stateful_filtering == OPT_NULL);
    CHECK(p->auto_update.check && p->auto_update.apply == OPT_TRUE && p->app_connector.advertise);

    config(
        "{\"version\":\"alpha0\",\"enabled\":null,\"autoUpdate\":{\"check\":null,\"apply\":null},"
        "\"appConnector\":{\"advertise\":null}}");
    CHECK(ipn_config_reload() == 1);
    CHECK(p->want_running && !p->auto_update.check && p->auto_update.apply == OPT_UNSET &&
          !p->app_connector.advertise);

    config("{\"version\":null}");
    CHECK(ipn_config_reload() == -1);
    config("{\"version\":\"alpha0\",\"unknown\":null}");
    CHECK(ipn_config_reload() == -1);
}

static void optional_unreadable(void)
{
    char dir[264], optional[280];
    fmt(dir, sizeof dir, "%s.dir", path);
    fmt(optional, sizeof optional, "optional:%s", dir);
    rmdir(dir);
    CHECK(!mkdir(dir, 0700));
    CHECK(ipn_configure(dir));
    CHECK(!ipn_configure(optional));
    CHECK(!ipn_config_active() && !ipn_config_lock_error());
    CHECK(!rmdir(dir));

    fmt(optional, sizeof optional, "optional:%s", path);
    config("not JSON");
    CHECK(ipn_configure(optional));
    char with_auth[512];
    fmt(with_auth, sizeof with_auth, "{\"version\":\"alpha0\",\"authKey\":\"file:%s/no-key\"}",
        dir);
    config(with_auth);
    CHECK(ipn_configure(optional));
    config("{\"version\":\"alpha0\",\"enabled\":false}");
    CHECK(!ipn_configure(optional) && ipn_config_active());
}

/* A config file that advertises an exit node past IPN_MAX_ROUTES is refused, and the
 * saved prefs stay loadable. */
static void exit_past_route_limit(void)
{
    char dir[256], state[256];
    static char text[IPN_MAX_ROUTES * 20 + 128];
    scratch_unused_file(dir, state, sizeof state, "ipn-config-routes");
    static const char index[] = "{\"aaaa\":{\"Name\":\"saved\",\"Key\":\"profile-aaaa\"}}";
    CHECK(!ipn_init(state, -1, NULL));
    CHECK(!ipn_store_put("_profiles", index, sizeof index - 1));
    CHECK(!ipn_store_put("profile-aaaa", "{}", 2));
    CHECK(!ipn_switch_profile("aaaa"));
    size_t n = fmt(text, sizeof text,
                   "{\"version\":\"alpha0\",\"advertiseExitNode\":true,\"advertiseRoutes\":[");
    for (int i = 0; i < IPN_MAX_ROUTES - 1; i++)
        n += fmt(text + n, sizeof text - n, "%s\"10.%d.%d.0/24\"", i ? "," : "", i >> 8, i & 255);
    fmt(text + n, sizeof text - n, "]}");
    config(text);
    CHECK(ipn_configure(path));
    CHECK(!ipn_prefs_advertises_exit(ipn_current_prefs()));
    CHECK(!ipn_configure(NULL));
    CHECK(!ipn_init(state, -1, NULL));
    scratch_remove(dir);
    CHECK(!ipn_init("mem:", -1, NULL));
}

int main(void)
{
    CHECK(!loop_init() && !ipn_init("mem:", -1, NULL));
    close(scratch_file(path, sizeof path, "ipn-config"));
    locked_start();
    if (UTS_HAS_SYSPOLICY)
        empty_login_url();
    if (UTS_HAS_SYSPOLICY)
        exit_override();
    atomic_reload();
    named_profile();
    long_auth_keys();
    nullable();
    optional_unreadable();
    exit_past_route_limit();
    unlink(path);
    return 0;
}
