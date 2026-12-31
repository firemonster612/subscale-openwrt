/* Saved profile order and bounded state operations through ipn's interface. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "ipn/ipn.h"
#include "netmap/netmap.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void order(void)
{
    static const char index[] =
        "{\"bbbb\":{\"Created\":\"2026-01-01T00:00:00.1Z\",\"Name\":\"b\"},"
        "\"aaaa\":{\"Created\":\"2026-01-01T00:00:00.11Z\",\"Name\":\"a\"},"
        "\"cccc\":{\"Created\":\"2026-01-01T01:00:00+01:00\",\"Name\":\"c\"},"
        "\"dddd\":{\"Name\":\"d\"}}";
    CHECK(ipn_store_open("mem:") == 0);
    CHECK(ipn_store_put("_profiles", index, sizeof index - 1) == 0);
    struct ipn_profile profile = {0};
    const char *ids[] = {"dddd", "cccc", "bbbb", "aaaa"};
    for (unsigned i = 0; i < 4; i++) {
        struct ipn_profile p = ipn_profile_get(ids[i]);
        profile = ipn_profile_next(profile);
        CHECK(p.json == profile.json && p.len == profile.len);
    }
    CHECK(!ipn_profile_next(profile).json);
    CHECK(!ipn_profile_get("missing").json);
}

static void bounded(void)
{
    char raw[512];
    struct json_w w;
    json_w_init(&w, raw, sizeof raw);
    json_obj(&w);
    enum {
        PROFILES = 9
    };
    for (unsigned i = 0; i < PROFILES; i++) {
        char id[8];
        fmt(id, sizeof id, "%04u", i);
        json_key(&w, id);
        json_obj(&w);
        json_key_str(&w, "Name", id);
        json_obj_end(&w);
    }
    json_obj_end(&w);
    CHECK(!w.overflow && ipn_store_open("mem:") == 0);
    CHECK(ipn_store_put("_profiles", raw, w.len) == 0);
    /* Fixed seed, arbitrary deletion order: unrelated logins remain accessible. */
    unsigned remaining = (1u << PROFILES) - 1, seed = 17;
    while (remaining) {
        seed = seed * 1664525u + 1013904223u;
        unsigned i = (seed >> 16) % PROFILES;
        char key[32];
        fmt(key, sizeof key, "profile-%04u", i);
        ipn_profile_delete(key);
        remaining &= ~(1u << i);
        for (unsigned j = 0; j < PROFILES; j++) {
            char id[8];
            fmt(id, sizeof id, "%04u", j);
            CHECK((ipn_profile_get(id).json != NULL) == ((remaining >> j & 1) != 0));
        }
    }
    CHECK(!ipn_profile_next((struct ipn_profile){0}).json);
}

static void refresh(void)
{
    static const char index[] =
        "{\"aaaa\":{\"ID\":\"aaaa\",\"Name\":\"old\",\"Key\":\"profile-aaaa\","
        "\"ControlURL\":\"test\",\"NodeID\":\"node\",\"Created\":\"2026-01-01T00:00:00Z\","
        "\"UserProfile\":{\"ID\":1,\"LoginName\":\"user\",\"ProfilePicURL\":\"old\",\"FutureUser\":"
        "[1]},"
        "\"NetworkProfile\":{\"FutureNetwork\":17},\"FutureOne\":{\"nested\":[true]}}}";
    CHECK(ipn_store_open("mem:") == 0);
    CHECK(ipn_store_put("_profiles", index, sizeof index - 1) == 0);
    struct ipn_prefs p;
    ipn_prefs_default(&p, IPN_ROUTES_INPUT);
    memcpy(p.control_url, "test", 5);
    memcpy(p.persist.node_id, "node", 5);
    memcpy(p.persist.user_profile.login_name, "user", 5);
    memcpy(p.profile_name, "new", 4);
    p.persist.user_profile.id = 1;
    char key[IPN_PROFILE_KEY_MAX] = "";
    ipn_profile_create(key, &p, NULL);
    CHECK_STR(key, "profile-aaaa");
    size_t len;
    const char *saved = ipn_store_get("_profiles", &len);
    CHECK(saved && strstr(saved, "\"FutureOne\":{\"nested\":[true]}"));
    CHECK(strstr(saved, "\"FutureUser\":[1]"));
    CHECK(strstr(saved, "\"FutureNetwork\":17"));
    CHECK(strstr(saved, "\"Name\":\"new\""));
    CHECK(strstr(saved, "\"Created\":\"2026-01-01T00:00:00Z\""));
    CHECK(!strstr(saved, "ProfilePicURL"));
}

static void oversized_display(void)
{
    static uint8_t memory[8192];
    struct netmap m;
    netmap_init(&m, memory, sizeof memory);
    char display[301], wire[512];
    memset(display, 'x', sizeof display - 1);
    display[sizeof display - 1] = 0;
    size_t len = fmt(wire, sizeof wire,
                     "{\"Node\":{\"ID\":1,\"Name\":\"self.example.\",\"CapMap\":{"
                     "\"tailnet-display-name\":[\"%s\"]}}}",
                     display);
    CHECK(len < sizeof wire && netmap_feed(&m, (const uint8_t *)wire, len) == 0);
    CHECK(netmap_end(&m) > 0);
    CHECK(ipn_store_open("mem:") == 0);
    struct ipn_prefs p;
    ipn_prefs_default(&p, IPN_ROUTES_INPUT);
    char key[IPN_PROFILE_KEY_MAX] = "";
    ipn_profile_create(key, &p, &m);
    struct ipn_profile profile = ipn_profile_get(key + 8);
    CHECK(profile.json);
    const char *network = json_value_member(profile.json, profile.len, "NetworkProfile", &len);
    const char *name = json_value_member(network, len, "DisplayName", &len);
    CHECK(name && len == 2 && !memcmp(name, "\"\"", 2));
}

static void capacity(void)
{
    /* ipn/store.FileStore and ipn.Prefs.ToBytes from v1.104.7 wrote this fixture. */
    char dir[256], path[256];
    scratch_unused_file(dir, path, sizeof path, "unit_profiles");
    static char raw[2 * IPN_STATE_MAX];
    size_t n = read_file("test/testdata/ref-nine-profiles.json", raw, sizeof raw);
    CHECK(n > 0);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0 && !write_all(fd, raw, n));
    close(fd);
    CHECK(!ipn_init(path, 0, NULL));
    struct ipn_profile profile = {0};
    unsigned count = 0;
    while ((profile = ipn_profile_next(profile)).json)
        count++;
    CHECK(count == 9);
    CHECK_STR(ipn_current_prefs()->hostname, "account0000");
    /* NewProfile is the first step of login, before control identifies the account. */
    CHECK(!ipn_profile_delete("profile-0008"));
    CHECK(!ipn_switch_profile(NULL));
    struct ipn_prefs p;
    ipn_prefs_default(&p, IPN_ROUTES_INPUT);
    strcpy(p.control_url, TS_DEFAULT_CONTROL_URL);
    strcpy(p.persist.node_id, "0000");
    strcpy(p.persist.user_profile.login_name, "account0000");
    p.persist.user_profile.id = 1;
    char key[IPN_PROFILE_KEY_MAX] = "";
    ipn_profile_create(key, &p, NULL);
    CHECK_STR(key, "profile-0000");
    profile = (struct ipn_profile){0};
    count = 0;
    while ((profile = ipn_profile_next(profile)).json)
        count++;
    CHECK(count == 8);
    ipn_shutdown();
    scratch_remove(dir);
}

static void relay_endpoints(void)
{
    char dir[256], path[256];
    scratch_unused_file(dir, path, sizeof path, "unit_profiles_relay");
    CHECK(!ipn_store_open(path));
    CHECK(!ipn_store_put("_current-profile", "profile-0001", 12));
    for (unsigned count = 16; count <= 17; count++) {
        char saved[1200], endpoints[900];
        struct json_w w;
        json_w_init(&w, endpoints, sizeof endpoints - 1);
        json_arr(&w);
        for (unsigned i = 0; i < count; i++) {
            char endpoint[64];
            fmt(endpoint, sizeof endpoint, "[2001:db80:aaaa:bbbb:cccc:dddd:eeee:ffff]:%u",
                10000 + i);
            json_str(&w, endpoint, strlen(endpoint));
        }
        json_arr_end(&w);
        CHECK(!w.overflow);
        endpoints[w.len] = 0;
        size_t n = fmt(saved, sizeof saved,
                       "{\"RelayServerStaticEndpoints\":%s,\"RelayServerPort\":12345,"
                       "\"Hostname\":\"saved-host\"}",
                       endpoints);
        CHECK(!ipn_store_put("profile-0001", saved, n));
        CHECK(!ipn_init(path, 0, NULL));
        const struct ipn_prefs *p = ipn_current_prefs();
        CHECK(!strcmp(p->hostname, "saved-host") && p->relay_server_port.set &&
              p->relay_server_port.value == 12345);
        CHECK_STR(p->raw_relay_server_static_endpoints, count == 16 ? endpoints : "");
        ipn_shutdown();
    }
    scratch_remove(dir);
}

static void first_profile_commit(void)
{
    char dir[256], path[256];
    scratch_unused_file(dir, path, sizeof path, "unit_profiles_first");
    CHECK(!ipn_store_open(path));
    static const char filler[IPN_STATE_MAX - 650];
    CHECK(!ipn_store_put("opaque", filler, sizeof filler));
    struct ipn_prefs prefs;
    ipn_prefs_default(&prefs, IPN_ROUTES_INPUT);
    strcpy(prefs.hostname, "first-login");
    strcpy(prefs.persist.user_profile.login_name, "first@example.test");
    char key[IPN_PROFILE_KEY_MAX] = "";
    ipn_profile_create(key, &prefs, NULL);
    CHECK(!*key && !ipn_profile_next((struct ipn_profile){0}).json);
    CHECK(!ipn_store_open(path));
    CHECK(!ipn_store_get("_profiles", NULL) && !ipn_store_get("_current-profile", NULL));

    CHECK(!ipn_store_put("opaque", NULL, 0));
    ipn_profile_create(key, &prefs, NULL);
    CHECK(*key && !ipn_init(path, 0, NULL));
    CHECK_STR(ipn_current_profile_id(), key + 8);
    CHECK_STR(ipn_current_prefs()->hostname, "first-login");
    ipn_shutdown();
    scratch_remove(dir);
}

static void saved_login_url(void)
{
    char dir[256], path[256];
    scratch_unused_file(dir, path, sizeof path, "unit_profiles_url");
    CHECK(!ipn_store_open(path));
    static const char index[] =
        "{\"aaaa\":{\"Key\":\"profile-aaaa\"},\"bbbb\":{\"Key\":\"profile-bbbb\"},"
        "\"cccc\":{\"Key\":\"profile-cccc\"}}";
    static const char alias[] = "{\"ControlURL\":\"https://login.tailscale.com\"}";
    static const char current[] = "{\"ControlURL\":\"https://controlplane.tailscale.com\"}";
    static const char distinct[] = "{\"ControlURL\":\"https://login.tailscale.com/\"}";
    CHECK(!ipn_store_put("_profiles", index, sizeof index - 1));
    CHECK(!ipn_store_put("profile-aaaa", alias, sizeof alias - 1));
    CHECK(!ipn_store_put("profile-bbbb", current, sizeof current - 1));
    CHECK(!ipn_store_put("profile-cccc", distinct, sizeof distinct - 1));
    CHECK(!ipn_store_put("_current-profile", "profile-aaaa", 12));
    CHECK(!ipn_init(path, 0, NULL));
    CHECK(!*ipn_current_prefs()->control_url);
    CHECK(!ipn_switch_profile("bbbb"));
    CHECK_STR(ipn_current_prefs()->control_url, TS_DEFAULT_CONTROL_URL);
    CHECK(!ipn_switch_profile("cccc"));
    CHECK_STR(ipn_current_prefs()->control_url, "https://login.tailscale.com/");
    CHECK(!ipn_switch_profile("aaaa"));
    CHECK(!*ipn_current_prefs()->control_url);
    ipn_shutdown();
    scratch_remove(dir);
}

int main(void)
{
    CHECK(!loop_init());
    order();
    bounded();
    refresh();
    oversized_display();
    capacity();
    relay_endpoints();
    first_profile_commit();
    saved_login_url();
    return 0;
}
