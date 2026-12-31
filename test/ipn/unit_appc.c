/* Exercise app connector policy through its netmap and preferences entry points. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/scratch.h"
#include "appc_fixture.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "ipn/ipn.h"
#include "ipn/ipn_appc.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <sys/socket.h>

static struct netmap map;
static uint8_t arena[256 * 1024];
static char policy[65536];

static void configure(const char *domain, unsigned exact, const char *routes)
{
    size_t used = fmt(policy, sizeof policy,
                      "{\"Node\":{\"ID\":1,\"CapMap\":{\"store-appc-routes\":[],"
                      "\"tailscale.com/app-connectors\":["
                      "{\"connectors\":[\"*\"],\"domains\":");
    struct json_w w;
    json_w_init(&w, policy + used, sizeof policy - used - 7);
    json_arr(&w);
    json_str(&w, domain, strlen(domain));
    for (unsigned i = 0; i < exact; i++) {
        char name[32];
        size_t n = fmt(name, sizeof name, "name%u.test", i);
        json_str(&w, name, n);
    }
    json_arr_end(&w);
    CHECK(!w.overflow);
    used += w.len;
    size_t tail = fmt(policy + used, sizeof policy - used, ",\"routes\":%s}]}}}", routes);
    CHECK(tail < sizeof policy - used);
    netmap_fixture(&map, arena, sizeof arena, policy, used + tail);
    ipn_appc_reconfig(&map);
}

static void observe_a(const char *name, unsigned ip)
{
    struct netaddr addr = {.family = AF_INET};
    put_be32(addr.ip, ip);
    appc_fixture_observe(name, &addr);
}

static void many_names(void)
{
    CHECK(!ipn_init("mem:", 0, NULL));
    appc_fixture_enable();
    configure("*.wild.test", 300, "[]");
    static char out[16384];
    struct json_w w;
    json_w_init(&w, out, sizeof out);
    ipn_appc_domain_routes(&w);
    CHECK(!w.overflow);
    size_t len;
    const char *domains = json_value_member(out, w.len, "Domains", &len);
    size_t n;
    CHECK(domains && json_value_member(domains, len, "name299.test", &n));
    for (unsigned i = 0; i < 65; i++) {
        char name[32];
        fmt(name, sizeof name, "sub%u.wild.test", i);
        observe_a(name, 0xc0000250);
    }
    json_w_init(&w, out, sizeof out);
    ipn_appc_domain_routes(&w);
    domains = json_value_member(out, w.len, "Domains", &len);
    const char *learned = domains ? json_value_member(domains, len, "sub64.wild.test", &n) : NULL;
    CHECK(learned && n == sizeof "[\"192.0.2.80\"]" - 1 &&
          !memcmp(learned, LIT("[\"192.0.2.80\"]")));
}

static void many_covered_addresses(void)
{
    CHECK(!ipn_init("mem:", 0, NULL));
    appc_fixture_enable();
    configure("covered.test", 0, "[\"198.51.96.0/20\"]");
    for (unsigned i = 0; i < 513; i++)
        observe_a("covered.test", 0xc6336400 + i);
    static char out[16384];
    struct json_w w;
    json_w_init(&w, out, sizeof out - 1);
    ipn_appc_domain_routes(&w);
    CHECK(!w.overflow);
    CHECK(strstr(out, "\"198.51.102.0\""));
}

static const char profile_prefs[] = "{\"AppConnector\":{\"Advertise\":true}}";

static void open_profile(char dir[256], char path[256])
{
    scratch_unused_file(dir, path, 256, "appc-profile");
    CHECK(!ipn_store_open(path));
    CHECK(!ipn_store_put("_current-profile", LIT("profile-0001")));
    CHECK(!ipn_store_put("profile-0001", profile_prefs, sizeof profile_prefs - 1));
    CHECK(!ipn_init(path, 0, NULL));
}

static void saved_routes_keep_order(void)
{
    char dir[256], path[256];
    open_profile(dir, path);
    configure("*.wild.test", 1, "[]");
    observe_a("z.wild.test", 0xc0000254);
    observe_a("a.wild.test", 0xc0000253);
    observe_a("z.wild.test", 0xc0000252);
    observe_a("a.wild.test", 0xc0000251);
    CHECK_STR(ipn_store_get("profile-0001||_routeInfo", NULL),
              "{\"Domains\":{\"a.wild.test\":[\"192.0.2.81\",\"192.0.2.83\"],\"name0.test\":null,"
              "\"z.wild.test\":[\"192.0.2.82\",\"192.0.2.84\"]},\"Wildcards\":[\"wild.test\"]}");
    scratch_remove(dir);
}

static void many_policy_routes(void)
{
    static char routes[4096];
    struct json_w w;
    json_w_init(&w, routes, sizeof routes - 1);
    json_arr(&w);
    for (unsigned i = 0; i < 259; i++) {
        char prefix[24];
        size_t n = fmt(prefix, sizeof prefix, "1.%u.%u.0/24", i / 256, i % 256);
        json_str(&w, prefix, n);
    }
    json_arr_end(&w);
    CHECK(!w.overflow);
    char dir[256], path[256];
    open_profile(dir, path);
    configure("policy.test", 0, routes);
    const char *saved = ipn_store_get("profile-0001||_routeInfo", NULL);
    CHECK(saved && strstr(saved, "\"1.1.2.0/24\""));
    scratch_remove(dir);
}

static void manual_routes(unsigned count)
{
    static struct ipn_prefs prefs;
    ipn_prefs_default(&prefs, IPN_ROUTES_INPUT);
    struct ipn_prefs_list list;
    ipn_prefs_list_start(&list, &prefs, IPF_ADVERTISE_ROUTES);
    for (unsigned i = 0; i < count; i++) {
        char prefix[24];
        size_t n = fmt(prefix, sizeof prefix, "10.%u.%u.0/24", i / 256, i % 256);
        ipn_prefs_list_add(&list, prefix, n);
    }
    CHECK(!ipn_prefs_list_finish(&list));
    static const ipn_prefs_mask mask = {[IPF_ADVERTISE_ROUTES] = 1};
    CHECK(!ipn_edit_prefs(&prefs, mask));
}

static void learn_past_old_advertise_limit(void)
{
    CHECK(!ipn_init("mem:", 0, NULL));
    appc_fixture_enable();
    manual_routes(258);
    configure("learn.test", 0, "[]");
    observe_a("learn.test", 0xc0000250);
    CHECK(ipn_prefs_count(ipn_current_prefs(), IPF_ADVERTISE_ROUTES) == 259);
}

static void full_advertise_list_leaves_map_unchanged(void)
{
    CHECK(!ipn_init("mem:", 0, NULL));
    appc_fixture_enable();
    manual_routes(IPN_MAX_ROUTES);
    configure("full.test", 0, "[]");
    observe_a("full.test", 0xc0000250);
    char out[128] = {0};
    struct json_w w;
    json_w_init(&w, out, sizeof out - 1);
    ipn_appc_domain_routes(&w);
    CHECK_STR(out, "{\"Domains\":{\"full.test\":null}}");
}

static void invalid_policy_batch(void)
{
    static const char policy[] =
        "{\"Node\":{\"ID\":1,\"CapMap\":{\"tailscale.com/app-connectors\":["
        "{\"connectors\":[\"*\"],\"routes\":[\"192.0.2.1/24\",\"198.51.100.0/24\"]}]}}}";
    netmap_fixture(&map, arena, sizeof arena, policy, sizeof policy - 1);
    CHECK(!ipn_init("mem:", 0, NULL));
    appc_fixture_enable();
    ipn_appc_reconfig(&map);
    CHECK(ipn_prefs_count(ipn_current_prefs(), IPF_ADVERTISE_ROUTES) == 0);
}

static void restore_large_snapshot(void)
{
    char dir[256], path[256];
    open_profile(dir, path);
    configure("persisted.test", 0, "[]");
    struct netaddr addr;
    CHECK(!netaddr_parse(&addr, "2001:db8:1234:5678:abcd:1234:5678:ab00"));
    for (unsigned i = 0; i < 150; i++) {
        addr.ip[15] = (uint8_t)i;
        appc_fixture_observe("persisted.test", &addr);
    }
    CHECK(ipn_prefs_count(ipn_current_prefs(), IPF_ADVERTISE_ROUTES) == 150);
    size_t len;
    const char *saved = ipn_store_get("profile-0001||_routeInfo", &len);
    CHECK(saved && len > 4096 && strstr(saved, "2001:db8:1234:5678:abcd:1234:5678:ab95"));

    CHECK(!ipn_init(path, 0, NULL));
    configure("replacement.test", 0, "[]");
    CHECK(ipn_prefs_count(ipn_current_prefs(), IPF_ADVERTISE_ROUTES) == 0);
    scratch_remove(dir);
}

static void failed_snapshot_write_is_atomic(void)
{
    char dir[256], path[256];
    open_profile(dir, path);
    configure("retry.test", 0, "[]");
    static const char filler[IPN_STATE_MAX - 256];
    CHECK(!ipn_store_put("filler", filler, sizeof filler));
    observe_a("retry.test", 0xc0000250);
    CHECK(ipn_prefs_count(ipn_current_prefs(), IPF_ADVERTISE_ROUTES) == 0);
    CHECK(!ipn_store_get("profile-0001||_routeInfo", NULL));
    CHECK_STR(ipn_store_get("profile-0001", NULL), profile_prefs);

    CHECK(!ipn_store_put("filler", NULL, 0));
    observe_a("retry.test", 0xc0000250);
    CHECK(ipn_prefs_count(ipn_current_prefs(), IPF_ADVERTISE_ROUTES) == 1);
    CHECK(ipn_store_get("profile-0001||_routeInfo", NULL));
    CHECK(ipn_store_get("profile-0001", NULL));
    scratch_remove(dir);
}

static void normalize_saved_route_info(void)
{
    static const char info[] =
        "{ \"Control\": [], \"Domains\": {\"z.test\": [\"2001:0db8::1\"], \"a.test\": null} }";
    char dir[256], path[256];
    open_profile(dir, path);
    CHECK(!ipn_store_put("profile-0001||_routeInfo", info, sizeof info - 1));
    char out[128] = {0};
    struct json_w w;
    json_w_init(&w, out, sizeof out - 1);
    CHECK(!ipn_appc_route_info(&w));
    CHECK_STR(out, "{\"Domains\":{\"a.test\":null,\"z.test\":[\"2001:db8::1\"]}}");
    scratch_remove(dir);
}

int main(void)
{
    CHECK(!loop_init());
    invalid_policy_batch();
    many_names();
    many_covered_addresses();
    many_policy_routes();
    learn_past_old_advertise_limit();
    full_advertise_list_leaves_map_unchanged();
    restore_large_snapshot();
    saved_routes_keep_order();
    failed_snapshot_write_is_atomic();
    normalize_saved_route_info();
    return 0;
}
