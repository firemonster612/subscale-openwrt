/* Engine routes as installed through the OS router. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../os/router_fixture.h"
#include "engine/engine_lan.h"
#include "engine/engine_routes.h"
#include "os/router.h"
#include <stdio.h>

static const struct ipn_prefs no_prefs;

/* A full peer table must leave both exit blackholes installed. */
static void test_engine_full_routes(void)
{
    static struct netmap nm;
    static uint8_t arena[32768];
    const char json[] = "{\"Node\":{\"ID\":1},\"Peers\":[{\"ID\":2,"
                        "\"Addresses\":[\"100.64.0.2/32\"]}]}";
    netmap_fixture(&nm, arena, sizeof arena, json, sizeof json - 1);
    const struct nm_state *state = netmap_state(&nm);
    const struct nm_node *peer = netmap_first(&nm, state->peers);
    struct engine_lan lan = {.nexternal = 1};
    CHECK(!prefix_parse(&lan.external[0], "192.168.1.0/24"));
    engine_routes_reset(&nm);
    for (unsigned i = 0; i < ROUTER_MAX_ROUTES; i++)
        (void)engine_routes_add(&nm, peer, 7, &no_prefs, ENGINE_ROUTE_SELF);
    CHECK(!router_init(NULL));
    router_fixture_defaults4 = router_fixture_defaults6 = 0;
    engine_routes_apply(&nm, netmap_at(&nm, state->self),
                        (struct engine_exit_config){.selected = true}, &lan);
    CHECK(router_fixture_defaults4 == 1 && router_fixture_defaults6 == 1);
    engine_routes_apply(&nm, netmap_at(&nm, state->self),
                        (struct engine_exit_config){.selected = true}, &lan);
    const struct netaddr address = {.family = AF_INET, .ip = {100, 64, 0, 2}};
    CHECK(engine_routes_lookup(&address) == 7);
    CHECK(!router_close());
}

/* Installs the OS routes for one self node and the peers' AllowedIPs; adds4 counts them. */
static void install_peer_routes(const char *self, const char *peers)
{
    static struct netmap nm;
    static uint8_t arena[32768];
    char json[512];
    fmt(json, sizeof json, "{\"Node\":{%s},\"Peers\":[%s]}", self, peers);
    netmap_fixture(&nm, arena, sizeof arena, json, strlen(json));
    const struct nm_state *state = netmap_state(&nm);
    engine_routes_reset(&nm);
    size_t slot = 0;
    for (const struct nm_node *n = netmap_first(&nm, state->peers); n; n = netmap_next(&nm, n))
        CHECK(!engine_routes_add(&nm, n, slot++, &no_prefs, ENGINE_ROUTE_SELF));
    const struct engine_lan lan = {0};
    CHECK(!router_init(NULL));
    memset(router_fixture_adds4, 0, sizeof router_fixture_adds4);
    engine_routes_apply(&nm, netmap_at(&nm, state->self), (struct engine_exit_config){0}, &lan);
    CHECK(!router_close());
}

/* routemanager's CGNAT coarsening: one-cgnat?v=true installs 100.64.0.0/10 for
 * more than one peer address; otherwise each address keeps its /32. Quad100 is
 * always one more /32, and outbound lookups keep the host routes. */
static void test_one_cgnat(void)
{
    static const char two[] = "{\"ID\":2,\"AllowedIPs\":[\"100.64.0.2/32\"]},"
                              "{\"ID\":3,\"AllowedIPs\":[\"100.64.0.3/32\",\"100.64.0.3/32\"]}";
    install_peer_routes("\"ID\":1", two);
    CHECK(router_fixture_adds4[10] == 0 && router_fixture_adds4[32] == 3);
    install_peer_routes("\"ID\":1,\"CapMap\":{\"one-cgnat?v=false\":null}", two);
    CHECK(router_fixture_adds4[10] == 0 && router_fixture_adds4[32] == 3);
    install_peer_routes("\"ID\":1,\"CapMap\":{\"one-cgnat?v=true\":null}", two);
    CHECK(router_fixture_adds4[10] == 1 && router_fixture_adds4[32] == 1);
    const struct netaddr peer = {.family = AF_INET, .ip = {100, 64, 0, 3}};
    CHECK(engine_routes_lookup(&peer) == 1);
    install_peer_routes("\"ID\":1,\"CapMap\":{\"one-cgnat?v=true\":null}",
                        "{\"ID\":2,\"AllowedIPs\":[\"100.64.0.2/32\"]},"
                        "{\"ID\":3,\"AllowedIPs\":[\"100.64.0.2/32\"]}");
    CHECK(router_fixture_adds4[10] == 0 && router_fixture_adds4[32] == 2);
}

int main(void)
{
    test_engine_full_routes();
    test_one_cgnat();
    return 0;
}
