/* Saturated subnet routes must never transfer a node address to an exit peer. */
#include "../netmap/netmap_fixture.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "conn25/conn25.h"
#include "crypto/crypto.h"
#include "engine/engine_internal.h"
#include "engine/engine_routes.h"
#include "engine_fixture.h"
#include "netmap/netmap.h"
#include "os/router.h"
#include <string.h>

static struct netmap map;
static uint8_t arena[1048576];
static unsigned overflow_logs;

static void overflow_log(const char *line, size_t n)
{
    static const char prefix[] = "engine: dropped ";
    static const char want[] = "engine: dropped 141 outbound routes: route table is full\n";
    if (n < sizeof prefix - 1 || memcmp(line, prefix, sizeof prefix - 1))
        return;
    CHECK(n == sizeof want - 1 && !memcmp(line, want, n));
    overflow_logs++;
}
int main(void)
{
    struct node_private priv = {{1}};
    struct node_public keys[3];
    char hex[3][73], json[256];
    engine_fixture_init(NULL);
    netmap_init(&map, arena, sizeof arena);
    for (unsigned i = 0; i < 3; i++) {
        priv.b[0] = (uint8_t)(i * 8 + 1);
        engine_fixture_node_key(&priv, &keys[i], hex[i]);
    }
    fmt(json, sizeof json,
        "{\"Node\":{\"ID\":1,\"Key\":\"%s\",\"Addresses\":[\"100.64.0.1/32\"]},\"Peers\":[",
        hex[0]);
    netmap_feed_text(&map, json);
    fmt(json, sizeof json,
        "{\"ID\":2,\"Key\":\"%s\",\"HomeDERP\":1,\"StableID\":\"exit\",\"Addresses\":["
        "\"100.64.0.3/32\"],"
        "\"AllowedIPs\":[\"100.64.0.3/32\",\"0.0.0.0/0\"",
        hex[1]);
    netmap_feed_text(&map, json);
    const unsigned routes = ROUTER_MAX_ROUTES + 100 - UTS_HAS_CONN25 * CONN25_MAGIC_ROUTES_MAX;
    for (unsigned i = 0; i < routes; i++) { /* exceed the WireGuard route budget */
        fmt(json, sizeof json, ",\"10.%u.%u.0/24\"", i / 256, i % 256);
        netmap_feed_text(&map, json);
    }
    fmt(json, sizeof json,
        "]},{\"ID\":3,\"Key\":\"%s\",\"HomeDERP\":1,\"StableID\":\"victim\","
        "\"Addresses\":[\"100.64.0.2/32\",\"fd7a:115c:a1e0::2/128\"]}]}",
        hex[2]);
    netmap_apply(&map, json, strlen(json));
    priv.b[0] = 1;
    const struct ipn_prefs prefs = {.route_all = 1, .exit_node_id = "exit"};
    log_printf_tap(overflow_log);
    engine_reconfig(&map, &priv, &prefs);
    log_printf_tap(NULL);
    struct netaddr victim;
    CHECK(!netaddr_parse(&victim, "100.64.0.2"));
    CHECK(engine_routes_lookup(&victim) == 1);
    const struct nm_node *owner = engine_peer_for_ip(&map, &victim);
    CHECK(owner && owner->id == 3);
    const struct node_public *key = engine_route_peer(&victim);
    CHECK(key && key_node_equal(key, &keys[2]));
    CHECK(!netaddr_parse(&victim, "fd7a:115c:a1e0::2"));
    CHECK(engine_routes_lookup(&victim) == 1);
    key = engine_route_peer(&victim);
    CHECK(key && key_node_equal(key, &keys[2]));
    CHECK(overflow_logs == 1);
    engine_close();
    return 0;
}
