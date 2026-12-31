/* What a published response changed: Online and LastSeen alone are PRESENCE, Endpoints and
 * HomeDERP are PATHS with the peers' IDs, and everything else is ALL. Changes add up until
 * taken, and a response that fails leaves them as they were. */
#include "base/feature.h"
#include "base/fmt.h"
#include "netmap/netmap.h"
#include "netmap_fixture.h"
#include <string.h>

static uint8_t arena[65536];
static struct netmap map;

static void apply(const char *json)
{
    netmap_apply(&map, json, strlen(json));
}
static unsigned taken(void)
{
    return netmap_take_changes(&map).what;
}
static int keeps_everything(void)
{
    return (netmap_take_changes(&map).what & NETMAP_CHANGED_ALL) != 0;
}
static int hide_none(const struct netmap *m, uint8_t drop[NETMAP_FILTER_MAX / 8])
{
    (void)m;
    (void)drop;
    return 0;
}

static void test_classes(void)
{
    CHECK(taken() == NETMAP_CHANGED_ALL); /* nothing taken yet */
    apply("{\"Node\":{\"ID\":1},\"Peers\":[{\"ID\":2,\"Online\":true},{\"ID\":3}]}");
    CHECK(keeps_everything());
    CHECK(taken() == 0);

    apply("{\"OnlineChange\":{\"2\":false}}");
    CHECK(taken() == NETMAP_CHANGED_PRESENCE);
    apply("{\"PeerSeenChange\":{\"3\":true}}");
    CHECK(taken() == NETMAP_CHANGED_PRESENCE);
    apply("{\"PeersChangedPatch\":[{\"NodeID\":2,\"Online\":true}]}");
    CHECK(taken() == NETMAP_CHANGED_PRESENCE);
    /* PeersChanged with only Online different becomes a patch, as patchifyPeersChanged. */
    apply("{\"PeersChanged\":[{\"ID\":2,\"Online\":false}]}");
    CHECK(taken() == NETMAP_CHANGED_PRESENCE);

    apply("{\"PeersChangedPatch\":[{\"NodeID\":3,\"DERPRegion\":7},"
          "{\"NodeID\":2,\"Endpoints\":[\"192.0.2.1:41641\"],\"Online\":true}]}");
    struct netmap_changes c = netmap_take_changes(&map);
    CHECK(c.what == (NETMAP_CHANGED_PATHS | NETMAP_CHANGED_PRESENCE) && c.count == 2);
    CHECK(c.ids[0] == 3 && c.ids[1] == 2);

    static const char *const whole[] = {
        ("{\"PeersChangedPatch\":[{\"NodeID\":2,\"Key\":\"nodekey:"
         "0000000000000000000000000000000000000000000000000000000000000001\"}]}"),
        "{\"PeersChangedPatch\":[{\"NodeID\":2,\"Cap\":120}]}",
        "{\"PeersRemoved\":[3]}",
        "{\"PeersChanged\":[{\"ID\":3,\"Name\":\"new\"}]}",
        "{\"UserProfiles\":[{\"ID\":5}]}",
        "{\"PacketFilter\":[]}",
        "{\"Domain\":\"example.com\"}",
    };
    for (size_t i = 0; i < sizeof whole / sizeof *whole; i++) {
        apply(whole[i]);
        CHECK(keeps_everything());
    }
}

static void bootstrap_resolver_preserves_presence_change(void)
{
    const char resolver[] =
        "\"ExitNodeDNSResolvers\":[{\"Addr\":\"https://dns.example.com/dns-query\","
        "\"BootstrapResolution\":[\"192.0.2.53\"]}]";
    char json[256];
    fmt(json, sizeof json, "{\"Node\":{\"ID\":1},\"Peers\":[{\"ID\":2,\"Online\":true,%s}]}",
        resolver);
    apply(json);
    CHECK(keeps_everything());
    fmt(json, sizeof json, "{\"PeersChanged\":[{\"ID\":2,\"Online\":false,%s}]}", resolver);
    apply(json);
    CHECK(taken() == NETMAP_CHANGED_PRESENCE);
}

static void test_accumulates(void)
{
    apply("{\"OnlineChange\":{\"2\":true}}");
    apply("{\"PeersChangedPatch\":[{\"NodeID\":2,\"DERPRegion\":3}]}");
    apply("{\"PeersChangedPatch\":[{\"NodeID\":2,\"DERPRegion\":4}]}");
    struct netmap_changes c = netmap_take_changes(&map);
    CHECK(c.what == (NETMAP_CHANGED_PRESENCE | NETMAP_CHANGED_PATHS));
    CHECK(c.count == 1 && c.ids[0] == 2);

    /* More path changes than the IDs hold: everything. */
    for (int id = 10; id < 10 + NETMAP_CHANGED_IDS + 1; id++) {
        char json[96];
        fmt(json, sizeof json, "{\"PeersChangedPatch\":[{\"NodeID\":%d,\"DERPRegion\":1}]}", id);
        apply(json);
    }
    CHECK(keeps_everything());

    /* A failed response changes nothing, neither the map nor the record. */
    apply("{\"OnlineChange\":{\"2\":false}}");
    CHECK(!netmap_feed(&map, (const uint8_t *)"{\"PeersRemoved\":[2]", 19));
    CHECK(netmap_end(&map) < 0);
    CHECK(taken() == NETMAP_CHANGED_PRESENCE);
    CHECK(netmap_first(&map, netmap_state(&map)->peers));

    /* A new decision of the peer filter can hide or show anyone. */
    if (!UTS_HAS_TAILNETLOCK)
        return;
    netmap_set_filter(&map, hide_none);
    netmap_refilter(&map);
    CHECK(keeps_everything());
    /* With a filter, a new KeySignature can change what it hides. */
    apply("{\"PeersChangedPatch\":[{\"NodeID\":2,\"KeySignature\":\"AAAA\"}]}");
    CHECK(keeps_everything());
}

static void false_seen_waits_for_full_map(void)
{
    apply("{\"Node\":{\"ID\":1},\"Peers\":[{\"ID\":2,\"Online\":false,"
          "\"LastSeen\":\"2020-08-03T00:00:00Z\"}]}");
    const struct nm_node *peer = netmap_first(&map, netmap_state(&map)->peers);
    CHECK(peer && peer->last_seen.present);
    int64_t seen = peer->last_seen.sec;
    apply("{\"PeerSeenChange\":{\"2\":false}}");
    peer = netmap_first(&map, netmap_state(&map)->peers);
    CHECK(peer && peer->last_seen.present && peer->last_seen.sec == seen);
    apply("{\"Domain\":\"full.example.com\"}");
    peer = netmap_first(&map, netmap_state(&map)->peers);
    CHECK(peer && !peer->last_seen.present);
}

int main(void)
{
    netmap_init(&map, arena, sizeof arena);
    test_classes();
    test_accumulates();
    false_seen_waits_for_full_map();
    bootstrap_resolver_preserves_presence_change();
    return 0;
}
