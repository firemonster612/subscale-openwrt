/* Full-node replies retain metadata across compaction and reflect delta mutations. */
#include "../support/check.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include "netmap/netmap_debug.h"
#include "netmap/netmap_grants.h"
#include "netmap/netmap_json.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

static struct netmap map;
static uint8_t arena[65536];
static char output[16384];
/* Room for near-limit metadata and its staged replacement. */
static uint8_t route_arena[256 * 1024];
static char route_json[96 * 1024];
static void large_hostinfo(void)
{
    netmap_init(&map, route_arena, sizeof route_arena);
    for (int update = 0; update < 2; update++) {
        struct json_w w;
        json_w_init(&w, route_json, sizeof route_json);
        json_obj(&w);
        json_key(&w, "Node");
        json_obj(&w);
        json_key(&w, "Hostinfo");
        json_obj(&w);
        json_key_str(&w, "Hostname", update ? "updated" : "first");
        json_key(&w, "RoutableIPs");
        json_arr(&w);
        for (unsigned i = 0; i < 1000; i++) {
            char prefix[64];
            fmt(prefix, sizeof prefix, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:%x/128", i);
            json_str(&w, prefix, strlen(prefix));
        }
        json_arr_end(&w);
        json_obj_end(&w);
        json_obj_end(&w);
        json_obj_end(&w);
        CHECK(!w.overflow);
        CHECK(!netmap_feed(&map, (const uint8_t *)w.buf, w.len));
        CHECK(netmap_end(&map) == 1);
    }
    /* The next compaction retains the replacement's full Hostinfo. */
    CHECK(!netmap_feed(&map, (const uint8_t *)"{}", 2));
    CHECK(netmap_end(&map) == 1);
    const struct nm_node *self = netmap_self(&map);
    struct json_w w;
    json_w_init(&w, route_json, sizeof route_json - 1);
    netmap_json_node(&w, &map, self);
    CHECK(!w.overflow);
    route_json[w.len] = 0;
    CHECK(strstr(route_json, "\"Hostname\":\"updated\""));
    CHECK(strstr(route_json, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:3e7/128"));
}
static void apply(const char *s)
{
    for (size_t i = 0; s[i]; i++)
        CHECK(!netmap_feed(&map, (const uint8_t *)s + i, 1));
    CHECK(netmap_end(&map) == 1);
}
static void write_peer(void)
{
    const struct nm_node *node = netmap_first(&map, netmap_state(&map)->peers);
    struct json_w w;
    json_w_init(&w, output, sizeof output - 1);
    netmap_json_node(&w, &map, node);
    CHECK(!w.overflow);
    output[w.len] = 0;
}
static void hostinfo_services(struct json_w *w, unsigned count)
{
    json_obj(w);
    json_key(w, "Services");
    json_arr(w);
    char value[1024];
    memset(value, 'x', sizeof value);
    for (unsigned i = 0; i < count; i++)
        json_str(w, value, sizeof value);
    json_arr_end(w);
    json_obj_end(w);
}
static void overflowing_hostinfo(void)
{
    netmap_init(&map, route_arena, sizeof route_arena);
    struct json_w w;
    json_w_init(&w, route_json, sizeof route_json);
    json_obj(&w);
    json_key(&w, "Peers");
    json_arr(&w);
    json_obj(&w);
    json_key(&w, "ID");
    json_u64(&w, 2);
    json_key(&w, "Hostinfo");
    hostinfo_services(&w, 65);
    const char *tail =
        ",\"Name\":\"big.test.\",\"Addresses\":[\"100.64.0.2/32\"],"
        "\"AllowedIPs\":[\"10.0.0.0/24\"],"
        "\"Key\":\"nodekey:0101010101010101010101010101010101010101010101010101010101010101\"},"
        "{\"ID\":3,\"Name\":\"small.test.\",\"Hostinfo\":{\"Hostname\":\"small\"},"
        "\"Addresses\":[\"100.64.0.3/32\"],\"AllowedIPs\":[\"10.1.0.0/24\"],"
        "\"Key\":\"nodekey:0202020202020202020202020202020202020202020202020202020202020202\"}]}";
    json_raw(&w, tail, strlen(tail));
    CHECK(!w.overflow);
    CHECK(!netmap_feed(&map, (const uint8_t *)w.buf, w.len));
    CHECK(netmap_end(&map) == 1);
    apply("{}");
    const struct nm_node *node = netmap_first(&map, netmap_state(&map)->peers);
    for (unsigned i = 0; i < 2; i++) {
        CHECK(node->id == (int64_t)i + 2);
        CHECK(node->key[0] == i + 1 && node->key[31] == i + 1);
        json_w_init(&w, output, sizeof output - 1);
        netmap_json_node(&w, &map, node);
        CHECK(!w.overflow);
        output[w.len] = 0;
        CHECK(strstr(output, i ? "100.64.0.3/32" : "100.64.0.2/32"));
        CHECK(strstr(output, i ? "10.1.0.0/24" : "10.0.0.0/24"));
        if (i)
            CHECK(strstr(output, "\"Hostinfo\":{\"Hostname\":\"small\"}"));
        else
            CHECK(!strstr(output, "\"Hostinfo\""));
        if (!i)
            node = netmap_next(&map, node);
        else
            CHECK(!netmap_next(&map, node));
    }
}
static void retained_node_fields(void)
{
    apply("{\"Peers\":[{\"ID\":2,\"SelfNodeV4MasqAddrForThisPeer\":\"100.64.1.1\","
          "\"SelfNodeV6MasqAddrForThisPeer\":\"fd7a:115c:a1e0::1\",\"IsJailed\":true,"
          "\"ExitNodeDNSResolvers\":[{\"Addr\":\"1.1.1.1\"}]}]}");
    apply("{}");
    write_peer();
    CHECK(strstr(output, "\"SelfNodeV4MasqAddrForThisPeer\":\"100.64.1.1\""));
    CHECK(strstr(output, "\"SelfNodeV6MasqAddrForThisPeer\":\"fd7a:115c:a1e0::1\""));
    CHECK(strstr(output, "\"IsJailed\":true"));
    CHECK(strstr(output, "\"ExitNodeDNSResolvers\":[{\"Addr\":\"1.1.1.1\"}]"));
}
static void patched_signature(void)
{
    apply(
        "{\"Peers\":[{\"ID\":2,\"KeySignature\":\"AQ==\",\"Created\":\"2026-01-01T00:00:00Z\"}]}");
    apply("{\"PeersChangedPatch\":[{\"NodeID\":2,\"KeySignature\":\"Ag==\"}]}");
    apply("{}");
    write_peer();
    CHECK(strstr(output, "\"KeySignature\":\"Ag==\""));
    CHECK(strstr(output, "\"Created\":\"2026-01-01T00:00:00Z\""));
}
static void overflowing_patched_signature(void)
{
    netmap_init(&map, route_arena, sizeof route_arena);
    struct json_w w;
    json_w_init(&w, route_json, sizeof route_json);
    json_obj(&w);
    json_key(&w, "Peers");
    json_arr(&w);
    json_obj(&w);
    json_key(&w, "ID");
    json_u64(&w, 2);
    json_key_str(&w, "Name", "peer.test.");
    json_key(&w, "Addresses");
    json_arr(&w);
    json_str(&w, "100.64.0.2/32", 13);
    json_arr_end(&w);
    json_key(&w, "Hostinfo");
    hostinfo_services(&w, 63);
    json_obj_end(&w);
    json_arr_end(&w);
    json_obj_end(&w);
    CHECK(!w.overflow);
    CHECK(!netmap_feed(&map, (const uint8_t *)w.buf, w.len));
    CHECK(netmap_end(&map) == 1);
    json_w_init(&w, route_json, sizeof route_json);
    json_obj(&w);
    json_key(&w, "PeersChangedPatch");
    json_arr(&w);
    json_obj(&w);
    json_key(&w, "NodeID");
    json_u64(&w, 2);
    char signature[1024];
    memset(signature, 'A', sizeof signature);
    json_key(&w, "KeySignature");
    json_str(&w, signature, sizeof signature);
    json_key(&w, "DERPRegion");
    json_u64(&w, 3);
    json_obj_end(&w);
    json_arr_end(&w);
    json_obj_end(&w);
    CHECK(!w.overflow);
    CHECK(!netmap_feed(&map, (const uint8_t *)w.buf, w.len));
    CHECK(netmap_end(&map) == 1);
    apply("{}");
    write_peer();
    CHECK(strstr(output, "\"Name\":\"peer.test.\""));
    CHECK(strstr(output, "100.64.0.2/32"));
    CHECK(strstr(output, "\"HomeDERP\":3"));
    CHECK(!strstr(output, "\"Hostinfo\""));
    CHECK(!strstr(output, "\"KeySignature\""));
}
static void truncated_hostinfo(void)
{
    netmap_init(&map, route_arena, sizeof route_arena);
    struct json_w w;
    json_w_init(&w, route_json, sizeof route_json);
    json_obj(&w);
    json_key(&w, "Peers");
    json_arr(&w);
    json_obj(&w);
    json_key(&w, "ID");
    json_u64(&w, 2);
    json_key(&w, "Hostinfo");
    json_obj(&w);
    static char value[NETMAP_TOKEN_MAX + 1];
    memset(value, 'x', sizeof value);
    json_key(&w, "Extra");
    json_str(&w, value, sizeof value);
    json_obj_end(&w);
    json_key_str(&w, "Name", "peer.test.");
    json_obj_end(&w);
    json_arr_end(&w);
    json_obj_end(&w);
    CHECK(!w.overflow);
    CHECK(!netmap_feed(&map, (const uint8_t *)w.buf, w.len));
    CHECK(netmap_end(&map) == 1);
    write_peer();
    CHECK(strstr(output, "\"Name\":\"peer.test.\""));
    CHECK(!strstr(output, "\"Hostinfo\""));
}
static void cap_nil_values(void)
{
    apply("{\"PacketFilter\":[{\"SrcIPs\":[\"*\"],\"CapGrant\":["
          "{\"Dsts\":[\"0.0.0.0/0\"],\"Caps\":[\"example\"]},"
          "{\"Dsts\":[\"0.0.0.0/0\"],\"CapMap\":{\"example\":[]}}]}]}");
    const struct nm_node *node = netmap_first(&map, netmap_state(&map)->peers);
    struct netaddr dst;
    CHECK(!netaddr_parse(&dst, "100.64.0.1"));
    struct json_w w;
    json_w_init(&w, output, sizeof output - 1);
    netmap_grants_json(&w, &map, node, &dst);
    CHECK(!w.overflow);
    output[w.len] = 0;
    /* CapsWithValues appends to the first grant's nil slice. Appending an
     * empty slice preserves nil, so encoding/json writes null, not []. */
    CHECK_STR(output, "{\"example\":null}");
}
/* A grant applies once per destination prefix holding the address; a destination that is
 * no prefix, or one that does not hold it, grants nothing. */
static void grant_destinations(void)
{
    apply("{\"PacketFilter\":[{\"SrcIPs\":[\"*\"],\"CapGrant\":["
          "{\"Dsts\":[\"10.0.0.0/8\",\"100.64.0.1\",\"bogus/32\",\"100.64.0.0/33\"],"
          "\"CapMap\":{\"miss\":[1]}},"
          "{\"Dsts\":[\"100.64.0.0/10\",\"100.64.0.1/32\"],\"CapMap\":{\"hit\":[2]}}]}]}");
    const struct nm_node *node = netmap_first(&map, netmap_state(&map)->peers);
    struct netaddr dst;
    CHECK(!netaddr_parse(&dst, "100.64.0.1"));
    struct json_w w;
    json_w_init(&w, output, sizeof output - 1);
    netmap_grants_json(&w, &map, node, &dst);
    CHECK(!w.overflow);
    output[w.len] = 0;
    CHECK_STR(output, "{\"hit\":[2,2]}");
}
static void cloned_capability_values(void)
{
    netmap_init(&map, arena, sizeof arena);
    apply("{\"Node\":{\"ID\":1,\"Capabilities\":[\"legacy\"],\"CapMap\":{\"explicit\":null}}}");
    const struct nm_node *node = netmap_self(&map);
    struct json_w w;
    json_w_init(&w, output, sizeof output);
    netmap_json_node(&w, &map, node);
    CHECK(!w.overflow);
    output[w.len] = 0;
    CHECK(strstr(output, "\"CapMap\":{\"explicit\":[],\"legacy\":[]}"));
    if (!UTS_HAS_DEBUG)
        return;
    json_w_init(&w, output, sizeof output);
    netmap_json_node_view(&w, &map, node);
    CHECK(!w.overflow);
    output[w.len] = 0;
    CHECK(strstr(output, "\"CapMap\":{\"explicit\":null,\"legacy\":null}"));
}
/* netmap_node_cap reads one capability's values, as service-host and tailnet-display-name are. */
static void capability_value(void)
{
    netmap_init(&map, arena, sizeof arena);
    apply("{\"Node\":{\"ID\":1,\"CapMap\":{\"service-host\":[{\"svc:a\":[\"100.64.0.9\"]}],"
          "\"bare\":null}}}");
    const struct nm_node *self = netmap_self(&map);
    size_t len;
    const char *v = netmap_node_cap(&map, self, "service-host", &len);
    CHECK(v && len == 26 && !memcmp(v, "[{\"svc:a\":[\"100.64.0.9\"]}]", len));
    v = netmap_node_cap(&map, self, "bare", &len);
    CHECK(v && len == 4 && !memcmp(v, "null", 4) && netmap_node_has_cap(&map, self, "bare"));
    CHECK(!netmap_node_cap(&map, self, "absent", &len) &&
          !netmap_node_has_cap(&map, self, "absent"));
    CHECK(!netmap_node_cap(&map, NULL, "service-host", &len));
}

static void derp_region_json(void)
{
    netmap_init(&map, arena, sizeof arena);
    apply("{\"DERPMap\":{\"Regions\":{\"1\":{\"Nodes\":[{\"DERPPort\":443,\"STUNOnly\":true,"
          "\"STUNPort\":-1,\"CertName\":\"pin\",\"CanPort80\":true},{}],\"Latitude\":-1.5,"
          "\"Longitude\":-0.0,\"NoMeasureNoHome\":true}}}}");
    const struct nm_derp *derp = netmap_at(&map, netmap_state(&map)->derp);
    CHECK(derp);
    const struct nm_region *region = netmap_first(&map, derp->regions);
    CHECK(region);
    struct json_w w;
    json_w_init(&w, output, sizeof output - 1);
    netmap_json_derp_region(&w, &map, region);
    CHECK(!w.overflow);
    output[w.len] = 0;
    CHECK_STR(output,
              "{\"RegionID\":0,\"RegionCode\":\"\",\"RegionName\":\"\",\"Latitude\":-1.5,"
              "\"NoMeasureNoHome\":true,\"Nodes\":[{\"Name\":\"\",\"RegionID\":0,"
              "\"HostName\":\"\",\"CertName\":\"pin\",\"STUNPort\":-1,\"STUNOnly\":true,"
              "\"DERPPort\":443,\"CanPort80\":true},{\"Name\":\"\",\"RegionID\":0,"
              "\"HostName\":\"\"}]}");
}

int main(void)
{
    netmap_init(&map, arena, sizeof arena);
    apply("{\"Node\":{\"Name\":\"self.test.\"},\"Peers\":[{\"ID\":2,\"Name\":\"peer.test.\","
          "\"Hostinfo\":{\"IPNVersion\":\"v\",\"Hostname\":\"peer\",\"NetInfo\":{\"UDP\":true}},"
          "\"Created\":\"2026-01-01T00:00:00Z\",\"CapMap\":{\"example\":[{\"on\":true}]},"
          "\"Addresses\":[\"100.64.0.2/32\"],\"Online\":true}]}");
    write_peer();
    CHECK(strstr(output, "\"NetInfo\":{\"UDP\":true}"));
    CHECK(strstr(output, "\"CapMap\":{\"example\":[{\"on\":true}]}"));
    CHECK(strstr(output, "\"ComputedName\":\"peer\""));
    apply("{\"PeersChangedPatch\":[{\"NodeID\":2,\"Online\":false,\"HomeDERP\":3,"
          "\"DERPRegion\":3,\"CapMap\":{\"replacement\":[]}}]}");
    apply("{}"); /* Compaction must retain both metadata and the patched capability map. */
    write_peer();
    CHECK(strstr(output, "\"Online\":false"));
    CHECK(strstr(output, "\"HomeDERP\":3"));
    CHECK(strstr(output, "\"CapMap\":{\"replacement\":[]}"));
    CHECK(strstr(output, "\"Created\":\"2026-01-01T00:00:00Z\""));
    CHECK(strstr(output, "\"NetInfo\":{\"UDP\":true}"));
    cap_nil_values();
    grant_destinations();
    retained_node_fields();
    patched_signature();
    large_hostinfo();
    overflowing_hostinfo();
    overflowing_patched_signature();
    truncated_hostinfo();
    cloned_capability_values();
    capability_value();
    derp_region_json();
    return 0;
}
