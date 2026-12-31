/* Replacing a peer at capacity must work on the first engine reconfiguration. */
#include "../netmap/netmap_fixture.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/sock.h"
#include "crypto/crypto.h"
#include "engine/engine.h"
#include "engine/engine_internal.h"
#include "engine_fixture.h"
#include "os/router.h"
#include "os/tun.h"
#include "proto/packet.h"
#include <string.h>
#include <unistd.h>

static struct netmap nm;
static uint8_t arena[NETMAP_STORE_BYTES];
/* The IP builder refuses a packet longer than the TUN MTU and fills one that fits exactly. */
static void build_ip_bounds(void)
{
    static const uint8_t src[4] = {100, 64, 0, 1}, dst[4] = {100, 64, 0, 2};
    static uint8_t payload[TUN_MTU];
    const struct engine_ip v4 = {.family = AF_INET, .src = src, .dst = dst, .proto = PROTO_TSMP};
    CHECK(engine_build_ip(&v4, payload, TUN_MTU - 20) == TUN_MTU);
    CHECK(!engine_build_ip(&v4, payload, TUN_MTU - 19));
    const struct engine_ip v6 = {
        .family = AF_INET6, .src = payload, .dst = payload, .proto = PROTO_TSMP};
    CHECK(engine_build_ip(&v6, payload, TUN_MTU - 40) == TUN_MTU);
    CHECK(!engine_build_ip(&v6, payload, TUN_MTU - 39));
}
static void exit_defaults_at_capacity(const struct node_private *priv,
                                      const struct node_public *pub)
{
    char hex[73], json[320];
    netmap_reset(&nm);
    key_node_text(hex, pub);
    fmt(json, sizeof json, "{\"Node\":{\"ID\":10,\"Key\":\"%s\"},\"Peers\":[", hex);
    netmap_feed_text(&nm, json);
    struct node_private subnet_priv = {{16}}, exit_priv = {{24}};
    struct node_public subnet_pub, exit_pub;
    engine_fixture_node_key(&subnet_priv, &subnet_pub, hex);
    fmt(json, sizeof json,
        "{\"ID\":11,\"Key\":\"%s\",\"HomeDERP\":1,\"AllowedIPs\":[\"100.64.0.11/32\"", hex);
    netmap_feed_text(&nm, json);
    for (unsigned i = 0; i < ROUTER_MAX_ROUTES; i++) {
        fmt(json, sizeof json, ",\"10.%u.%u.%u/30\"", i / 16384, i / 64 % 256, 4 * (i % 64));
        netmap_feed_text(&nm, json);
    }
    engine_fixture_node_key(&exit_priv, &exit_pub, hex);
    fmt(json, sizeof json,
        "]},{\"ID\":12,\"Key\":\"%s\",\"HomeDERP\":1,\"StableID\":\"exit\","
        "\"AllowedIPs\":[\"100.64.0.12/32\",\"0.0.0.0/0\",\"::/0\",\"10.0.0.0/30\"]}]}",
        hex);
    netmap_apply(&nm, json, strlen(json));
    static const struct ipn_prefs prefs = {.route_all = 1, .exit_node_id = "exit"};
    engine_reconfig(&nm, priv, &prefs);
    static const char *const targets[] = {"100.64.0.12", "8.8.8.8", "2001:db8::1", "10.0.0.1"};
    for (unsigned i = 0; i < sizeof targets / sizeof *targets; i++) {
        struct netaddr addr;
        CHECK(!netaddr_parse(&addr, targets[i]));
        const struct node_public *key = engine_route_peer(&addr);
        CHECK(key && key_node_equal(key, i == 3 ? &subnet_pub : &exit_pub));
    }
}

int main(void)
{
    struct node_private priv = {{1}}, peer_priv = {{2}};
    struct node_public pub, peer_pub;
    char hex[73], json[640];
    engine_fixture_init(NULL);
    netmap_init(&nm, arena, sizeof arena);
    engine_fixture_node_key(&priv, &pub, hex);
    fmt(json, sizeof json,
        "{\"Node\":{\"ID\":999,\"Key\":\"%s\","
        "\"Addresses\":[\"100.64.0.1/32\"]},\"Peers\":[",
        hex);
    netmap_feed_text(&nm, json);
    for (unsigned i = 0; i < NETMAP_MAX_PEERS; i++) {
        put_le32(peer_priv.b, (i + 100) * 8);
        engine_fixture_node_key(&peer_priv, &peer_pub, hex);
        unsigned hi = i / 256, lo = i % 256;
        fmt(json, sizeof json,
            "%s{\"ID\":%u,\"Key\":\"%s\",\"HomeDERP\":1,"
            "\"Addresses\":[\"100.65.%u.%u/32\",\"100.66.%u.%u/32\",\"100.67.%u.%u/32\","
            "\"100.68.%u.%u/32\",\"100.69.%u.%u/32\"]}",
            i ? "," : "", i + 1, hex, hi, lo, hi, lo, hi, lo, hi, lo, hi, lo);
        netmap_feed_text(&nm, json);
    }
    netmap_feed_text(&nm, "]}");
    CHECK(netmap_end(&nm) == 1);
    const struct netaddr last = {
        .family = AF_INET,
        .ip = {100, 69, (NETMAP_MAX_PEERS - 1) / 256, (NETMAP_MAX_PEERS - 1) % 256}};
    const struct nm_node *owner = netmap_source_node(&nm, &last);
    CHECK(owner && owner->id == NETMAP_MAX_PEERS);
    engine_reconfig(&nm, &priv, &(struct ipn_prefs){0});
    int fd = sock_udp_bind(AF_INET, 0);
    CHECK(fd >= 0);
    struct sockaddr_in a;
    socklen_t len = sizeof a;
    CHECK(!getsockname(fd, (struct sockaddr *)&a, &len));
    put_le32(peer_priv.b, 80000);
    engine_fixture_node_key(&peer_priv, &peer_pub, hex);
    char disco[74];
    fmt_key(disco, "discokey:", peer_pub.b);
    fmt(json, sizeof json,
        "{\"PeersRemoved\":[1],\"PeersChanged\":[{\"ID\":%u,"
        "\"Key\":\"%s\",\"DiscoKey\":\"%s\",\"Addresses\":[\"100.64.0.2/32\"],"
        "\"Endpoints\":[\"127.0.0.1:%u\"]}]}",
        (unsigned)NETMAP_MAX_PEERS + 1, hex, disco, ntohs(a.sin_port));
    netmap_apply(&nm, json, strlen(json));
    engine_reconfig(&nm, &priv, &(struct ipn_prefs){0});
    struct netaddr target;
    CHECK(!netaddr_parse(&target, "100.64.0.2"));
    engine_ping(&nm, &target, ENGINE_PING_ICMP, 0, engine_fixture_ping_done, NULL);
    uint8_t packet[512];
    // The new peer's WireGuard handshake starts endpoint discovery immediately.
    CHECK(recv(fd, packet, sizeof packet, 0) > 0);
    engine_ping_cancel(NULL);
    close(fd);
    exit_defaults_at_capacity(&priv, &pub);
    build_ip_bounds();
    engine_close();
    return 0;
}
