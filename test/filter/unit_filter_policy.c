/* When the map's policy may be used at all: packet verdicts and capability grants
 * both follow it, as both follow ipnlocal's installed filter. */
#include "../netmap/netmap_fixture.h"
#include "base/fmt.h"
#include "filter_jail_fixture.h"
#include "netmap/netmap_grants.h"
#include "netmap/netmap_json.h"
#include "netmap/netmap_policy.h"
#include <stdio.h>
#include <string.h>

static uint8_t arena[65536];
static struct netmap map;
static struct filter f;
static struct filter_state state;
static struct netprefix local = {.ip = {100, 64, 0, 1}, .family = AF_INET, .bits = 32};

#define PEER2 "{\"ID\":2,\"Addresses\":[\"100.64.0.2/32\"],\"AllowedIPs\":[\"100.64.0.2/32\"]}"
#define PEER3 "{\"ID\":3,\"Addresses\":[\"100.64.0.3/32\"],\"AllowedIPs\":[\"100.64.0.3/32\"]"
#define SIGNED PEER2 "," PEER3 "}"
#define UNSIGNED PEER2 "," PEER3 ",\"UnsignedPeerAPIOnly\":true}"

/* A filter over map that grants capabilities with has_cap, if any. */
static void init(int (*has_cap)(const struct netmap *m, const struct netaddr *src, const char *cap))
{
    filter_init(&f,
                &(struct filter_config){.map = &map,
                                        .local = &local,
                                        .nlocal = 1,
                                        .state = &state,
                                        .peer_is_jailed = filter_jail_by_allowed_ips,
                                        .has_cap = has_cap});
}
static void apply(const char *s)
{
    netmap_apply(&map, s, strlen(s));
    init(NULL);
}
/* Port 22 from src, and file-send for every source, so both verdicts and grants show. */
static void apply_rules(const char *peers, const char *src)
{
    char json[1024];
    fmt(json, sizeof json,
        "{\"Node\":{\"ID\":1,\"Addresses\":[\"100.64.0.1/32\"]},\"Peers\":[%s],"
        "\"PacketFilter\":[{\"SrcIPs\":[\"%s\"],\"DstPorts\":[{\"IP\":\"*\",\"Ports\":"
        "{\"First\":22,\"Last\":22}}]},{\"SrcIPs\":[\"*\"],\"CapGrant\":[{\"Dsts\":"
        "[\"100.64.0.1/32\"],\"Caps\":[\"https://tailscale.com/cap/file-send\"]}]}]}",
        peers, src);
    apply(json);
}
static const struct nm_node *peer(int64_t id)
{
    for (const struct nm_node *n = netmap_first(&map, netmap_state(&map)->peers); n;
         n = netmap_next(&map, n))
        if (n->id == id)
            return n;
    return NULL;
}
/* A TCP SYN from 100.64.0.<from> to us on port 22. */
static enum filter_verdict syn_from(unsigned from)
{
    uint8_t p[40] = {0x45, [3] = 40, [8] = 64, [9] = 6, [12] = 100, 64, 0, (uint8_t)from};
    memcpy(p + 16, local.ip, 4);
    p[23] = 22;
    p[32] = 0x50;
    p[33] = 2;
    struct packet q;
    (void)packet_parse(&q, p, sizeof p);
    return filter_check_in(&f, &q);
}
/* ShieldsUp as the engine sets it: for the filter and for capability grants. */
static void shields(int enabled)
{
    filter_set_shields_up(&f, enabled);
    netmap_policy_set_shields_up(enabled);
}
static int file_send(int64_t id)
{
    return netmap_grants_has(&map, peer(id), NULL, "https://tailscale.com/cap/file-send");
}
/* packetFilterPermitsUnlockedNodes: a rule with destinations whose sources overlap an
 * unsigned peer's AllowedIPs discards the whole filter and every grant. */
static void unlocked_peer(void)
{
    static const char *const overlapping[] = {"*", "100.64.0.0/24", "100.64.0.3",
                                              "100.64.0.3-100.64.0.9"};
    netmap_init(&map, arena, sizeof arena);
    for (size_t i = 0; i < sizeof overlapping / sizeof *overlapping; i++) {
        apply_rules(UNSIGNED, overlapping[i]);
        CHECK(netmap_policy_unlocked(&map));
        CHECK(syn_from(2) == FILTER_DROP && syn_from(3) == FILTER_DROP);
        CHECK(!file_send(2));
    }
    /* No overlap: the rules stay in force. The grant-only rule has no destinations. */
    apply_rules(UNSIGNED, "100.64.0.2");
    CHECK(!netmap_policy_unlocked(&map));
    CHECK(syn_from(2) == FILTER_ACCEPT && syn_from(3) == FILTER_DROP);
    CHECK(file_send(2));
    /* The peer is signed now, then unsigned again, then removed. */
    apply_rules(UNSIGNED, "*");
    CHECK(syn_from(2) == FILTER_DROP);
    apply("{\"Peers\":[" SIGNED "]}");
    CHECK(!netmap_policy_unlocked(&map));
    CHECK(syn_from(2) == FILTER_ACCEPT && syn_from(3) == FILTER_ACCEPT);
    CHECK(file_send(2));
    apply("{\"Peers\":[" UNSIGNED "]}");
    CHECK(syn_from(2) == FILTER_DROP);
    apply("{\"PeersRemoved\":[3]}");
    CHECK(!netmap_policy_unlocked(&map));
    CHECK(syn_from(2) == FILTER_ACCEPT);
    /* SrcBits leaves the reference no rules at all: nothing overlaps, so no warning. */
    apply("{\"Peers\":[" UNSIGNED "],\"PacketFilter\":[{\"SrcIPs\":[\"*\"],\"SrcBits\":[32],"
          "\"DstPorts\":[{\"IP\":\"*\",\"Ports\":{\"First\":22,\"Last\":22}}]}]}");
    CHECK(!netmap_policy_unlocked(&map));
    CHECK(syn_from(2) == FILTER_DROP);
}
/* srcIPHasCapForFilter: a cap: source never matches an unsigned peer. */
static void cap_source_unsigned(void)
{
    netmap_init(&map, arena, sizeof arena);
    apply(
        "{\"Node\":{\"ID\":1,\"Addresses\":[\"100.64.0.1/32\"]},\"Peers\":["
        "{\"ID\":2,\"Addresses\":[\"100.64.0.2/32\"],\"CapMap\":{\"example.com/cap/x\":null}},"
        "{\"ID\":3,\"Addresses\":[\"100.64.0.3/32\"],\"CapMap\":{\"example.com/cap/x\":null},"
        "\"UnsignedPeerAPIOnly\":true}],\"PacketFilter\":[{\"SrcIPs\":[\"cap:example.com/cap/x\"],"
        "\"DstPorts\":[{\"IP\":\"*\",\"Ports\":{\"First\":22,\"Last\":22}}]}]}");
    init(netmap_source_has_cap);
    CHECK(syn_from(2) == FILTER_ACCEPT);
    CHECK(syn_from(3) == FILTER_DROP);
}
/* Grants come from the installed filter: none under shields-up (NewShieldsUpFilter has
 * no rules), and none when any rule carries SrcBits or a DstPorts Bits. */
static void caps_follow_filter(void)
{
    netmap_init(&map, arena, sizeof arena);
    apply_rules(SIGNED, "100.64.0.2");
    CHECK(file_send(2) && syn_from(2) == FILTER_ACCEPT);
    shields(1);
    CHECK(!file_send(2) && syn_from(2) == FILTER_DROP);
    shields(0);
    CHECK(file_send(2) && syn_from(2) == FILTER_ACCEPT);
    static const char *const invalid[] = {"\"SrcBits\":[32]",
                                          "\"DstPorts\":[{\"IP\":\"*\","
                                          "\"Bits\":24,\"Ports\":{\"Last\":1}}]"};
    for (size_t i = 0; i < 2; i++) {
        char json[512];
        fmt(json, sizeof json, "{\"PacketFilters\":{\"other\":[{\"SrcIPs\":[\"192.0.2.1\"],%s}]}}",
            invalid[i]);
        apply(json);
        CHECK(!file_send(2) && syn_from(2) == FILTER_DROP);
        apply("{\"PacketFilters\":{\"other\":null}}");
        CHECK(file_send(2) && syn_from(2) == FILTER_ACCEPT);
    }
}
/* capMatchesFunc copies only a rule's IP sources: a cap: source grants nothing. */
static void grant_cap_source(void)
{
    netmap_init(&map, arena, sizeof arena);
    apply("{\"Node\":{\"ID\":1,\"Addresses\":[\"100.64.0.1/32\"]},\"Peers\":[{\"ID\":2,"
          "\"Addresses\":[\"100.64.0.2/32\"],\"CapMap\":{\"example.com/cap/x\":null}}],"
          "\"PacketFilter\":[{\"SrcIPs\":[\"cap:example.com/cap/x\"],\"CapGrant\":[{\"Dsts\":"
          "[\"100.64.0.1/32\"],\"Caps\":[\"https://tailscale.com/cap/file-send\"]}]}]}");
    CHECK(!file_send(2));
}
/* A TSMP reject says "shields" under ShieldsUp, and for a jailed peer, whose filter is
 * a shields-up one (net/tstun/wrap.go:1218-1228). */
static void reject_reason(void)
{
    const struct netaddr two = {.family = AF_INET, .ip = {100, 64, 0, 2}};
    netmap_init(&map, arena, sizeof arena);
    apply_rules(SIGNED, "*");
    CHECK(!filter_shields_up(&f, &two));
    shields(1);
    CHECK(filter_shields_up(&f, &two));
    shields(0);
    apply("{\"PeersChanged\":[{\"ID\":2,\"IsJailed\":true,\"Addresses\":[\"100.64.0.2/32\"],"
          "\"AllowedIPs\":[\"100.64.0.2/32\"]}]}");
    CHECK(filter_shields_up(&f, &two));
}
int main(void)
{
    unlocked_peer();
    cap_source_unsigned();
    caps_follow_filter();
    grant_cap_source();
    reject_reason();
    fd_printf(1, "size struct netmap: %zu bytes\n", sizeof map);
    return 0;
}
