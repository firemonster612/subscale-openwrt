/* Public filter checks: return traffic, rule updates, fragments and bounded LRU. */
#include "../netmap/netmap_fixture.h"
#include "base/fmt.h"
#include "filter/filter.h"
#include "filter_jail_fixture.h"
#include "netmap/netmap_policy.h"
#include <string.h>

static uint8_t arena[65536];
static struct netmap map;
static struct filter f;
static struct filter_state state;
static struct netprefix local = {.ip = {100, 64, 0, 1}, .family = AF_INET, .bits = 32};
static enum filter_verdict check_in(const uint8_t *p, size_t n)
{
    struct packet q;
    (void)packet_parse(&q, p, n);
    return filter_check_in(&f, &q);
}
static enum filter_verdict check_out(const uint8_t *p, size_t n)
{
    struct packet q;
    (void)packet_parse(&q, p, n);
    return filter_check_out(&f, &q);
}
/* A filter over map for the one prefix at to, as tstun's local addresses. */
static void init(const struct netprefix *to)
{
    filter_init(&f,
                &(struct filter_config){.map = &map,
                                        .local = to,
                                        .nlocal = 1,
                                        .state = &state,
                                        .peer_is_jailed = filter_jail_by_allowed_ips});
}
static void apply(const char *s)
{
    netmap_apply(&map, s, strlen(s));
    init(&local);
}
enum {
    TCP_SYN = 0x02,
    TCP_ACK = 0x10
};
static void set_tcp_flags(uint8_t p[64], uint8_t flags)
{
    p[33] = flags;
}
static void packet(uint8_t p[64], unsigned proto, unsigned port, int out)
{
    memset(p, 0, 64);
    p[0] = 0x45;
    p[3] = 64;
    p[9] = (uint8_t)proto;
    memcpy(p + 12, local.ip, 4);
    memcpy(p + 16, local.ip, 4);
    p[out ? 19 : 15] = 2;
    p[20] = (uint8_t)(port >> 8);
    p[21] = (uint8_t)port;
    p[22] = p[20];
    p[23] = p[21];
    p[32] = 0x50;
    set_tcp_flags(p, TCP_SYN);
}
static void set_icmp_type(uint8_t p[64], uint8_t type)
{
    p[20] = type;
}
/* The IPv4 fragment offset, in 8-byte units. */
static void set_fragment_offset(uint8_t p[64], uint8_t units)
{
    p[7] = units;
}
/* An inbound UDP packet is dropped until an outbound one opens its return flow. */
static void udp_return_flow(void)
{
    uint8_t p[64];
    apply("{\"PacketFilter\":[]}");
    packet(p, 17, 80, 0);
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    packet(p, 17, 80, 1);
    CHECK(check_out(p, sizeof p) == FILTER_ACCEPT);
    packet(p, 17, 80, 0);
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
}
/* A single-port rule admits its port; another port's SYN is dropped, its SYN-ACK is not. */
static void tcp_ports(void)
{
    uint8_t p[64];
    apply("{\"PacketFilter\":[{\"SrcIPs\":[\"*\"],\"DstPorts\":[{\"IP\":\"100.64.0.1\",\"Ports\":{"
          "\"First\":443,\"Last\":443}}]}]}");
    packet(p, 6, 443, 0);
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    packet(p, 6, 80, 0);
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    set_tcp_flags(p, TCP_SYN | TCP_ACK);
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
}
/* A null PacketFilter keeps the previous one; an empty one drops everything. */
static void null_and_empty_filters(void)
{
    uint8_t p[64];
    apply("{\"PacketFilter\":null}");
    packet(p, 6, 443, 0);
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    apply("{\"PacketFilter\":[]}");
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
}
static void icmp_and_fragments(void)
{
    uint8_t p[64];
    apply("{\"PacketFilter\":[]}");
    packet(p, 1, 0, 0);
    set_icmp_type(p, 12);
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    /* The pinned Go ICMP4ParamProblem constant is 0x12, not decimal 12. */
    set_icmp_type(p, 0x12);
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    set_fragment_offset(p, 10);
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    set_fragment_offset(p, 9);
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    CHECK(check_in(NULL, 0) == FILTER_ACCEPT);
    CHECK(check_in(p, 19) == FILTER_DROP);
}
/* A get refreshes the oldest flow; the next insertion evicts its neighbor. */
static void lru_eviction(void)
{
    uint8_t p[64];
    filter_state_init(&state);
    for (unsigned i = 1; i <= FILTER_STATE_ENTRIES; i++) {
        packet(p, 17, i, 1);
        CHECK(check_out(p, sizeof p) == FILTER_ACCEPT);
    }
    packet(p, 17, 1, 0);
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    packet(p, 17, 513, 1);
    CHECK(check_out(p, sizeof p) == FILTER_ACCEPT);
    packet(p, 17, 2, 0);
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    packet(p, 17, 1, 0);
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    packet(p, 132, 1, 0);
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
}
/* Random outbound and return packets over more ports than slots, against a list kept in LRU
 * order: flows share hash buckets, and every hit, insert and eviction must match. */
static void lru_matches_model(void)
{
    enum {
        PORTS = 3 * FILTER_STATE_ENTRIES / 2
    };
    static uint16_t lru[FILTER_STATE_ENTRIES]; /* most recent first */
    unsigned n = 0;
    uint32_t seed = 1;
    uint8_t p[64];
    filter_state_init(&state);
    for (unsigned step = 0; step < 20000; step++) {
        seed = seed * 1103515245 + 12345;
        unsigned port = 1 + (seed >> 8) % PORTS;
        int out = (seed >> 24) & 1;
        unsigned at = 0;
        while (at < n && lru[at] != port)
            at++;
        int hit = at < n;
        packet(p, 17, port, out);
        if (out)
            CHECK(check_out(p, sizeof p) == FILTER_ACCEPT);
        else
            CHECK(check_in(p, sizeof p) == (hit ? FILTER_ACCEPT : FILTER_DROP));
        if (!hit && !out)
            continue;
        if (!hit)
            at = n < FILTER_STATE_ENTRIES ? n++ : n - 1;
        memmove(lru + 1, lru, at * sizeof lru[0]);
        lru[0] = (uint16_t)port;
    }
    CHECK(n == FILTER_STATE_ENTRIES);
    filter_state_init(&state);
    packet(p, 17, lru[0], 0);
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
}
static void named_filters(void)
{
    uint8_t p[64];
    packet(p, 6, 443, 0);
    apply("{\"PacketFilters\":{\"allow\":[{\"SrcIPs\":[\"100.64.0.2-100.64.0.3\"],"
          "\"DstPorts\":[{\"IP\":\"100.64.0.0/24\",\"Ports\":{\"First\":443,\"Last\":443}}]}]}}");
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    /* An empty base leaves other named chunks intact, and null is unchanged. */
    apply("{\"PacketFilter\":[],\"PacketFilters\":null}");
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    CHECK(netmap_feed(&map, (const uint8_t *)"{\"PacketFilters\":", 17) == 0);
    CHECK(netmap_end(&map) == NETMAP_INVALID);
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    apply("{\"PacketFilters\":{\"allow\":[]}}");
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    apply("{\"PacketFilters\":{\"allow\":[{\"SrcIPs\":[\"*\"],\"DstPorts\":[{\"IP\":\"*\","
          "\"Ports\":{\"First\":0,\"Last\":65535}}]}]}}");
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    apply("{\"PacketFilters\":{\"*\":null}}");
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
}
static void ipv6(void)
{
    uint8_t p[64] = {0x60};
    struct netprefix v6 = {.ip = {0xfd}, .family = AF_INET6, .bits = 8};
    init(&v6);
    p[5] = 24;
    p[6] = 58;
    p[8] = p[24] = 0xfd;
    p[40] = 129;
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    p[40] = 128;
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    p[6] = 99;
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    p[24] = 0xfe;
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    p[24] = 0xfd;
    p[6] = 44;
    p[40] = 17;
    p[43] = 80;
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    p[43] = 72;
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    p[43] = 0;
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    p[24] = 255;
    p[43] = 80;
    CHECK(check_out(p, sizeof p) == FILTER_DROP);
}
static void gcp_metadata(void)
{
    uint8_t p[64];
    packet(p, 6, 443, 1);
    memcpy(p + 16, (uint8_t[]){169, 254, 169, 254}, 4);
    CHECK(check_out(p, sizeof p) == FILTER_ACCEPT);
    memset(p, 0, sizeof p);
    p[0] = 0x60;
    p[5] = 24;
    p[6] = 6;
    memcpy(p + 24, (uint8_t[]){0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 169, 254, 169, 254}, 16);
    p[53] = 0x10;
    CHECK(check_out(p, sizeof p) == FILTER_DROP);
    struct netprefix all = {.family = AF_INET6};
    init(&all);
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
}
static void filter_overflow(void)
{
    uint8_t p[64];
    apply("{\"PacketFilter\":[{\"SrcIPs\":[\"*\"],\"DstPorts\":[{\"IP\":\"*\","
          "\"Ports\":{\"First\":0,\"Last\":65535}}]}]}");
    packet(p, 6, 443, 0);
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    static const char start[] = "{\"PacketFilter\":[{\"SrcIPs\":[\"cap:";
    CHECK(!netmap_feed(&map, (const uint8_t *)start, sizeof start - 1));
    static uint8_t capability[NETMAP_TOKEN_MAX];
    memset(capability, 'a', sizeof capability);
    CHECK(!netmap_feed(&map, capability, sizeof capability));
    CHECK(netmap_feed(&map, (const uint8_t *)"\"]}]}", 5) == NETMAP_OVERFLOW);
    CHECK(!netmap_policy_rules_usable(&map));
    /* A caller may abort as soon as feed fails, without calling end. */
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    CHECK(netmap_end(&map) == NETMAP_OVERFLOW);
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    init(&local);
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    apply("{\"Domain\":\"still-overflowed\",\"PacketFilter\":null}");
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    CHECK(!netmap_feed(&map, (const uint8_t *)"{\"KeepAlive\":true,\"PacketFilter\":[]}", 36));
    CHECK(netmap_end(&map) == 0);
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    packet(p, 17, 600, 1);
    CHECK(check_out(p, sizeof p) == FILTER_ACCEPT);
    packet(p, 17, 600, 0);
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    packet(p, 6, 443, 0);
    p[33] = 0x10;
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    apply("{\"PacketFilter\":[]}");
    CHECK(netmap_policy_rules_usable(&map));
    packet(p, 6, 443, 0);
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    apply("{\"PacketFilter\":[{\"SrcIPs\":[\"*\"],\"DstPorts\":[{\"IP\":\"*\","
          "\"Ports\":{\"First\":0,\"Last\":65535}}]}]}");
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
}
static void shields_up(void)
{
    uint8_t p[64];
    apply("{\"PacketFilter\":[{\"SrcIPs\":[\"*\"],\"DstPorts\":[{\"IP\":\"*\","
          "\"Ports\":{\"First\":0,\"Last\":65535}}]}]}");
    filter_set_shields_up(&f, 1);
    packet(p, 6, 443, 0);
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    p[33] = 0x12;
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    for (unsigned proto = 17; proto <= 132; proto += 115) {
        packet(p, proto, 443, 0);
        CHECK(check_in(p, sizeof p) == FILTER_DROP);
        packet(p, proto, 443, 1);
        CHECK(check_out(p, sizeof p) == FILTER_ACCEPT);
        packet(p, proto, 443, 0);
        CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    }
    packet(p, 1, 0, 0);
    p[20] = 8;
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    p[20] = 0;
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    p[20] = 3;
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    packet(p, 99, 0, 0);
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    filter_set_shields_up(&f, 0);
}
static void jailed_peers(void)
{
    uint8_t p[64];
    filter_state_init(&state);
    apply("{\"PacketFilters\":{\"*\":null}}");
    apply("{\"Peers\":[{\"ID\":2,\"IsJailed\":true,\"AllowedIPs\":[\"100.64.0.2/32\"]}],"
          "\"PacketFilter\":[{\"SrcIPs\":[\"*\"],"
          "\"DstPorts\":[{\"IP\":\"*\",\"Ports\":{\"First\":0,\"Last\":65535}}],"
          "\"IPProto\":[1,6,17,47,99,132]}]}");
    packet(p, 6, 443, 0);
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    p[33] = 0x12;
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    for (unsigned proto = 17; proto <= 132; proto += 115) {
        packet(p, proto, 900, 0);
        CHECK(check_in(p, sizeof p) == FILTER_DROP);
        packet(p, proto, 900, 1);
        CHECK(check_out(p, sizeof p) == FILTER_ACCEPT);
        apply("{\"Domain\":\"flow-survives-rebuild\"}");
        packet(p, proto, 900, 0);
        CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    }
    packet(p, 1, 0, 0);
    p[20] = 8;
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    p[20] = 0;
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    packet(p, 99, 0, 0);
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    packet(p, 47, 0, 0);
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    filter_set_shields_up(&f, 1);
    packet(p, 17, 900, 0);
    CHECK(check_in(p, sizeof p) == FILTER_ACCEPT);
    filter_set_shields_up(&f, 0);
    /* Jailing does not inherit normal-filter UDP state, nor vice versa. */
    apply("{\"PeersChanged\":[{\"ID\":2,\"AllowedIPs\":[\"100.64.0.2/32\"]}]}");
    packet(p, 17, 901, 1);
    CHECK(check_out(p, sizeof p) == FILTER_ACCEPT);
    apply("{\"PeersChanged\":[{\"ID\":2,\"IsJailed\":true,\"AllowedIPs\":[\"100.64.0.2/32\"]}]}");
    packet(p, 17, 901, 0);
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
    apply("{\"PeersChanged\":[{\"ID\":2,\"AllowedIPs\":[\"100.64.0.2/32\"]}],\"PacketFilter\":[]}");
    packet(p, 17, 900, 0);
    CHECK(check_in(p, sizeof p) == FILTER_DROP);
}
int main(void)
{
    netmap_init(&map, arena, sizeof arena);
    filter_state_init(&state);
    udp_return_flow();
    tcp_ports();
    null_and_empty_filters();
    icmp_and_fragments();
    lru_eviction();
    lru_matches_model();
    named_filters();
    ipv6();
    gcp_metadata();
    filter_overflow();
    shields_up();
    jailed_peers();
    fd_printf(1, "size struct filter: %zu bytes\n", sizeof f);
    fd_printf(1, "size struct filter_state: %zu bytes\n", sizeof state);
    fd_printf(1, "size struct filter_flow: %zu bytes\n", sizeof(struct filter_flow));
    fd_printf(1, "size struct nm_filter_rule: %zu bytes\n", sizeof(struct nm_filter_rule));
    fd_printf(1, "size struct nm_filter_addr: %zu bytes\n", sizeof(struct nm_filter_addr));
    fd_printf(1, "size struct nm_filter_group: %zu bytes\n", sizeof(struct nm_filter_group));
    fd_printf(1, "size struct filter_cache: %zu bytes\n", sizeof(struct filter_cache));
    fd_printf(1, "size struct nm_node: %zu bytes\n", sizeof(struct nm_node));
    return 0;
}
