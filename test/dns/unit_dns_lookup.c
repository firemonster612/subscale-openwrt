/* User dials cache node names independently of accept-dns and send extra records upstream. */
#include "../netmap/netmap_fixture.h"
#include "base/fmt.h"
#include "base/resolve.h"
#include "dns/dns.h"
#include "netmap/netmap.h"
#include <string.h>

/* peer i's name at the longest a DNS name can be, 253 bytes before the root's dot, in
 * labels of at most 32 bytes. */
static void longest_name(char name[256], unsigned i)
{
    static const char tail[] = ".tail.test.";
    size_t n = fmt(name, 256, "peer%u", i);
    for (; n < 253 - (sizeof tail - 2); n++)
        name[n] = n % 32 ? 'x' : '.';
    memcpy(name + n, tail, sizeof tail);
}
/* Every peer of a full map keeps its own name, with the longest names and both address
 * families: the worst case DNS_PEER_HOST_BYTES covers. */
static void full_map(void)
{
    /* Beyond the peers, the arena's first word and self's host with its 16-byte name. */
    enum {
        SELF_BYTES = 64
    };
    static uint8_t arena[NETMAP_STORE_BYTES],
        memory[NETMAP_MAX_PEERS * DNS_PEER_HOST_BYTES + SELF_BYTES];
    static struct netmap map;
    netmap_init(&map, arena, sizeof arena);
    const char head[] = "{\"Node\":{\"ID\":1,\"Name\":\"self.tail.test.\"},\"Peers\":[";
    CHECK(!netmap_feed(&map, (const uint8_t *)head, sizeof head - 1));
    char name[256];
    for (unsigned i = 0; i < NETMAP_MAX_PEERS; i++) {
        char peer[384];
        longest_name(name, i);
        size_t n = fmt(peer, sizeof peer,
                       "%s{\"ID\":%u,\"Name\":\"%s\",\"Addresses\":[\"100.64.%u.%u/32\","
                       "\"fd7a:115c:a1e0::%x/128\"]}",
                       i ? "," : "", i + 2, name, i / 256, i % 256, i);
        CHECK(n < sizeof peer && !netmap_feed(&map, (const uint8_t *)peer, n));
    }
    netmap_apply(&map, "]}", 2);
    struct dns_config config;
    CHECK(!dns_config_from_netmap(&config, &map, DNS_ACCEPT_OFF, memory, sizeof memory));
    for (unsigned i = 0; i < NETMAP_MAX_PEERS; i++) {
        longest_name(name, i);
        struct resolve_result result = {0};
        CHECK(dns_lookup(&config, name, &result) && result.n4 == 1 && result.n6 == 1);
        CHECK(result.v4[0].ip[2] == i / 256 && result.v4[0].ip[3] == i % 256);
    }
}

int main(void)
{
    full_map();
    static uint8_t arena[16384], memory[4096];
    struct netmap map;
    netmap_init(&map, arena, sizeof arena);
    const char json[] =
        "{\"Node\":{\"ID\":1,\"Name\":\"self.tail.test.\",\"Addresses\":[\"100.64.0.1/32\"]},"
        "\"Peers\":[{\"ID\":2,\"Name\":\"peer.tail.test.\",\"Addresses\":[\"100.64.0.2/"
        "32\",\"fd7a:115c:a1e0::2/128\"]}],"
        "\"DNSConfig\":{\"Proxied\":true,\"ExtraRecords\":[{\"Name\":\"extra.test\",\"Type\":\"A\","
        "\"Value\":\"192.0.2.1\"}]}}";
    netmap_apply(&map, json, sizeof json - 1);
    struct dns_config config;
    CHECK(!dns_config_from_netmap(&config, &map, DNS_ACCEPT_OFF, memory, sizeof memory));
    struct resolve_result result = {0};
    CHECK(dns_lookup(&config, "PEER", &result) && result.n4 == 1 && result.n6 == 1);
    CHECK(result.v4[0].ip[3] == 2 && result.v6[0].ip[15] == 2);
    result = (struct resolve_result){0};
    CHECK(dns_lookup(&config, "peer.tail.test.", &result));
    result = (struct resolve_result){0};
    CHECK(!dns_lookup(&config, "extra.test", &result));
    result = (struct resolve_result){0};
    CHECK(!dns_lookup(&config, "extra", &result));
    CHECK(!dns_lookup(&config, "unresolved.test", &result));
    return 0;
}
