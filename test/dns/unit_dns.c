/* Public resolver checks for wire answers, route precedence, and bounded storage. */
#include "../netmap/netmap_fixture.h"
#include "../support/check.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "dns/dns.h"
#include <string.h>

static struct netmap map;
static uint8_t mapmem[32768], mem[16384], out[2048];
static struct dns_config c;
static struct dns_forward f;
static unsigned per_host;
static const uint8_t query[] = {0x12, 0x34, 1, 0,   0,   1,   0,   0,   0,   0,   0, 0, 4, 'n', 'o',
                                'd',  'e',  7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0, 1, 0,   1};
static const uint8_t answer[] = {
    0x12, 0x34, 0x85, 0x80, 0,   1, 0, 1, 0, 0, 0, 0,   4,   'n', 'o', 'd', 'e', 7,   'e', 'x',
    'a',  'm',  'p',  'l',  'e', 0, 0, 1, 0, 1, 4, 'n', 'o', 'd', 'e', 7,   'e', 'x', 'a', 'm',
    'p',  'l',  'e',  0,    0,   1, 0, 1, 0, 0, 0, 5,   0,   4,   100, 64,  0,   1};

/* The node's own map, with tailnet DNS accepted or not. */
static void configure(enum dns_accept accept)
{
    const char *json =
        "{\"Node\":{\"ID\":1,\"Name\":\"node.example.\",\"Addresses\":[\"100.64.0.1/"
        "32\",\"fd7a:115c:a1e0::1/"
        "128\"]},\"DNSConfig\":{\"Proxied\":true,\"Resolvers\":[{\"Addr\":\"192.0.2."
        "53\"}],\"Domains\":[\"example\"],\"Routes\":{\"outside.\":[{\"Addr\":\"192.0.2.54\"}]}}}";
    netmap_fixture(&map, mapmem, sizeof mapmem, json, strlen(json));
    CHECK(!dns_config_from_netmap(&c, &map, accept, mem, sizeof mem));
    c.now = 1700000000;
}
/* query with name bytes replaced at offset at. */
static void with_name(uint8_t *q, size_t at, const char *name)
{
    memcpy(q, query, sizeof query);
    memcpy(q + at, name, strlen(name));
}

static void answers_a_record(void)
{
    configure(DNS_ACCEPT_ON);
    const struct dns_search *search = dns_at(&c, c.search);
    CHECK(search && !strcmp(dns_str(&c, search->name), "example."));
    CHECK(!search->next.off && !*dns_str(&c, (struct dns_text_ref){0}));
    CHECK_INT(dns_query(&c, query, sizeof query, out, sizeof out, &f), sizeof answer);
    CHECK(!memcmp(out, answer, sizeof answer));
}
static void refuses_short_output(void)
{
    configure(DNS_ACCEPT_ON);
    memset(out, 0xa5, sizeof out);
    CHECK_INT(dns_query(&c, query, sizeof query, out, 8, &f), DNS_OVERFLOW);
    CHECK_INT(out[8], 0xa5);
}
static void forwards_split_route(void)
{
    configure(DNS_ACCEPT_ON);
    uint8_t q[sizeof query];
    with_name(q, 18, "outside");
    CHECK_INT(dns_query(&c, q, sizeof query, out, sizeof out, &f), DNS_FORWARD);
    const struct dns_resolver *resolver = dns_at(&c, f.resolvers);
    CHECK_STR(f.route, "outside.");
    CHECK_STR(dns_str(&c, resolver->addr), "192.0.2.54");
}
static void edns_query_answered(void)
{
    configure(DNS_ACCEPT_ON);
    uint8_t q[sizeof query + 11];
    memcpy(q, query, sizeof query);
    q[10] = 0;
    q[11] = 1;
    const uint8_t opt[] = {0, 0, 41, 0, 1, 0, 0, 0, 0, 0, 0};
    memcpy(q + sizeof query, opt, sizeof opt);
    CHECK_INT(dns_query(&c, q, sizeof q, out, sizeof out, &f), sizeof answer);
    CHECK(out[2] & 2);
}
static void aaaa_without_address(void)
{
    configure(DNS_ACCEPT_ON);
    uint8_t q[sizeof query];
    memcpy(q, query, sizeof query);
    q[sizeof query - 3] = 28;
    CHECK(dns_query(&c, q, sizeof query, out, sizeof out, &f) > 0);
    CHECK(out[7] == 0 && out[9] == 1);
}
static void nxdomain_for_unknown(void)
{
    configure(DNS_ACCEPT_ON);
    uint8_t q[sizeof query];
    with_name(q, 13, "miss");
    CHECK(dns_query(&c, q, sizeof query, out, sizeof out, &f) > 0);
    CHECK_INT(out[3] & 15, 3);
    CHECK_INT(out[9], 1);
}
/* Without accepted DNS, an unknown name is SERVFAIL and the node's own name still answers. */
static void servfail_without_accept_dns(void)
{
    configure(DNS_ACCEPT_OFF);
    uint8_t q[sizeof query];
    with_name(q, 13, "miss");
    CHECK(dns_query(&c, q, sizeof query, out, sizeof out, &f) > 0);
    CHECK_INT(out[3] & 15, 2);
    CHECK(!(out[3] & 128));
    CHECK_INT(dns_query(&c, query, sizeof query, out, sizeof out, &f), sizeof answer);
}
/* The config is a snapshot: it still answers after the map changes, and each host costs a
 * fixed number of bytes. */
static void snapshot_outlives_netmap(void)
{
    configure(DNS_ACCEPT_OFF);
    uint32_t base = c.used;
    const char *peer = "{\"Peers\":[{\"ID\":2,\"Name\":\"peer.example.\","
                       "\"Addresses\":[\"100.64.0.2/32\",\"fd7a:115c:a1e0::2/128\"]}]}";
    netmap_apply(&map, peer, strlen(peer));
    CHECK_INT(dns_query(&c, query, sizeof query, out, sizeof out, &f), sizeof answer);
    CHECK(!dns_config_from_netmap(&c, &map, DNS_ACCEPT_OFF, mem, sizeof mem));
    per_host = c.used - base;
    CHECK_INT(per_host, 80);
}
static void rejects_compressed_query(void)
{
    configure(DNS_ACCEPT_ON);
    uint8_t q[sizeof query];
    memcpy(q, query, sizeof query);
    q[12] = 0xc0;
    q[13] = 12;
    CHECK_INT(dns_query(&c, q, sizeof query, out, sizeof out, &f), 12);
    CHECK_INT(out[3] & 15, 1);
}
static void config_overflow(void)
{
    configure(DNS_ACCEPT_ON);
    CHECK_INT(dns_config_from_netmap(&c, &map, DNS_ACCEPT_ON, mem, 8), DNS_OVERFLOW);
    CHECK(!c.mem);
}

/* The same map built in another arena is the same snapshot at any time; a changed flag or
 * a changed accept-dns preference is not. */
static void compares_snapshots(void)
{
    static uint8_t other[sizeof mem];
    configure(DNS_ACCEPT_ON);
    const struct dns_config first = c;
    CHECK(!dns_config_from_netmap(&c, &map, DNS_ACCEPT_ON, other, sizeof other));
    CHECK(dns_config_same(&first, &c));
    c.now = 0;
    CHECK(dns_config_same(&first, &c));
    c.exit_node = 1;
    CHECK(!dns_config_same(&first, &c));
    c.exit_node = 0;
    c.exit_dns_unavailable = 1;
    CHECK(!dns_config_same(&first, &c));
    CHECK(!dns_config_from_netmap(&c, &map, DNS_ACCEPT_OFF, other, sizeof other));
    CHECK(!dns_config_same(&first, &c));
}
/* The local reverse zones are the tailnet ranges', spelled from base's prefixes here. */
static void routes_tailnet_reverse_zones(void)
{
    static const struct netprefix ula = NETADDR_TAILSCALE_ULA_RANGE, cgnat = NETADDR_CGNAT_RANGE;
    char want[2][80];
    size_t n = 0;
    for (unsigned i = ula.bits / 4; i-- > 0;)
        n += fmt(want[0] + n, sizeof want[0] - n, "%x.",
                 (unsigned)(ula.ip[i / 2] >> (i % 2 ? 0 : 4)) & 15);
    fmt(want[0] + n, sizeof want[0] - n, "ip6.arpa.");
    fmt(want[1], sizeof want[1], "%u.%u.in-addr.arpa.", cgnat.ip[1] + 63u, cgnat.ip[0]);
    configure(DNS_ACCEPT_ON);
    for (unsigned w = 0; w < 2; w++) {
        const struct dns_route *r = dns_at(&c, c.routes);
        while (r && strcmp(dns_str(&c, r->name), want[w]) != 0)
            r = dns_at(&c, r->next);
        CHECK(r && !r->resolvers.off);
    }
}
int main(void)
{
    answers_a_record();
    refuses_short_output();
    forwards_split_route();
    edns_query_answered();
    aaaa_without_address();
    nxdomain_for_unknown();
    servfail_without_accept_dns();
    snapshot_outlives_netmap();
    rejects_compressed_query();
    config_overflow();
    compares_snapshots();
    routes_tailnet_reverse_zones();
    fd_printf(1, "size struct dns_config: %zu bytes\n", sizeof c);
    fd_printf(1, "size struct dns_host: %zu bytes\n", sizeof(struct dns_host));
    fd_printf(1, "size struct dns_address: %zu bytes\n", sizeof(struct dns_address));
    fd_printf(1, "size struct dns_resolver: %zu bytes\n", sizeof(struct dns_resolver));
    fd_printf(1, "size struct dns_route: %zu bytes\n", sizeof(struct dns_route));
    fd_printf(1, "size struct dns_search: %zu bytes\n", sizeof(struct dns_search));
    fd_printf(1, "size struct dns_forward: %zu bytes\n", sizeof f);
    fd_printf(1, "size dns config per host: %zu bytes\n", (size_t)per_host);
    return 0;
}
