/* Public-interface checks for atomic response commits and bounded delta storage. */
#include "../support/check.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/key.h"
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

static uint8_t memory[65536];
static struct netmap m;
static int apply(const char *s)
{
    for (size_t i = 0; s[i]; i++)
        netmap_feed(&m, (const uint8_t *)s + i, 1);
    return netmap_end(&m);
}
static void prefix_policies(void)
{
    static const struct {
        const char *text;
        int bits, base;
    } cases[] = {
        {"192.0.2.0/24", 24, 0},
        {"192.0.2.0/024", 24, -1},
        {"2001:db8::/32", 32, 0},
        {"2001:db8::/032", 32, -1},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        struct netprefix prefix;
        CHECK(prefix_parse(&prefix, cases[i].text) == cases[i].base);
        char map[120];
        fmt(map, sizeof map, "{\"Node\":{\"ID\":1,\"Addresses\":[\"%s\"]}}", cases[i].text);
        CHECK(apply(map) == 1);
        const struct nm_node *self = netmap_self(&m);
        const struct nm_prefix *route = netmap_first(&m, self->addresses);
        CHECK(route && route->prefix.bits == cases[i].bits);
    }
}

static void assert_route(const struct nm_node *n, unsigned last)
{
    const struct nm_prefix *p = netmap_first(&m, n->allowed_ips);
    const uint8_t ip[4] = {100, 64, 0, (uint8_t)last};
    CHECK(p && p->prefix.family == AF_INET && p->prefix.bits == 32 &&
          !memcmp(p->prefix.ip, ip, 4) && !netmap_next(&m, p));
}
static void shared_peer_data(void)
{
    netmap_init(&m, memory, sizeof memory);
    CHECK(apply("{\"Peers\":["
                "{\"ID\":1,\"Name\":\"shared\",\"AllowedIPs\":[\"100.64.0.7/32\"],"
                "\"Addresses\":[\"100.64.0.7/32\"]},"
                "{\"ID\":2,\"Name\":\"other!\",\"Addresses\":[\"100.64.0.8/32\"],"
                "\"AllowedIPs\":[]},"
                "{\"ID\":3,\"Name\":\"shared\",\"Addresses\":[\"100.64.0.7/32\"]}]}") == 1);
    for (unsigned i = 0; i < 2; i++) {
        const struct nm_node *a = netmap_first(&m, netmap_state(&m)->peers);
        const struct nm_node *b = netmap_next(&m, a), *c = netmap_next(&m, b);
        CHECK(a->addresses.first.off == a->allowed_ips.first.off);
        CHECK(a->addresses.first.off == c->addresses.first.off);
        CHECK(a->addresses.first.off != b->addresses.first.off);
        CHECK(a->name.off == c->name.off && !strcmp(netmap_string(&m, a->name), "shared"));
        CHECK(!strcmp(netmap_string(&m, b->name), "other!"));
        CHECK(b->allowed_ips.nonnil && !b->allowed_ips.first.off);
        assert_route(c, 7);
        if (!i)
            CHECK(apply("{\"Domain\":\"clone\"}") == 1);
    }
}
static void hostinfo_replacements(void)
{
    CHECK(apply("{\"Peers\":[{\"ID\":7,\"HomeDERP\":1,\"Hostinfo\":{\"NetInfo\":{"
                "\"PreferredDERP\":1}}}]}") > 0);
    CHECK(apply("{\"PeersChanged\":[{\"ID\":7,\"HomeDERP\":0,\"Hostinfo\":{\"NetInfo\":{"
                "\"PreferredDERP\":0}}}]}") > 0);
    const struct nm_node *p = netmap_first(&m, netmap_state(&m)->peers);
    CHECK(p->home_derp == 0);
    CHECK(apply("{\"Peers\":[{\"ID\":7,\"Endpoints\":[\"192.0.2.1:1234\"],\"Hostinfo\":{"
                "\"Services\":[{\"Proto\":\"tcp\",\"Port\":80}]}}]}") > 0);
    CHECK(apply("{\"PeersChanged\":[{\"ID\":7,\"Hostinfo\":{\"Services\":[{\"Proto\":\"tcp\","
                "\"Port\":443}]}}]}") > 0);
    p = netmap_first(&m, netmap_state(&m)->peers);
    CHECK(!p->endpoints.first.off);
}
/* Equivalent wire forms must preserve fields that a nil patch cannot clear. */
static void semantic_patchify(void)
{
    static const struct {
        const char *before, *after;
        int patch;
    } cases[] = {
        {"\"Addresses\":[\"100.64.0.7/32\"],\"AllowedIPs\":[\"100.64.0.7/32\"]",
         "\"Addresses\":[\"100.64.0.7/32\"]", 1},
        {"\"UnsignedPeerAPIOnly\":true,\"Addresses\":[\"100.64.0.7/32\"],\"AllowedIPs\":[\"0.0.0.0/"
         "0\"]",
         "\"UnsignedPeerAPIOnly\":true,\"Addresses\":[\"100.64.0.7/"
         "32\"],\"AllowedIPs\":[\"10.0.0.0/8\"]",
         1},
        {"\"Tags\":null", "\"Tags\":[]", 1},
        {"", "\"Sharer\":0", 1},
        {"", "\"Name\":\"\",\"User\":0,\"IsJailed\":false,\"Tags\":null,\"PrimaryRoutes\":[]", 1},
        {"\"Hostinfo\":{}", "\"Hostinfo\":{\"Services\":[],\"FrontendLogID\":\"\"}", 1},
        {"\"Hostinfo\":{\"FrontendLogID\":\"f\"}",
         "\"Hostinfo\": { \"FrontendLogID\": \"\\u0066\" }", 1},
        {"\"Hostinfo\":{\"Services\":[{\"Proto\":\"tcp\",\"Port\":80},{\"Proto\":\"tcp\",\"Port\":"
         "443}]}",
         "\"Hostinfo\":{\"Services\":[{\"Port\":443,\"Proto\":\"tcp\"},{\"Port\":80,\"Proto\":"
         "\"tcp\"}]}",
         0},
        {"\"Hostinfo\":{\"FrontendLogID\":\"f\",\"BackendLogID\":\"b\"}",
         "\"Hostinfo\":{\"BackendLogID\":\"b\",\"FrontendLogID\":\"f\"}", 1},
        {"\"Hostinfo\":{\"FrontendLogID\":\"f\",\"BackendLogID\":\"b\"}",
         "\"Hostinfo\":{\"FrontendLogID\":\"f\",\"BackendLogID\":\"b\"}", 1},
        {"\"Created\":\"2026-01-01T00:00:00Z\"", "\"Created\":\"2026-01-01T01:00:00+01:00\"", 0},
        {"",
         "\"Machine\":\"mkey:1111111111111111111111111111111111111111111111111111111111111111\"",
         0},
        {"", "\"Created\":\"2026-01-01T00:00:00Z\"", 0},
        {"", "\"IsJailed\":true", 0},
        {"", "\"SelfNodeV4MasqAddrForThisPeer\":\"100.64.0.9\"", 0},
        {"", "\"SelfNodeV6MasqAddrForThisPeer\":\"fd7a:115c:a1e0::9\"", 0},
        {"", "\"ExitNodeDNSResolvers\":[{\"Addr\":\"1.1.1.1\"}]", 0},
        {"", "\"Hostinfo\":{\"FrontendLogID\":\"new\"}", 0},
    };
    char json[1024];
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        fmt(json, sizeof json,
            "{\"Peers\":[{\"ID\":7,\"HomeDERP\":1,\"Endpoints\":[\"192.0.2.1:1234\"],"
            "\"Online\":true%s%s}]}",
            *cases[i].before ? "," : "", cases[i].before);
        CHECK(apply(json) > 0);
        fmt(json, sizeof json, "{\"PeersChanged\":[{\"ID\":7,%s}]}", cases[i].after);
        CHECK(apply(json) > 0);
        const struct nm_node *p = netmap_first(&m, netmap_state(&m)->peers);
        CHECK(p->home_derp == cases[i].patch && !!p->endpoints.first.off == cases[i].patch);
        CHECK(p->online == (cases[i].patch ? 2 : 0));
    }
}
/* PingRequest rides published and KeepAlive responses; an oversize Payload is dropped. */
static void ping_requests(void)
{
    struct netmap_ping pr;
    CHECK(apply("{\"PingRequest\":{\"URL\":\"https://c/p\",\"URLIsNoise\":true,\"Log\":true,"
                "\"Types\":\"c2n\",\"IP\":\"100.64.0.2\",\"Payload\":\"aGk=\"}}") >= 0);
    CHECK(netmap_ping(&m, &pr) && !strcmp(pr.url, "https://c/p") && pr.url_is_noise && pr.log);
    CHECK(!strcmp(pr.types, "c2n") && !strcmp(pr.ip, "100.64.0.2"));
    CHECK(pr.payload_len == 4 && !strcmp(pr.payload, "aGk="));
    CHECK(apply("{\"KeepAlive\":true,\"PingRequest\":{\"URL\":\"u\"}}") == 0);
    CHECK(netmap_ping(&m, &pr) && !strcmp(pr.url, "u") && !*pr.types && !pr.payload_len);
    CHECK(apply("{\"KeepAlive\":true}") == 0 && !netmap_ping(&m, &pr));
    static char big[NETMAP_TOKEN_MAX + 64];
    size_t n = fmt(big, sizeof big, "{\"PingRequest\":{\"URL\":\"v\",\"Payload\":\"");
    memset(big + n, 'A', NETMAP_TOKEN_MAX + 4);
    memcpy(big + n + NETMAP_TOKEN_MAX + 4, "\"}}", 4);
    CHECK(apply(big) >= 0 && netmap_ping(&m, &pr) && !strcmp(pr.url, "v") && !pr.payload_len);
}
/* A later map without TKAInfo keeps the session's last one, whatever path commits it. */
static void tailnet_lock_kept(void)
{
    struct tka_hash head, again;
    netmap_init(&m, memory, sizeof memory);
    CHECK(apply("{\"Node\":{\"ID\":1},\"TKAInfo\":{\"Head\":"
                "\"BCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRSTA\"}}") > 0);
    CHECK(netmap_tka(&m, &head) == 1 && head.b[0]);
    CHECK(apply("{\"Domain\":\"example\"}") > 0);
    CHECK(netmap_tka(&m, &again) == 1 && tka_hash_equal(&head, &again));
    CHECK(apply("{\"OnlineChange\":{\"1\":true}}") > 0);
    CHECK(netmap_tka(&m, &again) == 1 && tka_hash_equal(&head, &again));
}
/* A PeersChangedPatch CapMap sets a peer's DNS capabilities, deferred ones included, and a
 * PeersChanged CapMap without them clears them. */
static void dns_caps(void)
{
    CHECK(apply("{\"Peers\":[{\"ID\":2,\"Name\":\"peer.example.\"}]}") > 0);
    CHECK(apply("{\"PeersChangedPatch\":[{\"NodeID\":2,\"CapMap\":{"
                "\"dns-subdomain-resolve\":null,\"magicdns-aaaa\":[],"
                "\"deferred\":[{\"magicdns-aaaa\":true}]}}]}") > 0);
    const struct nm_node *p = netmap_first(&m, netmap_state(&m)->peers);
    CHECK(p->dns_caps == (NETMAP_DNS_SUBDOMAIN | NETMAP_DNS_AAAA));
    CHECK(apply("{\"PeersChangedPatch\":[{\"NodeID\":2,\"CapMap\":{\"magicdns-aaaa\":[]}}]}") > 0);
    p = netmap_first(&m, netmap_state(&m)->peers);
    CHECK(p->dns_caps == NETMAP_DNS_AAAA); /* each name sets its own switch */
    CHECK(apply("{\"PeersChanged\":[{\"ID\":2,\"Name\":\"peer.example.\",\"CapMap\":{}}]}") > 0);
    p = netmap_first(&m, netmap_state(&m)->peers);
    CHECK(!p->dns_caps);
}
int main(void)
{
    netmap_init(&m, memory, sizeof memory);
    ping_requests();
    hostinfo_replacements();
    semantic_patchify();
    dns_caps();
    CHECK(apply("{\"Peers\":[{\"ID\":7,\"Name\":\"old\",\"Addresses\":[\"100.64.0.7/"
                "32\"]}],\"Domain\":\"example\"}") > 0);
    const struct nm_node *p = netmap_first(&m, netmap_state(&m)->peers);
    CHECK(p && p->id == 7 && p->allowed_ips.first.off);
    CHECK(apply("{\"PeersChanged\":[{\"ID\":7,\"Name\":\"bad\"}],\"Domain\":") == NETMAP_INVALID);
    CHECK(netmap_first(&m, netmap_state(&m)->peers) == p);
    CHECK(memcmp(netmap_string(&m, p->name), "old", 3) == 0);
    CHECK(apply("{\"Peers\":[],\"OnlineChange\":{\"7\":false},\"PeersChangedPatch\":[{\"NodeID\":"
                "7,\"Endpoints\":[]}]}") > 0);
    p = netmap_first(&m, netmap_state(&m)->peers);
    CHECK(p && p->online == 1 && p->endpoints.nonnil);
    CHECK(apply("{\"KeepAlive\":true,\"PeersRemoved\":[7],\"Domain\":\"ignored\"}") == 0);
    CHECK(netmap_state(&m)->peers.first.off);
    for (unsigned i = 0; i < 300; i++)
        CHECK(apply("{\"PeersChanged\":[{\"ID\":7,\"Name\":\"replacement\"}]}") > 0);
    /* upgradeNode restricts unsigned routes for full, changed and self nodes. */
    CHECK(apply("{\"Node\":{\"ID\":100,\"UnsignedPeerAPIOnly\":true,\"Addresses\":[\"100.64.0.1/"
                "32\"],\"AllowedIPs\":[\"0.0.0.0/"
                "0\"]},\"Peers\":[{\"ID\":7,\"UnsignedPeerAPIOnly\":true,\"Addresses\":[\"100.64."
                "0.7/32\"],\"AllowedIPs\":[\"0.0.0.0/0\"]}]}") > 0);
    p = netmap_first(&m, netmap_state(&m)->peers);
    const struct nm_node *self = netmap_self(&m);
    assert_route(p, 7);
    assert_route(self, 1);
    CHECK(apply("{\"PeersChanged\":[{\"ID\":7,\"UnsignedPeerAPIOnly\":true,\"Addresses\":[\"100."
                "64.0.8/32\"],\"AllowedIPs\":[\"0.0.0.0/0\"]}]}") > 0);
    p = netmap_first(&m, netmap_state(&m)->peers);
    assert_route(p, 8);
    /* Patchable replacements are compared before removals and explicit patches. */
    CHECK(apply("{\"Peers\":[{\"ID\":7,\"Name\":\"p\",\"Online\":true,\"LastSeen\":\"2024-01-"
                "01T00:00:00Z\",\"Cap\":1}]}") > 0);
    CHECK(apply("{\"PeersChanged\":[{\"ID\":7,\"Name\":\"p\",\"Online\":null,\"LastSeen\":null,"
                "\"Cap\":2}],\"PeersChangedPatch\":[{\"NodeID\":7,\"Cap\":3}]}") > 0);
    p = netmap_first(&m, netmap_state(&m)->peers);
    CHECK(p->cap == 2 && p->online == 2 && p->last_seen.present);
    CHECK(apply("{\"PeersRemoved\":[7],\"PeersChanged\":[{\"ID\":7,\"Name\":\"p\",\"Cap\":4}]}") >
          0);
    CHECK(!netmap_state(&m)->peers.first.off);
    /* A change to a nonpatchable field remains a replacement after removal. */
    CHECK(apply("{\"Peers\":[{\"ID\":7,\"Name\":\"p\"}]}") > 0);
    CHECK(apply("{\"PeersRemoved\":[7],\"PeersChanged\":[{\"ID\":7,\"Name\":\"new\"}],"
                "\"PeersChangedPatch\":[{\"NodeID\":7,\"Cap\":3}]}") > 0);
    p = netmap_first(&m, netmap_state(&m)->peers);
    CHECK(p->name.len == 3 && p->cap == 3);
    /* A failed arena allocation also preserves the previously committed bank. */
    netmap_init(&m, memory, 1024);
    CHECK(apply("{\"Domain\":\"saved\"}") > 0);
    char huge[800];
    memset(huge, 'x', sizeof huge);
    CHECK(netmap_feed(&m, (const uint8_t *)"{\"Domain\":\"", 11) == 0);
    netmap_feed(&m, (const uint8_t *)huge, sizeof huge);
    netmap_feed(&m, (const uint8_t *)"\"}", 2);
    CHECK(netmap_end(&m) == NETMAP_OVERFLOW);
    CHECK(netmap_state(&m)->domain.len == 5);
    if (UTS_HAS_TAILNETLOCK)
        tailnet_lock_kept();
    prefix_policies();
    shared_peer_data();
    fd_printf(1, "size struct nm_node: %zu bytes\n", sizeof(struct nm_node));
    fd_printf(1, "size struct nm_prefix: %zu bytes\n", sizeof(struct nm_prefix));
    fd_printf(1, "size struct nm_endpoint: %zu bytes\n", sizeof(struct nm_endpoint));
    fd_printf(1, "size struct netmap: %zu bytes\n", sizeof m);
    return 0;
}
