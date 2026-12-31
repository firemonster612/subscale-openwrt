/* Exit-node defaults follow the reference's exclusive override selection. */
#include "../netmap/netmap_fixture.h"
#include "base/fmt.h"
#include "dns/dns_resolvconf.h"
#include <string.h>

int main(void)
{
    static uint8_t arena[8192], mem[8192];
    struct netmap map;
    const char *json =
        "{\"Node\":{\"ID\":1,\"Addresses\":[\"100.64.0.1/32\"]},"
        "\"Peers\":[{\"ID\":2,\"StableID\":\"exit\",\"Cap\":26,"
        "\"Addresses\":[\"100.64.0.2/32\"],\"Hostinfo\":{\"Services\":["
        "{\"Proto\":\"peerapi4\",\"Port\":40000}]}}],\"DNSConfig\":{\"Resolvers\":["
        "{\"Addr\":\"192.0.2.53\",\"UseWithExitNode\":true},{\"Addr\":\"192.0.2.54\"}]}}";
    netmap_fixture(&map, arena, sizeof arena, json, strlen(json));
    struct dns_config c;
    CHECK(!dns_config_from_netmap(&c, &map, DNS_ACCEPT_ON, mem, sizeof mem));
    CHECK(!dns_config_exit(&c, &map, "exit"));
    const struct dns_resolver *r = dns_at(&c, c.defaults);
    CHECK(r && !strcmp(dns_str(&c, r->addr), "192.0.2.53") && !r->next.off);
    c.defaults = (struct dns_resolver_ref){0};
    CHECK(!dns_config_exit(&c, &map, "exit"));
    r = dns_at(&c, c.defaults);
    CHECK(r && !strcmp(dns_str(&c, r->addr), "http://100.64.0.2:40000/dns-query") && !r->next.off);

    const char profile[] = "{\"DNSConfig\":{\"Resolvers\":[{\"Addr\":\"2a07:a8c0::12:3456\"},"
                           "{\"Addr\":\"2a07:a8c1::12:3456\",\"UseWithExitNode\":true}]}}";
    netmap_apply(&map, profile, sizeof profile - 1);
    CHECK(!dns_config_from_netmap(&c, &map, DNS_ACCEPT_ON, mem, sizeof mem));
    CHECK(!dns_config_exit(&c, &map, "exit"));
    r = dns_at(&c, c.defaults);
    CHECK(r && !strcmp(dns_str(&c, r->addr), "https://dns.nextdns.io/123456") && !r->next.off);

    const struct {
        const char *cap;
        unsigned port;
        const char *want;
    } proxy[] = {
        {"\"Cap\":26,", 0, "http://100.64.0.2:40000/dns-query"},
        {"", 1, "http://100.64.0.2:40000/dns-query"},
        {"\"Cap\":25,", 1, "http://100.64.0.2:40000/dns-query"},
        {"", 0, "192.0.2.55"},
    };
    for (unsigned i = 0; i < sizeof proxy / sizeof *proxy; i++) {
        char update[512];
        size_t len = fmt(update, sizeof update,
                         "{\"Peers\":[{\"ID\":2,\"StableID\":\"exit\",%s"
                         "\"Addresses\":[\"100.64.0.2/32\"],\"Hostinfo\":{\"Services\":["
                         "{\"Proto\":\"peerapi4\",\"Port\":40000},"
                         "{\"Proto\":\"peerapi-dns-proxy\",\"Port\":%u}]}}],"
                         "\"DNSConfig\":{\"FallbackResolvers\":[{\"Addr\":\"192.0.2.55\"}]}}",
                         proxy[i].cap, proxy[i].port);
        CHECK(len < sizeof update);
        netmap_apply(&map, update, len);
        CHECK(!dns_config_from_netmap(&c, &map, DNS_ACCEPT_ON, mem, sizeof mem));
        CHECK(!dns_config_exit(&c, &map, "exit"));
        r = dns_at(&c, c.defaults);
        CHECK(r && !strcmp(dns_str(&c, r->addr), proxy[i].want) && !r->next.off);
    }
    const char empty[] = "{\"Peers\":[{\"ID\":2,\"StableID\":\"exit\",\"Cap\":25}],"
                         "\"DNSConfig\":{}}";
    netmap_apply(&map, empty, sizeof empty - 1);
    CHECK(!dns_config_from_netmap(&c, &map, DNS_ACCEPT_ON, mem, sizeof mem));
    c.exit_node = 1;
    CHECK(!dns_config_exit(&c, &map, "exit"));
    char conf[512];
    CHECK(dns_resolvconf_compile(conf, sizeof conf, &c, NULL) == 0 && !*conf);

    const char unavailable[] = "{\"Peers\":[{\"ID\":2,\"StableID\":\"exit\",\"Cap\":26}]}";
    netmap_apply(&map, unavailable, sizeof unavailable - 1);
    CHECK(!dns_config_from_netmap(&c, &map, DNS_ACCEPT_ON, mem, sizeof mem));
    c.exit_node = 1;
    CHECK(!dns_config_exit(&c, &map, "exit"));
    CHECK(dns_resolvconf_compile(conf, sizeof conf, &c, NULL) > 0);
    CHECK(strstr(conf, "nameserver 100.100.100.100\n"));
    return 0;
}
