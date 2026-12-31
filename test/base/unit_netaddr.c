/* Address classes and Tailscale's ranges, against netip and tsaddr's answers. */
#include "../support/check.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include <string.h>

static struct netaddr ip(const char *text)
{
    struct netaddr a;
    CHECK(!netaddr_parse(&a, text));
    return a;
}

/* Each row: an address, then IsLoopback, IsLinkLocalUnicast, IsPrivate, IsMulticast
 * and tsaddr.IsTailscaleIP. */
static const struct {
    const char *ip;
    int loopback, link_local, private, multicast, tailscale;
} classes[] = {
    {"127.0.0.1", 1, 0, 0, 0, 0},
    {"127.255.0.9", 1, 0, 0, 0, 0},
    {"::1", 1, 0, 0, 0, 0},
    {"169.254.169.254", 0, 1, 0, 0, 0},
    {"fe80::1", 0, 1, 0, 0, 0},
    {"febf::1", 0, 1, 0, 0, 0},
    {"fec0::1", 0, 0, 0, 0, 0},
    {"10.1.2.3", 0, 0, 1, 0, 0},
    {"172.16.0.1", 0, 0, 1, 0, 0},
    {"172.31.255.255", 0, 0, 1, 0, 0},
    {"172.32.0.1", 0, 0, 0, 0, 0},
    {"192.168.1.1", 0, 0, 1, 0, 0},
    {"fc00::1", 0, 0, 1, 0, 0},
    {"fd7a:115c:a1e0::1", 0, 0, 1, 0, 1},
    {"fd7a:115c:a1e1::1", 0, 0, 1, 0, 0},
    {"224.0.0.1", 0, 0, 0, 1, 0},
    {"239.255.255.255", 0, 0, 0, 1, 0},
    {"ff02::1", 0, 0, 0, 1, 0},
    {"100.64.0.1", 0, 0, 0, 0, 1},
    {"100.127.255.255", 0, 0, 0, 0, 1},
    {"100.128.0.1", 0, 0, 0, 0, 0},
    {"100.115.92.1", 0, 0, 0, 0, 0},
    {"100.115.93.255", 0, 0, 0, 0, 0},
    {"100.115.94.1", 0, 0, 0, 0, 1},
    {"8.8.8.8", 0, 0, 0, 0, 0},
    {"::ffff:127.0.0.1", 0, 0, 0, 0, 0},
    {"::ffff:100.64.0.1", 0, 0, 0, 0, 0},
};

static void address_test(void)
{
    /* Generated with Go net/netip in tools/dev. */
    const char *table[][2] = {{"::", "::"},
                              {"0:0:0:0:0:0:0:1", "::1"},
                              {"2001:0DB8:0:0:1:0:0:1", "2001:db8::1:0:0:1"},
                              {"1:0:0:2:0:0:3:4", "1::2:0:0:3:4"},
                              {"1:2:3:4:5:6:0:8", "1:2:3:4:5:6:0:8"},
                              {"::192.0.2.1", "::c000:201"},
                              {"::ffff:192.0.2.1", "::ffff:192.0.2.1"},
                              {"2001:db8:0:1:0:0:0:0", "2001:db8:0:1::"},
                              {"192.0.2.1", "192.0.2.1"}};
    for (unsigned i = 0; i < sizeof table / sizeof table[0]; i++) {
        struct netaddr a;
        char out[NETADDR_TEXT_MAX];
        CHECK(netaddr_parse(&a, table[i][0]) == 0);
        CHECK(netaddr_format(&a, out, sizeof out) == 0 && !strcmp(out, table[i][1]));
        CHECK(netaddr_format(&a, out, strlen(table[i][1])) < 0);
    }
    struct netaddr a;
    CHECK(netaddr_parse(&a, "300.2.3.4") < 0);
    CHECK(netaddr_parse(&a, "1:2:3:4:5:6:7:8:9") < 0);
}

static void address_port_test(void)
{
    struct netaddr a;
    CHECK(!netaddr_parse_port(&a, "[2001:0db8:0000:0000:0000:0000:192.168.100.100]:4000"));
    struct netaddr expected = ip("2001:db8::c0a8:6464");
    expected.port = 4000;
    CHECK(netaddr_equal(&a, &expected));
    CHECK(netaddr_parse_port(&a, "[2001:0db8:0000:0000:0000:0000:192.168.100.1000]:4000") < 0);
    CHECK(netaddr_parse_port(&a, "2001:0db8:0000:0000:0000:0000:192.168.100.1000:4000") < 0);
}

int main(void)
{
    for (size_t i = 0; i < sizeof classes / sizeof classes[0]; i++) {
        struct netaddr a = ip(classes[i].ip);
        CHECK(netaddr_is_loopback(&a) == classes[i].loopback);
        CHECK(netaddr_is_link_local_unicast(&a) == classes[i].link_local);
        CHECK(netaddr_is_private(&a) == classes[i].private);
        CHECK(netaddr_is_multicast(&a) == classes[i].multicast);
        CHECK(netaddr_is_tailscale(&a) == classes[i].tailscale);
    }
    struct netaddr none = {0};
    CHECK(!netaddr_is_loopback(&none) && !netaddr_is_private(&none) &&
          !netaddr_is_tailscale(&none));
    CHECK(netaddr_ip_len(AF_INET) == 4 && netaddr_ip_len(AF_INET6) == 16);
    CHECK(netaddr_bit_len(AF_INET) == 32 && netaddr_bit_len(AF_INET6) == 128);
    struct netaddr any4 = ip("0.0.0.0"), any6 = ip("::"), one = ip("0.0.0.1");
    CHECK(netaddr_is_unspecified(&any4) && netaddr_is_unspecified(&any6));
    CHECK(!netaddr_is_unspecified(&one) && !netaddr_is_unspecified(&none));
    CHECK(netaddr_slot(AF_INET) == NETADDR_V4 && netaddr_slot(AF_INET6) == NETADDR_V6);
    CHECK(netaddr_slot_family(NETADDR_V4) == AF_INET &&
          netaddr_slot_family(NETADDR_V6) == AF_INET6);

    static const struct netprefix via = NETADDR_VIA_RANGE;
    struct netaddr inside = ip("fd7a:115c:a1e0:b1a::1"), outside = ip("fd7a:115c:a1e0:b1b::1");
    CHECK(prefix_contains(&via, &inside) && !prefix_contains(&via, &outside));
    struct netaddr v4 = ip("100.64.0.1");
    CHECK(!prefix_contains(&via, &v4));
    /* As netip.Prefix{}.Contains(netip.Addr{}): the zero prefix holds nothing. */
    static const struct netprefix zero_prefix = {0};
    CHECK(!prefix_contains(&zero_prefix, &none));
    char text[NETADDR_PREFIX_TEXT_MAX];
    CHECK(!prefix_format(&via, text, sizeof text) && !strcmp(text, "fd7a:115c:a1e0:b1a::/64"));
    address_test();
    address_port_test();
    return 0;
}
