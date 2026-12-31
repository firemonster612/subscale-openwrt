/* Exercise bounded local-address replacement and packet ownership through the stack interface. */
#include "../netmap/netmap_fixture.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "echo_fixture.h"
#include "netstack/netstack.h"
#include "proto/packet.h"
#include "tailcfg/tailcfg.h"
#include <string.h>

static uint8_t packet[TAILCFG_MTU], arena[4096];
static struct netmap map;
static unsigned replies;
static void output(size_t n)
{
    CHECK(n == 36 && packet[20] == 0);
    CHECK(!packet_checksum(packet, 20, 0));
    CHECK(!packet_checksum(packet + 20, n - 20, 0));
    CHECK(!memcmp(packet + 12, "\144\100\0\1", 4));
    replies++;
}
static void configure(const char *address)
{
    char json[128];
    fmt(json, sizeof json, "{\"Node\":{\"ID\":1,\"Addresses\":[\"%s/32\"]}}", address);
    netmap_apply(&map, json, strlen(json));
    CHECK(!netstack_reconfig(&map));
}
static void echo(void)
{
    netstack_input(echo_ipv4_request, sizeof echo_ipv4_request);
}
static void forwarded_addresses(void)
{
    struct netaddr addr = {.family = AF_INET, .ip = {100, 64, 0, 1}};
    unsigned before = replies;
    CHECK(!netstack_local_ip(&addr));
    struct netstack_address *a = netstack_address_acquire(&addr);
    CHECK(a);
    addr.port = 80;
    struct netstack_address *b = netstack_address_acquire(&addr);
    CHECK(a == b);
    echo();
    CHECK(replies == before + 1);
    netstack_address_release(a);
    echo();
    CHECK(replies == before + 2);
    netstack_address_release(b);
    echo();
    CHECK(replies == before + 2);
    struct netstack_address *held[NETSTACK_FORWARD_ADDRESSES];
    addr = (struct netaddr){.family = AF_INET6, .ip = {0xfd, 1}};
    for (unsigned i = 0; i < NETSTACK_FORWARD_ADDRESSES; i++) {
        addr.ip[15] = (uint8_t)i;
        held[i] = netstack_address_acquire(&addr);
        CHECK(held[i]);
    }
    addr.ip[15] = NETSTACK_FORWARD_ADDRESSES;
    CHECK(!netstack_address_acquire(&addr));
    for (unsigned i = 0; i < NETSTACK_FORWARD_ADDRESSES; i++)
        netstack_address_release(held[i]);
    a = netstack_address_acquire(&addr);
    CHECK(a);
    netstack_address_release(a);
}
int main(void)
{
    CHECK(!loop_init());
    netmap_init(&map, arena, sizeof arena);
    netstack_init(packet, output);
    configure("100.64.0.1");
    echo();
    CHECK(replies == 1);
    configure("100.64.0.3");
    echo();
    CHECK(replies == 1);
    configure("100.64.0.1");
    echo();
    CHECK(replies == 2);
    CHECK(!netstack_reconfig(NULL));
    echo();
    CHECK(replies == 2);
    netstack_input(packet, 0);
    netstack_input(packet, TAILCFG_MTU + 1);
    const char *start = "{\"Node\":{\"ID\":1,\"Addresses\":[";
    CHECK(!netmap_feed(&map, (const uint8_t *)start, strlen(start)));
    for (unsigned i = 0; i < 17; i++) {
        char json[40];
        fmt(json, sizeof json, "%s\"100.64.0.%u/32\"", i ? "," : "", i + 1);
        CHECK(!netmap_feed(&map, (const uint8_t *)json, strlen(json)));
    }
    netmap_apply(&map, "]}}", 3);
    CHECK(netstack_reconfig(&map) == -1);
    echo();
    CHECK(replies == 2);
    forwarded_addresses();
    netstack_close();
    return 0;
}
