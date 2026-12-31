/* Physical audit receives follow the last verified owner of each UDP endpoint. */
#include "../netmap/netmap_fixture.h"
#include "../support/wrap.h"
#include "base/loop.h"
#include "magic/magic_netlog.h"
#include "magic/magicsock.h"
#include "netlog/netlog.h"

static struct netmap map;
static uint8_t arena[8192];
static uint8_t credited;

int __wrap_netlog_active(void)
{
    return 1;
}
WRAP_STUB(netlog_active);

void __wrap_netlog_physical(const struct node_public *peer, const struct netaddr *endpoint,
                            unsigned packets, size_t bytes, int receive)
{
    (void)endpoint;
    CHECK_INT(packets, 1);
    CHECK_INT(bytes, 64);
    CHECK(receive);
    credited = peer->b[0];
}
WRAP_STUB(netlog_physical);

static void expect_owner(const struct magic_src *src, uint8_t want)
{
    credited = 0;
    magic_netlog_receive(src, 1, 64);
    CHECK_INT(credited, want);
}

int main(void)
{
    static const char json[] = "{\"Node\":{\"ID\":1},\"Peers\":["
                               "{\"ID\":2,\"Key\":\"nodekey:"
                               "0200000000000000000000000000000000000000000000000000000000000000\","
                               "\"IsWireGuardOnly\":true},"
                               "{\"ID\":3,\"Key\":\"nodekey:"
                               "0300000000000000000000000000000000000000000000000000000000000000\","
                               "\"IsWireGuardOnly\":true}]}";
    CHECK(!loop_init());
    netmap_fixture(&map, arena, sizeof arena, json, sizeof json - 1);
    magic_set_config(&(struct node_private){.b = {1}}, &map);
    struct magic_src src = {0};
    CHECK(!netaddr_parse_port(&src.addr, "198.51.100.2:41641"));
    const struct node_public old = {.b = {2}}, new = {.b = {3}};
    magic_recv_activity(&old, &src);
    expect_owner(&src, 2);
    magic_recv_activity(&new, &src);
    expect_owner(&src, 3);
    src.vni = 12;
    magic_recv_activity(&old, &src);
    expect_owner(&src, 2);
    src.vni = 0;
    expect_owner(&src, 3);
    magic_set_config(NULL, NULL);
    expect_owner(&src, 0);
    return 0;
}
