/* The services a peer's Hostinfo advertises: its PeerAPI address per family, read where a
 * shared family has a port, and nothing for a family it does not serve. */
#include "../support/check.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include "netmap_fixture.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

static struct netmap map;
static uint8_t arena[16384];

static const char response[] =
    "{\"Node\":{\"ID\":1,\"Name\":\"self.test.\","
    "\"Addresses\":[\"100.64.0.1/32\",\"fd7a:115c:a1e0::1/128\"]},"
    "\"Peers\":[{\"ID\":2,\"Name\":\"v4.test.\","
    "\"Addresses\":[\"100.64.0.2/32\",\"fd7a:115c:a1e0::2/128\"],"
    "\"Hostinfo\":{\"Services\":[{\"Proto\":\"tcp\",\"Port\":22},"
    "{\"Proto\":\"peerapi4\",\"Port\":0},{\"Proto\":\"peerapi4\",\"Port\":1234},"
    "{\"Proto\":\"peerapi-dns-proxy\",\"Port\":1234}]}},"
    "{\"ID\":3,\"Name\":\"v6.test.\",\"Addresses\":[\"fd7a:115c:a1e0::3/128\"],"
    "\"Hostinfo\":{\"Services\":[{\"Proto\":\"peerapi6\",\"Port\":5678}]}},"
    "{\"ID\":4,\"Name\":\"none.test.\",\"Addresses\":[\"100.64.0.4/32\"],"
    "\"Hostinfo\":{\"Services\":[{\"Proto\":\"peerapi6\",\"Port\":5678},"
    "{\"Proto\":\"peerapi4\",\"Port\":70000}]}}]}";

static const struct nm_node *peer(int64_t id)
{
    const struct nm_node *n = netmap_first(&map, netmap_state(&map)->peers);
    while (n && n->id != id)
        n = netmap_next(&map, n);
    CHECK(n);
    return n;
}

static void check_peerapi(int64_t id, const char *want)
{
    struct netaddr a;
    char text[NETADDR_PORT_TEXT_MAX];
    CHECK(netmap_peerapi(&map, peer(id), &a));
    netaddr_format_port(&a, text, sizeof text);
    CHECK_STR(text, want);
}

int main(void)
{
    netmap_fixture(&map, arena, sizeof arena, response, sizeof response - 1);
    check_peerapi(2, "100.64.0.2:1234"); /* IPv4 first; a zero port is no service */
    check_peerapi(3, "[fd7a:115c:a1e0::3]:5678");
    struct netaddr a;
    CHECK(!netmap_peerapi(&map, peer(4), &a)); /* no IPv6 address, an out-of-range IPv4 port */
    CHECK(!netmap_peerapi(&map, NULL, &a));
    return 0;
}
