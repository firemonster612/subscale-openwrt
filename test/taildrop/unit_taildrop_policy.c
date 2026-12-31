/* Prove cross-user Taildrop grants use the caller's address and local destination. */
#include "../netmap/netmap_fixture.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "taildrop/taildrop.h"
#include <stdint.h>

int main(void)
{
    static struct netmap map;
    static uint8_t arena[16384];
    static const char policy[] =
        "{\"Node\":{\"ID\":1,\"User\":1,\"Addresses\":[\"100.64.0.1/32\",\"fd7a::1/128\"],"
        "\"CapMap\":{\"https://tailscale.com/cap/file-sharing\":[]}},"
        "\"Peers\":[{\"ID\":2,\"User\":2,\"Online\":true,"
        "\"Addresses\":[\"100.64.0.2/32\",\"fd7a::2/128\"],\"Hostinfo\":{\"OS\":\"linux\","
        "\"Services\":[{\"Proto\":\"peerapi4\",\"Port\":1234}]}}],"
        "\"PacketFilter\":[{\"SrcIPs\":[\"fd7a::2/128\"],\"CapGrant\":[{"
        "\"Dsts\":[\"fd7a::1/128\"],\"Caps\":[\"https://tailscale.com/cap/file-send\","
        "\"https://tailscale.com/cap/file-sharing-target\"]}]}]}";
    netmap_fixture(&map, arena, sizeof arena, policy, sizeof policy - 1);
    const struct nm_node *peer = netmap_first(&map, netmap_state(&map)->peers);
    struct netaddr source;
    CHECK(!netaddr_parse(&source, "100.64.0.2"));
    CHECK(!taildrop_can_receive(&map, peer, &source));
    CHECK(!netaddr_parse(&source, "fd7a::2"));
    CHECK(taildrop_can_receive(&map, peer, &source));
    CHECK(taildrop_target(&map, peer));
    CHECK(taildrop_target_status(&map, peer) == 1);
    return 0;
}
