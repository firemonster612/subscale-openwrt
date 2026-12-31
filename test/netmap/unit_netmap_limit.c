/* The netmap's capacity: a response over NETMAP_MAX_PEERS or over the arena fails, names
 * its limit, keeps the published map and leaves the policy latches alone. */
#include "../support/check.h"
#include "base/fmt.h"
#include "netmap/netmap.h"
#include "netmap/netmap_limit.h"
#include "netmap/netmap_policy.h"
#include "netmap/netmap_ssh.h"
#include <stdio.h>
#include <string.h>

static struct netmap m;
static _Alignas(8) uint8_t memory[4 << 20];
static char input[64 * (NETMAP_MAX_PEERS + 2)];

static int apply(const char *s)
{
    CHECK(netmap_feed(&m, (const uint8_t *)s, strlen(s)) >= NETMAP_OVERFLOW);
    return netmap_end(&m);
}
static size_t peers(void)
{
    size_t n = 0;
    for (const struct nm_node *p = netmap_first(&m, netmap_state(&m)->peers); p;
         p = netmap_next(&m, p))
        n++;
    return n;
}
/* A response with count peers under list, and a policy for the latches to see. */
static const char *map(const char *list, unsigned first, unsigned count)
{
    size_t n = fmt(input, sizeof input,
                   "{\"Node\":{\"ID\":99999},\"PacketFilter\":[{\"SrcIPs\":[\"*\"],"
                   "\"DstPorts\":[{\"IP\":\"*\",\"Ports\":{\"First\":0,\"Last\":65535}}]}],"
                   "\"SSHPolicy\":{\"rules\":[]},\"%s\":[",
                   list);
    for (unsigned i = 0; i < count; i++)
        n += fmt(input + n, sizeof input - n, "%s{\"ID\":%u}", i ? "," : "", first + i);
    strcpy(input + n, "]}");
    return input;
}
static enum netmap_limit limit(const char **bound)
{
    return netmap_limit_exceeded(&m, bound);
}

int main(void)
{
    const char *bound;
    netmap_init(&m, memory, sizeof memory);
    CHECK(apply(map("Peers", 1, 2)) == 1 && limit(&bound) == NETMAP_FITS);

    /* One peer too many: the published map stays, and neither policy latches deny-all. */
    CHECK(apply(map("Peers", 1, NETMAP_MAX_PEERS + 1)) == NETMAP_TOO_MANY_PEERS);
    char want[32];
    fmt(want, sizeof want, "peers (%u)", (unsigned)NETMAP_MAX_PEERS);
    CHECK(limit(&bound) == NETMAP_LIMIT_PEERS && !strcmp(bound, want));
    CHECK(peers() == 2 && netmap_policy_usable(&m) && !netmap_ssh_overflow(&m));

    /* Exactly at the limit commits, and a delta past it fails the same way. */
    CHECK(apply(map("Peers", 1, NETMAP_MAX_PEERS)) == 1 && limit(&bound) == NETMAP_FITS);
    CHECK(peers() == NETMAP_MAX_PEERS);
    CHECK(apply(map("PeersChanged", NETMAP_MAX_PEERS + 1, 1)) == NETMAP_TOO_MANY_PEERS);
    CHECK(peers() == NETMAP_MAX_PEERS && limit(&bound) == NETMAP_LIMIT_PEERS);

    /* A full Peers list on a live session stages only the new peers, so a map that fills
     * most of a bank still replaces itself. A delta changing every peer stages old and new,
     * which a fresh session's full map does not. */
    netmap_init(&m, memory, 64 * 1024);
    CHECK(apply(map("Peers", 1, 100)) == 1);
    CHECK(apply(map("Peers", 1, 101)) == 1 && peers() == 101);
    CHECK(apply(map("PeersChanged", 1, 101)) == NETMAP_OVERFLOW && peers() == 101);
    CHECK(limit(&bound) == NETMAP_LIMIT_UPDATE);
    CHECK(netmap_policy_usable(&m) && !netmap_ssh_overflow(&m));
    const char *delta = map("PeersChanged", 1, 200);
    CHECK(netmap_feed(&m, (const uint8_t *)delta, strlen(delta)) == NETMAP_OVERFLOW);
    CHECK(limit(&bound) == NETMAP_LIMIT_MEMORY);
    CHECK(netmap_end(&m) == NETMAP_OVERFLOW && peers() == 101);
    netmap_reset(&m);
    CHECK(apply(map("Peers", 1, 101)) == 1 && peers() == 101 && limit(&bound) == NETMAP_FITS);

    /* A fresh map larger than a bank names the memory bound; the next response starts clean. */
    netmap_reset(&m);
    const char *oversized = map("Peers", 1, NETMAP_MAX_PEERS);
    CHECK(netmap_feed(&m, (const uint8_t *)oversized, strlen(oversized)) == NETMAP_OVERFLOW);
    CHECK(netmap_policy_usable(&m) && !netmap_ssh_overflow(&m));
    CHECK(netmap_end(&m) == NETMAP_OVERFLOW && peers() == 101);
    CHECK(netmap_policy_usable(&m) && !netmap_ssh_overflow(&m));
    CHECK_INT(limit(&bound), NETMAP_LIMIT_MEMORY);
    CHECK_STR(bound, "network map memory (32 KiB)");
    CHECK(apply(map("Peers", 1, 2)) == 1 && limit(&bound) == NETMAP_FITS);
    return 0;
}
