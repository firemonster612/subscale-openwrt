/* STUN binding responses from the internet: stun_parse on every datagram of at most 48 bytes,
 * with and without an expected transaction. 48 holds the response Tailscale's DERP servers
 * send (the header and an IPv6 XOR-MAPPED-ADDRESS, 44 bytes), or the header and up to seven
 * attributes in any mix, so the attribute loop meets every way a length can cross the end.
 * cbmc-sources: src/proto/stun.c src/base/netaddr.c
 * cbmc-flags: --unwind 17 --unwindset stun_response.1:8
 */
#include "proto/stun.h"
#include "cbmc.h"
#include <sys/socket.h>

enum {
    MAX = 48
};

void harness(void)
{
    size_t n;
    const uint8_t *p = cbmc_input(MAX, &n);
    uint8_t expected[STUN_TXID_SIZE], txid[STUN_TXID_SIZE]; /* arbitrary */
    struct netaddr addr = {0};
    if (!stun_parse(&addr, txid, p, n, nondet_bool() ? expected : NULL))
        __CPROVER_assert(addr.family == AF_INET || addr.family == AF_INET6,
                         "a parsed address has a family");
}
