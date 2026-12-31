/* NAT-PMP and PCP replies from the LAN gateway: portmap_pmp_parse and portmap_pcp_parse on
 * any datagram of at most 72 bytes. The longest reply either reads is a PCP MAP response of
 * 60 bytes; 72 adds options past it.
 * cbmc-sources: src/portmap/portmap_pxp.c src/base/netaddr.c
 * cbmc-flags: --unwind 17
 */
#include "cbmc.h"
#include "portmap/portmap_pxp.h"
#include <sys/socket.h>

enum {
    MAX = 72
};

void harness(void)
{
    size_t n;
    const uint8_t *b = cbmc_input(MAX, &n);
    struct portmap_pmp_reply pmp;
    portmap_pmp_parse(b, n, &pmp);
    struct portmap_pcp_reply pcp;
    if (portmap_pcp_parse(b, n, &pcp) == PXP_OK && pcp.has_map)
        __CPROVER_assert(pcp.external_ip.family == AF_INET || pcp.external_ip.family == AF_INET6,
                         "a mapped address has a family");
}
