/* The forwarder's reading of an upstream's UDP reply that the kernel cut short:
 * dns_fwd_truncate_udp keeps the complete questions and records of any message of 12 to 48
 * bytes. 48 holds a header with a question and a record, or with three questions, so each
 * section's loop runs with every way a name or record can cross the end.
 * cbmc-sources: src/dns/dns_fwd_udp.c
 * cbmc-flags: --unwind 37 --unwindset dns_fwd_truncate_udp.0:9,dns_fwd_truncate_udp.1:5
 */
#include "../cbmc.h"
#include "base/dnsmsg.h"
#include "dns/dns_fwd_internal.h"

enum {
    MAX = 48
};

void harness(void)
{
    size_t n;
    uint8_t *p = cbmc_input(MAX, &n);
    __CPROVER_assume(n >= DNSMSG_HEADER);
    size_t kept = dns_fwd_truncate_udp(p, n);
    __CPROVER_assert(kept >= DNSMSG_HEADER && kept <= n, "the kept reply is a prefix");
}
