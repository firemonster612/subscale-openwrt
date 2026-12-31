/* DNS names in replies from the LAN or the internet: dnsmsg_name from any offset of any
 * message of at most 40 bytes, proving the contract tools/cbmc/dnsmsg_name.h stubs for its
 * callers. 40 bytes reach every path of the name loop: labels up to the 63-byte limit's
 * check, compression pointers anywhere, chains, and cycles cut at 128 jumps.
 * cbmc-sources: src/base/dnsmsg.c
 * cbmc-flags: --unwind 130 --unwindset dnsmsg_name.0:17,dnsmsg_name_post.0:257
 */
#include "dnsmsg_name.h"

enum {
    MAX = 40
};

void harness(void)
{
    size_t n, start = nondet_size_t();
    const uint8_t *msg = cbmc_input(MAX, &n);
    char out[DNSMSG_NAME_MAX + 1];
    size_t offset = start;
    if (!dnsmsg_name(msg, n, &offset, out))
        __CPROVER_assert(dnsmsg_name_post(start, n, offset, out), "the contract holds");
}
