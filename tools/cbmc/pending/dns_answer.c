/* DNS replies the resolver reads from its upstream: dnsmsg_answer for an A or AAAA question,
 * then dnsmsg_skip_questions and dnsmsg_record, on any message of at most 64 bytes of which
 * any prefix is held. Names follow the contract tools/cbmc/dnsmsg_name.c proves, so 64 bytes
 * hold a header, a question and four compressed records: CNAME chains, address records and
 * every error path.
 * cbmc-sources: src/base/dnsmsg.c src/base/resolve_result.c
 * cbmc-replace: dnsmsg_name:cbmc_dnsmsg_name
 * cbmc-flags: --unwind 17
 */
#include "base/resolve_result.h"
#include "dnsmsg_name.h"

enum {
    MAX = 64
};

void harness(void)
{
    size_t held;
    const uint8_t *msg = cbmc_input(MAX, &held);
    size_t size = nondet_bool() ? held : nondet_size_t();
    __CPROVER_assume(size >= held);
    struct dnsmsg_question q = {.id = (uint16_t)nondet_unsigned(),
                                .type = nondet_bool() ? DNSMSG_TYPE_A : DNSMSG_TYPE_AAAA,
                                .name = nondet_bool() ? "a" : "a."};
    struct resolve_result r = {0};
    dnsmsg_answer(msg, size, held, &q, &r);
    __CPROVER_assert(r.n4 <= RESOLVE_ADDRS && r.n6 <= RESOLVE_ADDRS, "addresses fit the result");

    size_t pos;
    char owner[DNSMSG_NAME_MAX + 1];
    struct dnsmsg_record rr;
    if (dnsmsg_skip_questions(msg, held, &pos) || dnsmsg_record(msg, held, &pos, owner, &rr))
        return;
    __CPROVER_assert(rr.data <= held && rr.len <= held - rr.data && pos == rr.data + rr.len,
                     "record data lies inside the message");
}
