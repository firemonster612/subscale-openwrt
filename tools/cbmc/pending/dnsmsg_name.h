/* What tools/cbmc/dnsmsg_name.c proves of dnsmsg_name, as a stub for proofs of its callers:
 * it reads only msg[0, size), and on success moves *offset forward, at most to size, and
 * leaves a NUL-terminated name of at most DNSMSG_NAME_MAX bytes in out. */
#ifndef SUBSCALE_CBMC_DNSMSG_NAME_H
#define SUBSCALE_CBMC_DNSMSG_NAME_H
#include "../cbmc.h"
#include "base/dnsmsg.h"

static inline int dnsmsg_name_post(size_t start, size_t size, size_t offset, const char *out)
{
    size_t len = 0;
    while (len <= DNSMSG_NAME_MAX && out[len])
        len++;
    return start < offset && offset <= size && len <= DNSMSG_NAME_MAX;
}
int cbmc_dnsmsg_name(const uint8_t *msg, size_t size, size_t *offset, char out[DNSMSG_NAME_MAX + 1])
{
    __CPROVER_assert(__CPROVER_r_ok(msg, size), "the message is readable");
    __CPROVER_assert(__CPROVER_w_ok(out, DNSMSG_NAME_MAX + 1), "the name fits its storage");
    if (nondet_bool())
        return -1;
    size_t end = nondet_size_t(), len = nondet_size_t();
    __CPROVER_assume(*offset < end && end <= size && len <= DNSMSG_NAME_MAX);
    *offset = end;
    __CPROVER_havoc_slice(out, len);
    out[len] = 0;
    return 0;
}
#endif
