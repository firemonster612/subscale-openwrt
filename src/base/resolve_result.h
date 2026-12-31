/* The addresses a name resolves to, kept per family: what the hosts file, a DNS answer and a
 * numeric name each add to, below the resolver that collects them. */
#ifndef SUBSCALE_RESOLVE_RESULT_H
#define SUBSCALE_RESOLVE_RESULT_H
#include "base/netaddr.h"
enum {
    RESOLVE_ADDRS = 4 /* addresses kept per family */
};
struct resolve_result {
    unsigned n4, n6;
    struct netaddr v4[RESOLVE_ADDRS], v6[RESOLVE_ADDRS];
    struct netaddr error_server; /* unset for errors without a resolver */
};
/* Adds a to r unless r holds it already; keeps at most RESOLVE_ADDRS per family. */
void resolve_result_add(struct resolve_result *r, const struct netaddr *a);
#endif
