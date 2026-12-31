/* Report configured DNS resolvers that point at Tailscale addresses.
 * After doctor/ and feature/doctor, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/netaddr.h"
#include "doctor/doctor.h"
#include "doctor/doctor_internal.h"
#include "netmap/netmap.h"
#include <stddef.h>
#include <string.h>

/* Resolver.IPPort: whether addr is an IP or IP:port, with the IP in a. */
static int resolver_ip(const char *addr, struct netaddr *a)
{
    return !netaddr_parse(a, addr) || !netaddr_parse_port(a, addr);
}

/* The dns-resolvers check for one list: %v of each *dnstype.Resolver on a Tailscale IP. */
enum doctor_progress doctor_resolvers_step(const struct doctor_log *l, const struct netmap *m,
                                           struct nm_resolver_list list, const char *kind,
                                           unsigned *next)
{
    unsigned i = 0;
    for (const struct nm_resolver *r = netmap_first(m, list); r; r = netmap_next(m, r), i++) {
        if (i < *next)
            continue;
        if (i - *next == DOCTOR_STEP_LINES) {
            *next = i;
            return DOCTOR_MORE;
        }
        const char *addr = netmap_string(m, r->addr);
        struct netaddr a;
        if (!resolver_ip(addr, &a) || !netaddr_is_tailscale(&a))
            continue;
        char boot[512]; /* the first ten bootstrap addresses */
        size_t used = 0;
        boot[0] = 0;
        for (const struct nm_prefix *p = netmap_first(m, r->bootstrap); p && used < 460;
             p = netmap_next(m, p)) {
            struct netaddr b = prefix_addr(&p->prefix);
            if (used)
                boot[used++] = ' ';
            netaddr_format(&b, boot + used, sizeof boot - used);
            used += strlen(boot + used);
        }
        doctor_printf(l, "%s %u is a Tailscale address: &{%s [%s] %s}", kind, i, addr, boot,
                      r->use_with_exit ? "true" : "false");
    }
    *next = 0;
    return DOCTOR_DONE;
}
