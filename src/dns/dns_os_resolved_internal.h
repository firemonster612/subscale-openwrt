/* The resolve1 bus address and the arguments shared by the resolved manager's calls. */
#ifndef SUBSCALE_DNS_OS_RESOLVED_INTERNAL_H
#define SUBSCALE_DNS_OS_RESOLVED_INTERNAL_H
#include "base/sd_bus.h"
#include "dns/dns.h"
#include <stdbool.h>

#define DNS_RESOLVED_SERVICE "org.freedesktop.resolve1"
#define DNS_RESOLVED_PATH "/org/freedesktop/resolve1"
#define DNS_RESOLVED_MANAGER DNS_RESOLVED_SERVICE ".Manager"
enum {
    DNS_RESOLVED_TIMEOUT_US = 1000000,
    DNS_RESOLVED_RECONNECT_MS = 30000
};
struct dns_resolved_plan {
    struct dns_resolver_ref servers;
    bool proxy, split;
};
struct dns_resolved_plan dns_resolved_plan(const struct dns_config *config);
int dns_resolved_servers(sd_bus_message *msg, const struct dns_config *c,
                         struct dns_resolved_plan plan);
int dns_resolved_domains(sd_bus_message *msg, const struct dns_config *c,
                         struct dns_resolved_plan plan, bool without_reverse);
#endif
