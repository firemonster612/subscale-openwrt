/* Resolve the cached MagicDNS node names used by user dials. */
#include "base/dnsmsg.h"
#include "base/netaddr.h"
#include "base/resolve.h"
#include "dns/dns.h"
#include <string.h>
#include <strings.h>

int dns_lookup(const struct dns_config *c, const char *name, struct resolve_result *result)
{
    if (!c || !c->mem)
        return 0;
    size_t len = strlen(name);
    len -= len && name[len - 1] == '.';
    for (const struct dns_host *h = dns_at(c, c->hosts); h; h = dns_at(c, h->next)) {
        const char *host = dns_str(c, h->name);
        if (h->extra || !h->name.off)
            continue;
        int shortname = len == strcspn(host, ".") && !strncasecmp(name, host, len);
        if (!shortname && !dnsmsg_name_equal(name, host))
            continue;
        for (const struct dns_address *a = dns_at(c, h->addresses); a; a = dns_at(c, a->next)) {
            struct netaddr ip = dns_address_ip(a);
            resolve_result_add(result, &ip);
        }
        return result->n4 || result->n6;
    }
    return 0;
}
