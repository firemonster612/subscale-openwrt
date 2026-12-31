/* Zone membership and longest-suffix resolver selection for canonical names. */
#include "base/feature.h"
#include "base/lit.h"
#include "conn25/conn25.h"
#include "dns/dns.h"
#include "dns/dns_internal.h"
#include <stddef.h>
#include <string.h>

int dns_name_within(const char *suffix, const char *name)
{
    size_t a = strlen(suffix), b = strlen(name);
    return !strcmp(suffix, ".") ||
        (b >= a && !strcmp(name + b - a, suffix) && (a == b || name[b - a - 1] == '.'));
}
/* A dynamic app route is unavailable while no eligible peer exposes a PeerAPI. */
static int resolvers_available(const struct dns_config *c, struct dns_resolver_ref ref)
{
    const struct dns_resolver *r = dns_at(c, ref);
    if (!r)
        return 0;
    const char *address = dns_str(c, r->addr);
    if (strncmp(address, LIT(CONN25_DNS_SCHEME)) != 0)
        return 1;
    char url[CONN25_DNS_URL_MAX];
    return !conn25_dns_url(address + sizeof CONN25_DNS_SCHEME - 1, url);
}
struct dns_forward dns_route_resolvers(const struct dns_config *c, const char *canon)
{
    struct dns_forward best = {".", c->defaults};
    size_t specificity = 0;
    for (const struct dns_route *rt = dns_at(c, c->routes); rt; rt = dns_at(c, rt->next)) {
        const char *s = dns_str(c, rt->name);
        if (!rt->name.off || !rt->resolvers.off)
            continue;
        size_t len = strlen(s);
        /* Manager's default resolvers replace a control-sent root route. */
        if (c->defaults.off && !strcmp(s, "."))
            continue;
        if (len >= specificity && dns_name_within(s, canon) &&
            (!UTS_HAS_CONN25 || resolvers_available(c, rt->resolvers))) {
            best = (struct dns_forward){s, rt->resolvers};
            specificity = len;
        }
    }
    return best;
}
