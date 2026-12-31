/* Borrow the engine DNS policy and append the OS default resolvers in its arena. */
#include "base/log.h"
#include "dns/dns.h"
#include "dns/dns_fwd.h"
#include "dns/dns_internal.h"
#include "dns/dns_os.h"
#include "dns/dns_os_internal.h"
#include "dns/dns_resolvconf.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static const struct dns_config *engine_config;
static struct dns_config resolver_config;

void dns_os_use_config(const struct dns_config *config)
{
    dns_fwd_config_changing();
    engine_config = config;
    if (!config)
        return;
    resolver_config = *config;
    if (!dns_resolvconf_needs_base(config))
        return;
    struct dns_resolver_ref head = {0}, *tail = &head;
    for (const char *ip = dns_os_cached_base(); *ip; ip += strlen(ip) + 1) {
        if (dns_config_set_resolver(&resolver_config, ip)) {
            log_printf("dns: base resolvers exceed the DNS configuration arena");
            resolver_config = *config;
            return;
        }
        *tail = resolver_config.defaults;
        tail = &dns_edit(&resolver_config, *tail)->next;
    }
    resolver_config.defaults = head;
}

const struct dns_config *dns_os_config(void)
{
    return engine_config ? &resolver_config : NULL;
}

const struct dns_config *dns_os_policy(void)
{
    return engine_config;
}
