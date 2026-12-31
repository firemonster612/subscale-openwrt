/* App connector's bounded domain table, control routes and learned addresses. */
#ifndef SUBSCALE_IPN_APPC_INTERNAL_H
#define SUBSCALE_IPN_APPC_INTERNAL_H
#include "base/netaddr.h"
#include "tailcfg/appc_limits.h"
#include <stddef.h>
#include <stdint.h>

_Static_assert(APPC_NAME_POOL_MAX <= UINT16_MAX + 1U, "name offsets fit");

struct appc_domain {
    uint16_t offset, len;
};

struct appc_config {
    struct appc_domain domains[APPC_DOMAINS_MAX], wildcards[APPC_WILDCARDS_MAX];
    struct netprefix routes[APPC_CONTROL_MAX];
    char names[APPC_NAME_POOL_MAX];
    size_t ndomains, nwildcards, nroutes, names_used;
};

static inline const char *ipn_appc_name(const struct appc_config *cfg, struct appc_domain domain)
{
    return cfg->names + domain.offset;
}

struct appc_address {
    struct netprefix host;
    uint16_t domain;
};

struct appc_routes {
    struct appc_config config;
    struct appc_address learned[APPC_LEARNED_MAX];
    size_t nlearned;
};

struct netmap;
int ipn_appc_config_parse(struct appc_config *cfg, const struct netmap *map);
int ipn_appc_restore(struct appc_routes *routes, const char *profile);
struct ipn_prefs;
int ipn_appc_store(const struct appc_routes *routes, const char *profile,
                   const struct ipn_prefs *prefs);
int ipn_appc_domain_find(const struct appc_config *cfg, const char *name);
int ipn_appc_domain_add(struct appc_config *cfg, const char *name);
int ipn_appc_wildcard_add(struct appc_config *cfg, const char *suffix);
int ipn_appc_wildcard_matches(const struct appc_config *cfg, const char *name);
int ipn_appc_address_add(struct appc_routes *routes, uint16_t domain, const struct netprefix *host);
struct appc_routes *ipn_appc_active_routes(void);
void ipn_appc_learn_address(struct appc_routes *routes, uint16_t domain,
                            const struct netprefix *host, int covered);
void ipn_appc_learned_changed(void);

void ipn_appc_prefs_begin(void);
int ipn_appc_prefs_advertise(const struct netprefix *route);
int ipn_appc_prefs_advertise_policy(const struct netprefix *routes, size_t count);
void ipn_appc_prefs_unadvertise(const struct netprefix *route);
int ipn_appc_prefs_commit(const struct appc_routes *snapshot);
#endif
