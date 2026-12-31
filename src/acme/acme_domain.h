/* Resolve authorized cert names against the current netmap before touching storage. */
#ifndef SUBSCALE_ACME_DOMAIN_H
#define SUBSCALE_ACME_DOMAIN_H
#include "acme/acme_crypto.h"
#include "serveconfig/serve_config.h"

struct netmap;
/* Syntax accepted by getCertPEMCached before looking up the storage key. */
int acme_domain_syntax(const char *name);
/* Normalize name into out. Accepts CertDomains, enabled wildcards and bring-your-own Funnel
 * names (Funnel on name:443 but not a CertDomain); NULL or an error. */
const char *acme_domain(const struct netmap *map, struct serve_view serve, const char *name,
                        char out[ACME_DOMAIN_MAX], char error[512]);
enum acme_funnel {
    ACME_FUNNEL_NONE = 0,
    ACME_FUNNEL_CERT_DOMAIN = 1,
    ACME_FUNNEL_BYO = 2
};
/* Classifies Funnel on domain:443. */
enum acme_funnel acme_domain_funnel(const struct netmap *map, struct serve_view serve,
                                    const char *domain);
#endif
