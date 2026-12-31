/* tls-cert-pending through acme_get, with the cache, domain and order wrapped
 * (WRAP_unit_acme_pending): it shows from the start of issuance while no cached certificate
 * is usable, and a foreground renewal behind a usable one stays quiet (cert.go:353-375). */
#include "../support/check.h"
#include "../support/wrap.h"
#include "acme/acme.h"
#include "acme/acme_crypto.h"
#include "acme/acme_domain.h"
#include "acme/acme_order.h"
#include "acme/acme_pair.h"
#include "acme/acme_renew.h"
#include "acme/acme_store.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "health/health.h"
#include "health/health_ids.h"
#include <openssl/evp.h>
#include <stdint.h>
#include <string.h>

static enum acme_cache cache;

const char *__wrap_acme_domain(const struct netmap *map, struct serve_view serve, const char *name,
                               char out[ACME_DOMAIN_MAX], char error[512])
{
    (void)map;
    (void)serve;
    (void)error;
    fmt_copy(out, ACME_DOMAIN_MAX, name);
    return NULL;
}
WRAP_STUB(acme_domain);

enum acme_funnel __wrap_acme_domain_funnel(const struct netmap *map, struct serve_view serve,
                                           const char *domain)
{
    (void)map;
    (void)serve;
    (void)domain;
    return ACME_FUNNEL_NONE;
}
WRAP_STUB(acme_domain_funnel);

enum acme_cache __wrap_acme_store_read(const char *domain, struct acme_pair *pair,
                                       const char **error)
{
    (void)domain;
    (void)pair;
    (void)error;
    return cache;
}
WRAP_STUB(acme_store_read);

int __wrap_acme_pair_renew(const struct acme_pair *pair, int64_t now, int64_t validity_ns)
{
    (void)pair;
    (void)now;
    (void)validity_ns;
    return 1;
}
WRAP_STUB(acme_pair_renew);

int __wrap_acme_previous(const struct acme_pair *pair, struct acme_previous *out)
{
    (void)pair;
    memset(out, 0, sizeof *out);
    return 0;
}
WRAP_STUB(acme_previous);

const char *__wrap_acme_store_account(EVP_PKEY **key)
{
    *key = NULL;
    return NULL;
}
WRAP_STUB(acme_store_account);

int __wrap_acme_order_init(struct acme_order *o, const struct acme_order_start *start)
{
    fmt_copy(o->domain, sizeof o->domain, start->domain);
    return 0;
}
WRAP_STUB(acme_order_init);

/* Every order waits on a request that never answers. */
const char *__wrap_acme_order_take_action(struct acme_order *o, struct acme_action *a)
{
    (void)o;
    *a = (struct acme_action){.kind = ACME_HTTP, .delay_ms = UINT64_MAX / 2};
    return NULL;
}
WRAP_STUB(acme_order_take_action);

static void ignore(void *ctx, const struct acme_result *result)
{
    (void)ctx;
    (void)result;
}

static int pending(void)
{
    return (health_visible() & HEALTH_BIT(TLS_CERT)) != 0;
}

static void issue(enum acme_cache c)
{
    static const struct acme_request req = {.domain = "node.ts.net", .validity_ns = 1};
    cache = c;
    acme_get(&req, ignore, NULL);
    CHECK(acme_busy());
}

int main(void)
{
    CHECK(!loop_init());
    issue(ACME_CACHE_MISS);
    CHECK(pending() && !strcmp(health_arg(HEALTH_TLS_CERT), "node.ts.net"));
    acme_shutdown();
    CHECK(!pending());

    issue(ACME_CACHE_HIT);
    CHECK(!pending());
    acme_shutdown();
    return 0;
}
