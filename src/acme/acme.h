/* One bounded ACME issuance job, certificate cache, and cancellable loop completions. */
#ifndef SUBSCALE_ACME_H
#define SUBSCALE_ACME_H
#include "acme/acme_pair.h"
#include "control/control.h"
#include "serveconfig/serve_config.h"
#include <openssl/types.h>

struct netmap;
/* serve supplies Funnel targets: tls-alpn-01 renewals and bring-your-own names. */
struct acme_request {
    const struct netmap *map;
    struct serve_view serve;
    const char *domain;
    int64_t validity_ns;
};
struct acme_result {
    const struct acme_pair *pair;
    const char *error;
};
typedef void acme_cb(void *ctx, const struct acme_result *result);
#ifndef UTS_OMIT_ACME
/* Cache completions can run before return. Up to 24 callers queue by domain for the
 * shared issuance job. Result storage is borrowed in cb. A valid
 * cached certificate is returned at once and, when due, renewed in the background. */
void acme_get(const struct acme_request *req, acme_cb *cb, void *ctx);
void acme_cancel(void *ctx);
void acme_shutdown(void);
int acme_busy(void);
size_t acme_job_size(void);
const char *acme_set_dns(const struct netmap *map, const char *name, const char *value,
                         control_rpc_cb *cb, void *ctx);
enum {
    ACME_SET_DNS_ERROR_MAX = 1024,
    /* That error after the record's name (at most 256 bytes) and its 43-byte value. */
    ACME_SET_DNS_FAILED_MAX = ACME_SET_DNS_ERROR_MAX + 320
};
/* The error for a set-dns reply other than 200, as controlclient words it: the status, its
 * reason, and at most 200 characters of the body without surrounding white space. */
void acme_set_dns_error(char out[ACME_SET_DNS_ERROR_MAX], unsigned status, const char *body,
                        size_t len);
/* A failed DNS-01 set-dns as the reference's caller words it: SetDNS "name" => "value": error. */
void acme_set_dns_failed(char out[ACME_SET_DNS_FAILED_MAX], const char *name, const char *value,
                         const char *error);
/* The tls-alpn-01 challenge certificate while an order waits on sni's challenge; borrowed. */
int acme_alpn_cert(const char *sni, X509 **cert, EVP_PKEY **key);
#else
static inline void acme_shutdown(void)
{
}
static inline void acme_get(const struct acme_request *req, acme_cb *cb, void *ctx)
{
    (void)req;
    const struct acme_result r = {NULL, "cert support not compiled in this build"};
    cb(ctx, &r);
}
static inline void acme_cancel(void *ctx)
{
    (void)ctx;
}
static inline int acme_busy(void)
{
    return 0;
}
static inline int acme_alpn_cert(const char *sni, X509 **cert, EVP_PKEY **key)
{
    (void)sni;
    (void)cert;
    (void)key;
    return 0;
}
#endif
#endif
