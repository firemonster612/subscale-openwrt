#ifndef SUBSCALE_HEALTH_TLS_INTERNAL_H
#define SUBSCALE_HEALTH_TLS_INTERNAL_H
#include <openssl/types.h>
#include <stddef.h>

void health_tls_issuer(char *out, size_t cap, const X509_NAME *name);
#ifndef UTS_OMIT_DEBUG
void health_tls_blockblame(const X509 *leaf, const char *issuer);
#else
static inline void health_tls_blockblame(const X509 *leaf, const char *issuer)
{
    (void)leaf;
    (void)issuer;
}
#endif
#endif
