/* TLS verifier results belonging to the daemon's health tracker. */
#ifndef SUBSCALE_HEALTH_TLS_H
#define SUBSCALE_HEALTH_TLS_H
#include <openssl/types.h>

#ifndef UTS_OMIT_HEALTH
void health_tls_certificate(const char *host, const X509 *leaf, int verified);
void health_tls_refresh(void);
#else
static inline void health_tls_certificate(const char *host, const X509 *leaf, int verified)
{
    (void)host;
    (void)leaf;
    (void)verified;
}
static inline void health_tls_refresh(void)
{
}
#endif
#endif
