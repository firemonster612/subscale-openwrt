/* The one pending tls-alpn-01 challenge certificate, published while its order runs. */
#ifndef SUBSCALE_ACME_ALPN_H
#define SUBSCALE_ACME_ALPN_H
#include <stdint.h>
/* Replace the pending certificate with one for domain carrying the key authorization digest. */
const char *acme_alpn_publish(const char *domain, const uint8_t digest[32]);
void acme_alpn_clear(void);
#endif
