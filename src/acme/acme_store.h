/* Linux tailscaled certificate paths and atomic storage. */
#ifndef SUBSCALE_ACME_STORE_H
#define SUBSCALE_ACME_STORE_H
#include "acme/acme_pair.h"
#include <openssl/evp.h>
#ifndef UTS_OMIT_ACME
void acme_store_init(const char *statedir, const char *state);
#else
static inline void acme_store_init(const char *statedir, const char *state)
{
    (void)statedir;
    (void)state;
}
#endif
/* NULL on success; error text lives until the next store operation. */
const char *acme_store_open(void);
const char *acme_store_account(EVP_PKEY **key);
enum acme_cache {
    ACME_CACHE_HIT,      /* pair holds a usable certificate */
    ACME_CACHE_MISS,     /* the certificate or private key is absent */
    ACME_CACHE_EXPIRED,  /* the stored pair failed validation */
    ACME_CACHE_ERROR,    /* reading the pair failed; *error says how */
    ACME_CACHE_DIR_ERROR /* opening the store failed; *error says how */
};
enum acme_cache acme_store_read(const char *domain, struct acme_pair *pair, const char **error);
/* Read after acme_store_open succeeded. */
enum acme_cache acme_store_read_open(const char *domain, struct acme_pair *pair,
                                     const char **error);
const char *acme_store_write(const char *domain, const struct acme_pair *pair);
#endif
