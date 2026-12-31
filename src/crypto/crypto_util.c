/* Constant-time memory operations supplied by libcrypto. */
#include "crypto/crypto.h"
#include <openssl/crypto.h>
#include <stddef.h>
int crypto_equal(const void *a, const void *b, size_t n)
{
    return !n || !CRYPTO_memcmp(a, b, n);
}
void crypto_wipe(void *p, size_t n)
{
    OPENSSL_cleanse(p, n);
}
