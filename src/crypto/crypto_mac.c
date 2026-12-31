/* Provider HMAC-SHA256 with a context scoped to one call. */
#include "crypto/crypto.h"
#include "crypto/crypto_backend.h"
#include <openssl/evp.h>
#include <stddef.h>
#include <stdint.h>
void crypto_hmac_sha256(uint8_t out[32], const void *key, size_t keylen, const void *in,
                        size_t inlen)
{
    crypto_require(EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, keylen ? key : "", keylen, in,
                             inlen, out, 32, NULL) != NULL);
}
