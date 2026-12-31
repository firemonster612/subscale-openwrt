/* ChaCha20-Poly1305 with a caller-owned OpenSSL context, used by the WG bulk cipher. */
#ifndef SUBSCALE_CRYPTO_AEAD_H
#define SUBSCALE_CRYPTO_AEAD_H
#include "crypto/crypto.h"
#include <openssl/types.h>
EVP_CIPHER_CTX *crypto_aead_new(void);
/* The event loop's context, which crypto_aead_seal and crypto_aead_open_scratch use. */
EVP_CIPHER_CTX *crypto_aead_context(void);
void crypto_aead_seal_ctx(EVP_CIPHER_CTX *ctx, uint8_t *ct, const uint8_t key[32],
                          const uint8_t nonce[12], struct crypto_bytes pt, struct crypto_bytes ad);
int crypto_aead_open_ctx(EVP_CIPHER_CTX *ctx, uint8_t *buf, const uint8_t key[32],
                         const uint8_t nonce[12], size_t len);
#endif
