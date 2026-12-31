/* Encapsulate ML-KEM-768 keys with the firmware OpenSSL 3.5 provider. */
#include "crypto/crypto.h"
#include "crypto/crypto_backend.h"
#include "crypto/crypto_ssh.h"
#include <openssl/evp.h>
#include <stddef.h>
#include <stdint.h>

int crypto_kem_encapsulate(uint8_t ciphertext[CRYPTO_MLKEM768_CIPHER], uint8_t secret[32],
                           const uint8_t public_key[CRYPTO_MLKEM768_PUBLIC])
{
    EVP_PKEY *key = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-KEM-768", NULL, public_key,
                                                   CRYPTO_MLKEM768_PUBLIC);
    EVP_PKEY_CTX *ctx = key ? EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL) : NULL;
    size_t cn = CRYPTO_MLKEM768_CIPHER, sn = 32;
    int ok = ctx && EVP_PKEY_encapsulate_init(ctx, NULL) == 1 &&
        EVP_PKEY_encapsulate(ctx, ciphertext, &cn, secret, &sn) == 1 &&
        cn == CRYPTO_MLKEM768_CIPHER && sn == 32;
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    if (!ok) {
        crypto_wipe(ciphertext, CRYPTO_MLKEM768_CIPHER);
        crypto_wipe(secret, 32);
    }
    return crypto_result(ok);
}
