/* Verify firmware ML-KEM-768 encapsulation and rejection of invalid public keys. */
#include "crypto/crypto_ssh.h"
#include "kat.h"
#include <openssl/evp.h>

int main(void)
{
    uint8_t pub[CRYPTO_MLKEM768_PUBLIC], ct[CRYPTO_MLKEM768_CIPHER], secret[32];
    memset(pub, 255, sizeof pub);
    memset(ct, 1, sizeof ct);
    memset(secret, 1, sizeof secret);
    CHECK_ROW("invalid encapsulation key", crypto_kem_encapsulate(ct, secret, pub) == -1);
    uint8_t zero[CRYPTO_MLKEM768_CIPHER] = {0};
    CHECK_ROW("wipe failed outputs", !memcmp(ct, zero, sizeof ct) && !memcmp(secret, zero, 32));
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
    size_t pn = sizeof pub, sn = 32;
    CHECK_ROW("generate ML-KEM public key",
              key && EVP_PKEY_get_raw_public_key(key, pub, &pn) == 1 && pn == sizeof pub);
    CHECK_ROW("encapsulate ML-KEM", crypto_kem_encapsulate(ct, secret, pub) == 0);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    uint8_t recovered[32];
    CHECK_ROW("decapsulate same secret",
              ctx && EVP_PKEY_decapsulate_init(ctx, NULL) == 1 &&
                  EVP_PKEY_decapsulate(ctx, recovered, &sn, ct, sizeof ct) == 1 && sn == 32 &&
                  !memcmp(recovered, secret, 32));
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
#endif
    return 0;
}
