/* ChaCha20-Poly1305: seal and open_scratch through OpenSSL's assembler (NEON on the
 * product's CPU, where the firmware's libsodium is scalar). Open authenticates before any
 * plaintext write, from libsodium; open_scratch makes one pass for buffers the caller
 * discards on failure. XChaCha20 is libsodium's alone. */
#include "crypto/crypto_aead.h"
#include "crypto/crypto.h"
#include "crypto/crypto_backend.h"
#include <limits.h>
#include <openssl/evp.h>
#include <sodium/crypto_aead_chacha20poly1305.h>
#include <sodium/crypto_aead_xchacha20poly1305.h>
#include <stddef.h>
#include <stdint.h>
/* Each context is keyed per call: ChaCha20 has no key schedule, and a
 * preset key saved under 10 ns of 305 per 64-byte seal on x86_64, so sessions need no
 * context of their own. */
EVP_CIPHER_CTX *crypto_aead_new(void)
{
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, "ChaCha20-Poly1305", NULL);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!cipher || !ctx || !EVP_CipherInit_ex2(ctx, cipher, NULL, NULL, 1, NULL)) {
        EVP_CIPHER_CTX_free(ctx);
        ctx = NULL;
    }
    EVP_CIPHER_free(cipher);
    return ctx;
}
EVP_CIPHER_CTX *crypto_aead_context(void)
{
    static EVP_CIPHER_CTX *ctx;
    if (!ctx) {
        ctx = crypto_aead_new();
        crypto_require(ctx != NULL);
    }
    return ctx;
}
void crypto_aead_seal_ctx(EVP_CIPHER_CTX *ctx, uint8_t *ct, const uint8_t key[32],
                          const uint8_t nonce[12], struct crypto_bytes pt, struct crypto_bytes ad)
{
    int n;
    crypto_require(pt.n <= INT_MAX && ad.n <= INT_MAX &&
                   EVP_EncryptInit_ex2(ctx, NULL, key, nonce, NULL) &&
                   (!ad.n || EVP_EncryptUpdate(ctx, NULL, &n, ad.p, (int)ad.n)) &&
                   EVP_EncryptUpdate(ctx, ct, &n, pt.p, (int)pt.n) &&
                   EVP_EncryptFinal_ex(ctx, ct + pt.n, &n) &&
                   EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, ct + pt.n));
}
void crypto_aead_seal(uint8_t *ct, const uint8_t key[32], const uint8_t nonce[12],
                      struct crypto_bytes pt, struct crypto_bytes ad)
{
    crypto_aead_seal_ctx(crypto_aead_context(), ct, key, nonce, pt, ad);
}
int crypto_aead_open_ctx(EVP_CIPHER_CTX *ctx, uint8_t *buf, const uint8_t key[32],
                         const uint8_t nonce[12], size_t len)
{
    if (len < 16 || len - 16 > INT_MAX)
        return -1;
    uint8_t *tag = buf + len - 16;
    int n;
    /* Update writes unauthenticated plaintext; Final rejects a bad tag after it. */
    return EVP_DecryptInit_ex2(ctx, NULL, key, nonce, NULL) &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) &&
            EVP_DecryptUpdate(ctx, buf, &n, buf, (int)(len - 16)) &&
            EVP_DecryptFinal_ex(ctx, tag, &n)
        ? 0
        : -1;
}
int crypto_aead_open_scratch(uint8_t *buf, const uint8_t key[32], const uint8_t nonce[12],
                             size_t len)
{
    return crypto_result(!crypto_aead_open_ctx(crypto_aead_context(), buf, key, nonce, len));
}
int crypto_aead_open(uint8_t *pt, const uint8_t key[32], const uint8_t nonce[12],
                     struct crypto_bytes ct, struct crypto_bytes ad)
{
    if (ct.n < 16 || ct.n - 16 > crypto_aead_chacha20poly1305_ietf_MESSAGEBYTES_MAX)
        return -1;
    if (crypto_aead_chacha20poly1305_ietf_decrypt(NULL, NULL, NULL, ct.p, ct.n, ad.p, ad.n, nonce,
                                                  key))
        return -1;
    return crypto_aead_chacha20poly1305_ietf_decrypt(pt, NULL, NULL, ct.p, ct.n, ad.p, ad.n, nonce,
                                                     key);
}
void crypto_xaead_seal(uint8_t *ct, const uint8_t key[32], const uint8_t nonce[24],
                       struct crypto_bytes pt, struct crypto_bytes ad)
{
    /* WireGuard seals a fixed 16-byte local cookie; all key/nonce bytes are valid. */
    crypto_require(crypto_aead_xchacha20poly1305_ietf_encrypt(ct, NULL, pt.p, pt.n, ad.p, ad.n,
                                                              NULL, nonce, key) == 0);
}
int crypto_xaead_open(uint8_t *pt, const uint8_t key[32], const uint8_t nonce[24],
                      struct crypto_bytes ct, struct crypto_bytes ad)
{
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(NULL, NULL, NULL, ct.p, ct.n, ad.p, ad.n, nonce,
                                                   key))
        return -1;
    return crypto_aead_xchacha20poly1305_ietf_decrypt(pt, NULL, NULL, ct.p, ct.n, ad.p, ad.n, nonce,
                                                      key);
}
