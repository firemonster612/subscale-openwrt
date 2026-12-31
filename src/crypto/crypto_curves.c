/* libsodium curve keys and Go-compatible Ed25519 signatures through EVP. */
#include "base/random.h"
#include "crypto/crypto.h"
#include "crypto/crypto_backend.h"
#include <openssl/evp.h>
#include <sodium/crypto_scalarmult_curve25519.h>
#include <sodium/crypto_sign_ed25519.h>
#include <sodium/utils.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
void crypto_x25519_base(uint8_t pub[32], const uint8_t priv[32])
{
    crypto_require(crypto_scalarmult_curve25519_base(pub, priv) == 0);
}
void crypto_x25519_generate(uint8_t priv[32])
{
    random_bytes(priv, 32);
    priv[0] &= 248;
    priv[31] = (uint8_t)((priv[31] & 127) | 64);
}
void crypto_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32])
{
    uint8_t result[32];
    /* The public API represents low-order inputs as zero, including aliased buffers. */
    if (crypto_scalarmult_curve25519(result, scalar, point))
        memset(result, 0, sizeof result);
    memcpy(out, result, sizeof result);
    crypto_wipe(result, sizeof result);
}
/* Stack bytes to clear after libsodium derives a key: 1.0.20 dirties about 1.4 KiB of
 * stack there on aarch64 and x86_64, and leaves the scalar's digits in it. */
enum {
    ED25519_DERIVE_STACK = 4096
};
/* libsodium derives the public key, so making the network-lock key when control starts does
 * not fetch OpenSSL's Ed25519 key code. Signing and verifying stay on OpenSSL's EVP: verifying
 * must accept the keys Go's crypto/ed25519 accepts, and libsodium rejects small-order keys. */
void crypto_ed25519_pubkey(uint8_t pub[32], const uint8_t seed[32])
{
    uint8_t secret[crypto_sign_ed25519_SECRETKEYBYTES];
    /* Every local 32-byte seed is valid; no public key or message is parsed here. */
    crypto_require(crypto_sign_ed25519_seed_keypair(pub, secret, seed) == 0);
    crypto_wipe(secret, sizeof secret);
    sodium_stackzero(ED25519_DERIVE_STACK);
}
void crypto_ed25519_sign(uint8_t sig[64], const uint8_t *msg, size_t len, const uint8_t seed[32])
{
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    size_t n = 64;
    /* Fixed local seed and output sizes; Ed25519 signs arbitrary message bytes. */
    crypto_require(key && ctx && EVP_DigestSignInit(ctx, NULL, NULL, NULL, key) == 1 &&
                   EVP_DigestSign(ctx, sig, &n, msg, len) == 1);
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
}
int crypto_ed25519_verify(const uint8_t sig[64], const uint8_t *msg, size_t len,
                          const uint8_t pub[32])
{
    EVP_PKEY *key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, 32);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    /* OpenSSL enforces S < the group order, as Go crypto/ed25519 does. */
    int ok = key && ctx && EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, key) == 1 &&
        EVP_DigestVerify(ctx, sig, 64, msg, len) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return crypto_result(ok);
}
