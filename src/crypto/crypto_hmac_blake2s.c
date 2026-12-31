/* RFC 2104 HMAC-BLAKE2s for SDKs without OpenSSL BLAKE2 support. */
#include "crypto/crypto.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
typedef struct {
    crypto_blake2s_ctx hash;
    uint8_t outer[64];
} hmac_ctx;
static void hmac_init(hmac_ctx *c, const void *key, size_t len)
{
    uint8_t pad[64] = {0};
    if (len > 64) {
        crypto_blake2s_init(&c->hash, 32, NULL, 0);
        crypto_blake2s_update(&c->hash, key, len);
        crypto_blake2s_final(&c->hash, pad);
    } else if (len)
        memcpy(pad, key, len);
    for (unsigned i = 0; i < 64; i++) {
        c->outer[i] = pad[i] ^ 0x5c;
        pad[i] ^= 0x36;
    }
    crypto_blake2s_init(&c->hash, 32, NULL, 0);
    crypto_blake2s_update(&c->hash, pad, 64);
    crypto_wipe(pad, sizeof pad);
}
static void hmac_final(hmac_ctx *c, uint8_t out[32])
{
    uint8_t inner[32];
    crypto_blake2s_final(&c->hash, inner);
    crypto_blake2s_init(&c->hash, 32, NULL, 0);
    crypto_blake2s_update(&c->hash, c->outer, 64);
    crypto_blake2s_update(&c->hash, inner, 32);
    crypto_blake2s_final(&c->hash, out);
    crypto_wipe(inner, sizeof inner);
    crypto_wipe(c, sizeof *c);
}
void crypto_hmac_blake2s(uint8_t out[32], const void *key, size_t keylen, const void *in,
                         size_t inlen)
{
    hmac_ctx c;
    hmac_init(&c, key, keylen);
    crypto_blake2s_update(&c.hash, in, inlen);
    hmac_final(&c, out);
}
