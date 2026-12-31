/* libsodium BLAKE2b behind a caller-owned context; the firmware's OpenSSL has no BLAKE2. */
#include "crypto/crypto.h"
#include "crypto/crypto_backend.h"
#include <sodium/crypto_generichash_blake2b.h>
#include <stddef.h>
#include <stdint.h>

_Static_assert(sizeof(crypto_generichash_blake2b_state) <= sizeof(((crypto_blake2b_ctx *)0)->state),
               "libsodium's BLAKE2b state fits the context");

void crypto_blake2b_init(crypto_blake2b_ctx *ctx, size_t outlen)
{
    ctx->outlen = outlen;
    /* Callers pass a fixed length within libsodium's 16..64 bytes. */
    crypto_require(crypto_generichash_blake2b_init((crypto_generichash_blake2b_state *)ctx->state,
                                                   NULL, 0, outlen) == 0);
}

void crypto_blake2b_update(crypto_blake2b_ctx *ctx, const void *in, size_t len)
{
    crypto_generichash_blake2b_update((crypto_generichash_blake2b_state *)ctx->state, in, len);
}

void crypto_blake2b_final(crypto_blake2b_ctx *ctx, void *out)
{
    crypto_generichash_blake2b_final((crypto_generichash_blake2b_state *)ctx->state, out,
                                     ctx->outlen);
}
