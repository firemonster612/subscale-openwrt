/* SHA-256 over libsodium's state, which the caller's context holds entirely. */
#include "crypto/crypto.h"
#include "crypto/crypto_backend.h"
#include <sodium/crypto_hash_sha256.h>
#include <stddef.h>
#include <stdint.h>

_Static_assert(sizeof(crypto_hash_sha256_state) == sizeof(crypto_sha256_ctx),
               "crypto_sha256_ctx holds libsodium's SHA-256 state");
_Static_assert(_Alignof(crypto_hash_sha256_state) <= _Alignof(crypto_sha256_ctx),
               "crypto_sha256_ctx is aligned for libsodium's SHA-256 state");

static crypto_hash_sha256_state *state(crypto_sha256_ctx *ctx)
{
    return (crypto_hash_sha256_state *)ctx->state;
}
void crypto_sha256_init(crypto_sha256_ctx *ctx)
{
    /* libsodium's SHA-256 init only sets constants and always returns 0. */
    crypto_require(crypto_hash_sha256_init(state(ctx)) == 0);
}
void crypto_sha256_update(crypto_sha256_ctx *ctx, const void *in, size_t len)
{
    /* SHA-256 accepts arbitrary message bytes; the update returns 0. */
    crypto_require(crypto_hash_sha256_update(state(ctx), in, len) == 0);
}
void crypto_sha256_final(crypto_sha256_ctx *ctx, uint8_t out[32])
{
    /* The final step writes a fixed 32 bytes and returns 0. */
    crypto_require(crypto_hash_sha256_final(state(ctx), out) == 0);
    crypto_wipe(ctx, sizeof *ctx);
}
void crypto_sha256(uint8_t out[32], const void *in, size_t len)
{
    /* The one-shot hash accepts arbitrary message bytes and returns 0. */
    crypto_require(crypto_hash_sha256(out, in, len) == 0);
}
