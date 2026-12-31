/* BLAKE2s from RFC 7693; fixed storage and word-oriented compression. */

#include "base/bytes.h"
#include "crypto/crypto.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
/* RFC 7693 IV; independent of the provider's opaque SHA-256 state. */
static const uint32_t blake2s_iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                       0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
static uint32_t rotl32(uint32_t x, unsigned n)
{
    return x << n | x >> (32 - n);
}
static const uint8_t sigma[10][16] = {{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
                                      {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
                                      {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
                                      {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
                                      {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
                                      {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
                                      {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
                                      {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
                                      {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
                                      {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0}};
/* The four state words each G step mixes: the four columns, then the four diagonals. */
static const uint8_t lanes[8][4] = {{0, 4, 8, 12},  {1, 5, 9, 13},  {2, 6, 10, 14}, {3, 7, 11, 15},
                                    {0, 5, 10, 15}, {1, 6, 11, 12}, {2, 7, 8, 13},  {3, 4, 9, 14}};
/* RFC 7693's G over the words lane names, with message words x and y. */
static void mix(uint32_t v[16], const uint8_t lane[4], uint32_t x, uint32_t y)
{
    unsigned a = lane[0], b = lane[1], c = lane[2], d = lane[3];
    v[a] += v[b] + x;
    v[d] = rotl32(v[d] ^ v[a], 16);
    v[c] += v[d];
    v[b] = rotl32(v[b] ^ v[c], 20);
    v[a] += v[b] + y;
    v[d] = rotl32(v[d] ^ v[a], 24);
    v[c] += v[d];
    v[b] = rotl32(v[b] ^ v[c], 25);
}
static void compress(crypto_blake2s_ctx *ctx, uint32_t final)
{
    uint32_t m[16], v[16];
    for (unsigned i = 0; i < 16; i++)
        m[i] = le32(ctx->buf + (size_t)4 * i);
    memcpy(v, ctx->h, 32);
    memcpy(v + 8, blake2s_iv, 32);
    v[12] ^= (uint32_t)ctx->count;
    v[13] ^= (uint32_t)(ctx->count >> 32);
    v[14] ^= final;
    for (unsigned r = 0; r < 10; r++) {
        const uint8_t *s = sigma[r];
        for (size_t i = 0; i < 8; i++)
            mix(v, lanes[i], m[s[2 * i]], m[s[2 * i + 1]]);
    }
    for (unsigned i = 0; i < 8; i++)
        ctx->h[i] ^= v[i] ^ v[i + 8];
    crypto_wipe(m, sizeof m);
    crypto_wipe(v, sizeof v);
}
int crypto_blake2s_init(crypto_blake2s_ctx *ctx, size_t outlen, const void *key, size_t keylen)
{
    if (!outlen || outlen > 32 || keylen > 32)
        return -1;
    memset(ctx, 0, sizeof *ctx);
    memcpy(ctx->h, blake2s_iv, 32);
    ctx->outlen = outlen;
    ctx->h[0] ^= 0x01010000 | (uint32_t)(keylen << 8) | (uint32_t)outlen;
    if (keylen) {
        memcpy(ctx->buf, key, keylen);
        ctx->used = 64;
    }
    return 0;
}
void crypto_blake2s_update(crypto_blake2s_ctx *ctx, const void *in, size_t len)
{
    const uint8_t *p = in;
    while (len) {
        /* The last full block must remain buffered until final. */
        if (ctx->used == 64) {
            ctx->count += 64;
            compress(ctx, 0);
            ctx->used = 0;
        }
        size_t n = 64 - ctx->used;
        if (n > len)
            n = len;
        memcpy(ctx->buf + ctx->used, p, n);
        ctx->used += n;
        p += n;
        len -= n;
    }
}
void crypto_blake2s_final(crypto_blake2s_ctx *ctx, void *out)
{
    uint8_t *p = out;
    ctx->count += ctx->used;
    memset(ctx->buf + ctx->used, 0, 64 - ctx->used);
    compress(ctx, UINT32_MAX);
    for (size_t i = 0; i < ctx->outlen; i++)
        p[i] = (uint8_t)(ctx->h[i / 4] >> (8 * (i % 4)));
    crypto_wipe(ctx, sizeof *ctx);
}
int crypto_blake2s(void *out, size_t outlen, const void *key, size_t keylen, const void *in,
                   size_t inlen)
{
    crypto_blake2s_ctx ctx;
    if (crypto_blake2s_init(&ctx, outlen, key, keylen))
        return -1;
    crypto_blake2s_update(&ctx, in, inlen);
    crypto_blake2s_final(&ctx, out);
    return 0;
}
