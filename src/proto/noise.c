/* Noise symmetric operations shared by control and future WireGuard handshakes.
 * Control algorithm ported from Tailscale control/controlbase/handshake.go.
 * Copyright (c) Tailscale Inc & contributors
 * SPDX-License-Identifier: BSD-3-Clause */
#include "proto/noise.h"
#include "crypto/crypto.h"
#include <stdint.h>
#include <string.h>

static void derive(const uint8_t ck[32], const void *p, size_t n, uint8_t first[32],
                   uint8_t second[32])
{
    uint8_t prk[32], block[33];
    crypto_hmac_blake2s(prk, ck, 32, p, n);
    block[0] = 1;
    crypto_hmac_blake2s(block, prk, 32, block, 1);
    memcpy(first, block, 32);
    block[32] = 2;
    crypto_hmac_blake2s(second, prk, 32, block, 33);
    crypto_wipe(prk, sizeof prk);
    crypto_wipe(block, sizeof block);
}
void noise_init(struct noise *s, const char *protocol)
{
    memset(s, 0, sizeof *s);
    crypto_blake2s(s->h, 32, 0, 0, protocol, strlen(protocol));
    memcpy(s->ck, s->h, 32);
}
void noise_mix_hash(struct noise *s, const void *p, size_t n)
{
    crypto_blake2s_ctx h;
    crypto_blake2s_init(&h, 32, 0, 0);
    crypto_blake2s_update(&h, s->h, 32);
    crypto_blake2s_update(&h, p, n);
    crypto_blake2s_final(&h, s->h);
}
void noise_mix_key(struct noise *s, const void *p, size_t n)
{
    derive(s->ck, p, n, s->ck, s->key);
    s->nonce = 0;
    s->keyed = 1;
}
int noise_mix_dh(struct noise *s, const uint8_t priv[32], const uint8_t pub[32])
{
    uint8_t dh[32], zero[32] = {0};
    crypto_x25519(dh, priv, pub);
    int ret = crypto_equal(dh, zero, 32) ? -1 : 0;
    if (!ret)
        noise_mix_key(s, dh, 32);
    crypto_wipe(dh, sizeof dh);
    return ret;
}
static void handshake_nonce(uint8_t out[12], uint64_t n)
{
    memset(out, 0, 4);
    for (unsigned i = 0; i < 8; i++)
        out[4 + i] = (uint8_t)(n >> (8 * i));
}
int noise_encrypt_and_hash(struct noise *s, uint8_t *out, const uint8_t *p, size_t n)
{
    if (s->keyed) {
        uint8_t nonce[12];
        if (s->nonce == UINT64_MAX)
            return -1;
        handshake_nonce(nonce, s->nonce++);
        crypto_aead_seal(out, s->key, nonce, (struct crypto_bytes){p, n},
                         (struct crypto_bytes){s->h, 32});
        n += 16;
    } else if (n)
        memmove(out, p, n);
    noise_mix_hash(s, out, n);
    return 0;
}
int noise_decrypt_and_hash(struct noise *s, uint8_t *out, const uint8_t *p, size_t n)
{
    /* Save the ciphertext hash before in-place decryption overwrites it. */
    uint8_t old[32];
    memcpy(old, s->h, 32);
    noise_mix_hash(s, p, n);
    if (s->keyed) {
        uint8_t nonce[12];
        if (s->nonce == UINT64_MAX || n < 16)
            goto fail;
        handshake_nonce(nonce, s->nonce++);
        if (crypto_aead_open(out, s->key, nonce, (struct crypto_bytes){p, n},
                             (struct crypto_bytes){old, 32}))
            goto fail;
    } else if (n)
        memmove(out, p, n);
    return 0;
fail:
    memcpy(s->h, old, 32);
    return -1;
}
void noise_split(struct noise *s, uint8_t first[32], uint8_t second[32])
{
    derive(s->ck, 0, 0, first, second);
    crypto_wipe(s, sizeof *s);
}
