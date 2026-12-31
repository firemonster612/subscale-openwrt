/* Crypto oracle adapters. All input lengths are checked before calling C. */
#include "crypto/crypto.h"
#include "probe.h"
#include <stdlib.h>
#include <string.h>

#define FIELD(name) \
    size_t name##_len; \
    const uint8_t *name = probe_field(r, #name, &name##_len)
#define REQUIRE(test) \
    do { \
        if (!(test)) { \
            probe_err("invalid"); \
            return; \
        } \
    } while (0)
#define FIXED(name, n) \
    const uint8_t *name = probe_fixed(r, #name, n); \
    REQUIRE(name)

void probe_x25519(const struct probe_req *r)
{
    FIXED(scalar, 32);
    FIXED(point, 32);
    uint8_t out[32], zero[32] = {0};
    crypto_x25519(out, scalar, point);
    if (crypto_equal(out, zero, 32))
        probe_err("invalid public key");
    else
        probe_hex(out, 32);
}
void probe_blake2s256(const struct probe_req *r)
{
    FIELD(hex);
    uint8_t out[32];
    crypto_blake2s(out, 32, 0, 0, hex, hex_len);
    probe_hex(out, 32);
}
void probe_blake2s_keyed(const struct probe_req *r)
{
    FIELD(key);
    FIELD(hex);
    FIXED(outlen, 1);
    uint8_t out[32];
    REQUIRE(key_len <= 32 && outlen[0] > 0 && outlen[0] <= 32);
    crypto_blake2s_ctx ctx;
    crypto_blake2s_init(&ctx, outlen[0], key, key_len);
    size_t split = hex_len / 2;
    crypto_blake2s_update(&ctx, hex, split);
    crypto_blake2s_update(&ctx, hex + split, hex_len - split);
    crypto_blake2s_final(&ctx, out);
    probe_hex(out, outlen[0]);
}
#define HMAC_OP(name, fn) \
    void probe_##name(const struct probe_req *r) \
    { \
        FIELD(key); \
        FIELD(hex); \
        uint8_t out[32]; \
        fn(out, key, key_len, hex, hex_len); \
        probe_hex(out, 32); \
    }
HMAC_OP(hmac_blake2s, crypto_hmac_blake2s)
HMAC_OP(hmac_sha256, crypto_hmac_sha256)
/* Alternate streaming and one-shot hashing against the same Go digest. */
#define HASH_OP(name, n) \
    void probe_##name(const struct probe_req *r) \
    { \
        FIELD(hex); \
        uint8_t out[n]; \
        if (hex_len & 1) { \
            crypto_##name##_ctx ctx; \
            crypto_##name##_init(&ctx); \
            size_t split = hex_len / 2; \
            crypto_##name##_update(&ctx, hex, split); \
            crypto_##name##_update(&ctx, hex + split, hex_len - split); \
            crypto_##name##_final(&ctx, out); \
        } else \
            crypto_##name(out, hex, hex_len); \
        probe_hex(out, n); \
    }
HASH_OP(sha256, 32)
#define AEAD_OP(name, prefix, nlen, open) \
    void probe_##name(const struct probe_req *r) \
    { \
        FIXED(key, 32); \
        FIXED(nonce, nlen); \
        FIELD(hex); \
        FIELD(aad); \
        uint8_t out[4112]; \
        REQUIRE(hex_len <= 4096); \
        if (open) { \
            if (prefix##_open(out, key, nonce, (struct crypto_bytes){hex, hex_len}, \
                              (struct crypto_bytes){aad, aad_len})) \
                probe_err("authentication failed"); \
            else \
                probe_hex(out, hex_len - 16); \
        } else { \
            prefix##_seal(out, key, nonce, (struct crypto_bytes){hex, hex_len}, \
                          (struct crypto_bytes){aad, aad_len}); \
            probe_hex(out, hex_len + 16); \
        } \
    }
AEAD_OP(chacha20poly1305_seal, crypto_aead, 12, 0)
/* WireGuard opens with open_scratch: without AD it must agree with open. */
void probe_chacha20poly1305_open(const struct probe_req *r)
{
    FIXED(key, 32);
    FIXED(nonce, 12);
    FIELD(hex);
    FIELD(aad);
    uint8_t out[4112], scratch[4112];
    REQUIRE(hex_len <= 4096);
    int failed = crypto_aead_open(out, key, nonce, (struct crypto_bytes){hex, hex_len},
                                  (struct crypto_bytes){aad, aad_len});
    if (!aad_len) {
        memcpy(scratch, hex, hex_len);
        if (!failed != !crypto_aead_open_scratch(scratch, key, nonce, hex_len) ||
            (!failed && memcmp(out, scratch, hex_len - 16)))
            abort();
    }
    if (failed)
        probe_err("authentication failed");
    else
        probe_hex(out, hex_len - 16);
}
AEAD_OP(xchacha20poly1305_seal, crypto_xaead, 24, 0)
AEAD_OP(xchacha20poly1305_open, crypto_xaead, 24, 1)
static void box_op(const struct probe_req *r, int open)
{
    FIXED(pub, 32);
    FIXED(priv, 32);
    FIXED(nonce, 24);
    FIELD(hex);
    uint8_t key[32], out[4112];
    REQUIRE(hex_len <= 4096);
    if (crypto_box_beforenm(key, pub, priv)) {
        probe_err("invalid public key");
        return;
    }
    if (open) {
        if (crypto_box_open_afternm(out, hex, hex_len, nonce, key))
            probe_err("authentication failed");
        else
            probe_hex(out, hex_len - 16);
    } else {
        crypto_box_seal_afternm(out, hex, hex_len, nonce, key);
        probe_hex(out, hex_len + 16);
    }
}
void probe_box_seal(const struct probe_req *r)
{
    box_op(r, 0);
}
void probe_box_open(const struct probe_req *r)
{
    box_op(r, 1);
}
void probe_ed25519_pubkey(const struct probe_req *r)
{
    FIXED(seed, 32);
    uint8_t pub[32];
    crypto_ed25519_pubkey(pub, seed);
    probe_hex(pub, 32);
}
void probe_ed25519_sign(const struct probe_req *r)
{
    FIXED(seed, 32);
    FIELD(hex);
    uint8_t sig[64];
    crypto_ed25519_sign(sig, hex, hex_len, seed);
    probe_hex(sig, 64);
}
void probe_ed25519_verify(const struct probe_req *r)
{
    FIXED(pub, 32);
    FIXED(sig, 64);
    FIELD(hex);
    uint8_t ok = crypto_ed25519_verify(sig, hex, hex_len, pub) == 0;
    probe_hex(&ok, 1);
}
