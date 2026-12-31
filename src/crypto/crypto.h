/* Fixed-storage cryptography. All lengths are bytes; buffers are caller-owned. */
#ifndef SUBSCALE_CRYPTO_H
#define SUBSCALE_CRYPTO_H
#include <stddef.h>
#include <stdint.h>
/* Whether the n bytes at a and b are equal, in time that does not depend on their contents. */
int crypto_equal(const void *a, const void *b, size_t n);
void crypto_wipe(void *p, size_t n);
void crypto_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);
void crypto_x25519_base(uint8_t pub[32], const uint8_t priv[32]);
/* key.NewNode, key.NewMachine, key.NewDisco: a random X25519 private key, clamped. */
void crypto_x25519_generate(uint8_t priv[32]);
/* A borrowed byte string: n bytes at p, which may be NULL when n is 0. */
struct crypto_bytes {
    const uint8_t *p;
    size_t n;
};
/* Seal writes pt.n bytes and a 16-byte tag; ad is authenticated, not written. Open
 * authenticates before writing ct.n - 16 bytes. Exact in-place use works; other overlaps
 * are unsupported. pt.n must be <= 2^38 - 64. */
void crypto_aead_seal(uint8_t *ct, const uint8_t key[32], const uint8_t nonce[12],
                      struct crypto_bytes pt, struct crypto_bytes ad);
int crypto_aead_open(uint8_t *pt, const uint8_t key[32], const uint8_t nonce[12],
                     struct crypto_bytes ct, struct crypto_bytes ad);
/* Open in place in one pass, without associated data. Only for a buffer the
 * caller discards on failure: it may then hold garbage. */
int crypto_aead_open_scratch(uint8_t *buf, const uint8_t key[32], const uint8_t nonce[12],
                             size_t len);
/* The same with XChaCha20's 24-byte nonce. */
void crypto_xaead_seal(uint8_t *ct, const uint8_t key[32], const uint8_t nonce[24],
                       struct crypto_bytes pt, struct crypto_bytes ad);
int crypto_xaead_open(uint8_t *pt, const uint8_t key[32], const uint8_t nonce[24],
                      struct crypto_bytes ct, struct crypto_bytes ad);
/* Returns -1 for a low-order peer key and wipes k. */
int crypto_box_beforenm(uint8_t k[32], const uint8_t pub[32], const uint8_t priv[32]);
/* Box prepends a 16-byte tag; exact in-place operation works. */
void crypto_box_seal_afternm(uint8_t *out, const uint8_t *m, size_t len, const uint8_t nonce[24],
                             const uint8_t k[32]);
int crypto_box_open_afternm(uint8_t *m, const uint8_t *c, size_t clen, const uint8_t nonce[24],
                            const uint8_t k[32]);
/* Opens or seals a NaCl box too large to hold: update authenticates the ciphertext
 * (without the leading tag) as it streams past, then final checks the tag (open) or
 * tag writes it (seal). prefix decrypts the box's first n bytes from a kept copy with
 * the same nonce and key. Trust that plaintext only after final succeeds. */
struct crypto_box_stream {
    _Alignas(16) uint8_t state[256]; /* libsodium's crypto_onetimeauth_poly1305_state */
};
/* Init starts a new operation over any prior one. Destroy wipes an incomplete operation;
 * it is safe before init or after final. */
void crypto_box_stream_init(struct crypto_box_stream *s, const uint8_t nonce[24],
                            const uint8_t k[32]);
void crypto_box_stream_destroy(struct crypto_box_stream *s);
void crypto_box_stream_update(struct crypto_box_stream *s, const uint8_t *c, size_t n);
int crypto_box_stream_final(struct crypto_box_stream *s, const uint8_t tag[16]);
void crypto_box_stream_tag(struct crypto_box_stream *s, uint8_t tag[16]);
/* XOR a slice at its byte offset in a NaCl box payload, excluding the tag.
 * in and out may be identical. Shared by whole and streamed seal/open. */
void crypto_box_stream_xor(uint8_t *out, const uint8_t *in, size_t n, size_t offset,
                           const uint8_t nonce[24], const uint8_t k[32]);
/* m may overlap c when m <= c. */
void crypto_box_stream_prefix(uint8_t *m, const uint8_t *c, size_t n, const uint8_t nonce[24],
                              const uint8_t k[32]);
typedef struct {
    uint32_t h[8];
    uint64_t count;
    uint8_t buf[64];
    size_t used, outlen;
} crypto_blake2s_ctx;
/* Invalid lengths return -1. Final consumes and wipes the context. */
int crypto_blake2s_init(crypto_blake2s_ctx *ctx, size_t outlen, const void *key, size_t keylen);
void crypto_blake2s_update(crypto_blake2s_ctx *ctx, const void *in, size_t len);
void crypto_blake2s_final(crypto_blake2s_ctx *ctx, void *out);
int crypto_blake2s(void *out, size_t outlen, const void *key, size_t keylen, const void *in,
                   size_t inlen);
void crypto_hmac_blake2s(uint8_t out[32], const void *key, size_t keylen, const void *in,
                         size_t inlen);
/* Unkeyed BLAKE2b (libsodium) with an output of 16 to 64 bytes, as Argon2 uses it. */
typedef struct {
    _Alignas(64) uint8_t state[384];
    size_t outlen;
} crypto_blake2b_ctx;
void crypto_blake2b_init(crypto_blake2b_ctx *ctx, size_t outlen);
void crypto_blake2b_update(crypto_blake2b_ctx *ctx, const void *in, size_t len);
void crypto_blake2b_final(crypto_blake2b_ctx *ctx, void *out);
/* The whole SHA-256 state, so a context abandoned before final holds nothing. */
typedef struct {
    _Alignas(8) uint8_t state[104]; /* libsodium's crypto_hash_sha256_state */
} crypto_sha256_ctx;
void crypto_sha256_init(crypto_sha256_ctx *ctx);
void crypto_sha256_update(crypto_sha256_ctx *ctx, const void *in, size_t len);
void crypto_sha256_final(crypto_sha256_ctx *ctx, uint8_t out[32]);
void crypto_sha256(uint8_t out[32], const void *in, size_t len);
void crypto_hmac_sha256(uint8_t out[32], const void *key, size_t keylen, const void *in,
                        size_t inlen);
void crypto_ed25519_pubkey(uint8_t pub[32], const uint8_t seed[32]);
void crypto_ed25519_sign(uint8_t sig[64], const uint8_t *msg, size_t len, const uint8_t seed[32]);
int crypto_ed25519_verify(const uint8_t sig[64], const uint8_t *msg, size_t len,
                          const uint8_t pub[32]);
#endif
