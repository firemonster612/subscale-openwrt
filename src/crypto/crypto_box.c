/* libsodium NaCl boxes, including bounded streaming XSalsa20/Poly1305. */
#include "crypto/crypto.h"
#include "crypto/crypto_backend.h"
#include <sodium/crypto_box_curve25519xsalsa20poly1305.h>
#include <sodium/crypto_onetimeauth_poly1305.h>
#include <sodium/crypto_secretbox.h>
#include <sodium/crypto_stream_xsalsa20.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
_Static_assert(sizeof(crypto_onetimeauth_poly1305_state) == sizeof(struct crypto_box_stream),
               "crypto_box_stream holds libsodium's Poly1305 state");
_Static_assert(_Alignof(crypto_onetimeauth_poly1305_state) <= _Alignof(struct crypto_box_stream),
               "crypto_box_stream is aligned for libsodium's Poly1305 state");
static crypto_onetimeauth_poly1305_state *state(struct crypto_box_stream *s)
{
    return (crypto_onetimeauth_poly1305_state *)s->state;
}
void crypto_box_stream_destroy(struct crypto_box_stream *s)
{
    crypto_wipe(s, sizeof *s);
}
int crypto_box_beforenm(uint8_t k[32], const uint8_t pub[32], const uint8_t priv[32])
{
    int rc = crypto_box_curve25519xsalsa20poly1305_beforenm(k, pub, priv);
    if (rc)
        crypto_wipe(k, 32);
    return rc;
}
void crypto_box_seal_afternm(uint8_t *out, const uint8_t *m, size_t len, const uint8_t nonce[24],
                             const uint8_t k[32])
{
    /* All callers seal locally buffered messages far below sodium's size limit;
     * secretbox accepts every fixed-size key/nonce and arbitrary message bytes. */
    crypto_require(crypto_secretbox_easy(out, m, len, nonce, k) == 0);
}
int crypto_box_open_afternm(uint8_t *m, const uint8_t *c, size_t clen, const uint8_t nonce[24],
                            const uint8_t k[32])
{
    return crypto_secretbox_open_easy(m, c, clen, nonce, k);
}
void crypto_box_stream_init(struct crypto_box_stream *s, const uint8_t nonce[24],
                            const uint8_t k[32])
{
    uint8_t key[32];
    /* Fixed 32-byte output and 24/32-byte nonce/key accept all bit patterns. */
    crypto_require(crypto_stream_xsalsa20(key, sizeof key, nonce, k) == 0);
    /* Poly1305 init accepts every 32-byte key and always returns zero. */
    crypto_require(crypto_onetimeauth_poly1305_init(state(s), key) == 0);
    crypto_wipe(key, sizeof key);
}
void crypto_box_stream_update(struct crypto_box_stream *s, const uint8_t *c, size_t n)
{
    /* After init, sodium accepts arbitrary ciphertext bytes. */
    crypto_require(crypto_onetimeauth_poly1305_update(state(s), c, n) == 0);
}
void crypto_box_stream_tag(struct crypto_box_stream *s, uint8_t tag[16])
{
    /* sodium always writes a 16-byte tag. */
    crypto_require(crypto_onetimeauth_poly1305_final(state(s), tag) == 0);
    crypto_box_stream_destroy(s);
}
int crypto_box_stream_final(struct crypto_box_stream *s, const uint8_t tag[16])
{
    uint8_t mine[16];
    crypto_box_stream_tag(s, mine);
    int result = crypto_equal(mine, tag, sizeof mine) ? 0 : -1;
    crypto_wipe(mine, sizeof mine);
    return result;
}
void crypto_box_stream_xor(uint8_t *out, const uint8_t *in, size_t n, size_t offset,
                           const uint8_t nonce[24], const uint8_t k[32])
{
    /* Callers bound offsets by DERP_MAX_PACKET or a local buffer, never SIZE_MAX. */
    crypto_require(offset <= SIZE_MAX - 32);
    uint64_t block = (offset + 32) / 64;
    size_t skip = (offset + 32) % 64;
    if (skip && n) {
        uint8_t zeros[64] = {0}, stream[64];
        /* Fixed-size keystream generation accepts all key/nonce/counter bits. */
        crypto_require(
            crypto_stream_xsalsa20_xor_ic(stream, zeros, sizeof stream, nonce, block, k) == 0);
        size_t part = n < 64 - skip ? n : 64 - skip;
        for (size_t i = 0; i < part; i++)
            out[i] = in[i] ^ stream[skip + i];
        crypto_wipe(stream, sizeof stream);
        out += part;
        in += part;
        n -= part;
        block++;
    }
    /* Callers bound n to a packet/buffer; sodium's XOR accepts arbitrary bytes. */
    if (n)
        crypto_require(crypto_stream_xsalsa20_xor_ic(out, in, n, nonce, block, k) == 0);
}
void crypto_box_stream_prefix(uint8_t *m, const uint8_t *c, size_t n, const uint8_t nonce[24],
                              const uint8_t k[32])
{
    /* libsodium guarantees exact in-place XOR, not partial overlap. DERP keeps
     * ciphertext sixteen bytes to the right of the plaintext destination. */
    memmove(m, c, n);
    crypto_box_stream_xor(m, m, n, 0, nonce, k);
}
