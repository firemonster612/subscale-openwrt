/* Reusable Noise symmetric state using BLAKE2s and ChaCha20-Poly1305. */
#ifndef SUBSCALE_NOISE_H
#define SUBSCALE_NOISE_H
#include "crypto/crypto.h"

struct noise {
    uint8_t h[32], ck[32], key[32];
    uint64_t nonce;
    int keyed;
};
/* protocol must be longer than 32 bytes: the short-name padding rule is not
 * implemented because no protocol we speak needs it. */
void noise_init(struct noise *s, const char *protocol);
void noise_mix_hash(struct noise *s, const void *p, size_t n);
void noise_mix_key(struct noise *s, const void *p, size_t n);
/* Rejects low-order public keys. Every MixKey resets the handshake nonce. */
int noise_mix_dh(struct noise *s, const uint8_t priv[32], const uint8_t pub[32]);
/* Exact in-place operation works. out needs n+16 bytes when keyed.
 * Returns -1 on authentication failure or nonce exhaustion; otherwise 0. */
int noise_encrypt_and_hash(struct noise *s, uint8_t *out, const uint8_t *p, size_t n);
int noise_decrypt_and_hash(struct noise *s, uint8_t *out, const uint8_t *p, size_t n);
/* Derives initiator/responder transport keys, then wipes s. */
void noise_split(struct noise *s, uint8_t first[32], uint8_t second[32]);
#endif
