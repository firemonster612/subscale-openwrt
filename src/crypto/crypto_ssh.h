/* SSH transport cryptography over firmware EVP and libsodium primitives. */
#ifndef SUBSCALE_CRYPTO_SSH_H
#define SUBSCALE_CRYPTO_SSH_H
#include <openssl/types.h>
#include <stddef.h>
#include <stdint.h>

#define CRYPTO_MLKEM768_PUBLIC 1184
#define CRYPTO_MLKEM768_CIPHER 1088
enum crypto_ssh_algorithm {
    CRYPTO_SSH_ED25519,
    CRYPTO_SSH_P256,
    CRYPTO_SSH_RSA256,
    CRYPTO_SSH_RSA512
};
/* Encapsulates a fixed ML-KEM-768 public key; returns 0/-1 and wipes outputs on failure. */
int crypto_kem_encapsulate(uint8_t ciphertext[CRYPTO_MLKEM768_CIPHER], uint8_t secret[32],
                           const uint8_t public_key[CRYPTO_MLKEM768_PUBLIC]);
/* Signs a 32-byte exchange hash as an SSH signature blob. Returns bytes or -1.
 * key is caller-owned, Ed25519, P-256, or RSA 2048..4096. */
int crypto_sign_ssh(uint8_t *out, size_t capacity, EVP_PKEY *key,
                    enum crypto_ssh_algorithm algorithm, const uint8_t hash[32]);
/* OpenSSH uses content key first, length key second, and a big-endian sequence nonce.
 * Packets include the four-byte length; seal appends 16 bytes. Exact in-place only.
 * Open authenticates before mutation. The caller bounds n to a complete SSH packet. */
void crypto_ssh_length(uint8_t out[4], const uint8_t in[4], const uint8_t key[64], uint32_t seq);
void crypto_ssh_seal(uint8_t *packet, size_t n, const uint8_t key[64], uint32_t seq);
int crypto_ssh_open(uint8_t *packet, size_t n, const uint8_t key[64], uint32_t seq);
#endif
