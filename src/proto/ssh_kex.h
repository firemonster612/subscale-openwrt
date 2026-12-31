/* SSH server KEXINIT negotiation, strict exchange ordering, hashes and key derivation. */
#ifndef SUBSCALE_SSH_KEX_H
#define SUBSCALE_SSH_KEX_H
#include "crypto/crypto.h"
#include "crypto/crypto_ssh.h"
#include "proto/ssh_wire.h"

#define SSH_KEX_X25519_SIZE 32u
#define SSH_KEXINIT_COOKIE_SIZE 16
/* The hybrid exchange's messages: the client's ML-KEM public key and the server's
 * ciphertext, each followed by that side's X25519 key. */
#define SSH_KEX_MLKEM_INIT (CRYPTO_MLKEM768_PUBLIC + SSH_KEX_X25519_SIZE)
#define SSH_KEX_MLKEM_REPLY (CRYPTO_MLKEM768_CIPHER + SSH_KEX_X25519_SIZE)
enum ssh_kex_method {
    SSH_KEX_MLKEM,
    SSH_KEX_CURVE25519,
    SSH_KEX_CURVE25519_ALIAS
};
/* KEXINIT's name-lists, in their RFC 4253 section 7.1 order. */
enum ssh_kexinit_list {
    SSH_LIST_KEX,
    SSH_LIST_HOSTKEY,
    SSH_LIST_CIPHER_C2S,
    SSH_LIST_CIPHER_S2C,
    SSH_LIST_MAC_C2S,
    SSH_LIST_MAC_S2C,
    SSH_LIST_COMPRESSION_C2S,
    SSH_LIST_COMPRESSION_S2C,
    SSH_LIST_LANGUAGE_C2S,
    SSH_LIST_LANGUAGE_S2C,
    SSH_KEXINIT_LISTS
};
struct ssh_kexinit {
    struct ssh_slice lists[SSH_KEXINIT_LISTS];
    uint8_t follows;
};
/* Where ssh_kex_accept is in the exchange that follows KEXINIT. */
enum ssh_kex_stage {
    SSH_KEX_AWAIT_INIT,
    SSH_KEX_AWAIT_NEWKEYS,
    SSH_KEX_DONE,
    SSH_KEX_FAILED = 255
};
struct ssh_kex_choice {
    enum ssh_kex_method method;
    enum crypto_ssh_algorithm hostkey;
    uint8_t strict, ext_info, discard_guess, stage; /* stage: enum ssh_kex_stage */
};
/* The exchange hash's inputs, in their RFC 4253 section 8 order. For hybrid KEX the
 * secret is SHA256(ML-KEM secret || X25519 secret). */
enum ssh_hash_input {
    SSH_HASH_V_C,
    SSH_HASH_V_S,
    SSH_HASH_I_C,
    SSH_HASH_I_S,
    SSH_HASH_K_S,
    SSH_HASH_Q_C,
    SSH_HASH_Q_S,
    SSH_HASH_SECRET,
    SSH_HASH_INPUTS
};
struct ssh_kex_hash_input {
    struct ssh_slice fields[SSH_HASH_INPUTS];
    enum ssh_kex_method method;
};
/* Views borrow the original packet. Build returns bytes/-1; other calls return 0/-1. */
int ssh_kex_build(uint8_t *out, size_t capacity, const uint8_t cookie[SSH_KEXINIT_COOKIE_SIZE]);
int ssh_kex_parse(struct ssh_kexinit *out, struct ssh_slice packet);
int ssh_kex_negotiate(struct ssh_kex_choice *out, const struct ssh_kexinit *client);
/* After KEXINIT: expect ECDH_INIT then NEWKEYS. Strict KEX rejects all stray messages.
 * Returns 1 to discard a wrong speculative guess, 0 to accept, -1 to disconnect. */
int ssh_kex_accept(struct ssh_kex_choice *s, uint8_t message);
/* Save fields V_C through K_S before reusing the client's KEXINIT packet.
 * Finish consumes Q_C, Q_S, secret and the saved context. */
int ssh_kex_hash_start(crypto_sha256_ctx *ctx, const struct ssh_kex_hash_input *input);
int ssh_kex_hash_finish(uint8_t hash[32], crypto_sha256_ctx *ctx,
                        const struct ssh_kex_hash_input *input);
/* RFC 4253 letters A..F. secret uses the method's mpint/string encoding internally.
 * Session ID remains the FIRST exchange hash, including during rekeys. Up to 64 bytes. */
int ssh_kex_derive(uint8_t *out, size_t n, const struct ssh_kex_hash_input *input,
                   const uint8_t hash[32], const uint8_t session_id[32], uint8_t letter);
#endif
