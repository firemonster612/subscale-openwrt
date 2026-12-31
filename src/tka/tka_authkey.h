/* Pre-auth keys wrapped with a tailnet lock credential (tka_authkey.c). */
#ifndef SUBSCALE_TKA_AUTHKEY_H
#define SUBSCALE_TKA_AUTHKEY_H
#include "base/key.h"
#include "tka/tka.h"
#include "tka/tka_sign.h"
#include <stddef.h>
#include <stdint.h>

/* A key with its suffix fits TKA_AUTHKEY_MAX bytes. */
enum {
    TKA_AUTHKEY_MAX = 1023
};
/* TailnetLockWrapPreauthKey's string for key, a SigCredential by s certifying the ed25519 key
 * of wrap_seed; its length, or 0 when it does not fit cap with its NUL. */
size_t tka_wrap_authkey(char *out, size_t cap, const char *key, const struct tka_signer *s,
                        const uint8_t wrap_seed[32]);
/* DecodeWrappedAuthkey, then SignByCredential of node_key. The auth key to send is key's first
 * key_len bytes. Returns the signature's length in nks (0: send none); failed: the login fails
 * with why; otherwise why, when set, is what the reference logs about a suffix it ignored. */
struct tka_authkey {
    size_t key_len;
    const char *why;
    uint8_t failed;
    char text[TKA_ERR_MAX];
};
size_t tka_authkey_sign(const char *key, const struct node_public *node_key, uint8_t *nks,
                        size_t cap, struct tka_authkey *a);
#endif
