/* Persistent Linux SSH host keys and their control-plane public advertisement. */
#ifndef SUBSCALE_SSH_HOSTKEY_H
#define SUBSCALE_SSH_HOSTKEY_H
#include "crypto/crypto_ssh.h"
#include "proto/json_write.h"

/* Selects the explicit state directory, otherwise the state file's directory.
 * mem: without a statedir has no persistent key directory. Releases old keys. */
void ssh_hostkey_init(const char *statedir, const char *state_path);
/* Lazily loads/creates all three keys and writes sshHostKeys on success.
 * Failure omits the member and returns -1. */
int ssh_hostkey_write(struct json_w *w);
enum {
    /* Room for a host key's public key or signature blob, RSA keys of up to 4096 bits included. */
    SSH_HOSTKEY_BLOB_MAX = 560
};
/* Return bytes/-1. Public blobs and signatures use the negotiated key algorithm. */
int ssh_hostkey_public(uint8_t *out, size_t capacity, enum crypto_ssh_algorithm algorithm);
int ssh_hostkey_sign(uint8_t *out, size_t capacity, enum crypto_ssh_algorithm algorithm,
                     const uint8_t hash[32]);
#endif
