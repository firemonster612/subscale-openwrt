/* OpenSSH private-key decoding used only by the host-key loader. */
#ifndef SUBSCALE_SSH_HOSTKEY_INTERNAL_H
#define SUBSCALE_SSH_HOSTKEY_INTERNAL_H
#include <openssl/types.h>
#include <stddef.h>
#include <stdint.h>
enum ssh_hostkey_type {
    SSH_HOSTKEY_RSA,
    SSH_HOSTKEY_P256,
    SSH_HOSTKEY_ED25519,
    SSH_HOSTKEY_TYPES
};
/* Unencrypted openssh-key-v1 payload; at most 8192 bytes, one key. */
EVP_PKEY *ssh_hostkey_openssh(const uint8_t *data, size_t n);
#endif
