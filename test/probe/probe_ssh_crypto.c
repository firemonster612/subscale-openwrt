/* Feed PKCS#8 host keys to the SSH signing API for Go verification. */
#include "crypto/crypto_ssh.h"
#include "probe.h"
#include <openssl/evp.h>
#include <openssl/x509.h>

void probe_ssh_hostkey_sig(const struct probe_req *r)
{
    size_t kn, an, hn;
    const uint8_t *key = probe_field(r, "key", &kn);
    const uint8_t *algorithm = probe_field(r, "algorithm", &an);
    const uint8_t *hash = probe_field(r, "hash", &hn);
    if (!key || kn > 3000 || an != 1 || hn != 32) {
        probe_err("invalid");
        return;
    }
    const uint8_t *p = key;
    PKCS8_PRIV_KEY_INFO *info = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, (long)kn);
    EVP_PKEY *pk = info && p == key + kn ? EVP_PKCS82PKEY(info) : NULL;
    uint8_t out[600];
    int n = crypto_sign_ssh(out, sizeof out, pk, (enum crypto_ssh_algorithm)algorithm[0], hash);
    if (n < 0)
        probe_err("invalid");
    else
        probe_hex(out, (size_t)n);
    EVP_PKEY_free(pk);
    PKCS8_PRIV_KEY_INFO_free(info);
}
