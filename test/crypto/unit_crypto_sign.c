/* Check SSH host-key signing contracts and algorithm/key separation. */
#include "base/bytes.h"
#include "crypto/crypto_ssh.h"
#include "kat.h"
#include <openssl/evp.h>

int main(void)
{
    uint8_t seed[32] = {0}, hash[32] = {0}, out[600], signature[64];
    EVP_PKEY *ed = EVP_PKEY_new_raw_private_key_ex(NULL, "ED25519", NULL, seed, sizeof seed);
    int n = crypto_sign_ssh(out, sizeof out, ed, CRYPTO_SSH_ED25519, hash);
    CHECK_ROW("Ed25519 SSH signature framing",
              n == 83 && be32(out) == 11 && !memcmp(out + 4, "ssh-ed25519", 11) &&
                  be32(out + 15) == 64);
    crypto_ed25519_sign(signature, hash, sizeof hash, seed);
    CHECK_ROW("Ed25519 signs exchange hash", !memcmp(out + 19, signature, 64));
    CHECK_ROW("signature capacity", crypto_sign_ssh(out, 82, ed, CRYPTO_SSH_ED25519, hash) == -1);
    CHECK_ROW("wrong key type", crypto_sign_ssh(out, sizeof out, ed, CRYPTO_SSH_P256, hash) == -1);
    CHECK_ROW("unknown signature algorithm",
              crypto_sign_ssh(out, sizeof out, ed, (enum crypto_ssh_algorithm)4, hash) == -1);
    EVP_PKEY_free(ed);
    EVP_PKEY *ec = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    n = crypto_sign_ssh(out, sizeof out, ec, CRYPTO_SSH_P256, hash);
    CHECK_ROW("P-256 SSH mpint signature", n >= 35 && n <= 101 && be32(out) == 19);
    EVP_PKEY_free(ec);
    EVP_PKEY *rsa = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    CHECK_ROW("RSA-SHA256 signature",
              crypto_sign_ssh(out, sizeof out, rsa, CRYPTO_SSH_RSA256, hash) == 276);
    CHECK_ROW("RSA-SHA512 signature",
              crypto_sign_ssh(out, sizeof out, rsa, CRYPTO_SSH_RSA512, hash) == 276);
    EVP_PKEY_free(rsa);
    return 0;
}
