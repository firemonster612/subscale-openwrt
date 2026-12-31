/* Sign SSH exchange hashes and encode Ed25519, P-256 and RSA-SHA2 signature blobs. */
#include "base/bytes.h"
#include "crypto/crypto_backend.h"
#include "crypto/crypto_ssh.h"
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int p256_signature(uint8_t *out, const uint8_t *der, size_t n)
{
    const uint8_t *p = der;
    ECDSA_SIG *sig = d2i_ECDSA_SIG(NULL, &p, (long)n);
    if (!sig || p != der + n) {
        ECDSA_SIG_free(sig);
        return -1;
    }
    const BIGNUM *values[2];
    ECDSA_SIG_get0(sig, &values[0], &values[1]);
    int used = 0;
    for (size_t i = 0; i < 2; i++) {
        int bytes = BN_num_bytes(values[i]);
        if (bytes < 1 || bytes > 32 || BN_is_negative(values[i])) {
            used = -1;
            break;
        }
        uint8_t *v = out + used + 4;
        v[0] = 0;
        BN_bn2bin(values[i], v + 1);
        int pad = (v[1] & 128) != 0;
        if (!pad)
            memmove(v, v + 1, (size_t)bytes);
        put_be32(out + used, (uint32_t)(bytes + pad));
        used += 4 + bytes + pad;
    }
    ECDSA_SIG_free(sig);
    return used;
}

static int valid_key(EVP_PKEY *key, enum crypto_ssh_algorithm algorithm)
{
    if (!key)
        return 0;
    if (algorithm == CRYPTO_SSH_ED25519)
        return EVP_PKEY_is_a(key, "ED25519");
    if (algorithm == CRYPTO_SSH_P256) {
        char group[32];
        size_t n;
        return EVP_PKEY_is_a(key, "EC") &&
            EVP_PKEY_get_utf8_string_param(key, OSSL_PKEY_PARAM_GROUP_NAME, group, sizeof group,
                                           &n) == 1 &&
            strcmp(group, "prime256v1") == 0;
    }
    return EVP_PKEY_is_a(key, "RSA") && EVP_PKEY_get_bits(key) >= 2048 &&
        EVP_PKEY_get_bits(key) <= 4096;
}

int crypto_sign_ssh(uint8_t *out, size_t capacity, EVP_PKEY *key,
                    enum crypto_ssh_algorithm algorithm, const uint8_t hash[32])
{
    static const char *const names[] = {"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-256",
                                        "rsa-sha2-512"};
    if ((unsigned)algorithm >= sizeof names / sizeof names[0] || !valid_key(key, algorithm))
        return -1;
    const char *digest = "SHA256";
    if (algorithm == CRYPTO_SSH_ED25519)
        digest = NULL;
    else if (algorithm == CRYPTO_SSH_RSA512)
        digest = "SHA512";
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pkctx = NULL;
    uint8_t sig[512];
    size_t n = sizeof sig, name_len = strlen(names[algorithm]);
    int ok = ctx && EVP_DigestSignInit_ex(ctx, &pkctx, digest, NULL, NULL, key, NULL) == 1;
    if (ok && algorithm >= CRYPTO_SSH_RSA256)
        ok = EVP_PKEY_CTX_set_rsa_padding(pkctx, RSA_PKCS1_PADDING) == 1;
    ok = ok && EVP_DigestSign(ctx, sig, &n, hash, 32) == 1;
    EVP_MD_CTX_free(ctx);
    if (crypto_result(ok))
        return -1;
    uint8_t converted[74];
    const uint8_t *body = sig;
    if (algorithm == CRYPTO_SSH_P256) {
        int bytes = p256_signature(converted, sig, n);
        if (bytes < 0)
            return -1;
        n = (size_t)bytes;
        body = converted;
    }
    if (capacity < 8 + name_len + n)
        return -1;
    put_be32(out, (uint32_t)name_len);
    memcpy(out + 4, names[algorithm], name_len);
    put_be32(out + 4 + name_len, (uint32_t)n);
    memcpy(out + 8 + name_len, body, n);
    return (int)(8 + name_len + n);
}
