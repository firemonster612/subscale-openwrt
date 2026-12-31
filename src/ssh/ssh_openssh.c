/* Decode unencrypted system OpenSSH RSA, P-256 and Ed25519 private keys. */
#include "base/lit.h"
#include "proto/ssh_wire.h"
#include "ssh/ssh_hostkey_internal.h"
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <stdint.h>
#include <string.h>

static EVP_PKEY *from_params(const char *type, OSSL_PARAM_BLD *b)
{
    OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(b);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, type, NULL);
    EVP_PKEY *key = NULL;
    if (!params || !ctx || EVP_PKEY_fromdata_init(ctx) <= 0 ||
        EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_KEYPAIR, params) <= 0) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    return key;
}

static EVP_PKEY *rsa_key(struct ssh_slice *s)
{
    static const char *const names[] = {
        OSSL_PKEY_PARAM_RSA_N,       OSSL_PKEY_PARAM_RSA_E,
        OSSL_PKEY_PARAM_RSA_D,       OSSL_PKEY_PARAM_RSA_COEFFICIENT1,
        OSSL_PKEY_PARAM_RSA_FACTOR1, OSSL_PKEY_PARAM_RSA_FACTOR2};
    BIGNUM *bn[sizeof names / sizeof names[0]] = {0}, *pm = BN_new(), *dp = BN_new(),
                                     *dq = BN_new();
    BN_CTX *ctx = BN_CTX_new();
    OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
    EVP_PKEY *key = NULL;
    if (!b || !pm || !dp || !dq || !ctx)
        goto done;
    for (unsigned i = 0; i < sizeof bn / sizeof bn[0]; i++) {
        struct ssh_slice v;
        if (ssh_wire_mpint(s, &v) || !v.n || v.n > 512)
            goto done;
        bn[i] = BN_bin2bn(v.p, (int)v.n, NULL);
        if (!bn[i] || !OSSL_PARAM_BLD_push_BN(b, names[i], bn[i]))
            goto done;
    }
    if (!BN_copy(pm, bn[4]) || !BN_sub_word(pm, 1) || !BN_mod(dp, bn[2], pm, ctx) ||
        !BN_copy(pm, bn[5]) || !BN_sub_word(pm, 1) || !BN_mod(dq, bn[2], pm, ctx) ||
        !OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_EXPONENT1, dp) ||
        !OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_EXPONENT2, dq))
        goto done;
    key = from_params("RSA", b);
done:
    for (unsigned i = 0; i < sizeof bn / sizeof bn[0]; i++)
        BN_clear_free(bn[i]);
    BN_clear_free(pm);
    BN_clear_free(dp);
    BN_clear_free(dq);
    BN_CTX_free(ctx);
    OSSL_PARAM_BLD_free(b);
    return key;
}

static EVP_PKEY *ec_key(struct ssh_slice *s)
{
    struct ssh_slice curve, pub, priv;
    if (ssh_wire_string(s, &curve) || !ssh_wire_is(curve, "nistp256") || ssh_wire_string(s, &pub) ||
        pub.n != 65 || ssh_wire_mpint(s, &priv) || priv.n > 32)
        return NULL;
    BIGNUM *d = BN_bin2bn(priv.p, (int)priv.n, NULL);
    OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
    EVP_PKEY *key = NULL;
    if (b && d && OSSL_PARAM_BLD_push_utf8_string(b, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) &&
        OSSL_PARAM_BLD_push_octet_string(b, OSSL_PKEY_PARAM_PUB_KEY, pub.p, pub.n) &&
        OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_PRIV_KEY, d))
        key = from_params("EC", b);
    BN_clear_free(d);
    OSSL_PARAM_BLD_free(b);
    return key;
}

EVP_PKEY *ssh_hostkey_openssh(const uint8_t *data, size_t n)
{
    if (n < 15 || n > 8192 || memcmp(data, LIT("openssh-key-v1\0")) != 0)
        return NULL;
    struct ssh_slice s = {data + 15, n - 15}, cipher, kdf, options, pub, priv;
    uint32_t count, check1, check2;
    if (ssh_wire_string(&s, &cipher) || !ssh_wire_is(cipher, "none") || ssh_wire_string(&s, &kdf) ||
        !ssh_wire_is(kdf, "none") || ssh_wire_string(&s, &options) || options.n ||
        ssh_wire_u32(&s, &count) || count != 1 || ssh_wire_string(&s, &pub) ||
        ssh_wire_string(&s, &priv) || s.n)
        return NULL;
    s = priv;
    struct ssh_slice type;
    if (ssh_wire_u32(&s, &check1) || ssh_wire_u32(&s, &check2) || check1 != check2 ||
        ssh_wire_string(&s, &type))
        return NULL;
    EVP_PKEY *key = NULL;
    if (ssh_wire_is(type, "ssh-rsa"))
        key = rsa_key(&s);
    else if (ssh_wire_is(type, "ecdsa-sha2-nistp256"))
        key = ec_key(&s);
    else if (ssh_wire_is(type, "ssh-ed25519")) {
        struct ssh_slice raw;
        if (!ssh_wire_string(&s, &pub) && pub.n == 32 && !ssh_wire_string(&s, &raw) &&
            raw.n == 64 && !memcmp(pub.p, raw.p + 32, 32))
            key = EVP_PKEY_new_raw_private_key_ex(NULL, "ED25519", NULL, raw.p, 32);
    }
    struct ssh_slice comment;
    if (ssh_wire_string(&s, &comment) || s.n > 255) {
        EVP_PKEY_free(key);
        return NULL;
    }
    for (size_t i = 0; i < s.n; i++)
        if (s.p[i] != i + 1) {
            EVP_PKEY_free(key);
            return NULL;
        }
    return key;
}
