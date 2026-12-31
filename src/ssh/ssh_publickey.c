/* Parse and verify RFC 4252 public-key requests before tailnet policy authenticates them.
 * Protocol behavior follows x/crypto/ssh v0.58.0, BSD-3-Clause. */
#include "crypto/crypto.h"
#include "proto/ssh_wire.h"
#include "ssh/ssh_internal.h"
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/types.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum key_kind {
    KEY_ED25519,
    KEY_SK_ED25519,
    KEY_EC,
    KEY_SK_EC,
    KEY_RSA,
    KEY_DSA,
    KEY_MLDSA
};
struct key_algorithm {
    const char *name, *provider, *digest, *curve;
    enum key_kind kind;
    uint16_t public_size;
};
static const struct key_algorithm algorithms[] = {
    {"ssh-ed25519", "ED25519", NULL, NULL, KEY_ED25519, 32},
    {"sk-ssh-ed25519@openssh.com", "ED25519", NULL, NULL, KEY_SK_ED25519, 32},
    {"sk-ecdsa-sha2-nistp256@openssh.com", "prime256v1", "SHA256", "nistp256", KEY_SK_EC, 65},
    {"ecdsa-sha2-nistp256", "prime256v1", "SHA256", "nistp256", KEY_EC, 65},
    {"ecdsa-sha2-nistp384", "secp384r1", "SHA384", "nistp384", KEY_EC, 97},
    {"ecdsa-sha2-nistp521", "secp521r1", "SHA512", "nistp521", KEY_EC, 133},
    {"rsa-sha2-256", "RSA", "SHA256", NULL, KEY_RSA, 0},
    {"rsa-sha2-512", "RSA", "SHA512", NULL, KEY_RSA, 0},
    {"ssh-rsa", "RSA", "SHA1", NULL, KEY_RSA, 0},
    {"ssh-dss", "DSA", "SHA1", NULL, KEY_DSA, 0},
    {"ssh-mldsa-44", "ML-DSA-44", NULL, NULL, KEY_MLDSA, 1312},
    {"ssh-mldsa-65", "ML-DSA-65", NULL, NULL, KEY_MLDSA, 1952},
    {"ssh-mldsa-87", "ML-DSA-87", NULL, NULL, KEY_MLDSA, 2592},
};
const char *ssh_publickey_algorithms(void)
{
    return "ssh-ed25519,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,"
           "ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,"
           "rsa-sha2-256,rsa-sha2-512,ssh-rsa,ssh-dss,ssh-mldsa-44,ssh-mldsa-65,ssh-mldsa-87";
}
struct parsed_key {
    const struct key_algorithm *algorithm;
    struct ssh_slice parts[4], application;
};
enum {
    RSA_MAX_BYTES = 1024,
    EC_SCALAR_MAX = 66,
    DER_SIGNATURE_MAX = 160
};

static int security_key(enum key_kind kind)
{
    return kind == KEY_SK_ED25519 || kind == KEY_SK_EC;
}
static const struct key_algorithm *find_algorithm(struct ssh_slice type, int *cert)
{
    for (size_t i = 0; i < sizeof algorithms / sizeof *algorithms; i++) {
        const struct key_algorithm *a = &algorithms[i];
        if (ssh_wire_is(type, a->name)) {
            *cert = 0;
            return a;
        }
        const char *suffix =
            a->kind == KEY_MLDSA ? "-cert-v01@golang.org" : "-cert-v01@openssh.com";
        size_t name_n = security_key(a->kind) ? strcspn(a->name, "@") : strlen(a->name);
        size_t suffix_n = strlen(suffix);
        if (type.n == name_n + suffix_n && !memcmp(type.p, a->name, name_n) &&
            !memcmp(type.p + name_n, suffix, suffix_n)) {
            *cert = 1;
            return a;
        }
    }
    return NULL;
}
static int key_parts(struct parsed_key *key, struct ssh_slice *s)
{
    const struct key_algorithm *a = key->algorithm;
    if (a->kind == KEY_RSA || a->kind == KEY_DSA) {
        const size_t count = a->kind == KEY_RSA ? 2 : 4;
        for (size_t i = 0; i < count; i++)
            if (ssh_wire_mpint(s, &key->parts[i]) || !key->parts[i].n ||
                key->parts[i].n > RSA_MAX_BYTES)
                return -1;
        if (a->kind == KEY_DSA)
            return key->parts[0].n == 128 && key->parts[1].n == 20 && key->parts[2].n <= 128 &&
                    key->parts[3].n <= 128
                ? 0
                : -1;
        return key->parts[0].n > 4 || key->parts[1].n < 128 ? -1 : 0;
    }
    if (a->curve) {
        struct ssh_slice curve;
        if (ssh_wire_string(s, &curve) || !ssh_wire_is(curve, a->curve))
            return -1;
    }
    if (ssh_wire_string(s, &key->parts[0]) || key->parts[0].n != a->public_size)
        return -1;
    if (security_key(a->kind) && ssh_wire_string(s, &key->application))
        return -1;
    return 0;
}
static int string_sequence(struct ssh_slice s, unsigned fields)
{
    while (s.n)
        for (unsigned i = 0; i < fields; i++) {
            struct ssh_slice part;
            if (ssh_wire_string(&s, &part))
                return -1;
        }
    return 0;
}
static int cert_tail(struct ssh_slice s)
{
    struct ssh_slice id, principals, critical, extensions, reserved, ca, sig, name, value;
    if (s.n < 12)
        return -1;
    s.p += 12; /* serial, certificate type */
    s.n -= 12;
    if (ssh_wire_string(&s, &id) || ssh_wire_string(&s, &principals) || s.n < 16)
        return -1;
    s.p += 16; /* valid after, valid before */
    s.n -= 16;
    if (ssh_wire_string(&s, &critical) || ssh_wire_string(&s, &extensions) ||
        ssh_wire_string(&s, &reserved) || ssh_wire_string(&s, &ca) || ssh_wire_string(&s, &sig) ||
        s.n || string_sequence(principals, 1) || string_sequence(critical, 2) ||
        string_sequence(extensions, 2) || ssh_wire_string(&ca, &name))
        return -1;
    struct parsed_key ca_key = {0};
    int cert;
    ca_key.algorithm = find_algorithm(name, &cert);
    if (!ca_key.algorithm || cert || key_parts(&ca_key, &ca) || ca.n ||
        ssh_wire_string(&sig, &name) || ssh_wire_string(&sig, &value))
        return -1;
    const struct key_algorithm *a = find_algorithm(name, &cert);
    return a && !cert && sig.n == (security_key(a->kind) ? 5u : 0u) ? 0 : -1;
}
static int parse_key(struct parsed_key *key, struct ssh_slice wire, int *is_cert)
{
    struct ssh_slice type, nonce;
    if (ssh_wire_string(&wire, &type))
        return -1;
    key->algorithm = find_algorithm(type, is_cert);
    if (!key->algorithm ||
        (key->algorithm->kind == KEY_RSA &&
         !ssh_wire_is(type, *is_cert ? "ssh-rsa-cert-v01@openssh.com" : "ssh-rsa")) ||
        (*is_cert && ssh_wire_string(&wire, &nonce)) || key_parts(key, &wire))
        return -1;
    if (*is_cert)
        return cert_tail(wire);
    return wire.n ? -1 : 0;
}
static EVP_PKEY *from_params(const char *provider, OSSL_PARAM *params)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, provider, NULL);
    EVP_PKEY *key = NULL;
    if (!ctx || !params || EVP_PKEY_fromdata_init(ctx) != 1 ||
        EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) != 1) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}
static BIGNUM *to_bn(struct ssh_slice part)
{
    return BN_bin2bn(part.p, (int)part.n, NULL);
}
static EVP_PKEY *integer_key(const struct parsed_key *key)
{
    const char *const rsa[] = {OSSL_PKEY_PARAM_RSA_E, OSSL_PKEY_PARAM_RSA_N};
    const char *const dsa[] = {OSSL_PKEY_PARAM_FFC_P, OSSL_PKEY_PARAM_FFC_Q, OSSL_PKEY_PARAM_FFC_G,
                               OSSL_PKEY_PARAM_PUB_KEY};
    int is_rsa = key->algorithm->kind == KEY_RSA;
    const char *const *names = is_rsa ? rsa : dsa;
    size_t n = is_rsa ? sizeof rsa / sizeof *rsa : sizeof dsa / sizeof *dsa;
    BIGNUM *values[4] = {0};
    OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
    EVP_PKEY *pkey = NULL;
    if (!b)
        return NULL;
    for (size_t i = 0; i < n; i++) {
        values[i] = to_bn(key->parts[i]);
        if (!values[i] || !OSSL_PARAM_BLD_push_BN(b, names[i], values[i]))
            goto out;
    }
    OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(b);
    pkey = from_params(key->algorithm->provider, params);
    OSSL_PARAM_free(params);
out:
    OSSL_PARAM_BLD_free(b);
    for (size_t i = 0; i < n; i++)
        BN_free(values[i]);
    return pkey;
}
static EVP_PKEY *public_key(const struct parsed_key *key)
{
    const struct key_algorithm *a = key->algorithm;
    if (a->kind == KEY_RSA || a->kind == KEY_DSA)
        return integer_key(key);
    if (!a->curve)
        return EVP_PKEY_new_raw_public_key_ex(NULL, a->provider, NULL, key->parts[0].p,
                                              key->parts[0].n);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)a->provider, 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)key->parts[0].p,
                                          key->parts[0].n),
        OSSL_PARAM_construct_end(),
    };
    return from_params("EC", params);
}
static int der_signature(uint8_t out[DER_SIGNATURE_MAX], struct ssh_slice sig, enum key_kind kind)
{
    struct ssh_slice r, s;
    if (kind == KEY_DSA) {
        if (sig.n != 40)
            return -1;
        r = (struct ssh_slice){sig.p, 20};
        s = (struct ssh_slice){sig.p + 20, 20};
    } else if (ssh_wire_mpint(&sig, &r) || ssh_wire_mpint(&sig, &s) || sig.n || !r.n || !s.n ||
               r.n > EC_SCALAR_MAX || s.n > EC_SCALAR_MAX)
        return -1;
    ECDSA_SIG *encoded = ECDSA_SIG_new();
    BIGNUM *rb = to_bn(r), *sb = to_bn(s);
    int n = -1;
    if (encoded && rb && sb && ECDSA_SIG_set0(encoded, rb, sb))
        n = i2d_ECDSA_SIG(encoded, &out);
    else {
        BN_free(rb);
        BN_free(sb);
    }
    ECDSA_SIG_free(encoded);
    return n;
}
static int verify(const struct parsed_key *key, const struct key_algorithm *signature,
                  struct ssh_slice sig, struct ssh_slice data)
{
    enum key_kind kind = signature->kind;
    uint8_t encoded[RSA_MAX_BYTES];
    if (kind == KEY_DSA || signature->curve) {
        int n = der_signature(encoded, sig, kind);
        if (n <= 0)
            return 0;
        sig = (struct ssh_slice){encoded, (size_t)n};
    } else if (kind == KEY_RSA && sig.n < key->parts[1].n) {
        size_t pad = key->parts[1].n - sig.n;
        memset(encoded, 0, pad);
        memcpy(encoded + pad, sig.p, sig.n);
        sig = (struct ssh_slice){encoded, key->parts[1].n};
    }
    EVP_PKEY *pkey = public_key(key);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int valid = pkey && ctx &&
        EVP_DigestVerifyInit_ex(ctx, NULL, signature->digest, NULL, NULL, pkey, NULL) == 1 &&
        EVP_DigestVerify(ctx, sig.p, sig.n, data.p, data.n) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    ERR_clear_error();
    return valid;
}
static int verify_request(struct ssh_conn *c, struct ssh_slice request,
                          const struct parsed_key *key, const struct key_algorithm *algorithm,
                          struct ssh_slice sig)
{
    struct ssh_slice name, proof;
    if (ssh_wire_string(&sig, &name) || ssh_wire_string(&sig, &proof))
        return -1;
    int cert;
    const struct key_algorithm *a = find_algorithm(name, &cert);
    if (!a || cert || (a != algorithm && (a->kind != KEY_RSA || algorithm->kind != KEY_RSA)))
        return 0;
    /* No session channels exist before authentication, so their early-data buffer is free. */
    struct ssh_writer w = {c->io.early[0], 0, sizeof c->io.early[0]};
    if (ssh_wire_put_string(&w, (struct ssh_slice){c->session, sizeof c->session}) ||
        request.n > w.cap - w.n)
        return -1;
    memcpy(w.p + w.n, request.p, request.n);
    struct ssh_slice data = {w.p, w.n + request.n};
    uint8_t sk[32 + 5 + 32];
    if (security_key(a->kind)) {
        if (sig.n != 5 || !(sig.p[0] & 1))
            return -1;
        crypto_sha256(sk, key->application.p, key->application.n);
        memcpy(sk + 32, sig.p, sig.n);
        crypto_sha256(sk + 37, data.p, data.n);
        data = (struct ssh_slice){sk, sizeof sk};
    } else if (sig.n)
        return -1;
    return verify(key, a, proof, data) ? 1 : -1;
}
int ssh_publickey_read(struct ssh_conn *c, struct ssh_slice packet, struct ssh_slice body,
                       struct ssh_slice *key_blob, struct ssh_slice *offer)
{
    if (!body.n || body.p[0] > 1)
        return -1;
    int signed_request = *body.p++;
    body.n--;
    const uint8_t *fields = body.p;
    struct ssh_slice algo, sig = {0};
    if (ssh_wire_string(&body, &algo) || ssh_wire_string(&body, key_blob))
        return -1;
    size_t fields_n = (size_t)(body.p - fields);
    struct ssh_slice request = {packet.p, (size_t)(body.p - packet.p)};
    if ((signed_request && ssh_wire_string(&body, &sig)) || body.n)
        return -1;
    int cert, key_cert;
    const struct key_algorithm *a = find_algorithm(algo, &cert);
    struct parsed_key key = {0};
    if (!a || parse_key(&key, *key_blob, &key_cert) || cert != key_cert ||
        (a != key.algorithm && (a->kind != KEY_RSA || key.algorithm->kind != KEY_RSA)))
        return 0;
    if (signed_request)
        return verify_request(c, request, &key, a, sig);
    *offer = (struct ssh_slice){fields, fields_n};
    return 1;
}
