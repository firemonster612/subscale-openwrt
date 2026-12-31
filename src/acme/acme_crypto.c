/* Encode P-256 account keys, RFC 7638 JWKs and RFC 8555 signed requests. */
#include "acme/acme_crypto.h"
#include "base/base64.h"
#include "base/fmt.h"
#include "proto/json_write.h"
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <stdint.h>
#include <string.h>

EVP_PKEY *acme_key_new(void)
{
    if (!OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) || !EVP_add_digest(EVP_sha256()))
        return NULL;
    return EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
}
EVP_PKEY *acme_pem_read(const char *pem, size_t len)
{
    if (!EVP_add_digest(EVP_sha256()) || !EVP_add_digest(EVP_sha384()) ||
        !EVP_add_digest(EVP_sha512()))
        return NULL;
    BIO *b = BIO_new_mem_buf(pem, (int)len);
    EVP_PKEY *key = b ? PEM_read_bio_PrivateKey(b, NULL, NULL, "") : NULL;
    BIO_free(b);
    return key;
}
EVP_PKEY *acme_key_read(const char *pem, size_t len)
{
    if (len > ACME_ACCOUNT_KEY_MAX)
        return NULL;
    EVP_PKEY *key = acme_pem_read(pem, len);
    char jwk[160];
    if (key && acme_jwk(key, jwk)) {
        EVP_PKEY_free(key);
        return NULL;
    }
    return key;
}
size_t acme_key_pem(EVP_PKEY *key, char out[ACME_ACCOUNT_KEY_MAX])
{
    BIO *b = BIO_new(BIO_s_mem());
    char *pem = NULL;
    long n = b && PEM_write_bio_PrivateKey_traditional(b, key, NULL, NULL, 0, NULL, NULL)
        ? BIO_get_mem_data(b, &pem)
        : 0;
    size_t len = n > 0 && n <= ACME_ACCOUNT_KEY_MAX ? (size_t)n : 0;
    if (len)
        memcpy(out, pem, len);
    if (pem && n > 0)
        OPENSSL_cleanse(pem, (size_t)n);
    BIO_free(b);
    return len;
}
size_t acme_base64(char *out, size_t cap, const void *data, size_t len)
{
    if (len > ACME_JWS_MAX || cap < 4 * ((len + 2) / 3) + 1)
        return 0;
    return base64_encode_as(out, data, len, BASE64_RAW_URL);
}
int acme_jwk(EVP_PKEY *key, char out[160])
{
    char group[32], x[45], y[45];
    uint8_t pub[65];
    size_t n;
    if (!EVP_PKEY_is_a(key, "EC") ||
        !EVP_PKEY_get_utf8_string_param(key, OSSL_PKEY_PARAM_GROUP_NAME, group, sizeof group, &n) ||
        strcmp(group, "prime256v1") != 0 ||
        !EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof pub, &n) ||
        n != sizeof pub || pub[0] != 4)
        return -1;
    acme_base64(x, sizeof x, pub + 1, 32);
    acme_base64(y, sizeof y, pub + 33, 32);
    fmt(out, 160, "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"%s\",\"y\":\"%s\"}", x, y);
    return 0;
}
int acme_key_authorization(EVP_PKEY *key, const char *token, uint8_t digest[32])
{
    char jwk[160], thumb[45], auth[512];
    if (acme_jwk(key, jwk) || !EVP_Digest(jwk, strlen(jwk), digest, NULL, EVP_sha256(), NULL))
        return -1;
    acme_base64(thumb, sizeof thumb, digest, 32);
    size_t len = fmt(auth, sizeof auth, "%s.%s", token, thumb);
    return len < sizeof auth && EVP_Digest(auth, len, digest, NULL, EVP_sha256(), NULL) ? 0 : -1;
}
int acme_dns_record(EVP_PKEY *key, const char *token, char out[44])
{
    uint8_t digest[32];
    if (acme_key_authorization(key, token, digest))
        return -1;
    char encoded[45];
    acme_base64(encoded, sizeof encoded, digest, sizeof digest);
    memcpy(out, encoded, 44);
    return 0;
}
static int signature(EVP_PKEY *key, const char *data, size_t len, char out[89])
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned char der[80], raw[64];
    size_t n = sizeof der;
    int ok = ctx && EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, key) &&
        EVP_DigestSign(ctx, der, &n, (const unsigned char *)data, len);
    const unsigned char *p = der;
    ECDSA_SIG *sig = ok ? d2i_ECDSA_SIG(NULL, &p, (long)n) : NULL;
    ok = sig && BN_bn2binpad(ECDSA_SIG_get0_r(sig), raw, 32) == 32 &&
        BN_bn2binpad(ECDSA_SIG_get0_s(sig), raw + 32, 32) == 32;
    if (ok)
        acme_base64(out, 89, raw, sizeof raw);
    ECDSA_SIG_free(sig);
    EVP_MD_CTX_free(ctx);
    return ok ? 0 : -1;
}
size_t acme_jws(const struct acme_sign *s, char out[ACME_JWS_MAX])
{
    char header[1536], encoded[2049], input[ACME_JWS_MAX], sig[89], jwk[160];
    struct json_w w;
    json_w_init(&w, header, sizeof header);
    json_obj(&w);
    json_key_str(&w, "alg", "ES256");
    if (s->kid)
        json_key_str(&w, "kid", s->kid);
    else {
        if (acme_jwk(s->key, jwk))
            return 0;
        json_key(&w, "jwk");
        json_raw(&w, jwk, strlen(jwk));
    }
    json_key_str(&w, "nonce", s->nonce);
    json_key_str(&w, "url", s->url);
    json_obj_end(&w);
    if (w.overflow || !acme_base64(encoded, sizeof encoded, header, w.len))
        return 0;
    size_t hlen = strlen(encoded);
    memcpy(input, encoded, hlen);
    input[hlen] = '.';
    size_t plen = strlen(s->payload);
    if (plen && !acme_base64(input + hlen + 1, sizeof input - hlen - 1, s->payload, plen))
        return 0;
    if (!plen)
        input[hlen + 1] = 0;
    if (signature(s->key, input, strlen(input), sig))
        return 0;
    json_w_init(&w, out, ACME_JWS_MAX);
    json_obj(&w);
    json_key_str(&w, "protected", encoded);
    json_key_str(&w, "payload", input + hlen + 1);
    json_key_str(&w, "signature", sig);
    json_obj_end(&w);
    return w.overflow ? 0 : w.len;
}
