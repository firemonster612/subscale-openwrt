/* Check ACME cryptography through the same interface as the order client. */
#include "../support/check.h"
#include "acme/acme.h"
#include "acme/acme_alpn.h"
#include "acme/acme_crypto.h"
#include "base/fmt.h"
#include "proto/json_value.h"
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <string.h>
static void private_key_round_trip(EVP_PKEY *key)
{
    char pem[ACME_ACCOUNT_KEY_MAX];
    size_t n = acme_key_pem(key, pem);
    CHECK(n && !memcmp(pem, "-----BEGIN EC PRIVATE KEY-----", 30));
    EVP_PKEY *copy = acme_key_read(pem, n);
    CHECK(copy && EVP_PKEY_eq(copy, key) == 1);
    EVP_PKEY_free(copy);
}

static void authorization_and_signature(EVP_PKEY *key)
{
    char jwk[160], record[44], signed_json[ACME_JWS_MAX];
    CHECK(!acme_jwk(key, jwk));
    CHECK(!acme_dns_record(key, "token-1", record) && strlen(record) == 43);
    struct acme_sign s = {key, "nonce", "https://ca.test/new-account", NULL, "{}"};
    size_t n = acme_jws(&s, signed_json);
    CHECK(n && json_value_member(signed_json, n, "signature", &n));
}

static void wildcard_csr(EVP_PKEY *key)
{
    uint8_t der[ACME_CSR_MAX];
    size_t n = acme_csr(key, "*.node.ts.net", der);
    const unsigned char *p = der;
    X509_REQ *csr = d2i_X509_REQ(NULL, &p, (long)n);
    CHECK(csr && X509_REQ_verify(csr, key) == 1);
    STACK_OF(X509_EXTENSION) *ext = X509_REQ_get_extensions(csr);
    CHECK(ext && sk_X509_EXTENSION_num(ext) == 1);
    GENERAL_NAMES *names = X509V3_EXT_d2i(sk_X509_EXTENSION_value(ext, 0));
    CHECK(names && sk_GENERAL_NAME_num(names) == 2);
    CHECK(!strcmp((const char *)ASN1_STRING_get0_data(sk_GENERAL_NAME_value(names, 0)->d.dNSName),
                  "*.node.ts.net"));
    CHECK(!strcmp((const char *)ASN1_STRING_get0_data(sk_GENERAL_NAME_value(names, 1)->d.dNSName),
                  "node.ts.net"));
    GENERAL_NAMES_free(names);
    sk_X509_EXTENSION_pop_free(ext, X509_EXTENSION_free);
    X509_REQ_free(csr);
}

static void alpn_challenge(EVP_PKEY *key)
{
    uint8_t digest[32];
    X509 *challenge;
    EVP_PKEY *challenge_key;
    CHECK(!acme_key_authorization(key, "token-1", digest));
    CHECK(!acme_alpn_publish("node.ts.net", digest));
    CHECK(!acme_alpn_cert("other.ts.net", &challenge, &challenge_key));
    CHECK(acme_alpn_cert("node.ts.net", &challenge, &challenge_key));
    CHECK(X509_verify(challenge, challenge_key) == 1 &&
          X509_check_host(challenge, "node.ts.net", 0, 0, NULL) == 1);
    ASN1_OBJECT *oid = OBJ_txt2obj("1.3.6.1.5.5.7.1.31", 1);
    X509_EXTENSION *id = X509_get_ext(challenge, X509_get_ext_by_OBJ(challenge, oid, -1));
    const ASN1_OCTET_STRING *value = id ? X509_EXTENSION_get_data(id) : NULL;
    CHECK(value && X509_EXTENSION_get_critical(id) && ASN1_STRING_length(value) == 34 &&
          !memcmp(ASN1_STRING_get0_data(value) + 2, digest, 32));
    ASN1_OBJECT_free(oid);
    acme_alpn_clear();
    CHECK(!acme_alpn_cert("node.ts.net", &challenge, &challenge_key));
}

int main(void)
{
    EVP_PKEY *key = acme_key_new();
    CHECK(key);
    private_key_round_trip(key);
    authorization_and_signature(key);
    wildcard_csr(key);
    alpn_challenge(key);
    EVP_PKEY_free(key);
    fd_printf(1, "size struct acme_sign: %zu bytes\n", sizeof(struct acme_sign));
    return 0;
}
