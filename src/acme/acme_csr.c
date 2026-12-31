/* Construct Tailscale v1.104.7 certificate requests using OpenSSL X.509. */
#include "acme/acme_crypto.h"
#include "base/lit.h"
#include <openssl/asn1.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/safestack.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdint.h>
#include <string.h>

static int add_name(GENERAL_NAMES *names, const char *domain)
{
    GENERAL_NAME *name = GENERAL_NAME_new();
    ASN1_IA5STRING *dns = ASN1_IA5STRING_new();
    if (!name || !dns || !ASN1_STRING_set(dns, domain, (int)strlen(domain))) {
        GENERAL_NAME_free(name);
        ASN1_IA5STRING_free(dns);
        return 0;
    }
    GENERAL_NAME_set0_value(name, GEN_DNS, dns);
    if (sk_GENERAL_NAME_push(names, name))
        return 1;
    GENERAL_NAME_free(name);
    return 0;
}
static int set_public_key(X509_REQ *req, EVP_PKEY *key)
{
    unsigned char *public = OPENSSL_malloc(65);
    size_t len;
    if (!public)
        return 0;
    if (!EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, public, 65, &len) ||
        len != 65 || public[0] != 4 ||
        !X509_PUBKEY_set0_param(X509_REQ_get_X509_PUBKEY(req),
                                OBJ_nid2obj(NID_X9_62_id_ecPublicKey), V_ASN1_OBJECT,
                                OBJ_nid2obj(NID_X9_62_prime256v1), public, 65)) {
        OPENSSL_free(public);
        return 0;
    }
    return 1;
}
X509_EXTENSION *acme_san(const char *domain)
{
    GENERAL_NAMES *names = sk_GENERAL_NAME_new_null();
    X509_EXTENSION *san = names && add_name(names, domain) &&
            (strncmp(domain, LIT("*.")) != 0 || add_name(names, domain + 2))
        ? X509V3_EXT_i2d(NID_subject_alt_name, 0, names)
        : NULL;
    GENERAL_NAMES_free(names);
    return san;
}
size_t acme_csr(EVP_PKEY *key, const char *domain, uint8_t out[ACME_CSR_MAX])
{
    if (strlen(domain) >= ACME_DOMAIN_MAX)
        return 0;
    X509_REQ *req = X509_REQ_new();
    STACK_OF(X509_EXTENSION) *extensions = sk_X509_EXTENSION_new_null();
    X509_EXTENSION *san = NULL;
    int ok = req && extensions && X509_REQ_set_version(req, 0) && set_public_key(req, key) &&
        X509_NAME_add_entry_by_txt(X509_REQ_get_subject_name(req), "CN", V_ASN1_UTF8STRING,
                                   (const unsigned char *)domain, -1, -1, 0);
    if (ok)
        san = acme_san(domain);
    if (san && sk_X509_EXTENSION_push(extensions, san))
        san = NULL;
    else
        ok = 0;
    ok = ok && X509_REQ_add_extensions(req, extensions) && X509_REQ_sign(req, key, EVP_sha256());
    int n = ok ? i2d_X509_REQ(req, NULL) : 0;
    unsigned char *p = out;
    size_t len = n > 0 && n <= ACME_CSR_MAX && i2d_X509_REQ(req, &p) == n ? (size_t)n : 0;
    X509_EXTENSION_free(san);
    sk_X509_EXTENSION_pop_free(extensions, X509_EXTENSION_free);
    X509_REQ_free(req);
    return len;
}
