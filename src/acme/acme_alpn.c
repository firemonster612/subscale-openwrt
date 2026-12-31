/* Hold the RFC 8737 tls-alpn-01 challenge certificate that serve presents while an order waits. */
/* Ported from Tailscale v1.104.7 (tempfork/acme TLSALPN01ChallengeCert); Copyright (c)
 * Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "acme/acme_alpn.h"
#include "acme/acme.h"
#include "acme/acme_crypto.h"
#include <openssl/asn1.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

static struct {
    X509 *cert;
    EVP_PKEY *key;
    char domain[ACME_DOMAIN_MAX];
} acme_alpn;

void acme_alpn_clear(void)
{
    X509_free(acme_alpn.cert);
    EVP_PKEY_free(acme_alpn.key);
    memset(&acme_alpn, 0, sizeof acme_alpn);
}
/* KeyUsage, ExtKeyUsage, BasicConstraints, SAN, then the critical acmeIdentifier, in Go's order. */
static int extensions(X509 *x, const char *domain, const uint8_t digest[32])
{
    ASN1_BIT_STRING *usage = ASN1_BIT_STRING_new();
    EXTENDED_KEY_USAGE *eku = sk_ASN1_OBJECT_new_null();
    BASIC_CONSTRAINTS *bc = BASIC_CONSTRAINTS_new();
    X509_EXTENSION *san = acme_san(domain), *id = NULL;
    ASN1_OBJECT *oid = OBJ_txt2obj("1.3.6.1.5.5.7.1.31", 1);
    ASN1_OCTET_STRING *value = ASN1_OCTET_STRING_new();
    unsigned char der[34] = {V_ASN1_OCTET_STRING, 32};
    memcpy(der + 2, digest, 32);
    int ok = usage && eku && bc && san && oid && value && ASN1_BIT_STRING_set_bit(usage, 0, 1) &&
        ASN1_BIT_STRING_set_bit(usage, 2, 1) &&
        sk_ASN1_OBJECT_push(eku, OBJ_nid2obj(NID_server_auth)) &&
        ASN1_OCTET_STRING_set(value, der, sizeof der) &&
        (id = X509_EXTENSION_create_by_OBJ(NULL, oid, 1, value)) &&
        X509_add1_ext_i2d(x, NID_key_usage, usage, 1, X509V3_ADD_DEFAULT) == 1 &&
        X509_add1_ext_i2d(x, NID_ext_key_usage, eku, 0, X509V3_ADD_DEFAULT) == 1 &&
        X509_add1_ext_i2d(x, NID_basic_constraints, bc, 1, X509V3_ADD_DEFAULT) == 1 &&
        X509_add_ext(x, san, -1) && X509_add_ext(x, id, -1);
    ASN1_BIT_STRING_free(usage);
    sk_ASN1_OBJECT_free(eku);
    BASIC_CONSTRAINTS_free(bc);
    X509_EXTENSION_free(san);
    X509_EXTENSION_free(id);
    ASN1_OBJECT_free(oid);
    ASN1_OCTET_STRING_free(value);
    return ok;
}
const char *acme_alpn_publish(const char *domain, const uint8_t digest[32])
{
    acme_alpn_clear();
    if (strlen(domain) >= sizeof acme_alpn.domain)
        return "tls-alpn-01 domain exceeds limit";
    EVP_PKEY *key = acme_key_new();
    X509 *x = X509_new();
    X509_NAME *name = x ? X509_get_subject_name(x) : NULL;
    time_t now = time(NULL);
    int ok = key && name && X509_set_version(x, X509_VERSION_3) &&
        ASN1_INTEGER_set(X509_get_serialNumber(x), 1) &&
        X509_time_adj_ex(X509_getm_notBefore(x), 0, 0, &now) &&
        X509_time_adj_ex(X509_getm_notAfter(x), 1, 0, &now) &&
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)domain, -1, -1,
                                   0) &&
        X509_set_issuer_name(x, name) && X509_set_pubkey(x, key) && extensions(x, domain, digest) &&
        X509_sign(x, key, EVP_sha256());
    if (!ok) {
        X509_free(x);
        EVP_PKEY_free(key);
        return "TLSALPN01ChallengeCert: creating certificate";
    }
    acme_alpn.cert = x;
    acme_alpn.key = key;
    memcpy(acme_alpn.domain, domain, strlen(domain) + 1);
    return NULL;
}
int acme_alpn_cert(const char *sni, X509 **cert, EVP_PKEY **key)
{
    if (!acme_alpn.cert || !sni || strcmp(sni, acme_alpn.domain) != 0)
        return 0;
    *cert = acme_alpn.cert;
    *key = acme_alpn.key;
    return 1;
}
