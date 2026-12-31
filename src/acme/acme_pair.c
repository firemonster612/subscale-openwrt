/* Validate cached certificate pairs and check a caller's minimum remaining validity. */
#include "acme/acme_pair.h"
#include "acme/acme_crypto.h"
#include "acme/acme_order.h"
#include "base/calendar.h"
#include "crypto/x509.h"
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/safestack.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int64_t cert_time(const ASN1_TIME *t)
{
    struct tm utc;
    if (!ASN1_TIME_to_tm(t, &utc))
        return 0;
    return calendar_days(utc.tm_year + 1900, (unsigned)utc.tm_mon + 1, (unsigned)utc.tm_mday) *
        86400 +
        (int64_t)utc.tm_hour * 3600 + (int64_t)utc.tm_min * 60 + utc.tm_sec;
}
static int debug_trust(int ok, X509_STORE_CTX *ctx)
{
    int error = X509_STORE_CTX_get_error(ctx);
    return ok || error == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY ||
        error == X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT ||
        error == X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN ||
        error == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT ||
        error == X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE;
}
static int verify_chain(X509 *leaf, STACK_OF(X509) * chain, const char *domain, int64_t now)
{
    X509_STORE *roots = x509_roots(NULL);
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    int ok = roots && ctx && X509_STORE_CTX_init(ctx, roots, leaf, chain) &&
        X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_SSL_SERVER);
    if (ok) {
        X509_VERIFY_PARAM *p = X509_STORE_CTX_get0_param(ctx);
        X509_VERIFY_PARAM_set_time(p, (time_t)now);
        X509_VERIFY_PARAM_set_hostflags(
            p, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        if (!acme_directory_is_production())
            X509_STORE_CTX_set_verify_cb(ctx, debug_trust);
        ok = X509_VERIFY_PARAM_set1_host(p, domain, 0) && X509_verify_cert(ctx) == 1;
    }
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(roots);
    return ok;
}
int acme_pair_load_validity(const char *domain, struct acme_pair *pair, int64_t now)
{
    if (pair->cert_len > ACME_BODY_MAX || pair->key_len > ACME_KEY_MAX)
        return 0;
    BIO *b = BIO_new_mem_buf(pair->cert, (int)pair->cert_len);
    STACK_OF(X509) *chain = sk_X509_new_null();
    X509 *leaf = b ? PEM_read_bio_X509(b, NULL, NULL, NULL) : NULL;
    EVP_PKEY *key = acme_pem_read(pair->key, pair->key_len);
    int count = 1;
    int ok = leaf && key && chain &&
        (EVP_PKEY_is_a(key, "RSA") || EVP_PKEY_is_a(key, "EC") || EVP_PKEY_is_a(key, "ED25519")) &&
        X509_check_private_key(leaf, key);
    while (ok && BIO_ctrl_pending(b) > 1) {
        X509 *next = PEM_read_bio_X509(b, NULL, NULL, NULL);
        if (!next || ++count > X509_MAX_CHAIN || !sk_X509_push(chain, next)) {
            X509_free(next);
            ok = 0;
            break;
        }
    }
    if (ok) {
        pair->not_before = cert_time(X509_get0_notBefore(leaf));
        pair->not_after = cert_time(X509_get0_notAfter(leaf));
        ok = now >= pair->not_before && now <= pair->not_after &&
            verify_chain(leaf, chain, domain, now);
    }
    EVP_PKEY_free(key);
    X509_free(leaf);
    sk_X509_pop_free(chain, X509_free);
    BIO_free(b);
    return ok;
}
int acme_pair_renew(const struct acme_pair *pair, int64_t now, int64_t validity_ns)
{
    return pair->not_after - now < validity_ns / 1000000000 ||
        (pair->not_after - now == validity_ns / 1000000000 && validity_ns % 1000000000 > 0);
}
