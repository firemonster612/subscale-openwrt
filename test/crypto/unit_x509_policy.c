/* X.509 verification fails closed on allocation errors and follows hostname rules. */
#include "../support/check.h"
#include "base/fmt.h"
#include "base/log.h"
#include "crypto/x509.h"
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdlib.h>
#include <string.h>

static int fail_at = -1, allocations;
static const char *failed_file;
static int allocation_fails(const char *file)
{
    if (allocations++ != fail_at)
        return 0;
    failed_file = file;
    return 1;
}
static void *allocate(size_t n, const char *file, int line)
{
    (void)line;
    return allocation_fails(file) ? NULL : malloc(n);
}
static void *resize(void *p, size_t n, const char *file, int line)
{
    (void)line;
    return allocation_fails(file) ? NULL : realloc(p, n);
}
static void release(void *p, const char *file, int line)
{
    (void)file;
    (void)line;
    free(p);
}
__attribute__((constructor(101))) static void memory_init(void)
{
    CHECK(CRYPTO_set_mem_functions(allocate, resize, release));
}
static X509 *certificate(const char *names)
{
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    X509 *cert = X509_new();
    CHECK(key && cert);
    CHECK(X509_set_version(cert, 2));
    CHECK(ASN1_INTEGER_set(X509_get_serialNumber(cert), 1));
    CHECK(ASN1_TIME_set(X509_getm_notBefore(cert), 1767225600));
    CHECK(ASN1_TIME_set(X509_getm_notAfter(cert), 2082758400));
    CHECK(X509_set_pubkey(cert, key));
    X509_EXTENSION *san = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, names);
    CHECK(san && X509_add_ext(cert, san, -1));
    X509_EXTENSION_free(san);
    CHECK(X509_sign(cert, key, NULL));
    EVP_PKEY_free(key);
    return cert;
}
static int verify(SSL *ssl, X509 *cert, int fault)
{
    X509_STORE *roots = X509_STORE_new();
    STACK_OF(X509) *untrusted = sk_X509_new_null();
    X509_STORE_CTX *store = X509_STORE_CTX_new();
    CHECK(roots && untrusted && store && sk_X509_push(untrusted, cert));
    CHECK(X509_STORE_CTX_init(store, roots, cert, untrusted));
    CHECK(X509_VERIFY_PARAM_set1(X509_STORE_CTX_get0_param(store), SSL_get0_param(ssl)));
    CHECK(X509_STORE_CTX_set_ex_data(store, SSL_get_ex_data_X509_STORE_CTX_idx(), ssl));
    allocations = 0;
    fail_at = fault;
    failed_file = NULL;
    int ok = x509_verify(store, NULL);
    fail_at = -1;
    X509_STORE_CTX_free(store);
    sk_X509_free(untrusted);
    X509_STORE_free(roots);
    ERR_clear_error();
    return ok;
}
static void test_names(SSL_CTX *ctx)
{
    const struct {
        const char *san, *host;
        int want;
    } cases[] = {
        {"*.test", ".test", 0},
        {"-derp.test", "-derp.test.", 0},
        {"*.test.", "derp.test.", 0},
        {"*.test", "derp.test..", 0},
        {"*.test", "derp.test.", 1},
        {"*.TEST", "DERP.test", 1},
        {"-derp.test", "-DERP.test", 1},
        {"derp.test.", "DERP.test.", 1},
        {"derp..test", "DERP..test", 1},
        {"*.test", "sub.derp.test", 0},
        {"der*.test", "derp.test", 0},
        {"derp.*", "derp.test", 0},
        {"*", "derp", 0},
        {".", ".", 0},
        {"*.test", "-derp.test", 0},
        {"*.test", "_derp.test", 1},
    };
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        char san[128];
        fmt(san, sizeof san, "DNS:%s", cases[i].san);
        X509 *cert = certificate(san);
        uint8_t digest[32];
        unsigned n;
        CHECK(X509_digest(cert, EVP_sha256(), digest, &n) && n == sizeof digest);
        struct x509_options options = {.mode = X509_VERIFY_PIN,
                                       .hostname = cases[i].host,
                                       .now = 1800000000,
                                       .cert_sha256 = digest};
        SSL *ssl = SSL_new(ctx);
        CHECK(ssl && !x509_configure(ssl, &options));
        int ok = verify(ssl, cert, -1);
        if (ok != cases[i].want)
            log_printf("SAN=%s host=%s accept=%d want=%d", cases[i].san, cases[i].host, ok,
                       cases[i].want);
        CHECK(ok == cases[i].want);
        SSL_free(ssl);
        X509_free(cert);
    }
}
int main(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    X509 *cert = certificate("DNS:localhost,DNS:*.test,IP:127.0.0.1");
    uint8_t digest[32];
    unsigned n;
    CHECK(ctx && X509_digest(cert, EVP_sha256(), digest, &n) && n == sizeof digest);
    struct x509_options options = {
        .mode = X509_VERIFY_PIN, .now = 1800000000, .cert_sha256 = digest};
    const char *hosts[] = {"127.0.0.2", "wrong.invalid", "127.0.0.1", "localhost", "derp.test"};
    for (unsigned i = 0; i < sizeof hosts / sizeof hosts[0]; i++) {
        SSL *ssl = SSL_new(ctx);
        CHECK(ssl);
        options.hostname = hosts[i];
        CHECK(x509_configure(ssl, &options) == 0);
        CHECK(verify(ssl, cert, -1) == (i >= 2));
        int count = allocations;
        CHECK(count > 0);
        for (int fault = 0; fault < count; fault++) {
            int ok = verify(ssl, cert, fault);
            /* OpenSSL 3.0 can retry a failed digest name lookup. Still require the pin. */
            if (ok && i >= 2 && failed_file && !strcmp(failed_file, "crypto/core_namemap.c")) {
                digest[0] ^= 1;
                CHECK(!verify(ssl, cert, fault));
                digest[0] ^= 1;
                continue;
            }
            if (ok)
                log_printf("allocation failure accepted host=%s fault=%d/%d\n", hosts[i], fault,
                           count);
            CHECK(!ok);
        }
        SSL_free(ssl);
    }
    test_names(ctx);
    SSL_CTX_free(ctx);
    X509_free(cert);
    return 0;
}
