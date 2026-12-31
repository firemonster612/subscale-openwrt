/* TLS verification policy and bounded root-bundle loading for OpenSSL. */
#ifndef SUBSCALE_X509_H
#define SUBSCALE_X509_H
#include <openssl/types.h>
#include <stddef.h>
#include <stdint.h>
#define X509_MAX_CHAIN 6
#define X509_ROOT_SIZE 4096
/* How a client checks the server's certificate. */
enum x509_mode {
    X509_VERIFY_CHAIN,               /* a chain to roots whose leaf names hostname */
    X509_VERIFY_CHAIN_OPTIONAL_NAME, /* tlsdial diagnostics, where IP literals have no SNI */
    X509_VERIFY_PIN,                 /* DERP's sha256-raw CertName: one leaf with that digest */
    X509_INSECURE,                   /* no check: Go's InsecureSkipVerify */
    /* Verify for diagnostics. The inner protocol (ts2021 Noise) authenticates the server. */
    X509_INNER_PROTOCOL_AUTHENTICATES
};
struct x509_options {
    enum x509_mode mode;
    uint8_t track_health; /* tlsdial connections with a daemon health tracker */
    const char *hostname; /* required by X509_VERIFY_CHAIN; checked by X509_VERIFY_PIN when set */
    int64_t now;          /* Unix seconds; zero reads CLOCK_REALTIME. */
    union {
        const char *roots;          /* X509_VERIFY_CHAIN: a PEM file, or NULL for the system */
        const uint8_t *cert_sha256; /* X509_VERIFY_PIN: the leaf's full DER, 32 bytes */
    };
    X509 **rejected; /* Set by tls_init: where verification keeps the first rejected certificate. */
};
/* Configure name/time/pin verification; options live until SSL_free. */
int x509_configure(SSL *ssl, struct x509_options *options);
/* SSL_CTX certificate-verification callback, including tlsdial pin policies. */
int x509_verify(X509_STORE_CTX *store, void *arg);
/* Go tlsdial's wording for a rejected certificate and SSL_get_verify_result's code. */
void x509_error_text(char *out, size_t cap, long code, const struct x509_options *options);
/* Bounded system plus baked roots, or a file override. Caller releases its reference. */
X509_STORE *x509_roots(const char *path);
#endif
