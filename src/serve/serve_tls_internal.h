/* Shared state for serve TLS certificate selection and nonblocking I/O. */
#ifndef SUBSCALE_SERVE_TLS_INTERNAL_H
#define SUBSCALE_SERVE_TLS_INTERNAL_H
#include "crypto/x509.h"
#include "serve/serve_tls.h"
#include <openssl/types.h>
/* Where an HTTPS stream's certificate stands. */
enum serve_tls_cert {
    SERVE_CERT_NONE,    /* not asked for yet */
    SERVE_CERT_PENDING, /* asked for, the handshake waits */
    SERVE_CERT_READY,   /* installed on the stream */
    SERVE_CERT_FAILED
};
struct serve_tls {
    struct conn *transport;
    const char *service;
    SSL *ssl;
    struct x509_options verify;
    struct loop_timer timer;
    uint16_t port;
    uint8_t cert; /* enum serve_tls_cert */
    uint8_t http;
    /* acme_offered: the ClientHello lists acme-tls/1; acme: a tls-alpn-01 challenge answered. */
    uint8_t acme_offered, acme;
    char name[256];
};
int serve_tls_certificate(SSL *ssl, void *arg);
#endif
