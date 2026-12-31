/* OpenSSL client over a caller-owned transport, with bounded record scratch. */
#ifndef SUBSCALE_TLS_H
#define SUBSCALE_TLS_H
#include "base/byte_sink.h"
#include "crypto/x509.h"
#include <openssl/types.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
struct ssl_method_st;           /* SSL_METHOD, which <openssl/ssl.h> declares */
#define TLS_MAX_PLAINTEXT 16384 /* one record's plaintext (RFC 8446 section 5.1) */
#define TLS_BUFFER_SIZE (TLS_MAX_PLAINTEXT + 256 + 5)
#define TLS_BIO_SIZE 2048 /* each direction of a connection's BIO pair */
enum tls_state {
    TLS_HANDSHAKE,
    TLS_READY,
    TLS_CLOSED,
    TLS_FAILED
};
/* Why a connection failed; every TLS function returns one (or a callback's result). */
enum tls_error {
    TLS_PROTOCOL = -20,
    TLS_RECORD = -21,
    TLS_AUTH = -22,
    TLS_SIZE = -23,
    TLS_IO = -24,
    TLS_VERSION = -25
};
struct tls_options {
    const char *server_name; /* SNI, independent of verify.hostname for CertName. */
    const uint8_t *alpn;
    size_t alpn_len; /* TLS length-prefixed protocol names. */
    struct x509_options verify;
    int minimum_version; /* Zero uses the shared TLS 1.2 minimum. */
};
/* An explicit verify.hostname supplies absent SNI; absent, SNI is the name verified. */
struct tls_callbacks {
    /* Return zero after consuming all bytes. Neither callback may call feed. */
    byte_sink_fn *write;
    byte_sink_fn *data;
};
struct tls_conn {
    struct x509_options verify;
    struct tls_callbacks cb;
    void *ctx;
    uint8_t *buffer;
    size_t capacity;
    SSL *ssl;
    BIO *wire;
    enum tls_state state;
    enum tls_error error; /* 0 until the connection fails */
    int close_sent;
    X509 *rejected; /* the certificate verification rejected, for tls_verify_error */
    uint8_t alpn[256];
    size_t alpn_len;
};
/* Options for a client of the HTTPS server named host, which it verifies as Go's default
 * client does: against the roots in $SSL_CERT_FILE when that is set, else the system's. */
struct tls_options tls_https_options(const char *host, const uint8_t *alpn, size_t alpn_len);
/* Options and their pointers must remain live until tls_destroy, which releases
 * library-owned state. Init requires a fresh or destroyed connection and emits
 * ClientHello. Buffer is exclusive; callback data lives only during the call.
 * Feed accepts any fragmentation. Errors are sticky. */
int tls_init(struct tls_conn *c, const struct tls_options *options, const struct tls_callbacks *cb,
             void *ctx, uint8_t *buffer, size_t capacity);
/* Clear OpenSSL's plaintext storage after a successful initialization and before I/O. */
void tls_cleanse_plaintext(struct tls_conn *c);
int tls_feed(struct tls_conn *c, const uint8_t *p, size_t n);
/* TCP EOF: TLS_PROTOCOL inside a record or with plaintext unread (Go's io.ErrUnexpectedEOF);
 * otherwise passes EOF to the data callback as (NULL, 0) and returns its result. */
int tls_feed_eof(struct tls_conn *c);
int tls_write(struct tls_conn *c, const uint8_t *p, size_t n);
int tls_close(struct tls_conn *c);
void tls_destroy(struct tls_conn *c);
/* Before tls_destroy, for a buffer in .bss: discard its whole pages instead of faulting unused
 * receive storage merely to wipe it, and wipe its edges, whose pages hold other live state. */
void tls_discard_buffer(struct tls_conn *c);
/* A context with the shared policy: OpenSSL started without the system config, TLS 1.2 or
 * later, Go's default cipher suites, no compression, renegotiation or session cache, and
 * peer chains bounded by TLS_BUFFER_SIZE. NULL on failure; the caller adds its role. */
SSL_CTX *tls_context_new(const struct ssl_method_st *method);
/* Install one PEM key and a leaf-first PEM certificate chain on a server connection. */
int tls_use_pem(SSL *ssl, const char *cert, size_t cert_len, const char *key_pem, size_t key_len);
/* After the handshake: whether ALPN selected protocol, e.g. "h2"; "" when none was.
 * Inline, so a literal protocol's length is a constant. */
/* Whether the handshake finished and the connection is open for application data. */
static inline int tls_ready(const struct tls_conn *c)
{
    return c->state == TLS_READY;
}
/* Whether the peer closed the connection with close_notify. */
static inline int tls_closed(const struct tls_conn *c)
{
    return c->state == TLS_CLOSED;
}
/* Why the connection failed, or 0 while it has not. */
static inline enum tls_error tls_failure(const struct tls_conn *c)
{
    return c->error;
}
static inline int tls_alpn_is(const struct tls_conn *c, const char *protocol)
{
    size_t n = strlen(protocol);
    return c->alpn_len == n && !memcmp(c->alpn, protocol, n);
}
/* After the handshake: the negotiated version (SSL_version), and the peer chain's
 * certificate i, the leaf first, as its subject common name and serial; -1 past the end. */
int tls_version(const struct tls_conn *c);
int tls_peer_cert(const struct tls_conn *c, int i, char *cn, size_t cap, long *serial);
/* After a failure: when certificate verification rejected the peer, Go tlsdial's wording
 * for it in out and 0; otherwise -1. */
int tls_verify_error(const struct tls_conn *c, char *out, size_t cap);
#endif
