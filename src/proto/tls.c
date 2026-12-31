/* Drive OpenSSL through a bounded BIO pair without touching the transport. */
#include "proto/tls.h"
#include "base/netaddr.h"
#include "base/pages.h"
#include "crypto/crypto.h"
#include "crypto/x509.h"
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/opensslv.h>
#include <openssl/pem.h>
#include <openssl/prov_ssl.h>
#include <openssl/safestack.h>
#include <openssl/ssl.h>
#include <openssl/sslerr.h>
#include <openssl/tls1.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* AGENTS.md bounds each direction of a connection's BIO pair at 2 KiB. */
_Static_assert(TLS_BIO_SIZE <= 2048, "BIOs at 2 KiB each way");
/* Go's default ECDHE suites exclude the opt-in RSA key exchange and 3DES suites. */
static const char tls_cipher_list[] = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
                                      "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
                                      "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
                                      "ECDHE-ECDSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA:"
                                      "ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA";

static SSL_CTX *tls_context;

static int fail(struct tls_conn *c, enum tls_error error)
{
    c->state = TLS_FAILED;
    c->error = error;
    return error;
}
SSL_CTX *tls_context_new(const struct ssl_method_st *method)
{
    /* Crypto startup skips the global digest registry. X.509's signature
     * strength checks still look up these names, even with provider-backed TLS. */
    if (!OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) || !EVP_add_digest(EVP_sha1()) ||
        !EVP_add_digest(EVP_sha256()) || !EVP_add_digest(EVP_sha384()) ||
        !EVP_add_digest(EVP_sha512()))
        return NULL;
    SSL_CTX *ctx = SSL_CTX_new(method);
    if (!ctx || !SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) ||
        !SSL_CTX_set_cipher_list(ctx, tls_cipher_list)) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_mode(ctx, SSL_MODE_RELEASE_BUFFERS);
    SSL_CTX_set_max_cert_list(ctx, TLS_BUFFER_SIZE);
    return ctx;
}
int tls_use_pem(SSL *ssl, const char *cert, size_t cert_len, const char *key_pem, size_t key_len)
{
    if (cert_len > TLS_BUFFER_SIZE || key_len > TLS_BUFFER_SIZE)
        return 0;
    BIO *certs = BIO_new_mem_buf(cert, (int)cert_len);
    BIO *keys = BIO_new_mem_buf(key_pem, (int)key_len);
    X509 *leaf = certs ? PEM_read_bio_X509(certs, NULL, NULL, NULL) : NULL;
    EVP_PKEY *key = keys ? PEM_read_bio_PrivateKey(keys, NULL, NULL, (void *)"") : NULL;
    int ok = leaf && key && SSL_use_certificate(ssl, leaf) && SSL_use_PrivateKey(ssl, key) &&
        SSL_check_private_key(ssl) && SSL_clear_chain_certs(ssl);
    for (unsigned i = 1; ok; i++) {
        X509 *entry = PEM_read_bio_X509(certs, NULL, NULL, NULL);
        if (!entry)
            break;
        ok = i < X509_MAX_CHAIN && SSL_add1_chain_cert(ssl, entry);
        X509_free(entry);
    }
    X509_free(leaf);
    EVP_PKEY_free(key);
    BIO_free(certs);
    BIO_free(keys);
    ERR_clear_error();
    return ok;
}
static int context_init(void)
{
    if (tls_context)
        return 0;
    SSL_CTX *ctx = tls_context_new(TLS_client_method());
    if (!ctx)
        return TLS_IO;
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    /* Go advertises every hybrid, but sends only the first hybrid and X25519
     * shares. Other groups are available through HelloRetryRequest. */
    const char *groups = "*X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:"
                         "*X25519:P-256:P-384:P-521";
#else
    const char *groups = "X25519:P-256:P-384:P-521";
#endif
    if (!SSL_CTX_set1_groups_list(ctx, groups)) {
        SSL_CTX_free(ctx);
        return TLS_PROTOCOL;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_cert_verify_callback(ctx, x509_verify, NULL);
    tls_context = ctx;
    return 0;
}
/* Keep the BIO pair empty between library operations. The small stack buffer
 * leaves the caller's plaintext buffer intact during reentrant tls_write. */
static int drain(struct tls_conn *c)
{
    uint8_t out[TLS_BIO_SIZE];
    while (BIO_ctrl_pending(c->wire)) {
        int n = BIO_read(c->wire, out, sizeof out);
        if (n <= 0 || c->cb.write(c->ctx, out, (size_t)n))
            return fail(c, TLS_IO);
    }
    return 0;
}
static int error_code(struct tls_conn *c)
{
    int error = SSL_get_verify_result(c->ssl) == X509_V_OK ? TLS_PROTOCOL : TLS_AUTH;
    unsigned long queued;
    while ((queued = ERR_get_error()) != 0) {
        if (ERR_GET_LIB(queued) != ERR_LIB_SSL)
            continue;
        switch (ERR_GET_REASON(queued)) {
        case SSL_R_DECRYPTION_FAILED:
        case SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC:
            error = TLS_AUTH;
            break;
        case SSL_R_WRONG_VERSION_NUMBER:
        case SSL_R_UNKNOWN_PROTOCOL:
            error = TLS_RECORD;
            break;
        case SSL_R_PACKET_LENGTH_TOO_LONG:
        case SSL_R_DATA_LENGTH_TOO_LONG:
        case SSL_R_ENCRYPTED_LENGTH_TOO_LONG:
            error = TLS_SIZE;
            break;
        default:
            break;
        }
    }
    return error;
}
/* SSL_get_error must immediately follow the SSL operation on this thread.
 * Capture its queue before transport callbacks can enter another TLS client. */
static int result(struct tls_conn *c, int error)
{
    int failure =
        error == SSL_ERROR_SSL || error == SSL_ERROR_SYSCALL ? error_code(c) : TLS_PROTOCOL;
    if (drain(c))
        return c->error;
    if (error == SSL_ERROR_NONE || error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE)
        return 0;
    if (error == SSL_ERROR_ZERO_RETURN) {
        c->state = TLS_CLOSED;
        return 0;
    }
    return fail(c, failure);
}
static int drive(struct tls_conn *c)
{
    for (;;) {
        ERR_clear_error();
        if (c->state != TLS_READY) {
            int rc = SSL_do_handshake(c->ssl);
            int error = rc > 0 ? SSL_ERROR_NONE : SSL_get_error(c->ssl, rc);
            if (result(c, error))
                return c->error;
            if (error == SSL_ERROR_WANT_WRITE)
                continue;
            if (error == SSL_ERROR_WANT_READ)
                return 0;
            if (c->state == TLS_CLOSED)
                return 0;
            const uint8_t *alpn;
            unsigned len;
            SSL_get0_alpn_selected(c->ssl, &alpn, &len);
            if (len > sizeof c->alpn)
                return fail(c, TLS_PROTOCOL);
            if (len)
                memcpy(c->alpn, alpn, len);
            c->alpn_len = len;
            c->state = TLS_READY;
        }
        ERR_clear_error();
        int n = SSL_read(c->ssl, c->buffer, (int)c->capacity);
        int error = n > 0 ? SSL_ERROR_NONE : SSL_get_error(c->ssl, n);
        if (result(c, error))
            return c->error;
        if (n > 0) {
            if (c->cb.data && c->cb.data(c->ctx, c->buffer, (size_t)n))
                return fail(c, TLS_IO);
        } else if (error != SSL_ERROR_WANT_WRITE)
            return 0;
    }
}
/* Go omits SNI for IP literals, including bracketed/scoped IPv6. */
static int server_name(SSL *ssl, const char *host)
{
    if (!host || !*host)
        return 1;
    size_t n = strlen(host);
    if (n > 255)
        return 0;
    char text[256];
    memcpy(text, host, n + 1);
    char *p = text;
    if (n >= 2 && text[0] == '[' && text[n - 1] == ']') {
        text[n - 1] = 0;
        p++;
    }
    char *zone = strchr(p, '%');
    if (zone)
        *zone = 0;
    struct netaddr addr;
    if (!netaddr_parse(&addr, p))
        return 1;
    memcpy(text, host, n + 1);
    while (n && text[n - 1] == '.')
        text[--n] = 0;
    return !n || SSL_set_tlsext_host_name(ssl, text);
}
struct tls_options tls_https_options(const char *host, const uint8_t *alpn, size_t alpn_len)
{
    const char *roots = getenv("SSL_CERT_FILE");
    return (struct tls_options){
        .server_name = host,
        .alpn = alpn,
        .alpn_len = alpn_len,
        .verify = {.mode = X509_VERIFY_CHAIN, .roots = roots && *roots ? roots : NULL}};
}
int tls_init(struct tls_conn *c, const struct tls_options *options, const struct tls_callbacks *cb,
             void *ctx, uint8_t *buffer, size_t capacity)
{
    memset(c, 0, sizeof *c);
    c->verify = options->verify;
    c->verify.rejected = &c->rejected;
    c->cb = *cb;
    c->ctx = ctx;
    c->buffer = buffer;
    c->capacity = capacity < TLS_BUFFER_SIZE ? capacity : TLS_BUFFER_SIZE;
    if (!buffer || capacity < TLS_BUFFER_SIZE || !cb->write)
        return fail(c, TLS_SIZE);
    const char *host = options->server_name, *expected = c->verify.hostname;
    if (expected && *expected && (!host || !*host))
        host = expected;
    if (!c->verify.hostname)
        c->verify.hostname = host;
    if (options->alpn_len > 65535 || (options->alpn_len && !options->alpn))
        return fail(c, TLS_PROTOCOL);
    for (size_t i = 0; i < options->alpn_len;) {
        size_t n = options->alpn[i++];
        if (!n || n > options->alpn_len - i)
            return fail(c, TLS_PROTOCOL);
        i += n;
    }
    int rc = context_init();
    if (rc)
        return fail(c, rc);
    c->ssl = SSL_new(tls_context);
    BIO *internal = NULL;
    if (!c->ssl || !BIO_new_bio_pair(&internal, TLS_BIO_SIZE, &c->wire, TLS_BIO_SIZE))
        return fail(c, TLS_IO);
    SSL_set_bio(c->ssl, internal, internal);
    SSL_set_connect_state(c->ssl);
    if (options->minimum_version && !SSL_set_min_proto_version(c->ssl, options->minimum_version))
        return fail(c, TLS_VERSION);
    if (!server_name(c->ssl, host) || x509_configure(c->ssl, &c->verify) ||
        SSL_set_alpn_protos(c->ssl, options->alpn, (unsigned)options->alpn_len))
        return fail(c, TLS_AUTH);
    return drive(c);
}
void tls_cleanse_plaintext(struct tls_conn *c)
{
    SSL_set_options(c->ssl, SSL_OP_CLEANSE_PLAINTEXT);
}
int tls_feed(struct tls_conn *c, const uint8_t *p, size_t n)
{
    if (c->state == TLS_FAILED)
        return c->error;
    while (n) {
        if (c->state == TLS_CLOSED)
            return fail(c, TLS_PROTOCOL);
        size_t count = n > TLS_BIO_SIZE ? TLS_BIO_SIZE : n;
        int used = BIO_write(c->wire, p, (int)count);
        if (used <= 0)
            return fail(c, TLS_IO);
        p += used;
        n -= (size_t)used;
        if (drive(c))
            return c->error;
    }
    return 0;
}
int tls_feed_eof(struct tls_conn *c)
{
    int at_boundary = c->state == TLS_CLOSED ||
        (c->state == TLS_READY && !SSL_has_pending(c->ssl) &&
         !BIO_ctrl_pending(SSL_get_rbio(c->ssl)));
    if (!at_boundary)
        return TLS_PROTOCOL;
    return c->cb.data ? c->cb.data(c->ctx, NULL, 0) : 0;
}
int tls_write(struct tls_conn *c, const uint8_t *p, size_t n)
{
    if (c->state != TLS_READY || c->close_sent)
        return c->error ? c->error : TLS_PROTOCOL;
    while (n) {
        int count = n > TLS_MAX_PLAINTEXT ? TLS_MAX_PLAINTEXT : (int)n;
        ERR_clear_error();
        int used = SSL_write(c->ssl, p, count);
        int error = used > 0 ? SSL_ERROR_NONE : SSL_get_error(c->ssl, used);
        if (result(c, error))
            return c->error;
        if (error == SSL_ERROR_WANT_WRITE)
            continue;
        if (used <= 0)
            return fail(c, TLS_PROTOCOL);
        p += used;
        n -= (size_t)used;
    }
    return 0;
}
int tls_close(struct tls_conn *c)
{
    if (c->state != TLS_READY && c->state != TLS_CLOSED)
        return TLS_PROTOCOL;
    if (c->close_sent)
        return 0;
    for (;;) {
        ERR_clear_error();
        int rc = SSL_shutdown(c->ssl);
        /* Zero means close_notify was sent; waiting for the peer is feed's job. */
        int error = rc < 0 ? SSL_get_error(c->ssl, rc) : SSL_ERROR_NONE;
        if (rc < 0 && result(c, error))
            return c->error;
        if (drain(c))
            return c->error;
        if (error != SSL_ERROR_WANT_WRITE)
            break;
    }
    c->close_sent = 1;
    return 0;
}
int tls_version(const struct tls_conn *c)
{
    return SSL_version(c->ssl);
}
int tls_peer_cert(const struct tls_conn *c, int i, char *cn, size_t cap, long *serial)
{
    STACK_OF(X509) *chain = SSL_get_peer_cert_chain(c->ssl);
    X509 *cert = chain && i < sk_X509_num(chain) ? sk_X509_value(chain, i) : NULL;
    if (!cert)
        return -1;
    if (X509_NAME_get_text_by_NID(X509_get_subject_name(cert), NID_commonName, cn, (int)cap) < 0)
        *cn = 0;
    *serial = ASN1_INTEGER_get(X509_get0_serialNumber(cert));
    return 0;
}
int tls_verify_error(const struct tls_conn *c, char *out, size_t cap)
{
    long code = c->ssl ? SSL_get_verify_result(c->ssl) : X509_V_OK;
    if (code == X509_V_OK)
        return -1;
    x509_error_text(out, cap, code, &c->verify);
    return 0;
}
void tls_discard_buffer(struct tls_conn *c)
{
    if (!c->buffer)
        return;
    uint8_t *last = c->buffer + c->capacity;
    struct pages_span in = pages_interior(c->buffer, c->capacity);
    if (in.start < in.end && !pages_discard(in.start, (size_t)(in.end - in.start))) {
        crypto_wipe(c->buffer, (size_t)(in.start - c->buffer));
        crypto_wipe(in.end, (size_t)(last - in.end));
        c->capacity = 0;
    }
}
void tls_destroy(struct tls_conn *c)
{
    X509_free(c->rejected);
    SSL_free(c->ssl);
    BIO_free(c->wire);
    if (c->buffer)
        crypto_wipe(c->buffer, c->capacity);
    memset(c, 0, sizeof *c);
    c->state = TLS_CLOSED;
}
