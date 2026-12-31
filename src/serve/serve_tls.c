/* Drive process-wide OpenSSL contexts directly over nonblocking conn transports. */
#include "serve/serve_tls.h"
#include "acme/acme.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "crypto/x509.h"
#include "metrics/metrics_serve.h"
#include "proto/tls.h"
#include "serve/serve.h"
#include "serve/serve_internal.h"
#include "serve/serve_tls_internal.h"
#include <errno.h>
#include <limits.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>
#include <openssl/types.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

static struct serve_tls serve_tls_slots[2 * SERVE_CONNS];
static SSL_CTX *serve_tls_context[2];
static BIO_METHOD *serve_tls_bio;

static int bio_read(BIO *bio, char *out, int len)
{
    BIO_clear_retry_flags(bio);
    const struct serve_tls *t = BIO_get_data(bio);
    ssize_t n = conn_read(t->transport, out, (size_t)len);
    metrics_serve_count(t->service, METRICS_SERVE_INBOUND, n);
    if (n < 0 && errno == EAGAIN)
        BIO_set_retry_read(bio);
    return (int)n;
}
static int bio_write(BIO *bio, const char *data, int len)
{
    BIO_clear_retry_flags(bio);
    const struct serve_tls *t = BIO_get_data(bio);
    ssize_t n = conn_write(t->transport, data, (size_t)len);
    metrics_serve_count(t->service, METRICS_SERVE_OUTBOUND, n);
    if (n < 0 && errno == EAGAIN)
        BIO_set_retry_write(bio);
    return (int)n;
}
static long bio_ctrl(BIO *bio, int cmd, long arg, void *ptr)
{
    (void)bio;
    (void)arg;
    (void)ptr;
    return cmd == BIO_CTRL_FLUSH;
}
/* Note acme-tls/1 before OpenSSL's version-dependent ALPN and certificate callback order. */
static int hello(SSL *ssl, int *alert, void *arg)
{
    (void)alert;
    (void)arg;
    struct serve_tls *t = SSL_get_app_data(ssl);
    const unsigned char *p;
    size_t n;
    t->acme_offered = 0;
    if (!SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_application_layer_protocol_negotiation, &p,
                                   &n) ||
        n < 2)
        return SSL_CLIENT_HELLO_SUCCESS;
    for (p += 2, n -= 2; n && (size_t)p[0] < n; n -= (size_t)p[0] + 1, p += p[0] + 1)
        t->acme_offered |= p[0] == 10 && !memcmp(p + 1, LIT("acme-tls/1"));
    return SSL_CLIENT_HELLO_SUCCESS;
}
/* HTTPS protocols in wire order, highest preference first. */
static const unsigned char serve_alpn_https[] = "\2h2\10http/1.1";
static int alpn(SSL *ssl, const unsigned char **out, unsigned char *len, const unsigned char *in,
                unsigned inlen, void *arg)
{
    (void)arg;
    struct serve_tls *t = SSL_get_app_data(ssl);
    X509 *cert;
    EVP_PKEY *key;
    if (t->acme_offered &&
        acme_alpn_cert(SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name), &cert, &key)) {
        t->acme = 1;
        *out = (const unsigned char *)"acme-tls/1";
        *len = 10;
        return SSL_TLSEXT_ERR_OK;
    }
    if (!t->http)
        return SSL_TLSEXT_ERR_NOACK;
    unsigned char *selected = NULL;
    if (SSL_select_next_proto(&selected, len, serve_alpn_https, sizeof serve_alpn_https - 1, in,
                              inlen) != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    *out = selected;
    return SSL_TLSEXT_ERR_OK;
}
static void free_contexts(void)
{
    for (unsigned i = 0; i < 2; i++) {
        SSL_CTX_free(serve_tls_context[i]);
        serve_tls_context[i] = NULL;
    }
}
static int contexts(void)
{
    if (serve_tls_context[0])
        return 0;
    for (unsigned i = 0; i < 2; i++) {
        SSL_CTX *ctx = tls_context_new(i ? TLS_client_method() : TLS_server_method());
        if (!ctx) {
            free_contexts();
            return -1;
        }
        SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
        if (!i) {
            SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
            SSL_CTX_set_num_tickets(ctx, 0);
            SSL_CTX_set_client_hello_cb(ctx, hello, NULL);
            SSL_CTX_set_cert_cb(ctx, serve_tls_certificate, NULL);
            SSL_CTX_set_alpn_select_cb(ctx, alpn, NULL);
        } else {
            SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
            SSL_CTX_set_cert_verify_callback(ctx, x509_verify, NULL);
        }
        serve_tls_context[i] = ctx;
    }
    BIO_METHOD *method = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "serve conn");
    if (!method || !BIO_meth_set_read(method, bio_read) || !BIO_meth_set_write(method, bio_write) ||
        !BIO_meth_set_ctrl(method, bio_ctrl)) {
        BIO_meth_free(method);
        free_contexts();
        return -1;
    }
    serve_tls_bio = method;
    return 0;
}
/* A TLS slot for s's side, in the context for that side: a server toward the client, a
 * client toward the backend. */
static struct serve_tls *create(struct serve_stream *s, enum serve_side side)
{
    if (contexts())
        return NULL;
    struct conn *c = serve_stream_side(s, side);
    for (unsigned i = 0; i < 2 * SERVE_CONNS; i++) {
        struct serve_tls *t = &serve_tls_slots[i];
        if (t->transport)
            continue;
        memset(t, 0, sizeof *t);
        t->ssl = SSL_new(serve_tls_context[side]);
        BIO *bio = BIO_new(serve_tls_bio);
        if (!t->ssl || !bio) {
            SSL_free(t->ssl);
            BIO_free(bio);
            return NULL;
        }
        t->transport = c;
        BIO_set_data(bio, t);
        BIO_set_init(bio, 1);
        SSL_set_bio(t->ssl, bio, bio);
        SSL_set_app_data(t->ssl, t);
        if (side == SERVE_BACKEND)
            SSL_set_connect_state(t->ssl);
        else
            SSL_set_accept_state(t->ssl);
        s->tls[side] = t;
        return t;
    }
    return NULL;
}
int serve_tls_server(struct serve_stream *s, uint16_t port, const char *name)
{
    if (strlen(name) >= sizeof serve_tls_slots[0].name)
        return -1;
    struct serve_tls *t = create(s, SERVE_CLIENT);
    if (!t)
        return -1;
    t->port = port;
    t->service = s->service;
    t->http = !*name;
    memcpy(t->name, name, strlen(name) + 1);
    return 0;
}
int serve_tls_client(struct serve_stream *s, const char *name, int insecure)
{
    struct serve_tls *t = create(s, SERVE_BACKEND);
    if (!t)
        return -1;
    if (fmt_copy(t->name, sizeof t->name, name) >= sizeof t->name)
        return -1;
    t->verify = (struct x509_options){.mode = insecure ? X509_INSECURE : X509_VERIFY_CHAIN,
                                      .hostname = t->name};
    struct netaddr ip;
    if (x509_configure(t->ssl, &t->verify) ||
        (netaddr_parse(&ip, name) && !SSL_set_tlsext_host_name(t->ssl, name)))
        return -1;
    return SSL_set_alpn_protos(t->ssl, serve_alpn_https, sizeof serve_alpn_https - 1) ? -1 : 0;
}
static int result(struct serve_tls *t, int rc)
{
    int error = SSL_get_error(t->ssl, rc);
    if (error == SSL_ERROR_ZERO_RETURN)
        return 0;
    errno = error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE ||
            error == SSL_ERROR_WANT_X509_LOOKUP
        ? EAGAIN
        : EIO;
    return -1;
}
enum serve_step serve_tls_handshake(struct serve_stream *s, enum serve_side side)
{
    struct serve_tls *t = s->tls[side];
    if (!t || SSL_is_init_finished(t->ssl))
        return SERVE_STEP_DONE;
    ERR_clear_error();
    int rc = SSL_do_handshake(t->ssl);
    if (rc == 1) {
        loop_timer_stop(&t->timer);
        /* Renegotiation and tickets are disabled on the Serve server. It no longer
         * needs the chain and key that the certificate callback loaded for this SSL. */
        if (side == SERVE_CLIENT)
            SSL_certs_clear(t->ssl);
        /* Go's HTTP server returns after negotiating a protocol it has no handler for. */
        return t->acme && t->http ? SERVE_STEP_FAILED : SERVE_STEP_DONE;
    }
    int n = result(t, rc);
    return n < 0 && errno == EAGAIN ? SERVE_STEP_WAIT : SERVE_STEP_FAILED;
}
const char *serve_tls_name(struct serve_stream *s, enum serve_side side)
{
    struct serve_tls *t = s->tls[side];
    return t ? t->name : NULL;
}
int serve_tls_h2(const struct serve_stream *s, enum serve_side side)
{
    const struct serve_tls *t = s->tls[side];
    const unsigned char *protocol;
    unsigned len;
    if (!t)
        return 0;
    SSL_get0_alpn_selected(t->ssl, &protocol, &len);
    return len == 2 && !memcmp(protocol, LIT("h2"));
}
unsigned serve_tls_h2_prohibited(const struct serve_stream *s)
{
    const struct serve_tls *t = s->tls[SERVE_CLIENT];
    const SSL_CIPHER *cipher = t ? SSL_get_current_cipher(t->ssl) : NULL;
    unsigned id = cipher ? SSL_CIPHER_get_protocol_id(cipher) : 0;
    /* Of the suites proto/tls.c offers, RFC 9113 prohibits the TLS 1.2 ECDHE CBC ones. Like
     * Go, check a list of IDs. */
    return id == 0xc009 || id == 0xc00a || id == 0xc013 || id == 0xc014 ? id : 0;
}
ssize_t serve_read(struct serve_stream *s, enum serve_side side, void *data, size_t len)
{
    struct serve_tls *t = s->tls[side];
    if (!t) {
        ssize_t n = conn_read(serve_stream_side(s, side), data, len);
        if (side == SERVE_CLIENT)
            metrics_serve_count(s->service, METRICS_SERVE_INBOUND, n);
        return n;
    }
    if (serve_tls_handshake(s, side) != SERVE_STEP_DONE)
        return -1;
    ERR_clear_error();
    int n = SSL_read(t->ssl, data, len > INT_MAX ? INT_MAX : (int)len);
    return n > 0 ? n : result(t, n);
}
ssize_t serve_write(struct serve_stream *s, enum serve_side side, const void *data, size_t len)
{
    struct serve_tls *t = s->tls[side];
    if (!t) {
        ssize_t n = conn_write(serve_stream_side(s, side), data, len);
        if (side == SERVE_CLIENT)
            metrics_serve_count(s->service, METRICS_SERVE_OUTBOUND, n);
        return n;
    }
    if (serve_tls_handshake(s, side) != SERVE_STEP_DONE)
        return -1;
    ERR_clear_error();
    int n = SSL_write(t->ssl, data, len > INT_MAX ? INT_MAX : (int)len);
    return n > 0 ? n : result(t, n);
}
void serve_close(struct serve_stream *s, enum serve_side side)
{
    struct serve_tls *t = s->tls[side];
    if (t) {
        acme_cancel(t);
        loop_timer_stop(&t->timer);
        if (SSL_is_init_finished(t->ssl))
            (void)SSL_shutdown(t->ssl);
        SSL_free(t->ssl);
        t->transport = NULL;
        s->tls[side] = NULL;
    }
    conn_close(serve_stream_side(s, side));
}

void serve_tls_move_backend(struct serve_stream *dst, struct serve_stream *src)
{
    struct conn *back = serve_stream_side(dst, SERVE_BACKEND);
    struct serve_tls *t = src->tls[SERVE_BACKEND];
    dst->tls[SERVE_BACKEND] = t;
    src->tls[SERVE_BACKEND] = NULL;
    t->transport = back;
    conn_move(back, serve_stream_side(src, SERVE_BACKEND));
}
