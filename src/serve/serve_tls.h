/* Serve's stream transport, plaintext or TLS, bounded by the serve admission pool. */
#ifndef SUBSCALE_SERVE_TLS_H
#define SUBSCALE_SERVE_TLS_H
#include "conn/conn.h"
#include "serve/serve_internal.h"
#include "serveconfig/serve_config.h"
/* Start, keep or stop the certificate refresh for the config serve_current returns. */
void serve_tls_refresh(void);
/* Serve TLS to s's client. Empty name selects HTTPS SNI routing; a fixed name selects TCP
 * TerminateTLS. */
int serve_tls_server(struct serve_stream *s, uint16_t port, const char *name);
/* Speak TLS to s's backend, verifying it as name unless insecure. */
int serve_tls_client(struct serve_stream *s, const char *name, int insecure);
/* DONE once side's handshake is established (at once for plaintext), WAIT while pending. */
enum serve_step serve_tls_handshake(struct serve_stream *s, enum serve_side side);
/* The name side's TLS serves or verifies, or NULL while it is plaintext. */
const char *serve_tls_name(struct serve_stream *s, enum serve_side side);
/* Whether side negotiated HTTP/2 through ALPN. */
int serve_tls_h2(const struct serve_stream *s, enum serve_side side);
/* Move the established backend, including the TLS BIO, to dst's prepared conn. */
void serve_tls_move_backend(struct serve_stream *dst, struct serve_stream *src);
/* For an HTTP/2 client, the TLS 1.2 cipher suite it negotiated when RFC 9113 prohibits it,
 * else 0. */
unsigned serve_tls_h2_prohibited(const struct serve_stream *s);
ssize_t serve_read(struct serve_stream *s, enum serve_side side, void *data, size_t len);
ssize_t serve_write(struct serve_stream *s, enum serve_side side, const void *data, size_t len);
/* Close side, ending its TLS first. */
void serve_close(struct serve_stream *s, enum serve_side side);
#endif
