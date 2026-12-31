/* One outbound HTTP/1.1 exchange with a public server: resolve, dial each address in turn,
 * optional TLS, send the request and read the response, all on the event loop. */
#ifndef SUBSCALE_HTTPC_H
#define SUBSCALE_HTTPC_H
#include "base/byte_sink.h"
#include "base/loop.h"
#include "base/resolve.h"
#include "base/stream.h"
#include "proto/http1.h"
#include "proto/tls.h"
#include <stddef.h>
#include <stdint.h>

enum {
    HTTPC_TX_SIZE = 4096 /* a handshake flight, or one request chunk's TLS record */
};
/* Go net/http's limits, zero meaning none: the dial over every address (from the lookup's
 * answer), the TLS handshake (from the TCP connection) and the exchange (from httpc_start). */
struct httpc_timeouts {
    uint32_t dial_ms, handshake_ms, total_ms;
};
struct outproxy;
struct outproxy_stream;
struct httpc_request {
    struct http1_request head; /* head.host is the Host header; head.length the body's */
    const uint8_t *body;
    const char *host; /* the DNS name or bare IP to dial, send as SNI and verify */
    const struct outproxy *connected_proxy; /* proxy for an already dialed socket, if used */
    const struct tls_options *tls_options;  /* optional override; stays borrowed */
    uint16_t port;
    uint8_t https;             /* TLS offering http/1.1, verified by tls_https_options */
    uint8_t headers_only;      /* finish once the final status and headers arrive */
    uint8_t use_proxy;         /* select an environment proxy for this client */
    uint8_t skip_long_headers; /* discard oversized response fields within the header budget */
    struct httpc_timeouts timeouts;
};
/* status is the response's, or 0 when the exchange failed, with error saying how. */
typedef void httpc_done_fn(void *ctx, unsigned status, const char *error);
struct httpc_handler {
    http1_header_cb *header; /* each final response header; may be NULL */
    byte_sink_fn *body;      /* each piece of the response body; may be NULL */
    httpc_done_fn *done;
    void *ctx;
};
struct httpc {
    struct loop_fd io;
    struct loop_timer timer;
    struct tls_conn tls;
    struct http1 response;
    struct resolve_result ips;
    struct httpc_request request;
    struct httpc_handler handler;
    const struct outproxy *proxy;
    struct outproxy_stream *proxy_stream;
    struct stream_queue tx;
    uint8_t *tls_buffer;
    const char *error;
    uint64_t deadline, phase_deadline;
    uint64_t request_sent_us;
    size_t sent;
    unsigned next_ip;
    uint8_t connected, head_sent, complete, family;
};
/* Starts an exchange on an idle c. r's strings and body, h, and tls_buffer (TLS_BUFFER_SIZE
 * bytes, used only for HTTPS) and tx_capacity bytes of tx_buffer stay borrowed until done runs.
 * HTTPS and requests with bodies need HTTPC_TX_SIZE bytes of transmit storage.
 * done runs once, from a timer
 * outside I/O dispatch, so it may start the next exchange. Returns 0, or -1 when the
 * exchange cannot start; done then never runs. */
int httpc_start(struct httpc *c, const struct httpc_request *r, const struct httpc_handler *h,
                uint8_t *tls_buffer, uint8_t *tx_buffer, size_t tx_capacity);
/* Starts an exchange on an already connected socket, consuming fd even on failure.
 * tx_buffer holds HTTPC_TX_SIZE bytes. The same completion and borrowing rules apply. */
int httpc_start_connected(struct httpc *c, const struct httpc_request *r,
                          const struct httpc_handler *h, uint8_t *tls_buffer, uint8_t *tx_buffer,
                          int fd);
/* Ends a running exchange without calling done. */
void httpc_cancel(struct httpc *c);
/* Available to the completion callback, before reusing c. Returns the connected
 * peer's IP family and writes the send time of the HTTP request. */
int httpc_request_sent(const struct httpc *c, uint64_t *started_us);
#endif
