/* Private DNS-over-HTTPS target, transport and HTTP state. */
#ifndef SUBSCALE_DNS_DOH_INTERNAL_H
#define SUBSCALE_DNS_DOH_INTERNAL_H
#include "base/loop.h"
#include "conn/conn.h"
#include "dns/dns.h"
#include "dns/dns_doh.h"
#include "dns/dns_fwd.h"
#include "proto/h2.h"
#include "proto/http1.h"
#include "proto/tls.h"

enum {
    DNS_DOH_IPS = 4,
    DNS_DOH_TX = 16384
};
enum dns_doh_protocol {
    DNS_DOH_UNSET = 0,
    DNS_DOH_HTTP1 = 1,
    DNS_DOH_H2 = 2
};
struct dns_doh_target {
    char url[512], host[256], authority[256];
    struct netaddr small_ips[DNS_DOH_IPS], *ips;
    unsigned count;
    uint16_t path, port;
    uint8_t plain;
};
/* A query slot's place in its exchange: FREE; QUEUED, admitted and waiting to be sent; SENT,
 * on the wire (HTTP/2 stream sid, or the HTTP/1 active1); DONE, answered or failed and waiting
 * for deliver. A release drops done in any state; deliver returns DONE slots to FREE. */
enum dns_doh_slot {
    DNS_DOH_SLOT_FREE,
    DNS_DOH_SLOT_QUEUED,
    DNS_DOH_SLOT_SENT,
    DNS_DOH_SLOT_DONE
};
/* The replays an HTTP/2 query has had: one after REFUSED_STREAM, and up to
 * DNS_DOH_GOAWAY_RETRIES onto another connection after GOAWAY. */
enum {
    DNS_DOH_GOAWAY_RETRIES = 6
};
struct dns_doh_retries {
    uint8_t refused : 1, goaway : 3;
};
enum dns_doh_error {
    DNS_DOH_OK,
    DNS_DOH_ERROR_TRANSPORT,
    DNS_DOH_ERROR_STATUS,
    DNS_DOH_ERROR_CONTENT_TYPE,
    DNS_DOH_ERROR_BODY
};
struct dns_doh_query {
    const uint8_t *wire;
    size_t len, used;
    dns_reply_cb done;
    void *ctx;
    uint32_t sid; /* The HTTP/2 stream while SENT or DONE, else 0. */
    uint8_t slot; /* enum dns_doh_slot */
    uint8_t bad, content_type;
    struct dns_doh_retries retries;
    uint8_t *answer, *large;
};
struct dns_doh_conn;
struct dns_doh_dial {
    struct conn stream;
    uint8_t active;
    struct dns_doh_conn *conn;
};
struct dns_doh_conn {
    struct dns_doh_target target;
    struct conn *io;
    struct loop_timer timer;
    struct dns_doh_dial dial[DNS_DOH_IPS];
    struct tls_conn tls;
    union {
        struct h2_conn h2;
        struct http1 http1;
    } http;
    struct dns_doh_query queries[DNS_FWD_QUERIES];
    struct dns_doh_query *active1; /* The HTTP/1 query in flight, or NULL. */
    uint64_t started, idle;
    size_t txoff, txlen;
    unsigned next_ip;
    uint8_t protocol; /* enum dns_doh_protocol */
    uint8_t failed, close;
    uint8_t lifetime; /* enum dns_doh_lifetime, in dns_doh.c */
    uint8_t tlsbuf[TLS_BUFFER_SIZE], h2buf[H2_BUFFER_SIZE], tx[DNS_DOH_TX];
};
/* Copy/validate the URL and choose static, bootstrap or literal addresses. On success the
 * caller frees the target with dns_doh_target_free. */
int dns_doh_target(struct dns_doh_target *target, const struct dns_config *config,
                   const struct dns_resolver *resolver);
/* Release the address list dns_doh_target mapped for more than DNS_DOH_IPS addresses. */
void dns_doh_target_free(struct dns_doh_target *target);
/* Whether a and b name the same URL at the same addresses, so one connection serves both. */
int dns_doh_target_same(const struct dns_doh_target *a, const struct dns_doh_target *b);
/* Release lazily allocated answer storage on cancellation or completion. */
void dns_doh_free_answer(struct dns_doh_query *q);
/* HTTP callbacks only mark completions; the transport delivers them after feed
 * returns, so a forwarder completion may cancel other queries safely. */
int dns_doh_http_ready(struct dns_doh_conn *c);
int dns_doh_http_feed(void *ctx, const uint8_t *p, size_t n);
int dns_doh_http_send(struct dns_doh_conn *c);
int dns_doh_write(void *ctx, const uint8_t *p, size_t n);
#endif
