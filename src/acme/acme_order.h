/* Sans-I/O RFC 8555 order flow (DNS-01 or TLS-ALPN-01, ARI), bounded to one domain and its
 * wildcard base. */
#ifndef SUBSCALE_ACME_ORDER_H
#define SUBSCALE_ACME_ORDER_H
#include "acme/acme_crypto.h"
#include <stdint.h>
enum {
    ACME_BODY_MAX = 16384,
    ACME_NONCE_MAX = 256,
    ACME_AUTHZ_MAX = 2,
    ACME_CERT_ID_MAX = 128
};
enum acme_action_kind {
    ACME_HTTP = 129,
    ACME_DNS,
    ACME_ALPN,
    ACME_CHECK
};
enum acme_phase {
    ACME_PHASE_DIRECTORY,
    ACME_PHASE_ARI,
    ACME_PHASE_CHECK,
    ACME_PHASE_NONCE,
    ACME_PHASE_LOOKUP,
    ACME_PHASE_REGISTER,
    ACME_PHASE_ORDER,
    ACME_PHASE_AUTHZ,
    ACME_PHASE_DNS,
    ACME_PHASE_ALPN,
    ACME_PHASE_ACCEPT,
    ACME_PHASE_POLL_AUTHZ,
    ACME_PHASE_POLL_ORDER,
    ACME_PHASE_FINALIZE,
    ACME_PHASE_POLL_CERT,
    ACME_PHASE_DOWNLOAD,
    ACME_PHASE_COMPLETE,
    /* Stopped: error says why, and only acme_order_dns_fallback restarts the order. */
    ACME_PHASE_FAILED
};
struct acme_response {
    unsigned status;
    const char *body, *nonce, *location;
    size_t len;
    uint64_t retry_ms;
};
/* The order's next step, after delay_ms. ACME_HTTP is a request: method, url and body of len
 * bytes. ACME_DNS publishes the TXT record named record with value. ACME_ALPN and ACME_CHECK
 * name the certificate's domain. */
struct acme_action {
    enum acme_action_kind kind;
    const char *method, *url, *body;
    size_t len;
    const char *record, *value, *domain;
    uint64_t delay_ms;
};
/* The cached certificate a renewal replaces: ARI CertID (empty when none) and validity. */
struct acme_previous {
    char id[ACME_CERT_ID_MAX];
    int64_t not_before, not_after;
};
/* An order in progress. Callers embed it and may read its fields, but only acme_order.c
 * writes them, through the functions below. The caller owns account and key. */
struct acme_order {
    EVP_PKEY *account, *key;
    char domain[ACME_DOMAIN_MAX];
    char directory[ACME_URL_MAX], new_nonce[ACME_URL_MAX], new_account[ACME_URL_MAX],
        new_order[ACME_URL_MAX], kid[ACME_URL_MAX], order[ACME_URL_MAX], finalize[ACME_URL_MAX],
        cert[ACME_URL_MAX], authz[ACME_AUTHZ_MAX][ACME_URL_MAX], challenge[ACME_URL_MAX],
        renewal_info[ACME_URL_MAX];
    char nonce[ACME_NONCE_MAX], dns_name[ACME_DOMAIN_MAX + 16], dns_value[44];
    char payload[1536], jws[ACME_JWS_MAX], error[512];
    struct acme_previous previous;
    int64_t window[2];
    uint8_t alpn_digest[32];
    enum acme_phase phase, resume;
    unsigned auth_count, auth_index, retries;
    /* check: fetch ARI and stop at ACME_CHECK; ari: window holds its suggested window;
     * alpn: answer tls-alpn-01 instead of dns-01. */
    uint8_t check, ari, alpn;
    uint64_t delay_ms;
};
/* The ACME directory: TS_DEBUG_ACME_DIRECTORY_URL, else Let's Encrypt's production one. */
const char *acme_directory(void);
/* Whether acme_directory is Let's Encrypt's production directory, whose certificates must
 * chain to a known root. */
int acme_directory_is_production(void);
/* What an order starts from. directory and domain must fit their caps; the keys stay
 * caller-owned. previous is the cached certificate a renewal replaces, NULL for none.
 * check_only fetches previous's ARI window and stops at ACME_CHECK; alpn answers
 * tls-alpn-01 instead of dns-01. */
struct acme_order_start {
    const char *directory, *domain;
    EVP_PKEY *account, *key;
    const struct acme_previous *previous;
    uint8_t check_only, alpn;
};
int acme_order_init(struct acme_order *o, const struct acme_order_start *start);
/* Free and clear the caller's keys after the order ends. */
void acme_order_release_keys(struct acme_order *o);
/* Take the order's next action; a COMPLETE order has none. This consumes the delay the last response scheduled, and a
 * signed request with no nonce becomes a nonce fetch the order returns from. The action
 * borrows order storage until advance; an ALPN action's certificate also needs
 * alpn_digest. CHECK waits for acme_order_resume.
 * Return NULL or a sticky error. Caller schedules delay_ms without blocking. */
const char *acme_order_take_action(struct acme_order *o, struct acme_action *a);
/* DNS and ALPN success is status=200. When the order reaches ACME_PHASE_COMPLETE, r's body
 * is the PEM chain. */
const char *acme_order_advance(struct acme_order *o, const struct acme_response *r);
/* Continue from ACME_CHECK to issuance; the order must be at ACME_PHASE_CHECK. */
void acme_order_resume(struct acme_order *o);
/* Issue without naming the checked certificate in newOrder's "replaces". */
void acme_order_drop_replaces(struct acme_order *o);
/* Restart a tls-alpn-01 order as dns-01 on the same account after any error, including one
 * from outside the order (a publish or store failure) that left it mid-flow; -1 if not
 * applicable. */
int acme_order_dns_fallback(struct acme_order *o);
#endif
