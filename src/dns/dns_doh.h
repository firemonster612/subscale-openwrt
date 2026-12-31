/* Bounded asynchronous HTTPS DNS transactions with per-upstream reuse. */
#ifndef SUBSCALE_DNS_DOH_H
#define SUBSCALE_DNS_DOH_H
#include "dns/dns.h"

struct dns_doh_request {
    const uint8_t *query;
    size_t len;
    uint8_t *answer; /* DNS_FWD_PACKET writable bytes, owned by the caller. */
    dns_reply_cb done;
    void *ctx;
};
/* At most four upstream connections, eight queries each. Query bytes remain
 * borrowed until completion/cancellation. The descriptor is copied on admission;
 * n=0 is a transport/HTTP error. Completion is always deferred to the event loop.
 * Oversized replies borrow one of eight lazy 65535-byte mappings until callback
 * return; their bytes may differ from request.answer. Small replies allocate none.
 * Unknown hostnames require bootstrap IPs, never recursive system resolution.
 * Returns 0 on admission or -1 for invalid input or exhausted capacity. */
int dns_doh_start(const struct dns_config *config, const struct dns_resolver *resolver,
                  const struct dns_doh_request *request);
/* Cancel the queries that carry ctx, without callbacks. */
void dns_doh_cancel(void *ctx);
/* Close every connection and free its TLS/HTTP storage, without callbacks. Call on
 * configuration replacement and shutdown. */
void dns_doh_close_all(void);
#endif
