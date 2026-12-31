/* Bounded asynchronous upstream DNS transactions on the daemon event loop. */
#ifndef SUBSCALE_DNS_FWD_H
#define SUBSCALE_DNS_FWD_H
#include "dns/dns.h"

enum {
    DNS_FWD_QUERIES = 8,
    DNS_FWD_UPSTREAMS = 4,
    DNS_FWD_PACKET = 1232
};
enum dns_fwd_transport {
    DNS_FWD_UDP,
    DNS_FWD_TCP
};
struct dns_fwd_completion {
    dns_reply_cb done;
    void *ctx;
    /* Optional diagnostic completion when a resolver error precedes the deadline. */
    void (*report_error)(void *ctx, const char *message);
};
/* Query/config bytes are copied or consumed before return. One completion,
 * borrowing the reply during the callback. At the 10-second deadline, report_error
 * gets a known resolver error, or done gets zero bytes.
 * TCP clients race UDP and TCP immediately, UDP clients after two seconds.
 * TCP answers accept up to DNS_MAX_ANSWER bytes, borrowed through completion.
 * Returns 0 on admission or -1 when the table or query packet budget is exceeded. */
int dns_fwd_start(const struct dns_config *config, const struct dns_forward *route,
                  const uint8_t *query, size_t n, enum dns_fwd_transport client,
                  struct dns_fwd_completion completion);
/* Preserve query diagnostics before the engine replaces resolver configuration. */
void dns_fwd_config_changing(void);
/* Cancel the transactions that carry ctx. Cancellation never invokes callbacks. */
void dns_fwd_cancel(void *ctx);
/* Cancel every transaction and close every DoH connection, without callbacks. */
void dns_fwd_cancel_all(void);
#endif
